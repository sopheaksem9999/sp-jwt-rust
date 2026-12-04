//! The bounded batch runners of the retention commands.
//!
//! Each batch is one store call (one transaction on SQL) of at most `chunk` rows, so a huge
//! backlog never becomes one huge statement or lock. The loop stops when a batch comes back
//! short, and at a hard ceiling of [`MAX_BATCHES`] batches, which is reported as incomplete
//! (never as success). A store that cannot prune answers an error, and that error is passed on:
//! the runners never turn "cannot" into "0 pruned".

#[cfg(feature = "devices")]
use crate::clock::Clock;
#[cfg(feature = "devices")]
use crate::error::SpJwtError;
use crate::error::SpJwtResult;
#[cfg(feature = "devices")]
use crate::modules::devices::{DEVICE_SUBJECT_TYPE, DeviceStore};
use crate::store::{PruneParams, PruneReport, TokenStore};

/// The most batches one run executes (at the largest chunk of 10 000 rows that is a billion
/// rows per table).
pub const MAX_BATCHES: u32 = 100_000;

#[cfg(feature = "devices")]
/// The most devices a dry run counts before it says "at least".
pub const DRY_RUN_DEVICE_CAP: u32 = 100_000;

#[cfg(feature = "devices")]
const SECONDS_PER_DAY: i64 = 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneOutcome {
    pub report: PruneReport,
    /// `false` when the batch ceiling stopped the run before the backlog was empty.
    pub complete: bool,
}

/// Prunes token rows in batches of `p.chunk` until nothing stale is left (dry run: one
/// counting call).
pub async fn prune_tokens(store: &dyn TokenStore, p: PruneParams) -> SpJwtResult<PruneOutcome> {
    prune_tokens_bounded(store, p, MAX_BATCHES).await
}

pub async fn prune_tokens_bounded(
    store: &dyn TokenStore,
    p: PruneParams,
    max_batches: u32,
) -> SpJwtResult<PruneOutcome> {
    if p.dry_run {
        let report = store.prune_expired(p).await?;
        return Ok(PruneOutcome {
            report,
            complete: true,
        });
    }
    let chunk = u64::from(p.chunk);
    let mut total = PruneReport::default();
    for _ in 0..max_batches {
        let batch = store.prune_expired(p).await?;
        total.refresh += batch.refresh;
        total.access += batch.access;
        if batch.refresh < chunk && batch.access < chunk {
            return Ok(PruneOutcome {
                report: total,
                complete: true,
            });
        }
        yield_now().await;
    }
    Ok(PruneOutcome {
        report: total,
        complete: false,
    })
}

#[cfg(feature = "devices")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DevicePrune {
    /// Devices deleted (dry run: devices that would be, capped at [`DRY_RUN_DEVICE_CAP`]).
    pub devices: u64,
    /// `false` when the ceiling stopped a real run, or the cap cut a dry run short.
    pub complete: bool,
}

/// Deletes devices inactive for `days` (never seen and created, or revoked, before the cutoff
/// too), in chunks: per chunk the devices' own token rows first (`delete_for_subjects`), then
/// the devices (their links cascade). Tokens issued *on* a device to a user are not the
/// device's and stay. Nothing is deleted when the token store cannot delete.
#[cfg(feature = "devices")]
pub async fn prune_devices(
    devices: &dyn DeviceStore,
    tokens: &dyn TokenStore,
    days: u32,
    chunk: u32,
    dry_run: bool,
    clock: &dyn Clock,
) -> SpJwtResult<DevicePrune> {
    prune_devices_bounded(devices, tokens, days, chunk, dry_run, clock, MAX_BATCHES).await
}

#[cfg(feature = "devices")]
#[allow(clippy::too_many_arguments)]
pub async fn prune_devices_bounded(
    devices: &dyn DeviceStore,
    tokens: &dyn TokenStore,
    days: u32,
    chunk: u32,
    dry_run: bool,
    clock: &dyn Clock,
    max_batches: u32,
) -> SpJwtResult<DevicePrune> {
    let cutoff = clock
        .now_unix()
        .saturating_sub(i64::from(days).saturating_mul(SECONDS_PER_DAY));
    if dry_run {
        let found = devices.prune_candidates(cutoff, DRY_RUN_DEVICE_CAP).await?;
        return Ok(DevicePrune {
            devices: found.len() as u64,
            complete: found.len() < DRY_RUN_DEVICE_CAP as usize,
        });
    }
    let mut total = 0u64;
    for _ in 0..max_batches {
        let ids = devices.prune_candidates(cutoff, chunk).await?;
        if ids.is_empty() {
            return Ok(DevicePrune {
                devices: total,
                complete: true,
            });
        }
        tokens
            .delete_for_subjects(DEVICE_SUBJECT_TYPE, &ids)
            .await?;
        let deleted = devices.delete(&ids).await?;
        if deleted == 0 {
            // Candidates that do not go away would loop forever: say so instead.
            return Err(SpJwtError::Store("device prune made no progress".into()));
        }
        total += deleted;
        if ids.len() < chunk as usize {
            return Ok(DevicePrune {
                devices: total,
                complete: true,
            });
        }
        yield_now().await;
    }
    Ok(DevicePrune {
        devices: total,
        complete: false,
    })
}

/// Lets other tasks run between batches (no `tokio` runtime feature is needed for this).
async fn yield_now() {
    struct YieldNow(bool);
    impl std::future::Future for YieldNow {
        type Output = ();
        fn poll(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<()> {
            if self.0 {
                return std::task::Poll::Ready(());
            }
            self.0 = true;
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }
    YieldNow(false).await;
}
