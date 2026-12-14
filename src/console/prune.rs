//! `sp-jwt:prune`: delete expired and revoked token rows outside the retention window.
//!
//! Like the other retention commands it refuses unless `--dry-run` or `--force` is given,
//! bounds `--chunk` and the day counts, deletes in bounded batches, prints counts only, and
//! exits 1 (never "0 pruned") when the store cannot prune.

use laravel::console::{Console, clap};
use laravel::container::Inject;

use super::batch::prune_tokens;
use crate::error::SpJwtError;
use crate::provider::SpJwtServices;
use crate::store::{PRUNE_UNSUPPORTED, PruneParams};

const SECONDS_PER_DAY: i64 = 86_400;
/// Largest day count accepted (100 years): keeps the cutoff arithmetic far from overflow.
pub(super) const MAX_DAYS: i64 = 36_500;
pub(super) const MAX_CHUNK: i64 = 10_000;

/// Delete expired and revoked token rows (and, with `--oauth`, OAuth rows).
#[derive(clap::Parser)]
#[command(name = "sp-jwt:prune", visible_alias = "sp-jwt-auth:prune")]
pub(crate) struct Prune {
    /// Delete rows that expired more than this many days ago (1..=36500).
    #[arg(long, default_value_t = 30, allow_negative_numbers = true)]
    expired_days: i64,
    /// Delete rows revoked more than this many days ago (1..=36500).
    #[arg(long, default_value_t = 30, allow_negative_numbers = true)]
    revoked_days: i64,
    /// Rows per batch and table (1..=10000).
    #[arg(long, default_value_t = 1000, allow_negative_numbers = true)]
    chunk: i64,
    /// Count what would be deleted; delete nothing.
    #[arg(long)]
    dry_run: bool,
    /// Delete (required unless `--dry-run`).
    #[arg(long)]
    force: bool,
    /// Also prune the OAuth server's tokens and codes.
    #[arg(long)]
    oauth: bool,
}

pub(super) fn days_ok(days: i64) -> bool {
    (1..=MAX_DAYS).contains(&days)
}

pub(super) fn chunk_ok(chunk: i64) -> bool {
    (1..=MAX_CHUNK).contains(&chunk)
}

#[laravel::console::command]
impl Prune {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
    ) -> laravel::Result<u8> {
        if !self.dry_run && !self.force {
            console.error("Pass --dry-run to preview or --force to delete.");
            return Ok(1);
        }
        if !days_ok(self.expired_days) || !days_ok(self.revoked_days) {
            console.error("--expired-days and --revoked-days must be between 1 and 36500.");
            return Ok(1);
        }
        if !chunk_ok(self.chunk) {
            console.error("--chunk must be between 1 and 10000.");
            return Ok(1);
        }
        #[cfg(not(feature = "oauth-server"))]
        if self.oauth {
            console.error("--oauth needs the oauth-server feature.");
            return Ok(1);
        }
        #[cfg(feature = "oauth-server")]
        if self.oauth && services.oauth.is_none() {
            console.error(
                "--oauth needs the OAuth server module enabled (SP_JWT_OAUTH_SERVER_ENABLED).",
            );
            return Ok(1);
        }

        let now = services.clock.now_unix();
        let params = PruneParams {
            expired_before: now - self.expired_days * SECONDS_PER_DAY,
            revoked_before: now - self.revoked_days * SECONDS_PER_DAY,
            chunk: self.chunk as u32,
            dry_run: self.dry_run,
        };
        let verb = if self.dry_run {
            "Would prune"
        } else {
            "Pruned"
        };
        match prune_tokens(services.store.as_ref(), params).await {
            Ok(outcome) => {
                let n = outcome.report.refresh + outcome.report.access;
                console.line(format!("{verb} {n} token records."));
                if !outcome.complete {
                    console.error(
                        "Stopped at the batch ceiling before the backlog was empty; run the command again.",
                    );
                    return Ok(1);
                }
            }
            Err(SpJwtError::Store(message)) if message == PRUNE_UNSUPPORTED => {
                console.error(
                    "This token store cannot prune (it does not implement TokenStore::prune_expired); nothing was deleted.",
                );
                return Ok(1);
            }
            Err(_) => {
                console.error("The token store failed; the prune was interrupted.");
                return Ok(1);
            }
        }

        #[cfg(feature = "oauth-server")]
        if self.oauth
            && let Some(oauth) = &services.oauth
        {
            let tokens = oauth
                .token_store
                .prune(
                    params.expired_before,
                    params.revoked_before,
                    self.chunk as u32,
                    self.dry_run,
                )
                .await;
            let grants = oauth
                .grant_store
                .prune(params.expired_before, self.chunk as u32, self.dry_run)
                .await;
            match (tokens, grants) {
                (Ok(t), Ok(g)) => console.line(format!(
                    "{verb} {} OAuth records (access {}, refresh {}, codes {}, device codes {}).",
                    t.access + t.refresh + g.codes + g.device_codes,
                    t.access,
                    t.refresh,
                    g.codes,
                    g.device_codes
                )),
                _ => {
                    console.error("The OAuth store failed; the OAuth prune was interrupted.");
                    return Ok(1);
                }
            }
        }
        Ok(0)
    }
}
