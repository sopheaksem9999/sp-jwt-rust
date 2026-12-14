//! `sp-jwt:prune-devices`: delete inactive or long-revoked devices and their own tokens.
//! Same safety rules as `sp-jwt:prune`; tokens issued on a device to a user are not touched.

use laravel::console::{Console, clap};
use laravel::container::Inject;

use super::batch::{DRY_RUN_DEVICE_CAP, prune_devices};
use super::prune::{chunk_ok, days_ok};
use crate::provider::SpJwtServices;

/// Delete inactive or long-revoked devices (and the tokens issued to the devices themselves).
#[derive(clap::Parser)]
#[command(
    name = "sp-jwt:prune-devices",
    visible_alias = "sp-jwt-auth:prune-devices"
)]
pub(crate) struct PruneDevices {
    /// Delete devices inactive for more than this many days (default: devices.prune_inactive_days).
    #[arg(long, allow_negative_numbers = true)]
    inactive_days: Option<i64>,
    /// Devices per batch (1..=10000).
    #[arg(long, default_value_t = 1000, allow_negative_numbers = true)]
    chunk: i64,
    /// Count what would be deleted; delete nothing.
    #[arg(long)]
    dry_run: bool,
    /// Delete (required unless `--dry-run`).
    #[arg(long)]
    force: bool,
}

#[laravel::console::command]
impl PruneDevices {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
    ) -> laravel::Result<u8> {
        if !self.dry_run && !self.force {
            console.error("Pass --dry-run to preview or --force to delete.");
            return Ok(1);
        }
        let days = self
            .inactive_days
            .unwrap_or(services.config.devices.prune_inactive_days);
        if !days_ok(days) {
            console.error("--inactive-days must be between 1 and 36500.");
            return Ok(1);
        }
        if !chunk_ok(self.chunk) {
            console.error("--chunk must be between 1 and 10000.");
            return Ok(1);
        }
        let Some(devices) = &services.devices else {
            console.error("The device module is not enabled (SP_JWT_DEVICES_ENABLED).");
            return Ok(1);
        };
        match prune_devices(
            devices.store().as_ref(),
            services.store.as_ref(),
            days as u32,
            self.chunk as u32,
            self.dry_run,
            services.clock.as_ref(),
        )
        .await
        {
            Ok(done) => {
                if self.dry_run {
                    let at_least = if done.complete { "" } else { "at least " };
                    console.line(format!("Would prune {at_least}{} devices.", done.devices));
                    if !done.complete {
                        console.warn(format!(
                            "A dry run counts at most {DRY_RUN_DEVICE_CAP} devices."
                        ));
                    }
                } else {
                    console.line(format!("Pruned {} devices.", done.devices));
                    if !done.complete {
                        console.error(
                            "Stopped at the batch ceiling before the backlog was empty; run the command again.",
                        );
                        return Ok(1);
                    }
                }
                Ok(0)
            }
            Err(_) => {
                console.error(
                    "The device prune failed or this store cannot delete token rows; nothing further was deleted.",
                );
                Ok(1)
            }
        }
    }
}
