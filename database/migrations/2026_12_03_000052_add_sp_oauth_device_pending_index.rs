//! Index for the per-client pending device-code count (`client_id`, `status`, `expires_at`).
//! Rust-only; the device table itself comes from `..._000050` or from the PHP package, and a
//! database that already has the index is left alone, so a re-run changes nothing.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("sp_oauth_device_codes").await?
        && !tx
            .schema()
            .has_index(
                "sp_oauth_device_codes",
                "sp_oauth_device_codes_pending_index",
            )
            .await?
    {
        tx.schema()
            .alter("sp_oauth_device_codes", |table| {
                table
                    .index(["client_id", "status", "expires_at"])
                    .name("sp_oauth_device_codes_pending_index");
            })
            .await?;
    }
    Ok(())
}
