//! Rust-only columns of the OAuth tables, added to a table this crate created or that the PHP
//! package migrated: `family_id` on access tokens, refresh tokens and authorization codes (the
//! chain a replay or a refresh reuse revokes), `replaced_by_id` on refresh tokens, and
//! `exchange_subject_clients` on clients (PHP `2026_11_30_000002`, for a database migrated
//! before it). Idempotent: a column that exists is left alone, so a re-run changes nothing.

use laravel::db::AnyTransaction;

async fn add_uuid(
    tx: &mut AnyTransaction<'_>,
    table: &'static str,
    column: &'static str,
    index: &'static str,
) -> laravel::Result<()> {
    if tx.schema().has_column(table, column).await? {
        return Ok(());
    }
    tx.schema()
        .alter(table, |t| {
            t.uuid(column).nullable();
            t.index([column]).name(index);
        })
        .await
}

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    add_uuid(
        tx,
        "sp_oauth_access_tokens",
        "family_id",
        "sp_oauth_access_tokens_family_index",
    )
    .await?;
    add_uuid(
        tx,
        "sp_oauth_refresh_tokens",
        "family_id",
        "sp_oauth_refresh_tokens_family_index",
    )
    .await?;
    add_uuid(
        tx,
        "sp_oauth_refresh_tokens",
        "replaced_by_id",
        "sp_oauth_refresh_tokens_replaced_index",
    )
    .await?;
    add_uuid(
        tx,
        "sp_oauth_auth_codes",
        "family_id",
        "sp_oauth_auth_codes_family_index",
    )
    .await?;
    if !tx
        .schema()
        .has_column("sp_oauth_clients", "exchange_subject_clients")
        .await?
    {
        tx.schema()
            .alter("sp_oauth_clients", |t| {
                t.json("exchange_subject_clients").nullable();
            })
            .await?;
    }
    Ok(())
}
