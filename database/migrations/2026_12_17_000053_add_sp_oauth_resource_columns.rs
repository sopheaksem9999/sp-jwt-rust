//! RFC 8707 `resource` indicator column on authorization codes, access tokens and refresh
//! tokens. Nullable so existing rows and non-resource grants remain compatible. Idempotent.

use laravel::db::Transaction;

async fn add_resource(tx: &mut Transaction<'_>, table: &'static str) -> laravel::Result<()> {
    if tx.schema().has_column(table, "resource").await? {
        return Ok(());
    }
    tx.schema()
        .alter(table, |t| {
            t.string("resource").length(2048).nullable();
        })
        .await
}

pub async fn migrate(tx: &mut Transaction<'_>) -> laravel::Result<()> {
    add_resource(tx, "sp_oauth_auth_codes").await?;
    add_resource(tx, "sp_oauth_access_tokens").await?;
    add_resource(tx, "sp_oauth_refresh_tokens").await?;
    Ok(())
}
