//! `sp_jwt_refresh_tokens`: column parity with sp-jwt-auth
//! `2026_06_11_000002_create_sp_jwt_refresh_tokens_table.php` (see the access tokens migration
//! for the `user_id` / `user_type` rulings).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("sp_jwt_refresh_tokens").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_refresh_tokens", |table| {
            table.uuid("id").primary();
            table.uuid("access_token_id");
            table.string("user_type");
            table.string("user_id").length(64);
            table.uuid("session_id");
            table.string("secret_hash").length(128);
            table.string("hash_key_id").length(100).nullable();
            table.json("scopes");
            table.json("claims");
            table.uuid("replaced_by_id").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamp("expires_at");
            table.timestamps();

            // Explicit names, as the PHP migration.
            table
                .index(["session_id"])
                .name("sp_jwt_refresh_tokens_session_index");
            table
                .index(["hash_key_id"])
                .name("sp_jwt_refresh_tokens_hash_key_index");
            table
                .index(["replaced_by_id"])
                .name("sp_jwt_refresh_tokens_replaced_index");
            table
                .index(["revoked_at"])
                .name("sp_jwt_refresh_tokens_revoked_index");
            table
                .index(["expires_at"])
                .name("sp_jwt_refresh_tokens_expiry_index");
            table
                .index(["access_token_id"])
                .name("sp_jwt_refresh_tokens_access_index");
            table
                .index(["user_type", "user_id"])
                .name("sp_jwt_refresh_tokens_user_index");
            table
                .foreign(["access_token_id"])
                .references("sp_jwt_access_tokens", ["id"])
                .cascade_on_delete();
            table
                .foreign(["replaced_by_id"])
                .references("sp_jwt_refresh_tokens", ["id"])
                .null_on_delete();
        })
        .await
}
