//! `sp_jwt_refresh_tokens`: column parity with sp-jwt-auth
//! `2026_06_11_000002_create_sp_jwt_refresh_tokens_table.php` (see the access tokens migration
//! for the `user_id` / `user_type` rulings).

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sp_jwt_refresh_tokens", |table| {
            table.uuid("id").primary();
            table.uuid("access_token_id").index();
            table.string("user_type");
            table.string("user_id").length(64);
            table.uuid("session_id").index();
            table.string("secret_hash").length(128);
            table.string("hash_key_id").length(100).nullable().index();
            table.json("scopes");
            table.json("claims");
            table.uuid("replaced_by_id").nullable().index();
            table.timestamp("revoked_at").nullable().index();
            table.timestamp("expires_at").index();
            table.timestamps();

            table.index(["user_type", "user_id"]);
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
