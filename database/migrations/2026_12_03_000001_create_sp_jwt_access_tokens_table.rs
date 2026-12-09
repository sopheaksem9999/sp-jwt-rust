//! `sp_jwt_access_tokens`: column parity with sp-jwt-auth
//! `2026_06_11_000001_create_sp_jwt_access_tokens_table.php`. `user_id` is string(64) (PHP
//! switches integer/uuid by `id_type`; a Rust host stores the subject id as text), and
//! `user_type` holds the stable subject type string.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("sp_jwt_access_tokens").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_access_tokens", |table| {
            table.uuid("id").primary();
            table.string("user_type");
            table.string("user_id").length(64);
            table.uuid("session_id");
            table.string("device_id").nullable();
            table.string("device_name").nullable();
            table.string("subject_type").nullable();
            table.string("subject_id").length(64).nullable();
            table.json("scopes");
            table.json("claims");
            table.string("issuer");
            table.string("audience").nullable();
            table.string("key_id").length(100).nullable();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamp("expires_at");
            table.timestamps();

            // Explicit names, as the PHP migration.
            table
                .index(["session_id"])
                .name("sp_jwt_access_tokens_session_index");
            table
                .index(["device_id"])
                .name("sp_jwt_access_tokens_device_index");
            table
                .index(["key_id"])
                .name("sp_jwt_access_tokens_key_index");
            table
                .index(["last_used_at"])
                .name("sp_jwt_access_tokens_last_used_index");
            table
                .index(["revoked_at"])
                .name("sp_jwt_access_tokens_revoked_index");
            table
                .index(["expires_at"])
                .name("sp_jwt_access_tokens_expiry_index");
            table
                .index(["user_type", "user_id"])
                .name("sp_jwt_access_tokens_user_index");
            table
                .index(["subject_type", "subject_id"])
                .name("sp_jwt_access_tokens_subject_index");
        })
        .await
}
