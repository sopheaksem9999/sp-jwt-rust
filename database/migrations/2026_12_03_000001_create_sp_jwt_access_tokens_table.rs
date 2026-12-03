//! `sp_jwt_access_tokens`: column parity with sp-jwt-auth
//! `2026_06_11_000001_create_sp_jwt_access_tokens_table.php`. `user_id` is string(64) (PHP
//! switches integer/uuid by `id_type`; a Rust host stores the subject id as text), and
//! `user_type` holds the stable subject type string.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("sp_jwt_access_tokens", |table| {
            table.uuid("id").primary();
            table.string("user_type");
            table.string("user_id").length(64);
            table.uuid("session_id").index();
            table.string("device_id").nullable().index();
            table.string("device_name").nullable();
            table.string("subject_type").nullable();
            table.string("subject_id").length(64).nullable();
            table.json("scopes");
            table.json("claims");
            table.string("issuer");
            table.string("audience").nullable();
            table.string("key_id").length(100).nullable().index();
            table.string("ip_address").length(45).nullable();
            table.text("user_agent").nullable();
            table.timestamp("last_used_at").nullable().index();
            table.timestamp("revoked_at").nullable().index();
            table.timestamp("expires_at").index();
            table.timestamps();

            table.index(["user_type", "user_id"]);
            table.index(["subject_type", "subject_id"]);
        })
        .await
}
