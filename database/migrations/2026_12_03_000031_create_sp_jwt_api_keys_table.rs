//! `sp_jwt_api_keys`: column and index parity with sp-jwt-auth
//! `2026_06_11_000004_create_sp_jwt_api_keys_table.php`.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("sp_jwt_api_keys").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_api_keys", |table| {
            table.uuid("id").primary();
            table.string("owner_type");
            table.string("owner_id").length(64);
            table.string("created_by_type").nullable();
            table.string("created_by_id").length(64).nullable();
            table.string("name");
            table.string("prefix").length(30);
            table.string("environment").length(30);
            table.string("public_id").length(64);
            table.string("secret_hash").length(128);
            table.string("hash_key_id").length(100).nullable();
            table.string("key_preview").length(30);
            table.json("scopes");
            table.json("claims");
            table.json("allowed_ips").nullable();
            table.timestamp("last_used_at").nullable();
            table.timestamp("revoked_at").nullable();
            table.timestamp("expires_at").nullable();
            table.timestamps();

            table.index(["prefix"]).name("sp_jwt_api_keys_prefix_index");
            table
                .unique(["public_id"])
                .name("sp_jwt_api_keys_public_id_unique");
            table
                .index(["hash_key_id"])
                .name("sp_jwt_api_keys_hash_key_index");
            table
                .index(["last_used_at"])
                .name("sp_jwt_api_keys_last_used_index");
            table
                .index(["revoked_at"])
                .name("sp_jwt_api_keys_revoked_index");
            table
                .index(["expires_at"])
                .name("sp_jwt_api_keys_expiry_index");
            table
                .index(["owner_type", "owner_id"])
                .name("sp_jwt_api_keys_owner_index");
            table
                .index(["created_by_type", "created_by_id"])
                .name("sp_jwt_api_keys_creator_index");
        })
        .await
}
