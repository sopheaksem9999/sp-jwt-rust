//! `sp_jwt_devices` and `sp_jwt_device_users`: column and index parity with sp-jwt-auth
//! `2026_10_26_000002_create_sp_jwt_devices_tables.php`. Ruling: Rust-created rows use uuid keys
//! (`id` is also the device token's `user_id` string); an integer-keyed PHP table is not read.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx.schema().has_table("sp_jwt_devices").await? {
        tx.schema()
            .create("sp_jwt_devices", |table| {
                table.uuid("id").primary();
                table.uuid("public_id");
                table.string("platform").length(30);
                table.string("name").nullable();
                table.string("client_version").length(50).nullable();
                table.string("secret_hash").length(128);
                table.string("hash_key_id").length(100).nullable();
                table.json("metadata").nullable();
                table.timestamp("attested_at").nullable();
                table.timestamp("last_seen_at").nullable();
                table.timestamp("revoked_at").nullable();
                table.timestamps();

                table
                    .unique(["public_id"])
                    .name("sp_jwt_devices_public_unique");
                table
                    .index(["platform"])
                    .name("sp_jwt_devices_platform_index");
                table
                    .index(["last_seen_at"])
                    .name("sp_jwt_devices_last_seen_index");
                table
                    .index(["revoked_at"])
                    .name("sp_jwt_devices_revoked_index");
            })
            .await?;
    }

    if tx.schema().has_table("sp_jwt_device_users").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_device_users", |table| {
            table.uuid("id").primary();
            table.uuid("device_id");
            table.string("user_type");
            table.string("user_id").length(64);
            table.timestamp("last_authenticated_at");
            table.timestamp("revoked_at").nullable();
            table.timestamps();

            table
                .unique(["device_id", "user_type", "user_id"])
                .name("sp_jwt_device_users_unique");
            table
                .index(["user_type", "user_id"])
                .name("sp_jwt_device_users_user_index");
            table
                .foreign(["device_id"])
                .references("sp_jwt_devices", ["id"])
                .cascade_on_delete();
        })
        .await
}
