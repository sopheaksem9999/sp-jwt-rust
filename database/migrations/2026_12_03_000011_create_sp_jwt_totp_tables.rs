//! `sp_jwt_totp_factors` and `sp_jwt_totp_recovery_codes`: column and index parity with sp-jwt-auth
//! `2026_11_30_000001_create_sp_jwt_totp_tables.php`. Always created, and left empty unless
//! `mfa.totp.enabled` is true. `user_id` is string(64), as in the token tables.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx.schema().has_table("sp_jwt_totp_factors").await? {
        tx.schema()
            .create("sp_jwt_totp_factors", |table| {
                table.uuid("id").primary();
                table.string("user_type");
                table.string("user_id").length(64);
                // Laravel-`Encrypter` payload of the base32 secret (`mfa.totp.encryption_key`).
                table.text("secret_encrypted");
                table.timestamp("confirmed_at").nullable();
                // The time step of the last accepted code: a step is never accepted twice.
                table.big_integer("last_used_step").unsigned().nullable();
                table.small_integer("failed_attempts").unsigned().default(0);
                table.timestamp("locked_until").nullable();
                table.timestamps();

                // One factor per user.
                table
                    .unique(["user_type", "user_id"])
                    .name("sp_jwt_totp_factors_user_unique");
            })
            .await?;
    }

    if tx.schema().has_table("sp_jwt_totp_recovery_codes").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_totp_recovery_codes", |table| {
            table.uuid("id").primary();
            table.uuid("factor_id");
            table.string("code_hash").length(128);
            table.string("hash_key_id").length(100).nullable();
            table.timestamp("used_at").nullable();
            table.timestamps();

            table
                .index(["factor_id"])
                .name("sp_jwt_totp_recovery_codes_factor_index");
            table
                .foreign(["factor_id"])
                .references("sp_jwt_totp_factors", ["id"])
                .cascade_on_delete();
        })
        .await
}
