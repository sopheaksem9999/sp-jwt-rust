//! `sp_jwt_mfa_challenges` and `sp_jwt_mfa_otp_codes`: column and index parity with the MFA part
//! of sp-jwt-auth `2026_06_11_000003_create_sp_jwt_account_security_tables.php` (the email and
//! password tables of that migration belong to the account module). `user_id` is string(64), as
//! in the token tables.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx.schema().has_table("sp_jwt_mfa_challenges").await? {
        tx.schema()
            .create("sp_jwt_mfa_challenges", |table| {
                table.uuid("id").primary();
                table.string("user_type");
                table.string("user_id").length(64);
                table.uuid("session_id");
                table.json("context");
                table.json("methods");
                table.timestamp("completed_at").nullable();
                table.timestamp("expires_at");
                table.timestamps();

                // Explicit names, as the PHP migration.
                table
                    .index(["session_id"])
                    .name("sp_jwt_mfa_challenges_session_index");
                table
                    .index(["completed_at"])
                    .name("sp_jwt_mfa_challenges_completed_index");
                table
                    .index(["expires_at"])
                    .name("sp_jwt_mfa_challenges_expiry_index");
                table
                    .index(["user_type", "user_id"])
                    .name("sp_jwt_mfa_challenges_user_index");
            })
            .await?;
    }

    if tx.schema().has_table("sp_jwt_mfa_otp_codes").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_mfa_otp_codes", |table| {
            table.uuid("id").primary();
            table.uuid("challenge_id");
            table.string("channel").length(30);
            table.string("destination_hash").length(128);
            table.string("destination_masked");
            table.string("code_hash").length(128);
            table.string("hash_key_id").length(100).nullable();
            table.small_integer("attempts").unsigned().default(0);
            table.small_integer("max_attempts").unsigned().default(5);
            table.small_integer("resend_count").unsigned().default(0);
            table.timestamp("last_sent_at").nullable();
            table.timestamp("verified_at").nullable();
            table.timestamp("expires_at");
            table.timestamps();

            table
                .index(["challenge_id"])
                .name("sp_jwt_mfa_otp_codes_challenge_index");
            table
                .index(["channel"])
                .name("sp_jwt_mfa_otp_codes_channel_index");
            table
                .index(["destination_hash"])
                .name("sp_jwt_mfa_otp_codes_destination_index");
            table
                .index(["hash_key_id"])
                .name("sp_jwt_mfa_otp_codes_hash_key_index");
            table
                .index(["last_sent_at"])
                .name("sp_jwt_mfa_otp_codes_last_sent_index");
            table
                .index(["verified_at"])
                .name("sp_jwt_mfa_otp_codes_verified_index");
            table
                .index(["expires_at"])
                .name("sp_jwt_mfa_otp_codes_expiry_index");
            table
                .foreign(["challenge_id"])
                .references("sp_jwt_mfa_challenges", ["id"])
                .cascade_on_delete();
        })
        .await
}
