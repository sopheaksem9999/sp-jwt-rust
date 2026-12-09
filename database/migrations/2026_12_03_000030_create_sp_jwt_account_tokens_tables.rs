//! `sp_jwt_email_verification_tokens` and `sp_jwt_password_reset_tokens`: column and index
//! parity with the account part of sp-jwt-auth
//! `2026_06_11_000003_create_sp_jwt_account_security_tables.php`. `user_id` is string(64), as in
//! the token tables.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if !tx
        .schema()
        .has_table("sp_jwt_email_verification_tokens")
        .await?
    {
        tx.schema()
            .create("sp_jwt_email_verification_tokens", |table| {
                table.uuid("id").primary();
                table.string("user_type");
                table.string("user_id").length(64);
                table.string("email_hash").length(128);
                table.string("email_masked");
                table.string("token_hash").length(128);
                table.string("hash_key_id").length(100).nullable();
                table.json("metadata").nullable();
                table.timestamp("sent_at").nullable();
                table.timestamp("verified_at").nullable();
                table.timestamp("expires_at");
                table.timestamps();

                table
                    .index(["email_hash"])
                    .name("sp_jwt_email_verification_tokens_email_index");
                table
                    .index(["hash_key_id"])
                    .name("sp_jwt_email_verification_tokens_hash_key_index");
                table
                    .index(["sent_at"])
                    .name("sp_jwt_email_verification_tokens_sent_index");
                table
                    .index(["verified_at"])
                    .name("sp_jwt_email_verification_tokens_verified_index");
                table
                    .index(["expires_at"])
                    .name("sp_jwt_email_verification_tokens_expiry_index");
                table
                    .index(["user_type", "user_id"])
                    .name("sp_jwt_email_verification_tokens_user_index");
            })
            .await?;
    }

    if tx
        .schema()
        .has_table("sp_jwt_password_reset_tokens")
        .await?
    {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_password_reset_tokens", |table| {
            table.uuid("id").primary();
            table.string("user_type");
            table.string("user_id").length(64);
            table.string("email_hash").length(128);
            table.string("email_masked");
            table.string("token_hash").length(128);
            table.string("hash_key_id").length(100).nullable();
            table.small_integer("attempts").unsigned().default(0);
            table.small_integer("max_attempts").unsigned().default(5);
            table.json("metadata").nullable();
            table.timestamp("sent_at").nullable();
            table.timestamp("used_at").nullable();
            table.timestamp("expires_at");
            table.timestamps();

            table
                .index(["email_hash"])
                .name("sp_jwt_password_reset_tokens_email_index");
            table
                .index(["hash_key_id"])
                .name("sp_jwt_password_reset_tokens_hash_key_index");
            table
                .index(["sent_at"])
                .name("sp_jwt_password_reset_tokens_sent_index");
            table
                .index(["used_at"])
                .name("sp_jwt_password_reset_tokens_used_index");
            table
                .index(["expires_at"])
                .name("sp_jwt_password_reset_tokens_expiry_index");
            table
                .index(["user_type", "user_id"])
                .name("sp_jwt_password_reset_tokens_user_index");
        })
        .await
}
