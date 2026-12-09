//! `sp_jwt_first_factor_otp_codes`: column and index parity with sp-jwt-auth
//! `2026_08_10_000001_create_sp_jwt_first_factor_otp_codes_table.php`.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx
        .schema()
        .has_table("sp_jwt_first_factor_otp_codes")
        .await?
    {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_first_factor_otp_codes", |table| {
            table.uuid("id").primary();
            table.string("channel").length(30);
            table.string("destination_hash").length(128);
            table.string("destination_masked");
            table.string("purpose").length(50);
            table.string("requested_type").length(50).nullable();
            table.string("code_hash").length(128);
            table.string("hash_key_id").length(100);
            table.small_integer("attempts").unsigned().default(0);
            table.small_integer("max_attempts").unsigned().default(5);
            table.timestamp("last_sent_at");
            table.timestamp("expires_at");
            table.timestamp("verified_at").nullable();
            table.timestamps();

            table.index(["channel"]).name("sp_jwt_ffotp_channel_index");
            table
                .index(["destination_hash"])
                .name("sp_jwt_ffotp_destination_index");
            table.index(["purpose"]).name("sp_jwt_ffotp_purpose_index");
            table
                .index(["expires_at"])
                .name("sp_jwt_ffotp_expiry_index");
            table
                .index(["verified_at"])
                .name("sp_jwt_ffotp_verified_index");
            table
                .index(["destination_hash", "purpose", "expires_at"])
                .name("sp_jwt_ffotp_active_index");
        })
        .await
}
