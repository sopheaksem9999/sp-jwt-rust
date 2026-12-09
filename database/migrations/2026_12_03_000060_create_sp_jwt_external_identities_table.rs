//! `sp_jwt_external_identities`: column and index parity with sp-jwt-auth
//! `2026_06_11_000005_create_sp_jwt_external_identities_table.php`.
//!
//! Ruling: Rust-created `user_id` is a string (at most 64 bytes, like every other module of this
//! crate); an integer-keyed PHP table is not read. The table is created only when it is missing,
//! so the migration is safe to run against a database the PHP package already migrated (that
//! table is left exactly as it is).

use laravel::db::{AnyTransaction, Driver};

/// On MySQL/MariaDB the identifiers the store compares exactly (the provider, the provider's
/// user id, the linked user) are byte-compared by the unique index too, so `Abc` and `abc` are
/// two identities. The other databases already compare text exactly.
fn binary(tx: &AnyTransaction<'_>) -> Option<&'static str> {
    matches!(tx.driver(), Driver::MySql | Driver::MariaDb).then_some("utf8mb4_bin")
}

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    if tx.schema().has_table("sp_jwt_external_identities").await? {
        return Ok(());
    }
    let bin = binary(tx);
    if tx.schema().has_table("sp_jwt_external_identities").await? {
        return Ok(());
    }
    tx.schema()
        .create("sp_jwt_external_identities", |table| {
            table.uuid("id").primary();
            let provider = table.string("provider").length(80);
            if let Some(c) = bin {
                provider.collation(c);
            }
            let provider_user_id = table.string("provider_user_id").length(191);
            if let Some(c) = bin {
                provider_user_id.collation(c);
            }
            let user_type = table.string("user_type").nullable();
            if let Some(c) = bin {
                user_type.collation(c);
            }
            let user_id = table.string("user_id").length(64).nullable();
            if let Some(c) = bin {
                user_id.collation(c);
            }
            table.string("email").nullable();
            table.boolean("email_verified").default(false);
            table.string("name").nullable();
            table.text("avatar").nullable();
            table.json("raw_profile").nullable();
            table.json("provider_tokens").nullable();
            table.timestamp("last_resolved_at").nullable();
            table.timestamps();

            table
                .index(["email"])
                .name("sp_jwt_external_identities_email_index");
            table
                .index(["last_resolved_at"])
                .name("sp_jwt_external_identities_resolved_index");
            table
                .unique(["provider", "provider_user_id"])
                .name("sp_jwt_external_identities_provider_unique");
            table
                .index(["user_type", "user_id"])
                .name("sp_jwt_external_identities_user_index");
        })
        .await
}
