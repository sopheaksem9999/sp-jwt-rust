//! The OAuth server tables: column and index parity with sp-jwt-auth
//! `2026_06_11_000006_create_sp_oauth_tables.php`, `2026_10_26_000001_add_sp_oauth_auth_codes_
//! active_index.php`, `2026_11_30_000002_add_exchange_subject_clients_to_sp_oauth_clients.php` and
//! `2026_11_30_000003_create_sp_oauth_device_codes_table.php`.
//!
//! Ruling: Rust-created `user_id` columns are strings (at most 64 bytes, like every other module
//! of this crate); a PHP table with integer `user_id` columns is not read. Each table is created
//! only when it is missing, so the migration is safe to run against a database the PHP package
//! already migrated; `..._000051` adds the Rust-only columns to either.

use laravel::db::{AnyTransaction, Driver};

/// On MySQL/MariaDB the identifiers the store compares exactly (token public ids, the subject of
/// a consent) are byte-compared by the unique indexes too, so `Abc` and `abc` are two values.
/// The other databases already compare text exactly.
fn binary(tx: &AnyTransaction<'_>) -> Option<&'static str> {
    matches!(tx.driver(), Driver::MySql | Driver::MariaDb).then_some("utf8mb4_bin")
}

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let bin = binary(tx);
    if !tx.schema().has_table("sp_oauth_clients").await? {
        if !tx.schema().has_table("sp_oauth_clients").await? {
            tx.schema()
                .create("sp_oauth_clients", |table| {
                    table.uuid("id").primary();
                    table.string("owner_type").nullable();
                    table.string("owner_id").length(64).nullable();
                    table.string("name");
                    table.boolean("confidential").default(true);
                    table.boolean("first_party").default(false);
                    table.json("redirect_uris");
                    table.json("allowed_grants");
                    table.json("allowed_scopes");
                    table.json("exchange_subject_clients").nullable();
                    table.string("secret_hash").length(128).nullable();
                    table.string("hash_key_id").length(100).nullable();
                    table.string("secret_preview").length(30).nullable();
                    table.timestamp("revoked_at").nullable();
                    table.timestamps();

                    table
                        .index(["hash_key_id"])
                        .name("sp_oauth_clients_hash_key_index");
                    table
                        .index(["revoked_at"])
                        .name("sp_oauth_clients_revoked_index");
                    table
                        .index(["owner_type", "owner_id"])
                        .name("sp_oauth_clients_owner_index");
                })
                .await?;
        }
    }

    if !tx.schema().has_table("sp_oauth_consents").await? {
        if !tx.schema().has_table("sp_oauth_consents").await? {
            tx.schema()
                .create("sp_oauth_consents", |table| {
                    table.uuid("id").primary();
                    table.uuid("client_id");
                    let user_type = table.string("user_type");
                    if let Some(c) = bin {
                        user_type.collation(c);
                    }
                    let user_id = table.string("user_id").length(64);
                    if let Some(c) = bin {
                        user_id.collation(c);
                    }
                    table.json("scopes");
                    table.timestamp("revoked_at").nullable();
                    table.timestamps();

                    table
                        .index(["revoked_at"])
                        .name("sp_oauth_consents_revoked_index");
                    table
                        .unique(["client_id", "user_type", "user_id"])
                        .name("sp_oauth_consents_subject_unique");
                })
                .await?;
        }
    }

    if !tx.schema().has_table("sp_oauth_auth_codes").await? {
        if !tx.schema().has_table("sp_oauth_auth_codes").await? {
            tx.schema()
                .create("sp_oauth_auth_codes", |table| {
                    table.uuid("id").primary();
                    table.uuid("client_id");
                    table.string("user_type");
                    table.string("user_id").length(64);
                    table.string("code_hash").length(128);
                    table.string("hash_key_id").length(100).nullable();
                    table.string("redirect_uri").length(2048);
                    table.json("scopes");
                    table.json("claims");
                    table.string("code_challenge").nullable();
                    table.string("code_challenge_method").length(20).nullable();
                    table.timestamp("revoked_at").nullable();
                    table.timestamp("expires_at");
                    table.timestamps();

                    table
                        .index(["client_id"])
                        .name("sp_oauth_auth_codes_client_index");
                    table
                        .index(["hash_key_id"])
                        .name("sp_oauth_auth_codes_hash_key_index");
                    table
                        .index(["revoked_at"])
                        .name("sp_oauth_auth_codes_revoked_index");
                    table
                        .index(["expires_at"])
                        .name("sp_oauth_auth_codes_expiry_index");
                })
                .await?;
        }
    }
    if !tx
        .schema()
        .has_index("sp_oauth_auth_codes", "sp_oauth_auth_codes_active_index")
        .await?
    {
        tx.schema()
            .alter("sp_oauth_auth_codes", |table| {
                table
                    .index(["client_id", "revoked_at", "expires_at"])
                    .name("sp_oauth_auth_codes_active_index");
            })
            .await?;
    }

    if !tx.schema().has_table("sp_oauth_access_tokens").await? {
        if !tx.schema().has_table("sp_oauth_access_tokens").await? {
            tx.schema()
                .create("sp_oauth_access_tokens", |table| {
                    table.uuid("id").primary();
                    table.uuid("client_id");
                    table.string("user_type").nullable();
                    table.string("user_id").length(64).nullable();
                    table.string("grant_type").length(80);
                    let public_id = table.string("public_id").length(80);
                    if let Some(c) = bin {
                        public_id.collation(c);
                    }
                    table.string("secret_hash").length(128);
                    table.string("hash_key_id").length(100).nullable();
                    table.json("scopes");
                    table.json("claims");
                    table.timestamp("last_used_at").nullable();
                    table.timestamp("revoked_at").nullable();
                    table.timestamp("expires_at");
                    table.timestamps();

                    table
                        .index(["client_id"])
                        .name("sp_oauth_access_tokens_client_index");
                    table
                        .unique(["public_id"])
                        .name("sp_oauth_access_tokens_public_unique");
                    table
                        .index(["hash_key_id"])
                        .name("sp_oauth_access_tokens_hash_key_index");
                    table
                        .index(["last_used_at"])
                        .name("sp_oauth_access_tokens_last_used_index");
                    table
                        .index(["revoked_at"])
                        .name("sp_oauth_access_tokens_revoked_index");
                    table
                        .index(["expires_at"])
                        .name("sp_oauth_access_tokens_expiry_index");
                    table
                        .index(["user_type", "user_id"])
                        .name("sp_oauth_access_tokens_user_index");
                })
                .await?;
        }
    }

    if !tx.schema().has_table("sp_oauth_refresh_tokens").await? {
        if !tx.schema().has_table("sp_oauth_refresh_tokens").await? {
            tx.schema()
                .create("sp_oauth_refresh_tokens", |table| {
                    table.uuid("id").primary();
                    table.uuid("access_token_id");
                    table.uuid("client_id");
                    table.string("user_type").nullable();
                    table.string("user_id").length(64).nullable();
                    let public_id = table.string("public_id").length(80);
                    if let Some(c) = bin {
                        public_id.collation(c);
                    }
                    table.string("secret_hash").length(128);
                    table.string("hash_key_id").length(100).nullable();
                    table.json("scopes");
                    table.json("claims");
                    table.timestamp("revoked_at").nullable();
                    table.timestamp("expires_at");
                    table.timestamps();

                    table
                        .index(["access_token_id"])
                        .name("sp_oauth_refresh_tokens_access_index");
                    table
                        .index(["client_id"])
                        .name("sp_oauth_refresh_tokens_client_index");
                    table
                        .unique(["public_id"])
                        .name("sp_oauth_refresh_tokens_public_unique");
                    table
                        .index(["hash_key_id"])
                        .name("sp_oauth_refresh_tokens_hash_key_index");
                    table
                        .index(["revoked_at"])
                        .name("sp_oauth_refresh_tokens_revoked_index");
                    table
                        .index(["expires_at"])
                        .name("sp_oauth_refresh_tokens_expiry_index");
                    table
                        .index(["user_type", "user_id"])
                        .name("sp_oauth_refresh_tokens_user_index");
                })
                .await?;
        }
    }

    if !tx.schema().has_table("sp_oauth_device_codes").await? {
        if !tx.schema().has_table("sp_oauth_device_codes").await? {
            tx.schema()
                .create("sp_oauth_device_codes", |table| {
                    table.uuid("id").primary();
                    table.uuid("client_id");
                    let public_id = table.string("device_public_id").length(80);
                    if let Some(c) = bin {
                        public_id.collation(c);
                    }
                    table.string("device_secret_hash").length(128);
                    table.string("user_code_hash").length(128);
                    table.string("hash_key_id").length(100).nullable();
                    table.json("scopes");
                    table.string("status").length(20).default("pending");
                    table.string("user_type").nullable();
                    table.string("user_id").length(64).nullable();
                    table.small_integer("interval_seconds").default(5);
                    table.timestamp("last_polled_at").nullable();
                    table.timestamp("consumed_at").nullable();
                    table.timestamp("expires_at");
                    table.timestamps();

                    table
                        .index(["client_id"])
                        .name("sp_oauth_device_codes_client_index");
                    table
                        .unique(["device_public_id"])
                        .name("sp_oauth_device_codes_public_unique");
                    table
                        .index(["user_code_hash"])
                        .name("sp_oauth_device_codes_user_code_index");
                    table
                        .index(["status"])
                        .name("sp_oauth_device_codes_status_index");
                    table
                        .index(["expires_at"])
                        .name("sp_oauth_device_codes_expiry_index");
                })
                .await?;
        }
    }
    Ok(())
}
