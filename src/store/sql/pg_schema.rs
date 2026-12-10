//! PostgreSQL column-type introspection (`information_schema.columns`) for SQL stores.
//!
//! PHP (`sp-jwt-auth`) migrations create `user_id` (and `sp_jwt_devices.id`) as `uuid` or
//! `bigint` depending on `id_type`, and `scopes`/`claims`/payload columns as `json` rather than
//! `jsonb`. On PostgreSQL, binding a Rust `&str` into a `uuid` column fails without `$n::uuid`
//! (`column "user_id" is of type uuid but expression is of type text`). Reading
//! `information_schema.columns` once per store lets every SQL store cast parameters to the actual
//! column type, while keeping MySQL, SQLite, and non-UUID schemas unchanged.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyConnection, Driver};
use tokio::sync::OnceCell;

use super::dialect::Dialect;
use crate::config::{ConfigIssue, StoreKind};
use crate::error::{SpJwtError, SpJwtResult};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PgColType {
    Text,
    Uuid,
    Json,
    Jsonb,
    Timestamp,
    Bool,
    Other(String),
}

impl PgColType {
    pub(crate) fn from_udt(udt: &str) -> Self {
        match udt {
            "uuid" => Self::Uuid,
            "varchar" | "text" | "bpchar" | "name" | "citext" => Self::Text,
            "json" => Self::Json,
            "jsonb" => Self::Jsonb,
            "timestamp" | "timestamptz" => Self::Timestamp,
            "bool" => Self::Bool,
            other => Self::Other(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PgSchema {
    tables: HashMap<String, HashMap<String, PgColType>>,
}

impl PgSchema {
    pub(crate) fn empty() -> &'static Self {
        static EMPTY: OnceLock<PgSchema> = OnceLock::new();
        EMPTY.get_or_init(Self::default)
    }

    #[cfg(test)]
    pub(crate) fn from_pairs<'a>(
        pairs: impl IntoIterator<Item = (&'a str, &'a str, PgColType)>,
    ) -> Self {
        let mut tables: HashMap<String, HashMap<String, PgColType>> = HashMap::new();
        for (table, col, ty) in pairs {
            tables
                .entry(table.to_owned())
                .or_default()
                .insert(col.to_owned(), ty);
        }
        Self { tables }
    }

    pub(crate) async fn load(conn: &AnyConnection) -> SpJwtResult<Self> {
        let rows = conn
            .query(AssertSqlSafe(
                "SELECT table_name::text AS table_name, column_name::text AS column_name, udt_name::text AS udt_name \
                 FROM information_schema.columns \
                 WHERE table_schema = current_schema() \
                   AND (starts_with(table_name, 'sp_jwt_') OR starts_with(table_name, 'sp_oauth_'))"
                    .to_owned(),
            ))
            .select()
            .await
            .map_err(|_| SpJwtError::Store("token store query failed".into()))?;
        let mut tables: HashMap<String, HashMap<String, PgColType>> = HashMap::new();
        for row in rows {
            let table: String = row
                .try_get("table_name")
                .map_err(|_| SpJwtError::Store("token store row is invalid".into()))?;
            let column: String = row
                .try_get("column_name")
                .map_err(|_| SpJwtError::Store("token store row is invalid".into()))?;
            let udt: String = row
                .try_get("udt_name")
                .map_err(|_| SpJwtError::Store("token store row is invalid".into()))?;
            tables
                .entry(table)
                .or_default()
                .insert(column, PgColType::from_udt(&udt));
        }
        Ok(Self { tables })
    }

    pub(crate) fn table(&self, table: &str) -> Option<&HashMap<String, PgColType>> {
        self.tables.get(table)
    }

    pub(crate) fn col_type(&self, table: &str, column: &str) -> Option<&PgColType> {
        self.tables.get(table).and_then(|cols| cols.get(column))
    }

    pub(crate) fn is_uuid(&self, table: &str, column: &str) -> bool {
        matches!(self.col_type(table, column), Some(PgColType::Uuid))
    }

    pub(crate) fn ph(&self, d: Dialect, table: &str, column: &str, n: usize) -> String {
        if d != Dialect::Postgres {
            return d.ph(n);
        }
        match self.col_type(table, column) {
            Some(PgColType::Uuid) => format!("${n}::uuid"),
            Some(PgColType::Json) => format!("${n}::json"),
            Some(PgColType::Jsonb) => format!("${n}::jsonb"),
            _ => format!("${n}"),
        }
    }

    pub(crate) fn exact(&self, d: Dialect, table: &str, column: &str, n: usize) -> String {
        match d {
            Dialect::Mysql => d.exact(n),
            Dialect::Postgres | Dialect::Sqlite => self.ph(d, table, column, n),
        }
    }

    pub(crate) fn list_cols(&self, d: Dialect, table: &str, columns: &[&str]) -> String {
        (1..=columns.len())
            .zip(columns)
            .map(|(n, col)| self.ph(d, table, col, n))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct PgSchemaCache {
    cell: Arc<OnceCell<PgSchema>>,
}

impl PgSchemaCache {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn get(&self, conn: &AnyConnection, d: Dialect) -> SpJwtResult<&PgSchema> {
        if d != Dialect::Postgres || conn.driver() != Driver::Postgres {
            return Ok(PgSchema::empty());
        }
        self.cell.get_or_try_init(|| PgSchema::load(conn)).await
    }
}

#[derive(Clone, Copy)]
enum ExpectedCol {
    Uuid,
    TextOrUuid,
    Json,
}

type ExpectedColSpec = (&'static str, &'static str, ExpectedCol);

const PG_EXPECTED_COLUMNS: &[(&str, &[ExpectedColSpec])] = &[
    (
        "sp_jwt_access_tokens",
        &[
            (
                "id",
                "store.schema.sp_jwt_access_tokens.id",
                ExpectedCol::Uuid,
            ),
            (
                "session_id",
                "store.schema.sp_jwt_access_tokens.session_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_access_tokens.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "device_id",
                "store.schema.sp_jwt_access_tokens.device_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "subject_id",
                "store.schema.sp_jwt_access_tokens.subject_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_jwt_access_tokens.scopes",
                ExpectedCol::Json,
            ),
            (
                "claims",
                "store.schema.sp_jwt_access_tokens.claims",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_refresh_tokens",
        &[
            (
                "id",
                "store.schema.sp_jwt_refresh_tokens.id",
                ExpectedCol::Uuid,
            ),
            (
                "access_token_id",
                "store.schema.sp_jwt_refresh_tokens.access_token_id",
                ExpectedCol::Uuid,
            ),
            (
                "session_id",
                "store.schema.sp_jwt_refresh_tokens.session_id",
                ExpectedCol::Uuid,
            ),
            (
                "replaced_by_id",
                "store.schema.sp_jwt_refresh_tokens.replaced_by_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_refresh_tokens.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_jwt_refresh_tokens.scopes",
                ExpectedCol::Json,
            ),
            (
                "claims",
                "store.schema.sp_jwt_refresh_tokens.claims",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_mfa_challenges",
        &[
            (
                "id",
                "store.schema.sp_jwt_mfa_challenges.id",
                ExpectedCol::Uuid,
            ),
            (
                "session_id",
                "store.schema.sp_jwt_mfa_challenges.session_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_mfa_challenges.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "context",
                "store.schema.sp_jwt_mfa_challenges.context",
                ExpectedCol::Json,
            ),
            (
                "methods",
                "store.schema.sp_jwt_mfa_challenges.methods",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_mfa_otp_codes",
        &[
            (
                "id",
                "store.schema.sp_jwt_mfa_otp_codes.id",
                ExpectedCol::Uuid,
            ),
            (
                "challenge_id",
                "store.schema.sp_jwt_mfa_otp_codes.challenge_id",
                ExpectedCol::Uuid,
            ),
        ],
    ),
    (
        "sp_jwt_totp_factors",
        &[
            (
                "id",
                "store.schema.sp_jwt_totp_factors.id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_totp_factors.user_id",
                ExpectedCol::TextOrUuid,
            ),
        ],
    ),
    (
        "sp_jwt_totp_recovery_codes",
        &[
            (
                "id",
                "store.schema.sp_jwt_totp_recovery_codes.id",
                ExpectedCol::Uuid,
            ),
            (
                "factor_id",
                "store.schema.sp_jwt_totp_recovery_codes.factor_id",
                ExpectedCol::Uuid,
            ),
        ],
    ),
    (
        "sp_jwt_first_factor_otp_codes",
        &[(
            "id",
            "store.schema.sp_jwt_first_factor_otp_codes.id",
            ExpectedCol::Uuid,
        )],
    ),
    (
        "sp_jwt_email_verification_tokens",
        &[
            (
                "id",
                "store.schema.sp_jwt_email_verification_tokens.id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_email_verification_tokens.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "metadata",
                "store.schema.sp_jwt_email_verification_tokens.metadata",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_password_reset_tokens",
        &[
            (
                "id",
                "store.schema.sp_jwt_password_reset_tokens.id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_password_reset_tokens.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "metadata",
                "store.schema.sp_jwt_password_reset_tokens.metadata",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_api_keys",
        &[
            ("id", "store.schema.sp_jwt_api_keys.id", ExpectedCol::Uuid),
            (
                "owner_id",
                "store.schema.sp_jwt_api_keys.owner_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "created_by_id",
                "store.schema.sp_jwt_api_keys.created_by_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_jwt_api_keys.scopes",
                ExpectedCol::Json,
            ),
            (
                "claims",
                "store.schema.sp_jwt_api_keys.claims",
                ExpectedCol::Json,
            ),
            (
                "allowed_ips",
                "store.schema.sp_jwt_api_keys.allowed_ips",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_devices",
        &[
            ("id", "store.schema.sp_jwt_devices.id", ExpectedCol::Uuid),
            (
                "public_id",
                "store.schema.sp_jwt_devices.public_id",
                ExpectedCol::Uuid,
            ),
            (
                "metadata",
                "store.schema.sp_jwt_devices.metadata",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_jwt_device_users",
        &[
            (
                "id",
                "store.schema.sp_jwt_device_users.id",
                ExpectedCol::Uuid,
            ),
            (
                "device_id",
                "store.schema.sp_jwt_device_users.device_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_device_users.user_id",
                ExpectedCol::TextOrUuid,
            ),
        ],
    ),
    (
        "sp_jwt_external_identities",
        &[
            (
                "id",
                "store.schema.sp_jwt_external_identities.id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_jwt_external_identities.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "raw_profile",
                "store.schema.sp_jwt_external_identities.raw_profile",
                ExpectedCol::Json,
            ),
            (
                "provider_tokens",
                "store.schema.sp_jwt_external_identities.provider_tokens",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_oauth_clients",
        &[
            ("id", "store.schema.sp_oauth_clients.id", ExpectedCol::Uuid),
            (
                "redirect_uris",
                "store.schema.sp_oauth_clients.redirect_uris",
                ExpectedCol::Json,
            ),
            (
                "allowed_grants",
                "store.schema.sp_oauth_clients.allowed_grants",
                ExpectedCol::Json,
            ),
            (
                "allowed_scopes",
                "store.schema.sp_oauth_clients.allowed_scopes",
                ExpectedCol::Json,
            ),
            (
                "exchange_subject_clients",
                "store.schema.sp_oauth_clients.exchange_subject_clients",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_oauth_consents",
        &[
            ("id", "store.schema.sp_oauth_consents.id", ExpectedCol::Uuid),
            (
                "client_id",
                "store.schema.sp_oauth_consents.client_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_oauth_consents.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_oauth_consents.scopes",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_oauth_auth_codes",
        &[
            (
                "id",
                "store.schema.sp_oauth_auth_codes.id",
                ExpectedCol::Uuid,
            ),
            (
                "client_id",
                "store.schema.sp_oauth_auth_codes.client_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_oauth_auth_codes.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_oauth_auth_codes.scopes",
                ExpectedCol::Json,
            ),
            (
                "claims",
                "store.schema.sp_oauth_auth_codes.claims",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_oauth_access_tokens",
        &[
            (
                "id",
                "store.schema.sp_oauth_access_tokens.id",
                ExpectedCol::Uuid,
            ),
            (
                "client_id",
                "store.schema.sp_oauth_access_tokens.client_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_oauth_access_tokens.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_oauth_access_tokens.scopes",
                ExpectedCol::Json,
            ),
            (
                "claims",
                "store.schema.sp_oauth_access_tokens.claims",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_oauth_refresh_tokens",
        &[
            (
                "id",
                "store.schema.sp_oauth_refresh_tokens.id",
                ExpectedCol::Uuid,
            ),
            (
                "access_token_id",
                "store.schema.sp_oauth_refresh_tokens.access_token_id",
                ExpectedCol::Uuid,
            ),
            (
                "client_id",
                "store.schema.sp_oauth_refresh_tokens.client_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_oauth_refresh_tokens.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_oauth_refresh_tokens.scopes",
                ExpectedCol::Json,
            ),
            (
                "claims",
                "store.schema.sp_oauth_refresh_tokens.claims",
                ExpectedCol::Json,
            ),
        ],
    ),
    (
        "sp_oauth_device_codes",
        &[
            (
                "id",
                "store.schema.sp_oauth_device_codes.id",
                ExpectedCol::Uuid,
            ),
            (
                "client_id",
                "store.schema.sp_oauth_device_codes.client_id",
                ExpectedCol::Uuid,
            ),
            (
                "user_id",
                "store.schema.sp_oauth_device_codes.user_id",
                ExpectedCol::TextOrUuid,
            ),
            (
                "scopes",
                "store.schema.sp_oauth_device_codes.scopes",
                ExpectedCol::Json,
            ),
        ],
    ),
];

/// Checks every present `sp_jwt_*` / `sp_oauth_*` table in `pg` for column types that
/// `sp-jwt-rust` cannot read or write (for example `int8` on `user_id` when PHP used
/// `id_type = 'integer'`).
pub(crate) fn validate_pg_schema(pg: &PgSchema) -> Vec<ConfigIssue> {
    let mut issues = Vec::new();
    for (table, expected_cols) in PG_EXPECTED_COLUMNS {
        let Some(present_cols) = pg.table(table) else {
            continue;
        };
        for (col, issue_key, expected) in *expected_cols {
            let Some(actual) = present_cols.get(*col) else {
                continue;
            };
            let (ok, msg) = match expected {
                ExpectedCol::Uuid => (
                    matches!(actual, PgColType::Uuid),
                    "PostgreSQL column has an incompatible type (expected uuid)",
                ),
                ExpectedCol::TextOrUuid => (
                    matches!(actual, PgColType::Text | PgColType::Uuid),
                    "PostgreSQL column has an incompatible type (expected uuid, varchar, or text)",
                ),
                ExpectedCol::Json => (
                    matches!(actual, PgColType::Json | PgColType::Jsonb),
                    "PostgreSQL column has an incompatible type (expected json or jsonb)",
                ),
            };
            if !ok {
                issues.push(ConfigIssue::error(issue_key, msg));
            }
        }
    }
    issues
}

/// Inspects the default PostgreSQL connection (if `store_kind` is `Database` and the driver is
/// PostgreSQL) and reports any incompatible column types. Returns an empty list if the database
/// is not PostgreSQL or cannot be reached yet.
pub(crate) async fn check_postgres_schema(store_kind: StoreKind) -> Vec<ConfigIssue> {
    if store_kind != StoreKind::Database {
        return Vec::new();
    }
    let Ok(conn) = laravel::db::default_connection() else {
        return Vec::new();
    };
    if conn.driver() != Driver::Postgres {
        return Vec::new();
    }
    let Ok(pg) = PgSchema::load(&conn).await else {
        return Vec::new();
    };
    validate_pg_schema(&pg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn casts_uuid_json_and_jsonb_on_postgres_only() {
        let pg = PgSchema::from_pairs([
            ("sp_jwt_access_tokens", "user_id", PgColType::Uuid),
            ("sp_jwt_access_tokens", "scopes", PgColType::Json),
            ("sp_jwt_access_tokens", "claims", PgColType::Jsonb),
        ]);
        assert_eq!(
            pg.ph(Dialect::Postgres, "sp_jwt_access_tokens", "user_id", 3),
            "$3::uuid"
        );
        assert_eq!(
            pg.ph(Dialect::Postgres, "sp_jwt_access_tokens", "scopes", 9),
            "$9::json"
        );
        assert_eq!(
            pg.ph(Dialect::Postgres, "sp_jwt_access_tokens", "claims", 10),
            "$10::jsonb"
        );
        assert_eq!(
            pg.ph(Dialect::Postgres, "sp_jwt_access_tokens", "user_type", 2),
            "$2"
        );
        assert_eq!(
            pg.ph(Dialect::Sqlite, "sp_jwt_access_tokens", "user_id", 3),
            "?"
        );
        assert_eq!(
            pg.ph(Dialect::Mysql, "sp_jwt_access_tokens", "user_id", 3),
            "?"
        );
    }

    #[test]
    fn validate_pg_schema_accepts_php_uuid_and_json_and_rejects_int8() {
        let valid = PgSchema::from_pairs([
            ("sp_jwt_access_tokens", "id", PgColType::Uuid),
            ("sp_jwt_access_tokens", "session_id", PgColType::Uuid),
            ("sp_jwt_access_tokens", "user_id", PgColType::Uuid),
            ("sp_jwt_access_tokens", "scopes", PgColType::Json),
            ("sp_jwt_access_tokens", "claims", PgColType::Json),
        ]);
        assert!(validate_pg_schema(&valid).is_empty());

        let invalid = PgSchema::from_pairs([
            ("sp_jwt_access_tokens", "id", PgColType::Text),
            (
                "sp_jwt_access_tokens",
                "user_id",
                PgColType::Other("int8".into()),
            ),
            (
                "sp_jwt_access_tokens",
                "scopes",
                PgColType::Other("bytea".into()),
            ),
        ]);
        let issues = validate_pg_schema(&invalid);
        assert_eq!(issues.len(), 3);
        assert!(
            issues
                .iter()
                .any(|i| i.key == "store.schema.sp_jwt_access_tokens.id")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.key == "store.schema.sp_jwt_access_tokens.user_id")
        );
        assert!(
            issues
                .iter()
                .any(|i| i.key == "store.schema.sp_jwt_access_tokens.scopes")
        );
    }
}
