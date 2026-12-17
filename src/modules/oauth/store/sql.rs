//! [`SqlOAuthStore`]: the OAuth tables over `laravel::db` (PostgreSQL, MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. Each "winner" is one conditional
//! `UPDATE ... WHERE id = ? AND revoked_at IS NULL` whose `rows_affected == 1` names it:
//! consuming a code, burning one, revoking a token, retiring a refresh token in a rotation.
//!
//! A rotation is one transaction: on PostgreSQL and MySQL the old refresh row is read
//! `FOR UPDATE` first (SQLite's single writer needs no lock, and its first statement is a
//! write), then the successor rows are inserted, then the conditional update retires the old
//! row; a loser rolls back, which removes what it inserted. `revoke_family` takes the same row
//! locks (a separate statement before the `UPDATE`s) on the family's live refresh rows, so a
//! rotation in flight either committed before the revoke reads the family, or waits for it and
//! then finds its old row revoked: no successor outlives a revoke.
//!
//! Every text identifier (public ids, subject type and id) is compared through
//! [`Dialect::exact`], because MySQL/MariaDB default collations compare text case-insensitively.
//! Database errors become a fixed `SpJwtError::Store` text: never the SQL, a parameter or a
//! driver message.

use std::fmt;

use laravel::db::AssertSqlSafe;
use laravel::db::{Connection, Query, Row, Value};
use serde_json::Value as Json;
use uuid::Uuid;

use super::{OAuthClientStore, OAuthGrantStore, OAuthTokenStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::modules::oauth::records::{
    DeviceCodePatch, DeviceStatus, OAuthAccessRecord, OAuthClientRecord, OAuthCodeRecord,
    OAuthConsentRecord, OAuthDeviceCodeRecord, OAuthRefreshRecord, PruneCounts,
};
use crate::store::sql::{
    ATTEMPTS, Dialect, PgSchema, PgSchemaCache, REVOKE_ATTEMPTS, connect, get, json_map,
    json_strings, opt_ts, read_ts, recover, ts,
};

const CLIENTS: &str = "sp_oauth_clients";
const CONSENTS: &str = "sp_oauth_consents";
const CODES: &str = "sp_oauth_auth_codes";
const ACCESS: &str = "sp_oauth_access_tokens";
const REFRESH: &str = "sp_oauth_refresh_tokens";
const DEVICES: &str = "sp_oauth_device_codes";

/// Rows a prune statement deletes at most per statement.
const MAX_CHUNK: u32 = 1000;

const CLIENT_COLUMNS: [&str; 15] = [
    "id",
    "owner_type",
    "owner_id",
    "name",
    "confidential",
    "first_party",
    "redirect_uris",
    "allowed_grants",
    "allowed_scopes",
    "exchange_subject_clients",
    "secret_hash",
    "hash_key_id",
    "secret_preview",
    "revoked_at",
    "created_at",
];

const ACCESS_COLUMNS: [&str; 16] = [
    "id",
    "client_id",
    "user_type",
    "user_id",
    "grant_type",
    "public_id",
    "secret_hash",
    "hash_key_id",
    "scopes",
    "claims",
    "resource",
    "family_id",
    "last_used_at",
    "revoked_at",
    "expires_at",
    "created_at",
];

const REFRESH_COLUMNS: [&str; 16] = [
    "id",
    "access_token_id",
    "client_id",
    "user_type",
    "user_id",
    "public_id",
    "secret_hash",
    "hash_key_id",
    "scopes",
    "claims",
    "resource",
    "family_id",
    "replaced_by_id",
    "revoked_at",
    "expires_at",
    "created_at",
];

const CODE_COLUMNS: [&str; 15] = [
    "id",
    "client_id",
    "user_type",
    "user_id",
    "code_hash",
    "hash_key_id",
    "redirect_uri",
    "scopes",
    "claims",
    "code_challenge",
    "code_challenge_method",
    "resource",
    "family_id",
    "revoked_at",
    "expires_at",
];

const CONSENT_COLUMNS: [&str; 6] = [
    "id",
    "client_id",
    "user_type",
    "user_id",
    "scopes",
    "revoked_at",
];

const DEVICE_COLUMNS: [&str; 15] = [
    "id",
    "client_id",
    "device_public_id",
    "device_secret_hash",
    "user_code_hash",
    "hash_key_id",
    "scopes",
    "status",
    "user_type",
    "user_id",
    "interval_seconds",
    "last_polled_at",
    "consumed_at",
    "expires_at",
    "created_at",
];

fn query_error() -> SpJwtError {
    SpJwtError::Store("oauth store query failed".into())
}

fn row_error() -> SpJwtError {
    SpJwtError::Store("oauth store row is invalid".into())
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn select(table: &str, columns: &[&str], filter: &str) -> String {
    format!("SELECT {} FROM {table} WHERE {filter}", columns.join(", "))
}

fn insert(d: Dialect, table: &str, columns: &[&str], extra: &[&str], pg: &PgSchema) -> String {
    let all: Vec<&str> = columns
        .iter()
        .copied()
        .chain(extra.iter().copied())
        .collect();
    format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        all.join(", "),
        pg.list_cols(d, table, &all)
    )
}

/// The statements of the store rendered for one dialect (tests, diagnostics). Parameters are
/// bound by position; no value is ever spliced into them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthSql {
    pub insert_client: String,
    pub select_client: String,
    pub update_client_secret: String,
    pub revoke_client: String,
    pub insert_access: String,
    pub insert_refresh: String,
    pub select_access_by_public_id: String,
    pub select_refresh_by_public_id: String,
    pub access_public_id_exists: String,
    pub refresh_public_id_exists: String,
    pub touch_access: String,
    /// `SELECT ... FOR UPDATE` of the old refresh row (`None` on SQLite).
    pub rotate_lock: Option<String>,
    /// Conditional retire of the old refresh row; `rows_affected == 1` wins.
    pub rotate_consume: String,
    pub rotate_revoke_old_access: String,
    pub revoke_access: String,
    pub revoke_refresh: String,
    /// Locks the family's live refresh rows before the family `UPDATE`s (`None` on SQLite).
    pub family_lock: Option<String>,
    pub revoke_family_access: String,
    pub revoke_family_refresh: String,
    pub insert_code: String,
    pub select_code: String,
    pub consume_code: String,
    pub burn_code: String,
    pub taint_code: String,
    pub untaint_code: String,
    pub select_consent_id: String,
    pub insert_consent: String,
    pub update_consent: String,
    pub select_consent: String,
    pub revoke_consent: String,
    pub select_stale_refresh_ids: String,
    pub select_stale_access_ids: String,
    pub select_stale_code_ids: String,
    pub count_stale_refresh: String,
    pub count_stale_access: String,
    pub count_stale_codes: String,
    pub insert_device: String,
    pub select_device_by_public_id: String,
    pub device_public_id_exists: String,
    /// At most two rows, so an ambiguous user code can be told from a unique one.
    pub select_pending_by_user_code_hash: String,
    pub count_pending_devices: String,
    pub select_stale_device_ids: String,
    pub count_stale_devices: String,
}

const PENDING_LIVE: &str = "status = 'pending' AND consumed_at IS NULL";

/// The compare-and-set of a device code: sets the patched fields, and only wins while the row
/// still has the id, status, interval and `last_polled_at` (`known_poll` says whether it was
/// polled before) the caller read, and is unconsumed. Placeholders are positional and the text
/// is built from constants only.
fn device_cas_sql(d: Dialect, patch: &DeviceCodePatch, known_poll: bool) -> String {
    device_cas_sql_with(d, patch, known_poll, PgSchema::empty())
}

fn device_cas_sql_with(
    d: Dialect,
    patch: &DeviceCodePatch,
    known_poll: bool,
    pg: &PgSchema,
) -> String {
    let mut n = 0;
    let mut next_col = |col: Option<&str>| {
        n += 1;
        match col {
            Some(c) => pg.ph(d, DEVICES, c, n),
            None => d.ph(n),
        }
    };
    let mut sets: Vec<String> = Vec::new();
    if patch.status.is_some() {
        sets.push(format!("status = {}", next_col(None)));
    }
    if patch.user.is_some() {
        sets.push(format!("user_type = {}", next_col(None)));
        sets.push(format!("user_id = {}", next_col(Some("user_id"))));
    }
    if patch.scopes.is_some() {
        sets.push(format!("scopes = {}", next_col(Some("scopes"))));
    }
    if patch.interval_seconds.is_some() {
        sets.push(format!("interval_seconds = {}", next_col(None)));
    }
    if patch.last_polled_at.is_some() {
        sets.push(format!("last_polled_at = {}", next_col(None)));
    }
    if patch.consumed_at.is_some() {
        sets.push(format!("consumed_at = {}", next_col(None)));
    }
    sets.push(format!("updated_at = {}", next_col(None)));
    let id = next_col(None);
    let status = next_col(None);
    let interval = next_col(None);
    let polled = if known_poll {
        format!("last_polled_at = {}", next_col(None))
    } else {
        "last_polled_at IS NULL".to_owned()
    };
    format!(
        "UPDATE {DEVICES} SET {} WHERE id = {id} AND status = {status} \
         AND interval_seconds = {interval} AND {polled} AND consumed_at IS NULL",
        sets.join(", ")
    )
}

fn stale_tokens(d: Dialect) -> String {
    format!(
        "expires_at < {} OR (revoked_at IS NOT NULL AND revoked_at < {})",
        d.ph(1),
        d.ph(2)
    )
}

impl OAuthSql {
    pub fn render(d: Dialect) -> Self {
        Self::render_with(d, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, pg: &PgSchema) -> Self {
        let ph = |n| d.ph(n);
        let exact = |n| d.exact(n);
        let lock = matches!(d, Dialect::Postgres | Dialect::Mysql);
        let revoke = |table: &str| {
            format!(
                "UPDATE {table} SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            )
        };
        let revoke_family = |table: &str| {
            format!(
                "UPDATE {table} SET revoked_at = {}, updated_at = {} \
                 WHERE family_id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            )
        };
        let stale_codes = format!("expires_at < {}", ph(1));
        Self {
            insert_client: insert(d, CLIENTS, &CLIENT_COLUMNS, &["updated_at"], pg),
            select_client: select(CLIENTS, &CLIENT_COLUMNS, &format!("id = {}", ph(1))),
            update_client_secret: format!(
                "UPDATE {CLIENTS} SET confidential = {}, secret_hash = {}, hash_key_id = {}, \
                 secret_preview = {} WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ph(5)
            ),
            revoke_client: revoke(CLIENTS),
            insert_access: insert(d, ACCESS, &ACCESS_COLUMNS, &["updated_at"], pg),
            insert_refresh: insert(d, REFRESH, &REFRESH_COLUMNS, &["updated_at"], pg),
            select_access_by_public_id: select(
                ACCESS,
                &ACCESS_COLUMNS,
                &format!("public_id = {}", exact(1)),
            ),
            select_refresh_by_public_id: select(
                REFRESH,
                &REFRESH_COLUMNS,
                &format!("public_id = {}", exact(1)),
            ),
            access_public_id_exists: format!(
                "SELECT id FROM {ACCESS} WHERE public_id = {}",
                exact(1)
            ),
            refresh_public_id_exists: format!(
                "SELECT id FROM {REFRESH} WHERE public_id = {}",
                exact(1)
            ),
            touch_access: format!(
                "UPDATE {ACCESS} SET last_used_at = {}, updated_at = {} WHERE id = {}",
                ph(1),
                ph(2),
                ph(3)
            ),
            rotate_lock: lock.then(|| {
                format!(
                    "{} FOR UPDATE",
                    select(REFRESH, &REFRESH_COLUMNS, &format!("id = {}", ph(1)))
                )
            }),
            rotate_consume: format!(
                "UPDATE {REFRESH} SET revoked_at = {}, replaced_by_id = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            rotate_revoke_old_access: format!(
                "UPDATE {ACCESS} SET revoked_at = {}, updated_at = {} \
                 WHERE id = (SELECT access_token_id FROM {REFRESH} WHERE id = {}) \
                 AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            ),
            revoke_access: revoke(ACCESS),
            revoke_refresh: revoke(REFRESH),
            family_lock: lock.then(|| {
                format!(
                    "SELECT id FROM {REFRESH} WHERE family_id = {} AND revoked_at IS NULL \
                     FOR UPDATE",
                    ph(1)
                )
            }),
            revoke_family_access: revoke_family(ACCESS),
            revoke_family_refresh: revoke_family(REFRESH),
            insert_code: insert(d, CODES, &CODE_COLUMNS, &[], pg),
            select_code: select(CODES, &CODE_COLUMNS, &format!("id = {}", ph(1))),
            consume_code: format!(
                "UPDATE {CODES} SET revoked_at = {}, family_id = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            burn_code: format!(
                "UPDATE {CODES} SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            ),
            taint_code: format!(
                "UPDATE {CODES} SET family_id = NULL \
                 WHERE id = {} AND revoked_at IS NOT NULL AND family_id IS NOT NULL",
                ph(1)
            ),
            untaint_code: format!(
                "UPDATE {CODES} SET family_id = {} \
                 WHERE id = {} AND revoked_at IS NOT NULL AND family_id IS NULL",
                ph(1),
                ph(2)
            ),
            select_consent_id: format!(
                "SELECT id FROM {CONSENTS} WHERE client_id = {} AND user_type = {} \
                 AND user_id = {}",
                ph(1),
                exact(2),
                pg.exact(d, CONSENTS, "user_id", 3)
            ),
            insert_consent: insert(d, CONSENTS, &CONSENT_COLUMNS, &[], pg),
            update_consent: format!(
                "UPDATE {CONSENTS} SET scopes = {}, revoked_at = NULL WHERE id = {}",
                pg.ph(d, CONSENTS, "scopes", 1),
                ph(2)
            ),
            select_consent: select(
                CONSENTS,
                &CONSENT_COLUMNS,
                &format!(
                    "client_id = {} AND user_type = {} AND user_id = {}",
                    ph(1),
                    exact(2),
                    pg.exact(d, CONSENTS, "user_id", 3)
                ),
            ),
            revoke_consent: format!(
                "UPDATE {CONSENTS} SET revoked_at = {}, updated_at = {} \
                 WHERE client_id = {} AND user_type = {} AND user_id = {} \
                 AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                exact(4),
                pg.exact(d, CONSENTS, "user_id", 5)
            ),
            select_stale_refresh_ids: format!(
                "SELECT id FROM {REFRESH} WHERE {} ORDER BY id LIMIT {}",
                stale_tokens(d),
                MAX_CHUNK
            ),
            select_stale_access_ids: format!(
                "SELECT id FROM {ACCESS} WHERE {} ORDER BY id LIMIT {}",
                stale_tokens(d),
                MAX_CHUNK
            ),
            select_stale_code_ids: format!(
                "SELECT id FROM {CODES} WHERE {stale_codes} ORDER BY id LIMIT {MAX_CHUNK}"
            ),
            count_stale_refresh: format!(
                "SELECT COUNT(*) AS n FROM {REFRESH} WHERE {}",
                stale_tokens(d)
            ),
            count_stale_access: format!(
                "SELECT COUNT(*) AS n FROM {ACCESS} WHERE {}",
                stale_tokens(d)
            ),
            count_stale_codes: format!("SELECT COUNT(*) AS n FROM {CODES} WHERE {stale_codes}"),
            insert_device: insert(d, DEVICES, &DEVICE_COLUMNS, &["updated_at"], pg),
            select_device_by_public_id: select(
                DEVICES,
                &DEVICE_COLUMNS,
                &format!("device_public_id = {}", exact(1)),
            ),
            device_public_id_exists: format!(
                "SELECT id FROM {DEVICES} WHERE device_public_id = {}",
                exact(1)
            ),
            select_pending_by_user_code_hash: select(
                DEVICES,
                &DEVICE_COLUMNS,
                &format!(
                    "user_code_hash = {} AND {PENDING_LIVE} AND expires_at > {} \
                     ORDER BY id LIMIT 2",
                    exact(1),
                    ph(2)
                ),
            ),
            count_pending_devices: format!(
                "SELECT COUNT(*) AS n FROM {DEVICES} WHERE client_id = {} AND {PENDING_LIVE} \
                 AND expires_at > {}",
                ph(1),
                ph(2)
            ),
            select_stale_device_ids: format!(
                "SELECT id FROM {DEVICES} WHERE {stale_codes} ORDER BY id LIMIT {MAX_CHUNK}"
            ),
            count_stale_devices: format!("SELECT COUNT(*) AS n FROM {DEVICES} WHERE {stale_codes}"),
        }
    }
}

/// `DELETE FROM table WHERE id IN (...)` for `count` ids.
fn delete_ids(d: Dialect, table: &str, count: usize) -> String {
    format!("DELETE FROM {table} WHERE id IN ({})", d.list(count))
}

/// The OAuth tables over the application's database connection.
#[derive(Debug, Clone)]
pub struct SqlOAuthStore {
    connection: Option<String>,
    pg_schema: PgSchemaCache,
    /// Renders statements for another dialect than the connection's (tests only).
    #[cfg(feature = "testing")]
    dialect: Option<Dialect>,
}

impl SqlOAuthStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
            pg_schema: PgSchemaCache::new(),
            #[cfg(feature = "testing")]
            dialect: None,
        }
    }

    /// Tests only: render and run statements for `dialect` whatever the connection is, so a
    /// SQLite database rejects the `FOR UPDATE` of the PostgreSQL/MySQL row locks and a test
    /// can prove the lock call sites run.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn with_dialect_for_tests(mut self, dialect: Dialect) -> Self {
        self.dialect = Some(dialect);
        self
    }

    /// The device compare-and-set rendered for `dialect` (tests, diagnostics).
    pub fn render_device_cas(
        dialect: Dialect,
        patch: &DeviceCodePatch,
        last_polled_known: bool,
    ) -> String {
        device_cas_sql(dialect, patch, last_polled_known)
    }

    /// The statements rendered for `dialect` (tests, diagnostics).
    pub fn render_sql(dialect: Dialect) -> OAuthSql {
        OAuthSql::render(dialect)
    }

    fn conn(&self) -> SpJwtResult<(Connection, Dialect)> {
        #[allow(unused_mut)]
        let (connection, mut dialect) = connect(self.connection.as_deref())?;
        #[cfg(feature = "testing")]
        if let Some(forced) = self.dialect {
            dialect = forced;
        }
        Ok((connection, dialect))
    }
}

/// Why a transaction ended without a winner. Travels as the transaction's error so it rolls
/// back, and is turned back into an outcome by the caller.
#[derive(Debug)]
struct Lost;

impl fmt::Display for Lost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the conditional update did not win")
    }
}

impl std::error::Error for Lost {}

// ---- row mapping ----------------------------------------------------------------------

fn opt_json(row: &Row, column: &str) -> SpJwtResult<Json> {
    Ok(get::<Option<Json>>(row, column)?.unwrap_or(Json::Null))
}

fn client_from(row: &Row) -> SpJwtResult<OAuthClientRecord> {
    let exchange = match opt_json(row, "exchange_subject_clients")? {
        Json::Null => Vec::new(),
        other => serde_json::from_value::<Vec<Uuid>>(other).map_err(|_| row_error())?,
    };
    Ok(OAuthClientRecord {
        id: get(row, "id")?,
        owner_type: get(row, "owner_type")?,
        owner_id: get(row, "owner_id")?,
        name: get(row, "name")?,
        confidential: get(row, "confidential")?,
        first_party: get(row, "first_party")?,
        redirect_uris: json_strings(row, "redirect_uris")?,
        allowed_grants: json_strings(row, "allowed_grants")?,
        allowed_scopes: json_strings(row, "allowed_scopes")?,
        exchange_subject_clients: exchange,
        secret_hash: get(row, "secret_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        secret_preview: get(row, "secret_preview")?,
        revoked_at: read_ts(row, "revoked_at")?,
        created_at: read_ts(row, "created_at")?.unwrap_or_default(),
    })
}

fn expires(row: &Row) -> SpJwtResult<i64> {
    read_ts(row, "expires_at")?.ok_or_else(row_error)
}

fn access_from(row: &Row) -> SpJwtResult<OAuthAccessRecord> {
    Ok(OAuthAccessRecord {
        id: get(row, "id")?,
        client_id: get(row, "client_id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        grant_type: get(row, "grant_type")?,
        public_id: get(row, "public_id")?,
        secret_hash: get(row, "secret_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        scopes: json_strings(row, "scopes")?,
        claims: json_map(row, "claims")?,
        resource: get(row, "resource")?,
        family_id: get::<Option<Uuid>>(row, "family_id")?,
        last_used_at: read_ts(row, "last_used_at")?,
        revoked_at: read_ts(row, "revoked_at")?,
        expires_at: expires(row)?,
        created_at: read_ts(row, "created_at")?.unwrap_or_default(),
    })
}

fn refresh_from(row: &Row) -> SpJwtResult<OAuthRefreshRecord> {
    Ok(OAuthRefreshRecord {
        id: get(row, "id")?,
        access_token_id: get(row, "access_token_id")?,
        client_id: get(row, "client_id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        public_id: get(row, "public_id")?,
        secret_hash: get(row, "secret_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        scopes: json_strings(row, "scopes")?,
        claims: json_map(row, "claims")?,
        resource: get(row, "resource")?,
        family_id: get::<Option<Uuid>>(row, "family_id")?,
        replaced_by_id: get::<Option<Uuid>>(row, "replaced_by_id")?,
        revoked_at: read_ts(row, "revoked_at")?,
        expires_at: expires(row)?,
        created_at: read_ts(row, "created_at")?.unwrap_or_default(),
    })
}

fn code_from(row: &Row) -> SpJwtResult<OAuthCodeRecord> {
    Ok(OAuthCodeRecord {
        id: get(row, "id")?,
        client_id: get(row, "client_id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        code_hash: get(row, "code_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        redirect_uri: get(row, "redirect_uri")?,
        scopes: json_strings(row, "scopes")?,
        claims: json_map(row, "claims")?,
        code_challenge: get(row, "code_challenge")?,
        code_challenge_method: get(row, "code_challenge_method")?,
        resource: get(row, "resource")?,
        family_id: get::<Option<Uuid>>(row, "family_id")?,
        revoked_at: read_ts(row, "revoked_at")?,
        expires_at: expires(row)?,
    })
}

fn consent_from(row: &Row) -> SpJwtResult<OAuthConsentRecord> {
    Ok(OAuthConsentRecord {
        id: get(row, "id")?,
        client_id: get(row, "client_id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        scopes: json_strings(row, "scopes")?,
        revoked_at: read_ts(row, "revoked_at")?,
    })
}

fn device_from(row: &Row) -> SpJwtResult<OAuthDeviceCodeRecord> {
    let status: String = get(row, "status")?;
    Ok(OAuthDeviceCodeRecord {
        id: get(row, "id")?,
        client_id: get(row, "client_id")?,
        device_public_id: get(row, "device_public_id")?,
        device_secret_hash: get(row, "device_secret_hash")?,
        user_code_hash: get(row, "user_code_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        scopes: json_strings(row, "scopes")?,
        status: DeviceStatus::parse(&status).ok_or_else(row_error)?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        interval_seconds: u32::try_from(get::<i64>(row, "interval_seconds")?)
            .map_err(|_| row_error())?,
        last_polled_at: read_ts(row, "last_polled_at")?,
        consumed_at: read_ts(row, "consumed_at")?,
        expires_at: expires(row)?,
        created_at: read_ts(row, "created_at")?.unwrap_or_default(),
    })
}

// ---- binding --------------------------------------------------------------------------

fn bind_client<'q>(q: Query<'q>, r: &OAuthClientRecord) -> SpJwtResult<Query<'q>> {
    let exchange: Vec<String> = r
        .exchange_subject_clients
        .iter()
        .map(Uuid::to_string)
        .collect();
    Ok(q.bind(r.id)
        .bind(r.owner_type.as_deref())
        .bind(r.owner_id.as_deref())
        .bind(r.name.as_str())
        .bind(r.confidential)
        .bind(r.first_party)
        .bind(Value::json(&r.redirect_uris))
        .bind(Value::json(&r.allowed_grants))
        .bind(Value::json(&r.allowed_scopes))
        .bind(Value::json(&exchange))
        .bind(r.secret_hash.as_deref())
        .bind(r.hash_key_id.as_deref())
        .bind(r.secret_preview.as_deref())
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

fn bind_access<'q>(q: Query<'q>, r: &OAuthAccessRecord) -> SpJwtResult<Query<'q>> {
    Ok(q.bind(r.id)
        .bind(r.client_id)
        .bind(r.user_type.as_deref())
        .bind(r.user_id.as_deref())
        .bind(r.grant_type.as_str())
        .bind(r.public_id.as_str())
        .bind(r.secret_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(Value::json(&r.scopes))
        .bind(Value::json(&r.claims))
        .bind(r.resource.as_deref())
        .bind(r.family_id)
        .bind(opt_ts(r.last_used_at)?)
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

fn bind_refresh<'q>(q: Query<'q>, r: &OAuthRefreshRecord) -> SpJwtResult<Query<'q>> {
    Ok(q.bind(r.id)
        .bind(r.access_token_id)
        .bind(r.client_id)
        .bind(r.user_type.as_deref())
        .bind(r.user_id.as_deref())
        .bind(r.public_id.as_str())
        .bind(r.secret_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(Value::json(&r.scopes))
        .bind(Value::json(&r.claims))
        .bind(r.resource.as_deref())
        .bind(r.family_id)
        .bind(r.replaced_by_id)
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

fn bind_code<'q>(q: Query<'q>, r: &OAuthCodeRecord) -> SpJwtResult<Query<'q>> {
    Ok(q.bind(r.id)
        .bind(r.client_id)
        .bind(r.user_type.as_str())
        .bind(r.user_id.as_str())
        .bind(r.code_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(r.redirect_uri.as_str())
        .bind(Value::json(&r.scopes))
        .bind(Value::json(&r.claims))
        .bind(r.code_challenge.as_deref())
        .bind(r.code_challenge_method.as_deref())
        .bind(r.resource.as_deref())
        .bind(r.family_id)
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.expires_at)?))
}

fn bind_consent<'q>(q: Query<'q>, r: &OAuthConsentRecord) -> SpJwtResult<Query<'q>> {
    Ok(q.bind(r.id)
        .bind(r.client_id)
        .bind(r.user_type.as_str())
        .bind(r.user_id.as_str())
        .bind(Value::json(&r.scopes))
        .bind(opt_ts(r.revoked_at)?))
}

fn bind_device<'q>(q: Query<'q>, r: &OAuthDeviceCodeRecord) -> SpJwtResult<Query<'q>> {
    Ok(q.bind(r.id)
        .bind(r.client_id)
        .bind(r.device_public_id.as_str())
        .bind(r.device_secret_hash.as_str())
        .bind(r.user_code_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(Value::json(&r.scopes))
        .bind(r.status.as_str())
        .bind(r.user_type.as_deref())
        .bind(r.user_id.as_deref())
        .bind(i64::from(r.interval_seconds))
        .bind(opt_ts(r.last_polled_at)?)
        .bind(opt_ts(r.consumed_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

// ---- shared statements ----------------------------------------------------------------

/// Runs a conditional single-row update and says whether it won.
async fn won(
    conn: &Connection,
    text: String,
    binds: impl FnOnce(Query<'_>) -> Query<'_>,
) -> SpJwtResult<bool> {
    let changed = binds(conn.query(sql(text)))
        .update()
        .await
        .map_err(|_| query_error())?;
    Ok(changed == 1)
}

async fn exists(conn: &Connection, text: &str, public_id: &str) -> SpJwtResult<bool> {
    Ok(conn
        .query(sql(text.to_owned()))
        .bind(public_id)
        .select_one()
        .await
        .map_err(|_| query_error())?
        .is_some())
}

fn chunk_size(chunk: u32) -> usize {
    chunk.clamp(1, MAX_CHUNK) as usize
}

async fn count(
    conn: &Connection,
    text: String,
    binds: impl FnOnce(Query<'_>) -> Query<'_>,
) -> SpJwtResult<u64> {
    let row = binds(conn.query(sql(text)))
        .select_one()
        .await
        .map_err(|_| query_error())?
        .ok_or_else(query_error)?;
    let n: i64 = get(&row, "n")?;
    u64::try_from(n).map_err(|_| row_error())
}

/// Deletes the rows `select_ids` names, `chunk` at a time, until none are left.
async fn delete_stale(
    conn: &Connection,
    d: Dialect,
    table: &str,
    select_ids: &str,
    chunk: u32,
    binds: impl Fn(Query<'_>) -> Query<'_>,
) -> SpJwtResult<u64> {
    let limit = chunk_size(chunk);
    let mut deleted = 0u64;
    loop {
        // The statement's LIMIT is the cap; a smaller chunk takes a prefix of the ids.
        let rows = binds(conn.query(sql(select_ids.to_owned())))
            .select()
            .await
            .map_err(|_| query_error())?;
        let ids: Vec<Uuid> = rows
            .iter()
            .take(limit)
            .map(|r| get(r, "id"))
            .collect::<SpJwtResult<_>>()?;
        if ids.is_empty() {
            return Ok(deleted);
        }
        let mut query = conn.query(sql(delete_ids(d, table, ids.len())));
        for id in &ids {
            query = query.bind(*id);
        }
        let changed = query.update().await.map_err(|_| query_error())?;
        deleted += changed;
        if changed == 0 || ids.len() < limit {
            return Ok(deleted);
        }
    }
}

// ---- stores ---------------------------------------------------------------------------

impl OAuthClientStore for SqlOAuthStore {
    fn insert<'a>(&'a self, record: OAuthClientRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            bind_client(
                conn.query(sql(OAuthSql::render_with(d, pg).insert_client)),
                &record,
            )?
            .statement()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthClientRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(OAuthSql::render(d).select_client))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(client_from).transpose()
        })
    }

    fn update_secret<'a>(
        &'a self,
        id: Uuid,
        secret_hash: String,
        hash_key_id: String,
        secret_preview: String,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            won(&conn, OAuthSql::render(d).update_client_secret, |q| {
                q.bind(true)
                    .bind(secret_hash)
                    .bind(hash_key_id)
                    .bind(secret_preview)
                    .bind(id)
            })
            .await
        })
    }

    fn revoke<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            won(&conn, OAuthSql::render(d).revoke_client, |q| {
                q.bind(at).bind(at).bind(id)
            })
            .await
        })
    }
}

impl OAuthTokenStore for SqlOAuthStore {
    fn insert_access<'a>(&'a self, record: OAuthAccessRecord) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = OAuthSql::render_with(d, pg);
            let inserted = bind_access(conn.query(sql(text.insert_access.clone())), &record)?
                .statement()
                .await;
            if inserted.is_ok() {
                return Ok(true);
            }
            // A failed insert is a taken public id when that id now exists (the unique index);
            // anything else is a store error.
            if exists(&conn, &text.access_public_id_exists, &record.public_id).await? {
                return Ok(false);
            }
            Err(query_error())
        })
    }

    fn insert_pair<'a>(
        &'a self,
        access: OAuthAccessRecord,
        refresh: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = OAuthSql::render_with(d, pg);
            let (t, a, r) = (&text, &access, &refresh);
            let stored = conn
                .transaction_with_attempts(ATTEMPTS, async |tx| {
                    bind_access(tx.query(sql(t.insert_access.clone())), a)?
                        .statement()
                        .await?;
                    bind_refresh(tx.query(sql(t.insert_refresh.clone())), r)?
                        .statement()
                        .await?;
                    Ok(())
                })
                .await;
            match stored {
                Ok(()) => Ok(true),
                Err(error) => {
                    // Both rows or neither: the transaction rolled back. A taken public id is
                    // `false`; any other failure is a store error.
                    let taken = exists(&conn, &text.access_public_id_exists, &access.public_id)
                        .await?
                        || exists(&conn, &text.refresh_public_id_exists, &refresh.public_id)
                            .await?;
                    if taken {
                        Ok(false)
                    } else {
                        Err(recover(&error))
                    }
                }
            }
        })
    }

    fn find_access_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthAccessRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(OAuthSql::render(d).select_access_by_public_id))
                .bind(public_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            // `Dialect::exact` already compares bytes; the check keeps a collation surprise
            // from ever being the only defence.
            let record = row.as_ref().map(access_from).transpose()?;
            Ok(record.filter(|r| r.public_id == public_id))
        })
    }

    fn find_refresh_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthRefreshRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(OAuthSql::render(d).select_refresh_by_public_id))
                .bind(public_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            let record = row.as_ref().map(refresh_from).transpose()?;
            Ok(record.filter(|r| r.public_id == public_id))
        })
    }

    fn touch_access_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            conn.query(sql(OAuthSql::render(d).touch_access))
                .bind(at)
                .bind(at)
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn rotate_refresh<'a>(
        &'a self,
        old_refresh_id: Uuid,
        now: i64,
        next_access: OAuthAccessRecord,
        next_refresh: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = OAuthSql::render_with(d, pg);
            let at = ts(now)?;
            let (t, a, r) = (&text, &next_access, &next_refresh);
            let result = conn
                .transaction_with_attempts(ATTEMPTS, async |tx| {
                    // PostgreSQL / MySQL: hold the old row first, so a loser queues behind the
                    // winner and then reads it revoked, and a family revoke is ordered with us.
                    // SQLite: no lock; the first insert below is its write.
                    if let Some(lock) = &t.rotate_lock {
                        let Some(row) = tx
                            .query(sql(lock.clone()))
                            .bind(old_refresh_id)
                            .select_one()
                            .await?
                        else {
                            return Err(Lost.into());
                        };
                        if refresh_from(&row)?.revoked_at.is_some() {
                            return Err(Lost.into());
                        }
                    }
                    bind_access(tx.query(sql(t.insert_access.clone())), a)?
                        .statement()
                        .await?;
                    bind_refresh(tx.query(sql(t.insert_refresh.clone())), r)?
                        .statement()
                        .await?;
                    let consumed = tx
                        .query(sql(t.rotate_consume.clone()))
                        .bind(at)
                        .bind(r.id)
                        .bind(at)
                        .bind(old_refresh_id)
                        .update()
                        .await?;
                    if consumed != 1 {
                        return Err(Lost.into());
                    }
                    tx.query(sql(t.rotate_revoke_old_access.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(old_refresh_id)
                        .update()
                        .await?;
                    Ok(())
                })
                .await;
            match result {
                Ok(()) => Ok(true),
                Err(error) if error.downcast_ref::<Lost>().is_some() => Ok(false),
                Err(error) => Err(recover(&error)),
            }
        })
    }

    fn revoke_access<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            won(&conn, OAuthSql::render(d).revoke_access, |q| {
                q.bind(at).bind(at).bind(id)
            })
            .await
        })
    }

    fn revoke_refresh<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            won(&conn, OAuthSql::render(d).revoke_refresh, |q| {
                q.bind(at).bind(at).bind(id)
            })
            .await
        })
    }

    fn revoke_family<'a>(&'a self, family_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let text = OAuthSql::render(d);
            let at = ts(now)?;
            let t = &text;
            conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
                // The lock is its own statement: a rotation holding a row of the family waits
                // here or has committed, so the UPDATEs below (fresh statements) see its
                // successor and revoke it too.
                if let Some(lock) = &t.family_lock {
                    tx.query(sql(lock.clone())).bind(family_id).select().await?;
                }
                let mut changed = tx
                    .query(sql(t.revoke_family_refresh.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(family_id)
                    .update()
                    .await?;
                changed += tx
                    .query(sql(t.revoke_family_access.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(family_id)
                    .update()
                    .await?;
                Ok(changed)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn prune<'a>(
        &'a self,
        expired_before: i64,
        revoked_before: i64,
        chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let text = OAuthSql::render(d);
            let (expired, revoked) = (ts(expired_before)?, ts(revoked_before)?);
            if dry_run {
                return Ok(PruneCounts {
                    refresh: count(&conn, text.count_stale_refresh, |q| {
                        q.bind(expired).bind(revoked)
                    })
                    .await?,
                    access: count(&conn, text.count_stale_access, |q| {
                        q.bind(expired).bind(revoked)
                    })
                    .await?,
                    ..PruneCounts::default()
                });
            }
            // Refresh rows first: a half-finished prune never leaves a refresh token whose
            // access token is gone.
            let refresh = delete_stale(
                &conn,
                d,
                REFRESH,
                &text.select_stale_refresh_ids,
                chunk,
                |q| q.bind(expired).bind(revoked),
            )
            .await?;
            let access = delete_stale(
                &conn,
                d,
                ACCESS,
                &text.select_stale_access_ids,
                chunk,
                |q| q.bind(expired).bind(revoked),
            )
            .await?;
            Ok(PruneCounts {
                refresh,
                access,
                ..PruneCounts::default()
            })
        })
    }
}

impl OAuthGrantStore for SqlOAuthStore {
    fn insert_code<'a>(&'a self, record: OAuthCodeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            bind_code(
                conn.query(sql(OAuthSql::render_with(d, pg).insert_code)),
                &record,
            )?
            .statement()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn find_code<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthCodeRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(OAuthSql::render(d).select_code))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(code_from).transpose()
        })
    }

    fn consume_code<'a>(
        &'a self,
        id: Uuid,
        family_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            won(&conn, OAuthSql::render(d).consume_code, |q| {
                q.bind(at).bind(family_id).bind(at).bind(id)
            })
            .await
        })
    }

    fn burn_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            won(&conn, OAuthSql::render(d).burn_code, |q| {
                q.bind(at).bind(at).bind(id)
            })
            .await
        })
    }

    fn taint_code<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            won(&conn, OAuthSql::render(d).taint_code, |q| q.bind(id)).await
        })
    }

    fn untaint_code<'a>(&'a self, id: Uuid, family_id: Uuid) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            won(&conn, OAuthSql::render(d).untaint_code, |q| {
                q.bind(family_id).bind(id)
            })
            .await
        })
    }

    fn upsert_consent<'a>(
        &'a self,
        record: OAuthConsentRecord,
    ) -> BoxFuture<'a, SpJwtResult<OAuthConsentRecord>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = OAuthSql::render_with(d, pg);
            // Read first, then update or insert: MySQL reports an update that changes nothing
            // as zero rows, so the row count cannot say which case this is. A concurrent
            // insert of the same subject loses to the unique index and is retried as an update.
            for _ in 0..2 {
                let existing = conn
                    .query(sql(text.select_consent_id.clone()))
                    .bind(record.client_id)
                    .bind(record.user_type.as_str())
                    .bind(record.user_id.as_str())
                    .select_one()
                    .await
                    .map_err(|_| query_error())?;
                let stored = match existing {
                    Some(row) => {
                        let id: Uuid = get(&row, "id")?;
                        conn.query(sql(text.update_consent.clone()))
                            .bind(Value::json(&record.scopes))
                            .bind(id)
                            .update()
                            .await
                            .map(|_| ())
                    }
                    None => bind_consent(conn.query(sql(text.insert_consent.clone())), &record)?
                        .statement()
                        .await
                        .map(|_| ()),
                };
                if stored.is_ok() {
                    let row = conn
                        .query(sql(text.select_consent.clone()))
                        .bind(record.client_id)
                        .bind(record.user_type.as_str())
                        .bind(record.user_id.as_str())
                        .select_one()
                        .await
                        .map_err(|_| query_error())?
                        .ok_or_else(query_error)?;
                    return consent_from(&row);
                }
            }
            Err(query_error())
        })
    }

    fn find_consent<'a>(
        &'a self,
        client_id: Uuid,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthConsentRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let row = conn
                .query(sql(OAuthSql::render_with(d, pg).select_consent))
                .bind(client_id)
                .bind(user_type)
                .bind(user_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            let record = row.as_ref().map(consent_from).transpose()?;
            Ok(record.filter(|r| r.user_type == user_type && r.user_id == user_id))
        })
    }

    fn revoke_consent<'a>(
        &'a self,
        client_id: Uuid,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            won(&conn, OAuthSql::render_with(d, pg).revoke_consent, |q| {
                q.bind(at)
                    .bind(at)
                    .bind(client_id)
                    .bind(user_type)
                    .bind(user_id)
            })
            .await
        })
    }

    fn prune<'a>(
        &'a self,
        expired_before: i64,
        chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let text = OAuthSql::render(d);
            let expired = ts(expired_before)?;
            let (codes, device_codes) = if dry_run {
                (
                    count(&conn, text.count_stale_codes, |q| q.bind(expired)).await?,
                    count(&conn, text.count_stale_devices, |q| q.bind(expired)).await?,
                )
            } else {
                (
                    delete_stale(&conn, d, CODES, &text.select_stale_code_ids, chunk, |q| {
                        q.bind(expired)
                    })
                    .await?,
                    delete_stale(
                        &conn,
                        d,
                        DEVICES,
                        &text.select_stale_device_ids,
                        chunk,
                        |q| q.bind(expired),
                    )
                    .await?,
                )
            };
            Ok(PruneCounts {
                codes,
                device_codes,
                ..PruneCounts::default()
            })
        })
    }

    fn insert_device_code<'a>(
        &'a self,
        record: OAuthDeviceCodeRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = OAuthSql::render_with(d, pg);
            let inserted = bind_device(conn.query(sql(text.insert_device.clone())), &record)?
                .statement()
                .await;
            if inserted.is_ok() {
                return Ok(true);
            }
            // A taken public id (the unique index) is `false`; anything else is a store error.
            if exists(
                &conn,
                &text.device_public_id_exists,
                &record.device_public_id,
            )
            .await?
            {
                return Ok(false);
            }
            Err(query_error())
        })
    }

    fn find_device_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(OAuthSql::render(d).select_device_by_public_id))
                .bind(public_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            let record = row.as_ref().map(device_from).transpose()?;
            Ok(record.filter(|r| r.device_public_id == public_id))
        })
    }

    fn find_pending_by_user_code_hash<'a>(
        &'a self,
        user_code_hash: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            let rows = conn
                .query(sql(OAuthSql::render(d).select_pending_by_user_code_hash))
                .bind(user_code_hash)
                .bind(at)
                .select()
                .await
                .map_err(|_| query_error())?;
            // Two live rows with one hash are ambiguous and match nothing.
            if rows.len() != 1 {
                return Ok(None);
            }
            let record = device_from(&rows[0])?;
            Ok(Some(record).filter(|r| r.user_code_hash == user_code_hash))
        })
    }

    fn count_pending_for_client<'a>(
        &'a self,
        client_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            count(&conn, OAuthSql::render(d).count_pending_devices, |q| {
                q.bind(client_id).bind(at)
            })
            .await
        })
    }

    fn cas_device_code<'a>(
        &'a self,
        before: &'a OAuthDeviceCodeRecord,
        after: DeviceCodePatch,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if before.consumed_at.is_some() {
                return Ok(false);
            }
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = device_cas_sql_with(d, &after, before.last_polled_at.is_some(), pg);
            let mut q = conn.query(sql(text));
            if let Some(status) = after.status {
                q = q.bind(status.as_str());
            }
            if let Some((user_type, user_id)) = &after.user {
                q = q.bind(user_type.as_str()).bind(user_id.as_str());
            }
            if let Some(scopes) = &after.scopes {
                q = q.bind(Value::json(scopes));
            }
            if let Some(interval) = after.interval_seconds {
                q = q.bind(i64::from(interval));
            }
            if let Some(at) = after.last_polled_at {
                q = q.bind(ts(at)?);
            }
            if let Some(at) = after.consumed_at {
                q = q.bind(ts(at)?);
            }
            // updated_at: the newest instant the patch knows of
            let updated = after
                .consumed_at
                .or(after.last_polled_at)
                .or(before.last_polled_at)
                .unwrap_or(before.created_at);
            q = q
                .bind(ts(updated)?)
                .bind(before.id)
                .bind(before.status.as_str())
                .bind(i64::from(before.interval_seconds));
            if let Some(at) = before.last_polled_at {
                q = q.bind(ts(at)?);
            }
            let changed = q.update().await.map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }
}
