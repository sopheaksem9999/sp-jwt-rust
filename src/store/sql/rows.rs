//! Column lists, statements and row mapping of the two token tables. Every value is bound;
//! the only text spliced into SQL is the constant table and column names below.

use laravel::db::{AnyQuery, AnyRow, Value};
use laravel::time::Timestamp;
use laravel::time::civil::DateTime;
use laravel::time::tz::TimeZone;
use serde_json::{Map, Value as Json};
use uuid::Uuid;

use super::dialect::Dialect;
use super::pg_schema::PgSchema;
use crate::error::{SpJwtError, SpJwtResult};
use crate::store::{AccessTokenRecord, RefreshTokenRecord};

pub(super) const ACCESS: &str = "sp_jwt_access_tokens";
pub(super) const REFRESH: &str = "sp_jwt_refresh_tokens";

pub(super) const ACCESS_COLUMNS: [&str; 19] = [
    "id",
    "user_type",
    "user_id",
    "session_id",
    "device_id",
    "device_name",
    "subject_type",
    "subject_id",
    "scopes",
    "claims",
    "issuer",
    "audience",
    "key_id",
    "ip_address",
    "user_agent",
    "last_used_at",
    "revoked_at",
    "expires_at",
    "created_at",
];

pub(super) const REFRESH_COLUMNS: [&str; 13] = [
    "id",
    "access_token_id",
    "user_type",
    "user_id",
    "session_id",
    "secret_hash",
    "hash_key_id",
    "scopes",
    "claims",
    "replaced_by_id",
    "revoked_at",
    "expires_at",
    "created_at",
];

/// `SELECT <access columns> FROM sp_jwt_access_tokens WHERE <filter>`; the filter is built by the
/// caller from constants and [`Dialect::ph`] placeholders only.
pub(super) fn select_access(filter: &str) -> String {
    format!(
        "SELECT {} FROM {ACCESS} WHERE {filter}",
        ACCESS_COLUMNS.join(", ")
    )
}

/// Like [`select_access`] for refresh rows; `lock` adds `FOR UPDATE` (PostgreSQL and MySQL).
pub(super) fn select_refresh(filter: &str, lock: bool) -> String {
    let suffix = if lock { " FOR UPDATE" } else { "" };
    format!(
        "SELECT {} FROM {REFRESH} WHERE {filter}{suffix}",
        REFRESH_COLUMNS.join(", ")
    )
}

/// `INSERT` of an access row: the columns plus `updated_at`.
pub(super) fn insert_access(d: Dialect, pg: &PgSchema) -> String {
    let columns: Vec<&str> = ACCESS_COLUMNS
        .iter()
        .copied()
        .chain(["updated_at"])
        .collect();
    format!(
        "INSERT INTO {ACCESS} ({}) VALUES ({})",
        columns.join(", "),
        pg.list_cols(d, ACCESS, &columns)
    )
}

pub(super) fn insert_refresh(d: Dialect, pg: &PgSchema) -> String {
    let columns: Vec<&str> = REFRESH_COLUMNS
        .iter()
        .copied()
        .chain(["updated_at"])
        .collect();
    format!(
        "INSERT INTO {REFRESH} ({}) VALUES ({})",
        columns.join(", "),
        pg.list_cols(d, REFRESH, &columns)
    )
}

fn store_error() -> SpJwtError {
    SpJwtError::Store("token store row is invalid".into())
}

/// Unix seconds as the UTC wall-clock `DateTime` that is bound: `Y-m-d H:i:s` text on SQLite
/// (the form a PHP-written table holds), `timestamp` / `datetime` on PostgreSQL and MySQL.
pub(crate) fn ts(seconds: i64) -> SpJwtResult<DateTime> {
    Timestamp::from_second(seconds)
        .map(|t| t.to_zoned_datetime(TimeZone::UTC).datetime())
        .map_err(|_| store_error())
}

pub(crate) fn opt_ts(seconds: Option<i64>) -> SpJwtResult<Option<DateTime>> {
    seconds.map(ts).transpose()
}

pub(crate) fn read_ts(row: &AnyRow, column: &str) -> SpJwtResult<Option<i64>> {
    let value: Option<Timestamp> = row.try_get(column).map_err(|_| store_error())?;
    Ok(value.map(|t| t.as_second()))
}

pub(crate) fn required_ts(row: &AnyRow, column: &str) -> SpJwtResult<i64> {
    read_ts(row, column)?.ok_or_else(store_error)
}

pub(crate) fn get<T: laravel::db::Decode>(row: &AnyRow, column: &str) -> SpJwtResult<T> {
    row.try_get(column).map_err(|_| store_error())
}

pub(crate) fn json_map(row: &AnyRow, column: &str) -> SpJwtResult<Map<String, Json>> {
    match get::<Json>(row, column)? {
        Json::Object(map) => Ok(map),
        // PHP-written rows may hold a JSON null; read it as empty.
        Json::Null => Ok(Map::new()),
        _ => Err(store_error()),
    }
}

pub(crate) fn json_strings(row: &AnyRow, column: &str) -> SpJwtResult<Vec<String>> {
    match get::<Json>(row, column)? {
        // PHP-written rows may hold a JSON null; read it as empty.
        Json::Null => Ok(Vec::new()),
        other => serde_json::from_value(other).map_err(|_| store_error()),
    }
}

pub(super) fn access_from_row(row: &AnyRow) -> SpJwtResult<AccessTokenRecord> {
    Ok(AccessTokenRecord {
        id: get(row, "id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        session_id: get(row, "session_id")?,
        device_id: get(row, "device_id")?,
        device_name: get(row, "device_name")?,
        subject_type: get(row, "subject_type")?,
        subject_id: get(row, "subject_id")?,
        scopes: json_strings(row, "scopes")?,
        claims: json_map(row, "claims")?,
        issuer: get(row, "issuer")?,
        audience: get(row, "audience")?,
        key_id: get(row, "key_id")?,
        ip_address: get(row, "ip_address")?,
        user_agent: get(row, "user_agent")?,
        last_used_at: read_ts(row, "last_used_at")?,
        revoked_at: read_ts(row, "revoked_at")?,
        expires_at: required_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

pub(super) fn refresh_from_row(row: &AnyRow) -> SpJwtResult<RefreshTokenRecord> {
    Ok(RefreshTokenRecord {
        id: get(row, "id")?,
        access_token_id: get(row, "access_token_id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        session_id: get(row, "session_id")?,
        secret_hash: get(row, "secret_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        scopes: json_strings(row, "scopes")?,
        claims: json_map(row, "claims")?,
        replaced_by_id: get::<Option<Uuid>>(row, "replaced_by_id")?,
        revoked_at: read_ts(row, "revoked_at")?,
        expires_at: required_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

/// Binds an access row in the order of [`insert_access`].
pub(super) fn bind_access<'q>(
    query: AnyQuery<'q>,
    r: &AccessTokenRecord,
) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(r.id)
        .bind(r.user_type.as_str())
        .bind(r.user_id.as_str())
        .bind(r.session_id)
        .bind(r.device_id.as_deref())
        .bind(r.device_name.as_deref())
        .bind(r.subject_type.as_deref())
        .bind(r.subject_id.as_deref())
        .bind(Value::json(&r.scopes))
        .bind(Value::json(&r.claims))
        .bind(r.issuer.as_str())
        .bind(r.audience.as_deref())
        .bind(r.key_id.as_deref())
        .bind(r.ip_address.as_deref())
        .bind(r.user_agent.as_deref())
        .bind(opt_ts(r.last_used_at)?)
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

/// Binds a refresh row in the order of [`insert_refresh`].
pub(super) fn bind_refresh<'q>(
    query: AnyQuery<'q>,
    r: &RefreshTokenRecord,
) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(r.id)
        .bind(r.access_token_id)
        .bind(r.user_type.as_str())
        .bind(r.user_id.as_str())
        .bind(r.session_id)
        .bind(r.secret_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(Value::json(&r.scopes))
        .bind(Value::json(&r.claims))
        .bind(r.replaced_by_id)
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}
