//! [`SqlExternalIdentityStore`]: external identities over `laravel::db` (PostgreSQL,
//! MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. An upsert is one transaction of
//! three statements: insert-if-absent by the unique key (`ON CONFLICT DO NOTHING` / `ON
//! DUPLICATE KEY UPDATE id = id`), then one conditional `UPDATE` (the link guard is part of its
//! `WHERE`, so a conflicting link changes nothing), then a read of the row that decides the
//! outcome (`Created` when the stored id is the one this call tried to insert). Several
//! statements instead of one `ON CONFLICT ... DO UPDATE ... WHERE`: MySQL has no conditional
//! `ON DUPLICATE KEY UPDATE` and evaluates the assignments left to right against already-updated
//! columns, so a guard there cannot be written safely.
//!
//! The provider, the provider's user id and the linked user compare exactly (`BINARY` on
//! MySQL/MariaDB, whose default collation is case-insensitive). On a case-insensitive PHP table
//! the unique key still folds case: a pair that collides with a differently-cased row finds no
//! exact row afterwards and fails closed without touching the other row. Database errors become
//! a fixed `SpJwtError::Store` text.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyConnection, AnyQuery, AnyRow, Value};
use serde_json::Value as Json;
use uuid::Uuid;

use super::identity::{valid_provider, valid_provider_user_id};
use super::{ExternalIdentityRecord, ExternalIdentityStore, LinkMode, UpsertOutcome};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::store::sql::{
    ATTEMPTS, Dialect, PgSchema, PgSchemaCache, connect, get, json_map, opt_ts, read_ts,
    required_ts, ts,
};

const TABLE: &str = "sp_jwt_external_identities";

const COLUMNS: [&str; 13] = [
    "id",
    "provider",
    "provider_user_id",
    "user_type",
    "user_id",
    "email",
    "email_verified",
    "name",
    "avatar",
    "raw_profile",
    "provider_tokens",
    "last_resolved_at",
    "created_at",
];

fn query_error() -> SpJwtError {
    SpJwtError::Store("external identity store query failed".into())
}

fn recover(error: &laravel::Error) -> SpJwtError {
    error
        .downcast_ref::<SpJwtError>()
        .cloned()
        .unwrap_or_else(query_error)
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn profile_set(d: Dialect, pg: &PgSchema) -> String {
    format!(
        "email = {}, email_verified = {}, name = {}, avatar = {}, \
         raw_profile = {}, provider_tokens = {}, last_resolved_at = {}, updated_at = {}",
        d.ph(1),
        d.ph(2),
        d.ph(3),
        d.ph(4),
        pg.ph(d, TABLE, "raw_profile", 5),
        pg.ph(d, TABLE, "provider_tokens", 6),
        d.ph(7),
        d.ph(8),
    )
}

/// The statements of the store rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalIdentitySqlText {
    /// Insert-if-absent. Params: the 13 columns of the row in table order, then `updated_at`.
    pub insert: String,
    /// Params: `email, email_verified, name, avatar, raw_profile, provider_tokens,
    /// last_resolved_at, updated_at, provider, provider_user_id`.
    pub update_keep: String,
    /// Params: the eight profile values as above, then `user_type, user_id` (the link), then
    /// `provider, provider_user_id, user_type, user_id` (the key and the guard).
    pub update_link: String,
    /// Params: `provider, provider_user_id`.
    pub select: String,
    /// Params: `provider, provider_user_id`.
    pub unlink: String,
}

impl ExternalIdentitySqlText {
    pub fn render(d: Dialect) -> Self {
        Self::render_with(d, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, pg: &PgSchema) -> Self {
        let all: Vec<&str> = COLUMNS.iter().copied().chain(["updated_at"]).collect();
        let on_conflict = match d {
            Dialect::Mysql => " ON DUPLICATE KEY UPDATE id = id",
            Dialect::Postgres | Dialect::Sqlite => {
                " ON CONFLICT (provider, provider_user_id) DO NOTHING"
            }
        };
        let profile = profile_set(d, pg);
        Self {
            insert: format!(
                "INSERT INTO {TABLE} ({}) VALUES ({}){on_conflict}",
                all.join(", "),
                pg.list_cols(d, TABLE, &all)
            ),
            update_keep: format!(
                "UPDATE {TABLE} SET {profile} WHERE provider = {} AND provider_user_id = {}",
                d.exact(9),
                d.exact(10)
            ),
            update_link: format!(
                "UPDATE {TABLE} SET {profile}, user_type = {}, user_id = {} \
                 WHERE provider = {} AND provider_user_id = {} \
                 AND (user_id IS NULL OR (user_type = {} AND user_id = {}))",
                d.ph(9),
                pg.ph(d, TABLE, "user_id", 10),
                d.exact(11),
                d.exact(12),
                d.exact(13),
                pg.exact(d, TABLE, "user_id", 14)
            ),
            select: format!(
                "SELECT {} FROM {TABLE} WHERE provider = {} AND provider_user_id = {}",
                COLUMNS.join(", "),
                d.exact(1),
                d.exact(2)
            ),
            unlink: format!(
                "UPDATE {TABLE} SET user_type = NULL, user_id = NULL \
                 WHERE provider = {} AND provider_user_id = {}",
                d.exact(1),
                d.exact(2)
            ),
        }
    }
}

/// External identities in `sp_jwt_external_identities`.
///
/// **Isolation level.** The upsert relies on READ COMMITTED (the PostgreSQL default; MariaDB and
/// MySQL work at their default REPEATABLE READ because their `UPDATE` is a current read).
/// PostgreSQL REPEATABLE READ and SERIALIZABLE are **not supported**: concurrent first-time
/// stores of one identity then lose to serialization failures, exhaust the bounded retries and
/// fail with a `Store` error (fail closed, nothing is linked wrongly, but logins can error).
/// There is no extra retry for that case.
#[derive(Debug, Clone)]
pub struct SqlExternalIdentityStore {
    connection: Option<String>,
    pg_schema: PgSchemaCache,
    #[cfg(feature = "testing")]
    dialect: Option<Dialect>,
}

impl SqlExternalIdentityStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
            pg_schema: PgSchemaCache::new(),
            #[cfg(feature = "testing")]
            dialect: None,
        }
    }

    /// Tests only: render and run statements for `dialect` whatever the connection is.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn with_dialect_for_tests(mut self, dialect: Dialect) -> Self {
        self.dialect = Some(dialect);
        self
    }

    pub fn render_sql(dialect: Dialect) -> ExternalIdentitySqlText {
        ExternalIdentitySqlText::render(dialect)
    }

    fn conn(&self) -> SpJwtResult<(AnyConnection, Dialect)> {
        #[allow(unused_mut)]
        let (connection, mut dialect) = connect(self.connection.as_deref())?;
        #[cfg(feature = "testing")]
        if let Some(forced) = self.dialect {
            dialect = forced;
        }
        Ok((connection, dialect))
    }
}

fn record_from(row: &AnyRow) -> SpJwtResult<ExternalIdentityRecord> {
    let mut record = ExternalIdentityRecord::new(
        &get::<String>(row, "provider")?,
        &get::<String>(row, "provider_user_id")?,
        required_ts(row, "created_at")?,
    );
    record.id = get::<Uuid>(row, "id")?;
    record.user_type = get(row, "user_type")?;
    record.user_id = get(row, "user_id")?;
    record.email = get(row, "email")?;
    record.email_verified = get(row, "email_verified")?;
    record.name = get(row, "name")?;
    record.avatar = get(row, "avatar")?;
    record.raw_profile = json_map(row, "raw_profile")?;
    record.last_resolved_at = read_ts(row, "last_resolved_at")?;
    record.set_stored_provider_tokens(match get::<Option<Json>>(row, "provider_tokens")? {
        None | Some(Json::Null) => None,
        Some(tokens) => Some(tokens),
    });
    Ok(record)
}

fn bind_tokens<'q>(query: AnyQuery<'q>, tokens: Option<&Json>) -> AnyQuery<'q> {
    match tokens {
        Some(tokens) => query.bind(Value::json(tokens)),
        None => query.bind(None::<Json>),
    }
}

/// Binds `email .. updated_at` (the eight profile values) in the order of [`PROFILE_SET`].
fn bind_profile<'q>(
    query: AnyQuery<'q>,
    r: &ExternalIdentityRecord,
    updated_at: i64,
) -> SpJwtResult<AnyQuery<'q>> {
    let query = query
        .bind(r.email.clone())
        .bind(r.email_verified)
        .bind(r.name.clone())
        .bind(r.avatar.clone());
    let query = query.bind(Value::json(&r.raw_profile));
    let query = bind_tokens(query, r.stored_provider_tokens());
    Ok(query
        .bind(opt_ts(r.last_resolved_at)?)
        .bind(ts(updated_at)?))
}

fn decide(found: ExternalIdentityRecord, attempted_id: Uuid, link: &LinkMode) -> UpsertOutcome {
    if let LinkMode::LinkTo(user_type, user_id) = link
        && (found.user_type.as_ref() != Some(user_type) || found.user_id.as_ref() != Some(user_id))
    {
        return UpsertOutcome::ForbiddenAlreadyLinked;
    }
    if found.id == attempted_id {
        UpsertOutcome::Created(found)
    } else {
        UpsertOutcome::Updated(found)
    }
}

impl ExternalIdentityStore for SqlExternalIdentityStore {
    fn upsert<'a>(
        &'a self,
        row: ExternalIdentityRecord,
        link: LinkMode,
    ) -> BoxFuture<'a, SpJwtResult<UpsertOutcome>> {
        Box::pin(async move {
            row.validate_for_storage(&link)?;
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = ExternalIdentitySqlText::render_with(d, pg);
            let updated_at = row.last_resolved_at.unwrap_or(row.created_at);
            let (row, link, text) = (&row, &link, &text);
            let outcome = conn
                .transaction_with_attempts(ATTEMPTS, async |tx| {
                    let (user_type, user_id) = match link {
                        LinkMode::Keep => (None, None),
                        LinkMode::LinkTo(t, i) => (Some(t.as_str()), Some(i.as_str())),
                    };
                    let insert = tx
                        .query(sql(text.insert.clone()))
                        .bind(row.id)
                        .bind(row.provider.as_str())
                        .bind(row.provider_user_id.as_str())
                        .bind(user_type)
                        .bind(user_id)
                        .bind(row.email.clone())
                        .bind(row.email_verified)
                        .bind(row.name.clone())
                        .bind(row.avatar.clone())
                        .bind(Value::json(&row.raw_profile));
                    let insert = bind_tokens(insert, row.stored_provider_tokens())
                        .bind(opt_ts(row.last_resolved_at)?)
                        .bind(ts(row.created_at)?)
                        .bind(ts(updated_at)?);
                    insert.statement().await?;

                    let update = match link {
                        LinkMode::Keep => {
                            let q = bind_profile(
                                tx.query(sql(text.update_keep.clone())),
                                row,
                                updated_at,
                            )?;
                            q.bind(row.provider.as_str())
                                .bind(row.provider_user_id.as_str())
                        }
                        LinkMode::LinkTo(t, i) => {
                            let q = bind_profile(
                                tx.query(sql(text.update_link.clone())),
                                row,
                                updated_at,
                            )?;
                            q.bind(t.as_str())
                                .bind(i.as_str())
                                .bind(row.provider.as_str())
                                .bind(row.provider_user_id.as_str())
                                .bind(t.as_str())
                                .bind(i.as_str())
                        }
                    };
                    update.update().await?;

                    let found = tx
                        .query(sql(text.select.clone()))
                        .bind(row.provider.as_str())
                        .bind(row.provider_user_id.as_str())
                        .select_one()
                        .await?;
                    let Some(found) = found else {
                        // A case-insensitive unique key matched a differently-cased row.
                        return Err(
                            SpJwtError::Store("external identity key collision".into()).into()
                        );
                    };
                    Ok(decide(record_from(&found)?, row.id, link))
                })
                .await
                .map_err(|e| recover(&e))?;
            Ok(outcome)
        })
    }

    fn find<'a>(
        &'a self,
        provider: &'a str,
        provider_user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ExternalIdentityRecord>>> {
        Box::pin(async move {
            if !valid_provider(provider) || !valid_provider_user_id(provider_user_id) {
                return Ok(None);
            }
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(ExternalIdentitySqlText::render(d).select))
                .bind(provider)
                .bind(provider_user_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(record_from).transpose()
        })
    }

    fn unlink<'a>(
        &'a self,
        provider: &'a str,
        provider_user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if !valid_provider(provider) || !valid_provider_user_id(provider_user_id) {
                return Ok(false);
            }
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = ExternalIdentitySqlText::render_with(d, pg);
            let changed = conn
                .query(sql(text.unlink))
                .bind(provider)
                .bind(provider_user_id)
                .update()
                .await
                .map_err(|_| query_error())?;
            if changed > 0 {
                return Ok(true);
            }
            // MySQL counts changed rows: an already unlinked row reports 0.
            let exists = conn
                .query(sql(text.select))
                .bind(provider)
                .bind(provider_user_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            Ok(exists.is_some())
        })
    }
}
