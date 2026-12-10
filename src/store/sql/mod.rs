//! [`SqlTokenStore`]: the token store over `laravel::db` (PostgreSQL, MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. Timestamps are stored as UTC
//! (`timestamp` columns; a PHP-written table matches when its `app.timezone` is UTC).
//! Database errors become a fixed `SpJwtError::Store` text: never the SQL, a parameter or a
//! driver message.

mod device;
mod dialect;
pub(crate) mod pg_schema;
mod prune;
mod rotate;
mod rows;
#[cfg(feature = "sessions")]
mod sessions;

pub(crate) use self::pg_schema::{PgSchema, PgSchemaCache};
pub(crate) use self::rows::ts;
#[cfg(any(
    feature = "mfa",
    feature = "first-factor-otp",
    feature = "account",
    feature = "api-keys",
    feature = "devices",
    feature = "oauth-server",
    feature = "external-identities"
))]
#[allow(unused_imports)]
pub(crate) use self::rows::{get, json_map, json_strings, opt_ts, read_ts, required_ts};

use laravel::db::AnyConnection;
use laravel::db::sqlx::AssertSqlSafe;
use uuid::Uuid;

pub use device::{DeleteSql, DeviceSql};
pub use dialect::Dialect;
pub use prune::PruneSql;
pub use rotate::RotateSql;
#[cfg(any(
    feature = "mfa",
    feature = "first-factor-otp",
    feature = "account",
    feature = "api-keys",
    feature = "devices",
    feature = "oauth-server"
))]
pub(crate) use rotate::recover;
#[cfg(feature = "sessions")]
pub use sessions::SessionSql;

use self::rows::{
    ACCESS, REFRESH, access_from_row, bind_access, bind_refresh, insert_access, insert_refresh,
    refresh_from_row, select_access, select_refresh,
};
use super::{
    AccessTokenRecord, IssuedRows, PruneParams, PruneReport, RefreshTokenRecord, RotateOutcome,
    TokenStore,
};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

/// Retries of a transaction cancelled by a deadlock, serialization failure or SQLite `BUSY`.
pub(crate) const ATTEMPTS: u32 = 3;
/// Revokes lock rows a rotation is inserting around, so on MySQL they can lose a deadlock more
/// than once under heavy contention; a revoke is worth more retries than a rotation.
pub(crate) const REVOKE_ATTEMPTS: u32 = 10;

/// Token rows in `sp_jwt_access_tokens` / `sp_jwt_refresh_tokens`.
#[derive(Debug, Clone)]
pub struct SqlTokenStore {
    connection: Option<String>,
    pg_schema: PgSchemaCache,
    /// Renders statements for another dialect than the connection's (tests only).
    #[cfg(feature = "testing")]
    dialect: Option<Dialect>,
}

/// The row-lock statements a revoke starts with on PostgreSQL and MySQL (`None` on SQLite, whose
/// single writer needs none): a rotation holds its old refresh row `FOR UPDATE` while it inserts
/// the next rows, so a revoke that locked the same rows first waits for it and then sees them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeLocks {
    /// `revoke_session`: `session_id`.
    pub session: Option<String>,
    /// `revoke_subject`: `user_type`, `user_id` and, with an exception, `session_id`.
    pub subject: Option<String>,
}

impl RevokeLocks {
    pub fn render(d: Dialect, except_session: bool) -> Self {
        Self::render_with(d, except_session, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, except_session: bool, pg: &PgSchema) -> Self {
        let lock = matches!(d, Dialect::Postgres | Dialect::Mysql);
        Self {
            session: lock.then(|| {
                format!(
                    "SELECT id FROM {REFRESH} WHERE session_id = {} AND revoked_at IS NULL FOR UPDATE",
                    d.ph(1)
                )
            }),
            subject: lock.then(|| {
                let except = if except_session {
                    format!(" AND session_id <> {}", d.ph(3))
                } else {
                    String::new()
                };
                format!(
                    "SELECT id FROM {REFRESH} WHERE user_type = {} AND user_id = {} \
                     AND revoked_at IS NULL{except} FOR UPDATE",
                    d.ph(1),
                    pg.ph(d, REFRESH, "user_id", 2)
                )
            }),
        }
    }
}

impl SqlTokenStore {
    /// `None` uses the application's default connection. Must be called from inside the
    /// application (request, command or scope) when it runs queries.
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

    /// The revoke row locks rendered for `dialect` (tests, diagnostics).
    pub fn render_revoke_locks(dialect: Dialect, except_session: bool) -> RevokeLocks {
        RevokeLocks::render(dialect, except_session)
    }

    /// The statements of the session store, rendered for `dialect` (tests, diagnostics).
    #[cfg(feature = "sessions")]
    pub fn render_session_sql(dialect: Dialect, except_session: bool) -> SessionSql {
        SessionSql::render(dialect, except_session)
    }

    /// The statements of the device-wide revoke, rendered for `dialect` (tests, diagnostics).
    pub fn render_device_sql(dialect: Dialect) -> DeviceSql {
        DeviceSql::render(dialect)
    }

    /// The hard-delete statements for `count` subject ids, rendered for `dialect`.
    pub fn render_delete_for_subjects(dialect: Dialect, count: usize) -> DeleteSql {
        DeleteSql::render(dialect, count)
    }

    /// The retention statements, rendered for `dialect` (tests, diagnostics).
    pub fn render_prune_sql(dialect: Dialect) -> PruneSql {
        PruneSql::render(dialect)
    }

    /// The statements of one rotation, rendered for `dialect` (tests, diagnostics).
    pub fn render_rotate_sql(dialect: Dialect) -> RotateSql {
        RotateSql::render(dialect)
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

/// The named (or default) connection and its dialect. Shared by the SQL stores of the modules.
pub(crate) fn connect(name: Option<&str>) -> SpJwtResult<(AnyConnection, Dialect)> {
    let connection = match name {
        Some(name) => laravel::db::connection(name),
        None => laravel::db::default_connection(),
    }
    .map_err(|_| SpJwtError::Store("the database connection is unavailable".into()))?;
    let dialect = Dialect::from_driver(connection.driver());
    Ok((connection, dialect))
}

fn query_error() -> SpJwtError {
    SpJwtError::Store("token store query failed".into())
}

pub(crate) fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

impl TokenStore for SqlTokenStore {
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (a, r) = (&rows.access, &rows.refresh);
            if r.access_token_id != a.id
                || r.session_id != a.session_id
                || r.user_type != a.user_type
                || r.user_id != a.user_id
            {
                return Err(SpJwtError::Store("inconsistent token rows".into()));
            }
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let (insert_a, insert_r) = (insert_access(d, pg), insert_refresh(d, pg));
            let rows = &rows;
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                bind_access(tx.query(sql(insert_a.clone())), &rows.access)?
                    .statement()
                    .await?;
                bind_refresh(tx.query(sql(insert_r.clone())), &rows.refresh)?
                    .statement()
                    .await?;
                Ok(())
            })
            .await
            .map_err(|e| rotate::recover(&e))
        })
    }

    fn find_access<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(select_access(&format!("id = {}", d.ph(1)))))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(access_from_row).transpose()
        })
    }

    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(select_refresh(&format!("id = {}", d.ph(1)), false)))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(refresh_from_row).transpose()
        })
    }

    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            rotate::rotate(&conn, d, pg, old_id, now, &next).await
        })
    }

    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            conn.query(sql(format!(
                "UPDATE {ACCESS} SET last_used_at = {}, updated_at = {} WHERE id = {}",
                d.ph(1),
                d.ph(2),
                d.ph(3)
            )))
            .bind(at)
            .bind(at)
            .bind(access_id)
            .update()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            let statements = [ACCESS, REFRESH].map(|table| {
                format!(
                    "UPDATE {table} SET revoked_at = {}, updated_at = {} \
                     WHERE session_id = {} AND revoked_at IS NULL",
                    d.ph(1),
                    d.ph(2),
                    d.ph(3)
                )
            });
            let statements = &statements;
            let lock = RevokeLocks::render(d, false).session;
            let lock = &lock;
            conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
                if let Some(lock) = lock {
                    tx.query(sql(lock.clone()))
                        .bind(session_id)
                        .select()
                        .await?;
                }
                let mut changed = 0;
                for statement in statements {
                    changed += tx
                        .query(sql(statement.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(session_id)
                        .update()
                        .await?;
                }
                Ok(changed)
            })
            .await
            .map_err(|e| rotate::recover(&e))
        })
    }

    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            let statements = [ACCESS, REFRESH].map(|table| {
                let except = if except_session.is_some() {
                    format!(" AND session_id <> {}", d.ph(5))
                } else {
                    String::new()
                };
                format!(
                    "UPDATE {table} SET revoked_at = {}, updated_at = {} \
                     WHERE user_type = {} AND user_id = {} AND revoked_at IS NULL{except}",
                    d.ph(1),
                    d.ph(2),
                    d.ph(3),
                    pg.ph(d, table, "user_id", 4)
                )
            });
            let statements = &statements;
            let lock = RevokeLocks::render_with(d, except_session.is_some(), pg).subject;
            let lock = &lock;
            conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
                if let Some(lock) = lock {
                    let mut query = tx.query(sql(lock.clone())).bind(user_type).bind(user_id);
                    if let Some(session) = except_session {
                        query = query.bind(session);
                    }
                    query.select().await?;
                }
                let mut changed = 0;
                for statement in statements {
                    let mut query = tx
                        .query(sql(statement.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(user_type)
                        .bind(user_id);
                    if let Some(session) = except_session {
                        query = query.bind(session);
                    }
                    changed += query.update().await?;
                }
                Ok(changed)
            })
            .await
            .map_err(|e| rotate::recover(&e))
        })
    }

    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            let access = format!(
                "UPDATE {ACCESS} SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                d.ph(1),
                d.ph(2),
                d.ph(3)
            );
            let refresh = format!(
                "UPDATE {REFRESH} SET revoked_at = {}, updated_at = {} \
                 WHERE access_token_id = {} AND revoked_at IS NULL",
                d.ph(1),
                d.ph(2),
                d.ph(3)
            );
            let statements = &[access, refresh];
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                for statement in statements {
                    tx.query(sql(statement.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(access_id)
                        .update()
                        .await?;
                }
                Ok(())
            })
            .await
            .map_err(|e| rotate::recover(&e))
        })
    }

    fn revoke_device<'a>(
        &'a self,
        device_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(self.revoke_device_rows(device_id, now))
    }

    fn delete_for_subjects<'a>(
        &'a self,
        user_type: &'a str,
        user_ids: &'a [String],
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(self.delete_subject_rows(user_type, user_ids))
    }

    fn prune_expired<'a>(&'a self, params: PruneParams) -> BoxFuture<'a, SpJwtResult<PruneReport>> {
        Box::pin(self.prune_rows(params))
    }
}
