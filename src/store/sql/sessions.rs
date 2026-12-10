//! SQL `SessionStore` over the token tables.
//!
//! Every value is bound; only constant table and column names are spliced in. Ownership is part of
//! each statement (`user_type = ? AND user_id = ?` on every table it touches), so a session id
//! alone never reaches another subject's rows and there is no read-then-write window for the
//! authorisation decision.
//!
//! Concurrency with a refresh rotation: a rotation consumes the old refresh row under `SELECT ...
//! FOR UPDATE` (PostgreSQL, MySQL) and inserts the next rows. A revoke therefore starts with the
//! same `FOR UPDATE` on the live refresh rows it is about to change: it waits for an in-flight
//! rotation to commit, and its following `UPDATE` statements (each reads a fresh snapshot) see the
//! rotated rows. Without that wait a statement-level snapshot would miss the rotation's new rows
//! and leave a usable refresh token in a revoked session. SQLite has one writer: the transaction
//! opens with a write statement, so the revoke runs entirely before or after a rotation.

use laravel::db::AnyRow;
use uuid::Uuid;

use super::dialect::Dialect;
use super::pg_schema::PgSchema;
use super::rows::{ACCESS, REFRESH, get, read_ts, required_ts, ts};
use super::{REVOKE_ATTEMPTS, SqlTokenStore, query_error, rotate, sql};
use crate::error::{BoxFuture, SpJwtResult};
use crate::store::session::{SessionRow, SessionStore};

/// The statements of the session store for a dialect (parameters bound by position, in the order
/// they are documented on each field; no value is ever spliced into them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSql {
    /// Params: `user_type, user_id, now, now, limit`.
    pub list: String,
    /// PostgreSQL / MySQL: locks the live refresh rows of the session. Params: `session_id,
    /// user_type, user_id`.
    pub owned_lock: Option<String>,
    /// Params: `revoked_at, updated_at, session_id, user_type, user_id`.
    pub owned_access: String,
    pub owned_refresh: String,
    /// PostgreSQL / MySQL: locks the live refresh rows of the device's sessions. Params:
    /// `user_type, user_id, user_type, user_id, device_id[, except_session]`.
    pub device_lock: Option<String>,
    /// SQLite: a write that matches no row, which takes the write lock before anything is read.
    pub device_write_lock: Option<String>,
    /// Sessions of the device that have live rows. Params: `user_type, user_id, device_id[,
    /// except_session]`.
    pub device_live: String,
    /// Params: `revoked_at, updated_at, user_type, user_id, user_type, user_id, device_id[,
    /// except_session]`.
    pub device_access: String,
    pub device_refresh: String,
    /// Params: `user_type, user_id, device_id`.
    pub device_known: String,
    /// Params: `user_type, user_id`.
    pub login_history: String,
}

fn sessions_of_device(d: Dialect, from: usize, pg: &PgSchema) -> String {
    // The derived table keeps MySQL from rejecting a subquery on the table being updated.
    format!(
        "SELECT session_id FROM (SELECT DISTINCT session_id FROM {ACCESS} \
         WHERE user_type = {} AND user_id = {} AND device_id = {}) d",
        d.ph(from),
        pg.ph(d, ACCESS, "user_id", from + 1),
        d.ph(from + 2)
    )
}

impl SessionSql {
    pub fn render(d: Dialect, except_session: bool) -> Self {
        Self::render_with(d, except_session, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, except_session: bool, pg: &PgSchema) -> Self {
        let ph = |n| d.ph(n);
        let lock = matches!(d, Dialect::Postgres | Dialect::Mysql);
        let live_session = |table: &str| {
            format!(
                "EXISTS (SELECT 1 FROM {table} x WHERE x.session_id = a.session_id \
                 AND x.user_type = a.user_type AND x.user_id = a.user_id AND x.revoked_at IS NULL)"
            )
        };
        let except_at = |n: usize| {
            if except_session {
                format!(" AND session_id <> {}", ph(n))
            } else {
                String::new()
            }
        };
        let device_update = |table: &str| {
            format!(
                "UPDATE {table} SET revoked_at = {}, updated_at = {} \
                 WHERE user_type = {} AND user_id = {} AND revoked_at IS NULL \
                 AND session_id IN ({}){}",
                ph(1),
                ph(2),
                ph(3),
                pg.ph(d, table, "user_id", 4),
                sessions_of_device(d, 5, pg),
                except_at(8)
            )
        };
        let owned_update = |table: &str| {
            format!(
                "UPDATE {table} SET revoked_at = {}, updated_at = {} \
                 WHERE session_id = {} AND user_type = {} AND user_id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                pg.ph(d, table, "user_id", 5)
            )
        };
        Self {
            list: format!(
                "SELECT a.session_id, a.device_id, a.device_name, a.ip_address, a.user_agent, \
                 a.last_used_at, a.created_at \
                 FROM {REFRESH} r \
                 JOIN {ACCESS} a ON a.id = r.access_token_id \
                 AND a.user_type = r.user_type AND a.user_id = r.user_id \
                 WHERE r.user_type = {} AND r.user_id = {} AND r.revoked_at IS NULL \
                 AND r.expires_at > {} \
                 AND NOT EXISTS (SELECT 1 FROM {REFRESH} n WHERE n.session_id = r.session_id \
                 AND n.user_type = r.user_type AND n.user_id = r.user_id \
                 AND n.revoked_at IS NULL AND n.expires_at > {} \
                 AND (n.created_at > r.created_at \
                 OR (n.created_at = r.created_at AND n.id > r.id))) \
                 ORDER BY CASE WHEN a.last_used_at IS NULL THEN 1 ELSE 0 END, \
                 a.last_used_at DESC, a.created_at DESC, a.session_id \
                 LIMIT {}",
                ph(1),
                pg.ph(d, REFRESH, "user_id", 2),
                ph(3),
                ph(4),
                ph(5)
            ),
            owned_lock: lock.then(|| {
                format!(
                    "SELECT id FROM {REFRESH} WHERE session_id = {} AND user_type = {} \
                     AND user_id = {} AND revoked_at IS NULL FOR UPDATE",
                    ph(1),
                    ph(2),
                    pg.ph(d, REFRESH, "user_id", 3)
                )
            }),
            owned_access: owned_update(ACCESS),
            owned_refresh: owned_update(REFRESH),
            device_lock: lock.then(|| {
                format!(
                    "SELECT id FROM {REFRESH} WHERE user_type = {} AND user_id = {} \
                     AND revoked_at IS NULL AND session_id IN ({}){} FOR UPDATE",
                    ph(1),
                    pg.ph(d, REFRESH, "user_id", 2),
                    sessions_of_device(d, 3, pg),
                    except_at(6)
                )
            }),
            device_write_lock: (!lock)
                .then(|| format!("UPDATE {ACCESS} SET updated_at = updated_at WHERE 1 = 0")),
            device_live: format!(
                "SELECT DISTINCT a.session_id FROM {ACCESS} a \
                 WHERE a.user_type = {} AND a.user_id = {} AND a.device_id = {}{} \
                 AND ({} OR {}) ORDER BY a.session_id",
                ph(1),
                pg.ph(d, ACCESS, "user_id", 2),
                ph(3),
                if except_session {
                    format!(" AND a.session_id <> {}", ph(4))
                } else {
                    String::new()
                },
                live_session(ACCESS),
                live_session(REFRESH),
            ),
            device_access: device_update(ACCESS),
            device_refresh: device_update(REFRESH),
            device_known: format!(
                "SELECT 1 AS present FROM {ACCESS} \
                 WHERE user_type = {} AND user_id = {} AND device_id = {} LIMIT 1",
                ph(1),
                pg.ph(d, ACCESS, "user_id", 2),
                ph(3)
            ),
            login_history: format!(
                "SELECT 1 AS present FROM {ACCESS} WHERE user_type = {} AND user_id = {} LIMIT 1",
                ph(1),
                pg.ph(d, ACCESS, "user_id", 2)
            ),
        }
    }

    /// `SELECT 1 ... WHERE user_type = ? AND user_id = ? AND ip_address <cmp> AND user_agent
    /// <cmp>`: a value that is `None` compares with `IS NULL` and binds nothing.
    pub fn ip_ua(d: Dialect, has_ip: bool, has_ua: bool) -> String {
        Self::ip_ua_with(d, has_ip, has_ua, PgSchema::empty())
    }

    pub(crate) fn ip_ua_with(d: Dialect, has_ip: bool, has_ua: bool, pg: &PgSchema) -> String {
        let mut n = 2;
        let mut part = |column: &str, bound: bool| {
            if bound {
                n += 1;
                format!("{column} = {}", d.ph(n))
            } else {
                format!("{column} IS NULL")
            }
        };
        let ip = part("ip_address", has_ip);
        let ua = part("user_agent", has_ua);
        format!(
            "SELECT 1 AS present FROM {ACCESS} WHERE user_type = {} AND user_id = {} \
             AND {ip} AND {ua} LIMIT 1",
            d.ph(1),
            pg.ph(d, ACCESS, "user_id", 2)
        )
    }
}

fn session_row(row: &AnyRow) -> SpJwtResult<SessionRow> {
    Ok(SessionRow {
        session_id: get(row, "session_id")?,
        device_id: get(row, "device_id")?,
        device_name: get(row, "device_name")?,
        ip_address: get(row, "ip_address")?,
        user_agent: get(row, "user_agent")?,
        last_used_at: read_ts(row, "last_used_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

impl SessionStore for SqlTokenStore {
    fn active_sessions<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        now: i64,
        limit: usize,
    ) -> BoxFuture<'a, SpJwtResult<Vec<SessionRow>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            let rows = conn
                .query(sql(SessionSql::render_with(d, false, pg).list))
                .bind(subject_type)
                .bind(subject_id)
                .bind(at)
                .bind(at)
                .bind(limit)
                .select()
                .await
                .map_err(|_| query_error())?;
            rows.iter().map(session_row).collect()
        })
    }

    fn revoke_owned_session<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        session_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            let stmts = SessionSql::render_with(d, false, pg);
            let stmts = &stmts;
            conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
                if let Some(lock) = &stmts.owned_lock {
                    tx.query(sql(lock.clone()))
                        .bind(session_id)
                        .bind(subject_type)
                        .bind(subject_id)
                        .select()
                        .await?;
                }
                let mut changed = 0;
                for statement in [&stmts.owned_access, &stmts.owned_refresh] {
                    changed += tx
                        .query(sql(statement.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(session_id)
                        .bind(subject_type)
                        .bind(subject_id)
                        .update()
                        .await?;
                }
                Ok(changed)
            })
            .await
            .map_err(|e| rotate::recover(&e))
        })
    }

    fn revoke_device_sessions<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        device_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            let stmts = SessionSql::render_with(d, except_session.is_some(), pg);
            let stmts = &stmts;
            conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
                if let Some(lock) = &stmts.device_lock {
                    let mut q = tx
                        .query(sql(lock.clone()))
                        .bind(subject_type)
                        .bind(subject_id)
                        .bind(subject_type)
                        .bind(subject_id)
                        .bind(device_id);
                    if let Some(session) = except_session {
                        q = q.bind(session);
                    }
                    q.select().await?;
                }
                if let Some(lock) = &stmts.device_write_lock {
                    tx.query(sql(lock.clone())).update().await?;
                }
                let mut live = tx
                    .query(sql(stmts.device_live.clone()))
                    .bind(subject_type)
                    .bind(subject_id)
                    .bind(device_id);
                if let Some(session) = except_session {
                    live = live.bind(session);
                }
                let live = live.select().await?;
                let mut revoked = Vec::with_capacity(live.len());
                for row in &live {
                    revoked.push(get::<Uuid>(row, "session_id")?);
                }
                for statement in [&stmts.device_access, &stmts.device_refresh] {
                    let mut q = tx
                        .query(sql(statement.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(subject_type)
                        .bind(subject_id)
                        .bind(subject_type)
                        .bind(subject_id)
                        .bind(device_id);
                    if let Some(session) = except_session {
                        q = q.bind(session);
                    }
                    q.update().await?;
                }
                Ok(revoked)
            })
            .await
            .map_err(|e| rotate::recover(&e))
        })
    }

    fn device_known<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        device_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let row = conn
                .query(sql(SessionSql::render_with(d, false, pg).device_known))
                .bind(subject_type)
                .bind(subject_id)
                .bind(device_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            Ok(row.is_some())
        })
    }

    fn has_login_history<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let row = conn
                .query(sql(SessionSql::render_with(d, false, pg).login_history))
                .bind(subject_type)
                .bind(subject_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            Ok(row.is_some())
        })
    }

    fn ip_ua_known<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        ip: Option<&'a str>,
        user_agent: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let mut query = conn
                .query(sql(SessionSql::ip_ua_with(
                    d,
                    ip.is_some(),
                    user_agent.is_some(),
                    pg,
                )))
                .bind(subject_type)
                .bind(subject_id);
            if let Some(ip) = ip {
                query = query.bind(ip);
            }
            if let Some(user_agent) = user_agent {
                query = query.bind(user_agent);
            }
            let row = query.select_one().await.map_err(|_| query_error())?;
            Ok(row.is_some())
        })
    }
}
