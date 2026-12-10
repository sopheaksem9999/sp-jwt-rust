//! Device-wide revoke and the hard delete of subjects over the token tables.
//!
//! `revoke_device` finds the sessions of a device with a subquery (so the number of sessions is
//! not bounded by the bind-parameter limit): every session with an access row whose `device_id`
//! is the device's id, or that belongs to the subject `("device", id)`. Like the session
//! revokes it starts with `SELECT ... FOR UPDATE` on the live refresh rows of those sessions
//! (PostgreSQL, MySQL) so a refresh rotation that is inserting its successor either finished
//! before the revoke reads the rows or waits for it: a device-wide revoke cannot be resurrected
//! by a concurrent rotation. SQLite has one writer; the transaction opens with a no-op write.
//! Identifiers compare exactly (`BINARY` on MySQL/MariaDB, whose default collation is
//! case-insensitive).

use uuid::Uuid;

use super::dialect::Dialect;
use super::pg_schema::PgSchema;
use super::rows::{ACCESS, REFRESH, get, ts};
use super::{REVOKE_ATTEMPTS, SqlTokenStore, rotate, sql};
use crate::error::SpJwtResult;

/// Rows per `DELETE ... IN (...)` statement.
const DELETE_CHUNK: usize = 500;

/// The statements of `revoke_device` for a dialect. Parameters: `lock`, `live`: `device_id,
/// "device", device_id`; `access`, `refresh`: `revoked_at, updated_at, device_id, "device",
/// device_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSql {
    /// PostgreSQL / MySQL: locks the live refresh rows of the device's sessions.
    pub lock: Option<String>,
    /// SQLite: a write that matches no row, which takes the write lock before anything is read.
    pub write_lock: Option<String>,
    /// The sessions of the device that still have a live row.
    pub live: String,
    pub access: String,
    pub refresh: String,
}

fn device_sessions(d: Dialect, from: usize, pg: &PgSchema, match_subject: bool) -> String {
    // The derived table keeps MySQL from rejecting a subquery on the table being updated.
    if match_subject {
        format!(
            "SELECT DISTINCT session_id FROM {ACCESS} WHERE device_id = {} OR (user_type = {} AND user_id = {})",
            d.exact(from),
            d.exact(from + 1),
            pg.exact(d, ACCESS, "user_id", from + 2)
        )
    } else {
        format!(
            "SELECT DISTINCT session_id FROM {ACCESS} WHERE device_id = {}",
            d.exact(from),
        )
    }
}

impl DeviceSql {
    pub fn render(d: Dialect) -> Self {
        Self::render_with(d, PgSchema::empty(), true)
    }

    pub(crate) fn render_with(d: Dialect, pg: &PgSchema, match_subject: bool) -> Self {
        let lock = matches!(d, Dialect::Postgres | Dialect::Mysql);
        let update = |table: &str| {
            format!(
                "UPDATE {table} SET revoked_at = {}, updated_at = {} WHERE revoked_at IS NULL \
                 AND session_id IN (SELECT session_id FROM ({}) d)",
                d.ph(1),
                d.ph(2),
                device_sessions(d, 3, pg, match_subject)
            )
        };
        let live_in = |table: &str| {
            format!(
                "EXISTS (SELECT 1 FROM {table} x WHERE x.session_id = s.session_id AND x.revoked_at IS NULL)"
            )
        };
        Self {
            lock: lock.then(|| {
                format!(
                    "SELECT id FROM {REFRESH} WHERE revoked_at IS NULL \
                     AND session_id IN (SELECT session_id FROM ({}) d) FOR UPDATE",
                    device_sessions(d, 1, pg, match_subject)
                )
            }),
            write_lock: (!lock)
                .then(|| format!("UPDATE {ACCESS} SET updated_at = updated_at WHERE 1 = 0")),
            live: format!(
                "SELECT DISTINCT s.session_id FROM ({}) s WHERE {} OR {} ORDER BY s.session_id",
                device_sessions(d, 1, pg, match_subject),
                live_in(ACCESS),
                live_in(REFRESH)
            ),
            access: update(ACCESS),
            refresh: update(REFRESH),
        }
    }
}

/// The two `DELETE` statements for `count` subject ids. Parameters: `user_type`, then the ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteSql {
    pub refresh: String,
    pub access: String,
}

impl DeleteSql {
    pub fn render(d: Dialect, count: usize) -> Self {
        Self::render_with(d, count, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, count: usize, pg: &PgSchema) -> Self {
        let delete = |table: &str| {
            let ids = (0..count)
                .map(|n| pg.exact(d, table, "user_id", n + 2))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "DELETE FROM {table} WHERE user_type = {} AND user_id IN ({ids})",
                d.exact(1)
            )
        };
        Self {
            refresh: delete(REFRESH),
            access: delete(ACCESS),
        }
    }
}

impl SqlTokenStore {
    pub(super) async fn revoke_device_rows(
        &self,
        device_id: &str,
        now: i64,
    ) -> SpJwtResult<Vec<Uuid>> {
        let (conn, d) = self.conn()?;
        let pg = self.pg_schema.get(&conn, d).await?;
        let match_subject = !pg.is_uuid(ACCESS, "user_id") || Uuid::parse_str(device_id).is_ok();
        let at = ts(now)?;
        let stmts = DeviceSql::render_with(d, pg, match_subject);
        let stmts = &stmts;
        conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
            if let Some(lock) = &stmts.lock {
                let mut q = tx.query(sql(lock.clone())).bind(device_id);
                if match_subject {
                    q = q.bind("device").bind(device_id);
                }
                q.select().await?;
            }
            if let Some(lock) = &stmts.write_lock {
                tx.query(sql(lock.clone())).update().await?;
            }
            let mut live_q = tx.query(sql(stmts.live.clone())).bind(device_id);
            if match_subject {
                live_q = live_q.bind("device").bind(device_id);
            }
            let live = live_q.select().await?;
            let mut revoked = Vec::with_capacity(live.len());
            for row in &live {
                revoked.push(get::<Uuid>(row, "session_id")?);
            }
            for statement in [&stmts.access, &stmts.refresh] {
                let mut q = tx
                    .query(sql(statement.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(device_id);
                if match_subject {
                    q = q.bind("device").bind(device_id);
                }
                q.update().await?;
            }
            Ok(revoked)
        })
        .await
        .map_err(|e| rotate::recover(&e))
    }

    pub(super) async fn delete_subject_rows(
        &self,
        user_type: &str,
        user_ids: &[String],
    ) -> SpJwtResult<u64> {
        let (conn, d) = self.conn()?;
        let pg = self.pg_schema.get(&conn, d).await?;
        let filtered: Vec<String>;
        let ids_slice: &[String] =
            if pg.is_uuid(ACCESS, "user_id") || pg.is_uuid(REFRESH, "user_id") {
                filtered = user_ids
                    .iter()
                    .filter(|id| Uuid::parse_str(id).is_ok())
                    .cloned()
                    .collect();
                &filtered
            } else {
                user_ids
            };
        if ids_slice.is_empty() {
            return Ok(0);
        }
        let chunks: Vec<(DeleteSql, &[String])> = ids_slice
            .chunks(DELETE_CHUNK)
            .map(|chunk| (DeleteSql::render_with(d, chunk.len(), pg), chunk))
            .collect();
        let chunks = &chunks;
        conn.transaction_with_attempts(super::ATTEMPTS, async |tx| {
            let mut deleted = 0;
            for (stmts, ids) in chunks {
                // refresh rows first, then the access rows they point to
                for statement in [&stmts.refresh, &stmts.access] {
                    let mut query = tx.query(sql(statement.clone())).bind(user_type);
                    for id in *ids {
                        query = query.bind(id.as_str());
                    }
                    deleted += query.update().await?;
                }
            }
            Ok(deleted)
        })
        .await
        .map_err(|e| rotate::recover(&e))
    }
}
