//! Retention: `prune_expired` for the token tables.
//!
//! One batch is one transaction: delete up to `chunk` stale refresh rows, then up to `chunk`
//! stale access rows that have no refresh row at all left (so the foreign key's cascade never
//! deletes a row this statement did not count: a live refresh token, and a refresh row inside
//! its retention window, keep their access row). The `chunk` limit
//! sits in a derived table (`DELETE ... WHERE id IN (SELECT id FROM (SELECT ... LIMIT n) d)`):
//! MySQL/MariaDB refuse `LIMIT` in an `IN` subquery and a subquery on the table being deleted
//! from, and a derived table with its own `LIMIT` is never merged away, so the same text works
//! on PostgreSQL, MySQL/MariaDB and SQLite. A dry run counts the access rows that have no
//! refresh row that is not stale, which is what a real run deletes once its refresh batches
//! are through, so the dry-run total equals the real total.
//!
//! Every value is bound; only constant table and column names are spliced into the text.

use super::dialect::Dialect;
use super::rows::{ACCESS, REFRESH, get, ts};
use super::{ATTEMPTS, SqlTokenStore, query_error, rotate, sql};
use crate::error::SpJwtResult;
use crate::store::{PruneParams, PruneReport};

/// The statements for a dialect. Parameters: `expired_before`, `revoked_before` (once per
/// stale test, in text order), then for the deletes the `chunk` last.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneSql {
    /// `expired_before, revoked_before`; one column `n`.
    pub count_refresh: String,
    /// `expired_before, revoked_before, expired_before, revoked_before`; one column `n`.
    pub count_access: String,
    /// `expired_before, revoked_before, chunk`.
    pub delete_refresh: String,
    /// `expired_before, revoked_before, chunk`.
    pub delete_access: String,
}

/// `(<alias>expires_at < p1 OR (<alias>revoked_at IS NOT NULL AND <alias>revoked_at < p2))`.
fn stale(d: Dialect, alias: &str, from: usize) -> String {
    format!(
        "({alias}expires_at < {} OR ({alias}revoked_at IS NOT NULL AND {alias}revoked_at < {}))",
        d.ph(from),
        d.ph(from + 1)
    )
}

impl PruneSql {
    pub fn render(d: Dialect) -> Self {
        let access_filter = format!(
            "{} AND NOT EXISTS (SELECT 1 FROM {REFRESH} r WHERE r.access_token_id = a.id AND NOT {})",
            stale(d, "a.", 1),
            stale(d, "r.", 3)
        );
        Self {
            count_refresh: format!(
                "SELECT COUNT(*) AS n FROM {REFRESH} WHERE {}",
                stale(d, "", 1)
            ),
            count_access: format!("SELECT COUNT(*) AS n FROM {ACCESS} a WHERE {access_filter}"),
            delete_refresh: format!(
                "DELETE FROM {REFRESH} WHERE id IN (SELECT id FROM \
                 (SELECT id FROM {REFRESH} WHERE {} ORDER BY expires_at, id LIMIT {}) d)",
                stale(d, "", 1),
                d.ph(3)
            ),
            delete_access: format!(
                "DELETE FROM {ACCESS} WHERE id IN (SELECT id FROM \
                 (SELECT a.id FROM {ACCESS} a WHERE {} AND NOT EXISTS \
                 (SELECT 1 FROM {REFRESH} r WHERE r.access_token_id = a.id) \
                 ORDER BY a.expires_at, a.id LIMIT {}) d)",
                stale(d, "a.", 1),
                d.ph(3)
            ),
        }
    }
}

fn count(row: Option<laravel::db::AnyRow>) -> SpJwtResult<u64> {
    let row = row.ok_or_else(query_error)?;
    let n: i64 = get(&row, "n")?;
    u64::try_from(n).map_err(|_| query_error())
}

impl SqlTokenStore {
    pub(super) async fn prune_rows(&self, params: PruneParams) -> SpJwtResult<PruneReport> {
        let (conn, d) = self.conn()?;
        let expired = ts(params.expired_before)?;
        let revoked = ts(params.revoked_before)?;
        let stmts = PruneSql::render(d);
        if params.dry_run {
            let refresh = conn
                .query(sql(stmts.count_refresh.clone()))
                .bind(expired)
                .bind(revoked)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            let access = conn
                .query(sql(stmts.count_access.clone()))
                .bind(expired)
                .bind(revoked)
                .bind(expired)
                .bind(revoked)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            return Ok(PruneReport {
                refresh: count(refresh)?,
                access: count(access)?,
            });
        }
        let chunk = i64::from(params.chunk);
        let stmts = &stmts;
        let (refresh, access) = conn
            .transaction_with_attempts(ATTEMPTS, async |tx| {
                let refresh = tx
                    .query(sql(stmts.delete_refresh.clone()))
                    .bind(expired)
                    .bind(revoked)
                    .bind(chunk)
                    .update()
                    .await?;
                let access = tx
                    .query(sql(stmts.delete_access.clone()))
                    .bind(expired)
                    .bind(revoked)
                    .bind(chunk)
                    .update()
                    .await?;
                Ok((refresh, access))
            })
            .await
            .map_err(|e| rotate::recover(&e))?;
        Ok(PruneReport { refresh, access })
    }
}
