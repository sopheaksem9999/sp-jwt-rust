//! Single-flight rotation: the one place that decides which of N concurrent callers wins.
//!
//! One transaction per call.
//! - PostgreSQL / MySQL: `SELECT ... FOR UPDATE` on the old refresh row first, so losers queue
//!   behind the winner and then read it as revoked.
//! - SQLite: no row locks and a single writer. The first statement of the transaction is a
//!   write (the insert of the new access row), which takes SQLite's write lock before anything
//!   is read, so there is no read-to-write upgrade to fail with a stale snapshot; contenders
//!   wait on the busy timeout.
//!
//! Then, on every dialect: insert the new access and refresh rows, run the conditional
//! `UPDATE ... SET revoked_at, replaced_by_id WHERE id = ? AND revoked_at IS NULL`;
//! `rows_affected == 1` is the winner test. A loser rolls back, which removes the rows it
//! inserted. The old access row is revoked in the same transaction.

use std::fmt;

use laravel::db::AnyConnection;
use uuid::Uuid;

use super::dialect::Dialect;
use super::pg_schema::PgSchema;
use super::rows::{
    ACCESS, REFRESH, bind_access, bind_refresh, insert_access, insert_refresh, refresh_from_row,
    select_refresh, ts,
};
use crate::error::{SpJwtError, SpJwtResult};
use crate::store::{IssuedRows, RefreshTokenRecord, RotateOutcome};

/// The statements of one rotation for a dialect (parameters bound by position; no value is ever
/// spliced into them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotateSql {
    /// `SELECT ... FOR UPDATE` of the old refresh row (PostgreSQL and MySQL only).
    pub lock: Option<String>,
    pub insert_access: String,
    pub insert_refresh: String,
    /// Conditional consume of the old refresh row; `rows_affected == 1` wins.
    pub consume_old: String,
    pub revoke_old_access: String,
    /// Reads the old refresh row back inside the transaction.
    pub select_old: String,
}

impl RotateSql {
    pub fn render(dialect: Dialect) -> Self {
        Self::render_with(dialect, PgSchema::empty())
    }

    pub(crate) fn render_with(dialect: Dialect, pg: &PgSchema) -> Self {
        let ph = |n| dialect.ph(n);
        Self {
            lock: match dialect {
                Dialect::Sqlite => None,
                Dialect::Postgres | Dialect::Mysql => {
                    Some(select_refresh(&format!("id = {}", ph(1)), true))
                }
            },
            insert_access: insert_access(dialect, pg),
            insert_refresh: insert_refresh(dialect, pg),
            consume_old: format!(
                "UPDATE {REFRESH} SET revoked_at = {}, replaced_by_id = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            revoke_old_access: format!(
                "UPDATE {ACCESS} SET revoked_at = {}, updated_at = {} \
                 WHERE id = (SELECT access_token_id FROM {REFRESH} WHERE id = {}) \
                 AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            ),
            select_old: select_refresh(&format!("id = {}", ph(1)), false),
        }
    }
}

/// Why a rotation attempt ended without a winner. Travels as the transaction's error so the
/// transaction rolls back, and is turned back into an outcome by [`rotate`].
#[derive(Debug)]
enum Abort {
    Missing,
    Reused(Box<RefreshTokenRecord>),
    /// The conditional update touched no row: another caller consumed it first.
    Lost,
}

impl fmt::Display for Abort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("rotation did not win")
    }
}

impl std::error::Error for Abort {}

fn query_error() -> SpJwtError {
    SpJwtError::Store("token store query failed".into())
}

pub(crate) fn recover(error: &laravel::Error) -> SpJwtError {
    error
        .downcast_ref::<SpJwtError>()
        .cloned()
        .unwrap_or_else(query_error)
}

pub(super) async fn rotate(
    conn: &AnyConnection,
    dialect: Dialect,
    pg: &PgSchema,
    old_id: Uuid,
    now: i64,
    next: &IssuedRows,
) -> SpJwtResult<RotateOutcome> {
    let sql = RotateSql::render_with(dialect, pg);
    let at = ts(now)?;
    let sql = &sql;
    let result = conn
        .transaction_with_attempts(3, async |tx| {
            if let Some(lock) = &sql.lock {
                let Some(row) = tx
                    .query(laravel::db::sqlx::AssertSqlSafe(lock.clone()))
                    .bind(old_id)
                    .select_one()
                    .await?
                else {
                    return Err(Abort::Missing.into());
                };
                let old = refresh_from_row(&row)?;
                if old.revoked_at.is_some() {
                    return Err(Abort::Reused(Box::new(old)).into());
                }
            }
            bind_access(
                tx.query(laravel::db::sqlx::AssertSqlSafe(sql.insert_access.clone())),
                &next.access,
            )?
            .statement()
            .await?;
            bind_refresh(
                tx.query(laravel::db::sqlx::AssertSqlSafe(sql.insert_refresh.clone())),
                &next.refresh,
            )?
            .statement()
            .await?;
            let consumed = tx
                .query(laravel::db::sqlx::AssertSqlSafe(sql.consume_old.clone()))
                .bind(at)
                .bind(next.refresh.id)
                .bind(at)
                .bind(old_id)
                .update()
                .await?;
            if consumed != 1 {
                return Err(Abort::Lost.into());
            }
            tx.query(laravel::db::sqlx::AssertSqlSafe(
                sql.revoke_old_access.clone(),
            ))
            .bind(at)
            .bind(at)
            .bind(old_id)
            .update()
            .await?;
            let row = tx
                .query(laravel::db::sqlx::AssertSqlSafe(sql.select_old.clone()))
                .bind(old_id)
                .select_one()
                .await?
                .ok_or_else(query_error)?;
            let old = refresh_from_row(&row)?;
            if old.session_id != next.access.session_id
                || old.user_type != next.access.user_type
                || old.user_id != next.access.user_id
            {
                return Err(SpJwtError::Store("rotation target mismatch".into()).into());
            }
            Ok(old)
        })
        .await;

    match result {
        Ok(old_refresh) => Ok(RotateOutcome::Rotated { old_refresh }),
        Err(error) => match error.downcast_ref::<Abort>() {
            Some(Abort::Missing) => Ok(RotateOutcome::Missing),
            Some(Abort::Reused(row)) => Ok(RotateOutcome::Reused {
                row: (**row).clone(),
            }),
            Some(Abort::Lost) => {
                // The transaction rolled back (the rows this caller inserted are gone); say
                // what the row looks like now.
                let row = conn
                    .query(laravel::db::sqlx::AssertSqlSafe(sql.select_old.clone()))
                    .bind(old_id)
                    .select_one()
                    .await
                    .map_err(|_| query_error())?;
                match row {
                    None => Ok(RotateOutcome::Missing),
                    Some(row) => Ok(RotateOutcome::Reused {
                        row: refresh_from_row(&row)?,
                    }),
                }
            }
            None => Err(recover(&error)),
        },
    }
}
