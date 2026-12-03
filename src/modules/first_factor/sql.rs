//! [`SqlFirstFactorOtpStore`]: first-factor OTP codes in `sp_jwt_first_factor_otp_codes` over
//! `laravel::db` (PostgreSQL, MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. Each race is decided by one
//! conditional `UPDATE` whose `rows_affected` is the winner test (the attempt reservation is
//! `... AND attempts < max_attempts`, consumption is `... AND verified_at IS NULL AND
//! expires_at > ?`). Database errors become a fixed `SpJwtError::Store` text: never the SQL, a
//! parameter or a driver message.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyQuery, AnyRow};
use uuid::Uuid;

use super::{FirstFactorOtpRecord, FirstFactorOtpStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::store::sql::{
    ATTEMPTS, Dialect, connect, get, opt_ts, read_ts, recover, required_ts, ts,
};

const TABLE: &str = "sp_jwt_first_factor_otp_codes";

const COLUMNS: [&str; 14] = [
    "id",
    "channel",
    "destination_hash",
    "destination_masked",
    "purpose",
    "requested_type",
    "code_hash",
    "hash_key_id",
    "attempts",
    "max_attempts",
    "last_sent_at",
    "expires_at",
    "verified_at",
    "created_at",
];

fn query_error() -> SpJwtError {
    SpJwtError::Store("first-factor otp store query failed".into())
}

fn row_error() -> SpJwtError {
    SpJwtError::Store("first-factor otp store row is invalid".into())
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn small_from(row: &AnyRow, column: &str) -> SpJwtResult<u16> {
    u16::try_from(get::<i64>(row, column)?).map_err(|_| row_error())
}

fn select(filter: &str) -> String {
    format!("SELECT {} FROM {TABLE} WHERE {filter}", COLUMNS.join(", "))
}

/// Statements of the store rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstFactorSql {
    pub insert: String,
    pub latest_active: String,
    pub supersede_one: String,
    pub raise_attempts: String,
    pub reserve_attempt: String,
    pub reserve_siblings: String,
    pub consume: String,
}

impl FirstFactorSql {
    pub fn render(d: Dialect) -> Self {
        let ph = |n| d.ph(n);
        let all: Vec<&str> = COLUMNS.iter().copied().chain(["updated_at"]).collect();
        Self {
            insert: format!(
                "INSERT INTO {TABLE} ({}) VALUES ({})",
                all.join(", "),
                d.list(all.len())
            ),
            latest_active: format!(
                "{} ORDER BY created_at DESC, id DESC LIMIT 1",
                select(&format!(
                    "destination_hash = {} AND purpose = {} AND verified_at IS NULL \
                     AND expires_at > {}",
                    ph(1),
                    ph(2),
                    ph(3)
                ))
            ),
            supersede_one: format!(
                "UPDATE {TABLE} SET expires_at = {}, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            // The new value is `min(at_least, max_attempts)`; written as a CASE because
            // `LEAST` does not exist on SQLite. The row is touched only when it raises.
            raise_attempts: format!(
                "UPDATE {TABLE} SET \
                 attempts = CASE WHEN {} < max_attempts THEN {} ELSE max_attempts END \
                 WHERE id = {} AND attempts < CASE WHEN {} < max_attempts THEN {} ELSE max_attempts END",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ph(5)
            ),
            reserve_attempt: format!(
                "UPDATE {TABLE} SET attempts = attempts + 1, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {} \
                 AND attempts < max_attempts",
                ph(1),
                ph(2),
                ph(3)
            ),
            // The other open codes of the same destination and purpose spend the same guess.
            reserve_siblings: format!(
                "UPDATE {TABLE} SET attempts = attempts + 1, updated_at = {} \
                 WHERE destination_hash = {} AND purpose = {} AND id <> {} \
                 AND verified_at IS NULL AND expires_at > {} AND attempts < max_attempts",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ph(5)
            ),
            consume: format!(
                "UPDATE {TABLE} SET verified_at = {}, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
        }
    }
}

/// First-factor OTP codes in `sp_jwt_first_factor_otp_codes`.
#[derive(Debug, Clone)]
pub struct SqlFirstFactorOtpStore {
    connection: Option<String>,
}

impl SqlFirstFactorOtpStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
        }
    }

    pub fn render_sql(dialect: Dialect) -> FirstFactorSql {
        FirstFactorSql::render(dialect)
    }
}

fn record_from(row: &AnyRow) -> SpJwtResult<FirstFactorOtpRecord> {
    Ok(FirstFactorOtpRecord {
        id: get(row, "id")?,
        channel: get(row, "channel")?,
        destination_hash: get(row, "destination_hash")?,
        destination_masked: get(row, "destination_masked")?,
        purpose: get(row, "purpose")?,
        requested_type: get(row, "requested_type")?,
        code_hash: get(row, "code_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        attempts: small_from(row, "attempts")?,
        max_attempts: small_from(row, "max_attempts")?,
        last_sent_at: required_ts(row, "last_sent_at")?,
        expires_at: required_ts(row, "expires_at")?,
        verified_at: read_ts(row, "verified_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn bind_record<'q>(query: AnyQuery<'q>, r: &FirstFactorOtpRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(r.id)
        .bind(r.channel.as_str())
        .bind(r.destination_hash.as_str())
        .bind(r.destination_masked.as_str())
        .bind(r.purpose.as_str())
        .bind(r.requested_type.as_deref())
        .bind(r.code_hash.as_str())
        .bind(r.hash_key_id.as_str())
        .bind(i64::from(r.attempts))
        .bind(i64::from(r.max_attempts))
        .bind(ts(r.last_sent_at)?)
        .bind(ts(r.expires_at)?)
        .bind(opt_ts(r.verified_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

impl FirstFactorOtpStore for SqlFirstFactorOtpStore {
    fn insert<'a>(&'a self, r: FirstFactorOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            bind_record(conn.query(sql(FirstFactorSql::render(d).insert)), &r)?
                .statement()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn delete<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(format!("DELETE FROM {TABLE} WHERE id = {}", d.ph(1))))
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(select(&format!("id = {}", d.ph(1)))))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(record_from).transpose()
        })
    }

    fn latest_active<'a>(
        &'a self,
        destination_hash: &'a str,
        purpose: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(FirstFactorSql::render(d).latest_active))
                .bind(destination_hash)
                .bind(purpose)
                .bind(ts(now)?)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(record_from).transpose()
        })
    }

    fn supersede_older<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let kept = select(&format!("id = {}", d.ph(1)));
            let list = select(&format!(
                "destination_hash = {} AND purpose = {} AND verified_at IS NULL \
                 AND expires_at > {}",
                d.ph(1),
                d.ph(2),
                d.ph(3)
            ));
            let update = FirstFactorSql::render(d).supersede_one;
            let (kept, list, update) = (&kept, &list, &update);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let Some(row) = tx.query(sql(kept.clone())).bind(keep).select_one().await? else {
                    return Ok(Vec::new());
                };
                let kept = record_from(&row).map_err(|_| query_error())?;
                let newest = kept.order_key();
                let rows = tx
                    .query(sql(list.clone()))
                    .bind(kept.destination_hash.as_str())
                    .bind(kept.purpose.as_str())
                    .bind(at)
                    .select()
                    .await?;
                let mut changed = Vec::new();
                for row in &rows {
                    let o = record_from(row).map_err(|_| query_error())?;
                    if o.id == keep || o.order_key() >= newest {
                        continue;
                    }
                    // A row another caller superseded first is not reported twice.
                    let n = tx
                        .query(sql(update.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(o.id)
                        .bind(at)
                        .update()
                        .await?;
                    if n == 1 {
                        changed.push(o.id);
                    }
                }
                Ok(changed)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn raise_attempts<'a>(&'a self, id: Uuid, at_least: u16) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let n = i64::from(at_least);
            let changed = conn
                .query(sql(FirstFactorSql::render(d).raise_attempts))
                .bind(n)
                .bind(n)
                .bind(id)
                .bind(n)
                .bind(n)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }

    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let sql_text = FirstFactorSql::render(d);
            let (reserve, siblings) = (&sql_text.reserve_attempt, &sql_text.reserve_siblings);
            let read = format!(
                "SELECT attempts, destination_hash, purpose FROM {TABLE} WHERE id = {}",
                d.ph(1)
            );
            let read = &read;
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let changed = tx
                    .query(sql(reserve.clone()))
                    .bind(at)
                    .bind(id)
                    .bind(at)
                    .update()
                    .await?;
                if changed != 1 {
                    return Ok(None);
                }
                // Still inside the transaction that holds the row: this caller's own count.
                let row = tx
                    .query(sql(read.clone()))
                    .bind(id)
                    .select_one()
                    .await?
                    .ok_or_else(query_error)?;
                let count = small_from(&row, "attempts")?;
                let hash: String = get(&row, "destination_hash")?;
                let purpose: String = get(&row, "purpose")?;
                tx.query(sql(siblings.clone()))
                    .bind(at)
                    .bind(hash.as_str())
                    .bind(purpose.as_str())
                    .bind(id)
                    .bind(at)
                    .update()
                    .await?;
                Ok(Some(count))
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn consume<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(FirstFactorSql::render(d).consume))
                .bind(at)
                .bind(at)
                .bind(id)
                .bind(at)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }
}
