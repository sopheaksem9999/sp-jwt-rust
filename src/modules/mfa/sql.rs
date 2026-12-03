//! SQL stores of the MFA module over `laravel::db` (PostgreSQL, MySQL/MariaDB, SQLite): the
//! challenge and OTP tables ([`SqlMfaStore`]) and the TOTP factor and recovery-code tables
//! ([`SqlTotpStore`]).
//!
//! Every value is bound; table and column names are constants. Each race is decided by one
//! conditional `UPDATE` whose `rows_affected` is the winner test (`... AND completed_at IS NULL`,
//! `... AND attempts < max_attempts`, `... AND last_used_step < ?`). Database errors become a
//! fixed `SpJwtError::Store` text: never the SQL, a parameter or a driver message.

use std::fmt;

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyQuery, AnyRow, Value};
use uuid::Uuid;

use super::{
    MfaChallengeRecord, MfaOtpRecord, MfaStore, TotpFactorRecord, TotpRecoveryRecord,
    TotpReservation, TotpStore,
};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::store::sql::{
    ATTEMPTS, Dialect, connect, get, json_strings, opt_ts, read_ts, recover, required_ts, ts,
};

const CHALLENGES: &str = "sp_jwt_mfa_challenges";
const OTPS: &str = "sp_jwt_mfa_otp_codes";
const FACTORS: &str = "sp_jwt_totp_factors";
const RECOVERY: &str = "sp_jwt_totp_recovery_codes";

const CHALLENGE_COLUMNS: [&str; 9] = [
    "id",
    "user_type",
    "user_id",
    "session_id",
    "context",
    "methods",
    "completed_at",
    "expires_at",
    "created_at",
];
const OTP_COLUMNS: [&str; 14] = [
    "id",
    "challenge_id",
    "channel",
    "destination_hash",
    "destination_masked",
    "code_hash",
    "hash_key_id",
    "attempts",
    "max_attempts",
    "resend_count",
    "last_sent_at",
    "verified_at",
    "expires_at",
    "created_at",
];
const FACTOR_COLUMNS: [&str; 9] = [
    "id",
    "user_type",
    "user_id",
    "secret_encrypted",
    "confirmed_at",
    "last_used_step",
    "failed_attempts",
    "locked_until",
    "created_at",
];
const RECOVERY_COLUMNS: [&str; 5] = ["id", "factor_id", "code_hash", "hash_key_id", "used_at"];

fn query_error() -> SpJwtError {
    SpJwtError::Store("mfa store query failed".into())
}

fn row_error() -> SpJwtError {
    SpJwtError::Store("mfa store row is invalid".into())
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn small(value: u16) -> i64 {
    i64::from(value)
}

fn small_from(row: &AnyRow, column: &str) -> SpJwtResult<u16> {
    u16::try_from(get::<i64>(row, column)?).map_err(|_| row_error())
}

fn select(table: &str, columns: &[&str], filter: &str) -> String {
    format!("SELECT {} FROM {table} WHERE {filter}", columns.join(", "))
}

/// `INSERT` of `columns` plus `updated_at`.
fn insert(d: Dialect, table: &str, columns: &[&str]) -> String {
    let all: Vec<&str> = columns.iter().copied().chain(["updated_at"]).collect();
    format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        all.join(", "),
        d.list(all.len())
    )
}

/// Statements of the challenge and OTP stores rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfaSql {
    pub complete_challenge: String,
    pub expire_challenge: String,
    pub reserve_otp_attempt: String,
    pub consume_otp: String,
    pub supersede_otp: String,
}

impl MfaSql {
    pub fn render(d: Dialect) -> Self {
        let ph = |n| d.ph(n);
        Self {
            complete_challenge: format!(
                "UPDATE {CHALLENGES} SET completed_at = {}, updated_at = {} \
                 WHERE id = {} AND completed_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            expire_challenge: format!(
                "UPDATE {CHALLENGES} SET expires_at = {}, updated_at = {} \
                 WHERE id = {} AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            reserve_otp_attempt: format!(
                "UPDATE {OTPS} SET attempts = attempts + 1, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {} \
                 AND attempts < max_attempts",
                ph(1),
                ph(2),
                ph(3)
            ),
            consume_otp: format!(
                "UPDATE {OTPS} SET verified_at = {}, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            supersede_otp: format!(
                "UPDATE {OTPS} SET expires_at = {}, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
        }
    }
}

/// Statements of the TOTP store rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpSql {
    pub confirm_factor: String,
    pub reserve_attempt: String,
    pub accept_step: String,
    pub consume_recovery_code: String,
}

impl TotpSql {
    pub fn render(d: Dialect) -> Self {
        let ph = |n| d.ph(n);
        Self {
            confirm_factor: format!(
                "UPDATE {FACTORS} SET confirmed_at = {}, last_used_step = {}, failed_attempts = 0, \
                 locked_until = NULL, updated_at = {} WHERE id = {} AND confirmed_at IS NULL",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            // `locked_until` is assigned before `failed_attempts`: MySQL evaluates SET left to
            // right on the updated row, and both CASEs must see the counter as it was.
            reserve_attempt: format!(
                "UPDATE {FACTORS} SET \
                 locked_until = CASE WHEN failed_attempts + 1 >= {} THEN {} ELSE locked_until END, \
                 failed_attempts = CASE WHEN failed_attempts + 1 >= {} THEN 0 ELSE failed_attempts + 1 END, \
                 updated_at = {} \
                 WHERE id = {} AND failed_attempts < {} \
                 AND (locked_until IS NULL OR locked_until <= {})",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ph(5),
                ph(6),
                ph(7)
            ),
            accept_step: format!(
                "UPDATE {FACTORS} SET last_used_step = {}, failed_attempts = 0 \
                 WHERE id = {} AND (last_used_step IS NULL OR last_used_step < {})",
                ph(1),
                ph(2),
                ph(3)
            ),
            consume_recovery_code: format!(
                "UPDATE {RECOVERY} SET used_at = {}, updated_at = {} \
                 WHERE id = {} AND used_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            ),
        }
    }
}

/// Why a transaction ended without changing anything, carried as its error so it rolls back.
#[derive(Debug)]
enum Abort {
    /// `replace_unconfirmed_factor`: the user already has a confirmed factor.
    Confirmed,
}

impl fmt::Display for Abort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mfa store transaction did not apply")
    }
}

impl std::error::Error for Abort {}

/// Challenges and OTP codes in `sp_jwt_mfa_challenges` / `sp_jwt_mfa_otp_codes`.
#[derive(Debug, Clone)]
pub struct SqlMfaStore {
    connection: Option<String>,
}

impl SqlMfaStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
        }
    }

    pub fn render_sql(dialect: Dialect) -> MfaSql {
        MfaSql::render(dialect)
    }
}

fn challenge_from(row: &AnyRow) -> SpJwtResult<MfaChallengeRecord> {
    Ok(MfaChallengeRecord {
        id: get(row, "id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        session_id: get(row, "session_id")?,
        context: get(row, "context")?,
        methods: json_strings(row, "methods")?,
        completed_at: read_ts(row, "completed_at")?,
        expires_at: required_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn otp_from(row: &AnyRow) -> SpJwtResult<MfaOtpRecord> {
    Ok(MfaOtpRecord {
        id: get(row, "id")?,
        challenge_id: get(row, "challenge_id")?,
        channel: get(row, "channel")?,
        destination_hash: get(row, "destination_hash")?,
        destination_masked: get(row, "destination_masked")?,
        code_hash: get(row, "code_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        attempts: small_from(row, "attempts")?,
        max_attempts: small_from(row, "max_attempts")?,
        resend_count: small_from(row, "resend_count")?,
        last_sent_at: read_ts(row, "last_sent_at")?,
        verified_at: read_ts(row, "verified_at")?,
        expires_at: required_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn bind_challenge<'q>(query: AnyQuery<'q>, c: &MfaChallengeRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(c.id)
        .bind(c.user_type.as_str())
        .bind(c.user_id.as_str())
        .bind(c.session_id)
        .bind(Value::json(&c.context))
        .bind(Value::json(&c.methods))
        .bind(opt_ts(c.completed_at)?)
        .bind(ts(c.expires_at)?)
        .bind(ts(c.created_at)?)
        .bind(ts(c.created_at)?))
}

fn bind_otp<'q>(query: AnyQuery<'q>, o: &MfaOtpRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(o.id)
        .bind(o.challenge_id)
        .bind(o.channel.as_str())
        .bind(o.destination_hash.as_str())
        .bind(o.destination_masked.as_str())
        .bind(o.code_hash.as_str())
        .bind(o.hash_key_id.as_deref())
        .bind(small(o.attempts))
        .bind(small(o.max_attempts))
        .bind(small(o.resend_count))
        .bind(opt_ts(o.last_sent_at)?)
        .bind(opt_ts(o.verified_at)?)
        .bind(ts(o.expires_at)?)
        .bind(ts(o.created_at)?)
        .bind(ts(o.created_at)?))
}

impl MfaStore for SqlMfaStore {
    fn insert_challenge<'a>(&'a self, c: MfaChallengeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            bind_challenge(
                conn.query(sql(insert(d, CHALLENGES, &CHALLENGE_COLUMNS))),
                &c,
            )?
            .statement()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn find_challenge<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaChallengeRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(select(
                    CHALLENGES,
                    &CHALLENGE_COLUMNS,
                    &format!("id = {}", d.ph(1)),
                )))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(challenge_from).transpose()
        })
    }

    fn complete_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(MfaSql::render(d).complete_challenge))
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

    fn expire_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            conn.query(sql(MfaSql::render(d).expire_challenge))
                .bind(at)
                .bind(at)
                .bind(id)
                .bind(at)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn insert_otp<'a>(&'a self, o: MfaOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            bind_otp(conn.query(sql(insert(d, OTPS, &OTP_COLUMNS))), &o)?
                .statement()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn delete_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(format!("DELETE FROM {OTPS} WHERE id = {}", d.ph(1))))
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn find_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(select(
                    OTPS,
                    &OTP_COLUMNS,
                    &format!("id = {}", d.ph(1)),
                )))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(otp_from).transpose()
        })
    }

    fn latest_otp<'a>(
        &'a self,
        challenge_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let text = format!(
                "{} ORDER BY resend_count DESC, created_at DESC, id DESC LIMIT 1",
                select(OTPS, &OTP_COLUMNS, &format!("challenge_id = {}", d.ph(1)))
            );
            let row = conn
                .query(sql(text))
                .bind(challenge_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(otp_from).transpose()
        })
    }

    fn supersede_open_otps<'a>(
        &'a self,
        challenge_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let list = format!(
                "SELECT id FROM {OTPS} WHERE challenge_id = {} AND verified_at IS NULL \
                 AND expires_at > {}",
                d.ph(1),
                d.ph(2)
            );
            let update = MfaSql::render(d).supersede_otp;
            let (list, update) = (&list, &update);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let rows = tx
                    .query(sql(list.clone()))
                    .bind(challenge_id)
                    .bind(at)
                    .select()
                    .await?;
                let mut changed = Vec::new();
                for row in &rows {
                    let id: Uuid = get(row, "id")?;
                    // A row another caller superseded first is not reported twice.
                    let n = tx
                        .query(sql(update.clone()))
                        .bind(at)
                        .bind(at)
                        .bind(id)
                        .bind(at)
                        .update()
                        .await?;
                    if n == 1 {
                        changed.push(id);
                    }
                }
                Ok(changed)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn supersede_older_otps<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let kept = select(OTPS, &OTP_COLUMNS, &format!("id = {}", d.ph(1)));
            let list = select(
                OTPS,
                &OTP_COLUMNS,
                &format!(
                    "challenge_id = {} AND verified_at IS NULL AND expires_at > {}",
                    d.ph(1),
                    d.ph(2)
                ),
            );
            let update = MfaSql::render(d).supersede_otp;
            let (kept, list, update) = (&kept, &list, &update);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let Some(row) = tx.query(sql(kept.clone())).bind(keep).select_one().await? else {
                    return Ok(Vec::new());
                };
                let kept = otp_from(&row).map_err(|_| query_error())?;
                // The same order as `latest_otp`: resend_count, created_at, id.
                let newest = (kept.resend_count, kept.created_at, kept.id);
                let rows = tx
                    .query(sql(list.clone()))
                    .bind(kept.challenge_id)
                    .bind(at)
                    .select()
                    .await?;
                let mut changed = Vec::new();
                for row in &rows {
                    let o = otp_from(row).map_err(|_| query_error())?;
                    if (o.resend_count, o.created_at, o.id) >= newest {
                        continue;
                    }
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

    fn reserve_otp_attempt<'a>(
        &'a self,
        otp_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let reserve = MfaSql::render(d).reserve_otp_attempt;
            let read = format!("SELECT attempts FROM {OTPS} WHERE id = {}", d.ph(1));
            let (reserve, read) = (&reserve, &read);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let changed = tx
                    .query(sql(reserve.clone()))
                    .bind(at)
                    .bind(otp_id)
                    .bind(at)
                    .update()
                    .await?;
                if changed != 1 {
                    return Ok(None);
                }
                // Still inside the transaction that holds the row: this caller's own count.
                let row = tx
                    .query(sql(read.clone()))
                    .bind(otp_id)
                    .select_one()
                    .await?
                    .ok_or_else(query_error)?;
                Ok(Some(small_from(&row, "attempts")?))
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn consume_otp<'a>(&'a self, otp_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(MfaSql::render(d).consume_otp))
                .bind(at)
                .bind(at)
                .bind(otp_id)
                .bind(at)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }
}

/// TOTP factors and recovery codes in `sp_jwt_totp_factors` / `sp_jwt_totp_recovery_codes`.
#[derive(Debug, Clone)]
pub struct SqlTotpStore {
    connection: Option<String>,
}

impl SqlTotpStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
        }
    }

    pub fn render_sql(dialect: Dialect) -> TotpSql {
        TotpSql::render(dialect)
    }
}

fn factor_from(row: &AnyRow) -> SpJwtResult<TotpFactorRecord> {
    Ok(TotpFactorRecord {
        id: get(row, "id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        secret_encrypted: get(row, "secret_encrypted")?,
        confirmed_at: read_ts(row, "confirmed_at")?,
        last_used_step: get::<Option<i64>>(row, "last_used_step")?,
        failed_attempts: small_from(row, "failed_attempts")?,
        locked_until: read_ts(row, "locked_until")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn recovery_from(row: &AnyRow) -> SpJwtResult<TotpRecoveryRecord> {
    Ok(TotpRecoveryRecord {
        id: get(row, "id")?,
        factor_id: get(row, "factor_id")?,
        code_hash: get(row, "code_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        used_at: read_ts(row, "used_at")?,
    })
}

impl TotpStore for SqlTotpStore {
    fn find_factor<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<TotpFactorRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(select(
                    FACTORS,
                    &FACTOR_COLUMNS,
                    &format!("user_type = {} AND user_id = {}", d.ph(1), d.ph(2)),
                )))
                .bind(user_type)
                .bind(user_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(factor_from).transpose()
        })
    }

    fn replace_unconfirmed_factor<'a>(
        &'a self,
        f: TotpFactorRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if f.confirmed_at.is_some() {
                return Err(SpJwtError::Store("factor must be unconfirmed".into()));
            }
            let (conn, d) = connect(self.connection.as_deref())?;
            let drop_codes = format!(
                "DELETE FROM {RECOVERY} WHERE factor_id IN (SELECT id FROM {FACTORS} \
                 WHERE user_type = {} AND user_id = {} AND confirmed_at IS NULL)",
                d.ph(1),
                d.ph(2)
            );
            let drop_factor = format!(
                "DELETE FROM {FACTORS} WHERE user_type = {} AND user_id = {} \
                 AND confirmed_at IS NULL",
                d.ph(1),
                d.ph(2)
            );
            let insert_factor = insert(d, FACTORS, &FACTOR_COLUMNS);
            let (drop_codes, drop_factor, insert_factor, f) =
                (&drop_codes, &drop_factor, &insert_factor, &f);
            let result = conn
                .transaction_with_attempts(ATTEMPTS, async |tx| {
                    for text in [drop_codes, drop_factor] {
                        tx.query(sql(text.clone()))
                            .bind(f.user_type.as_str())
                            .bind(f.user_id.as_str())
                            .update()
                            .await?;
                    }
                    let inserted = tx
                        .query(sql(insert_factor.clone()))
                        .bind(f.id)
                        .bind(f.user_type.as_str())
                        .bind(f.user_id.as_str())
                        .bind(f.secret_encrypted.as_str())
                        .bind(opt_ts(f.confirmed_at)?)
                        .bind(f.last_used_step)
                        .bind(small(f.failed_attempts))
                        .bind(opt_ts(f.locked_until)?)
                        .bind(ts(f.created_at)?)
                        .bind(ts(f.created_at)?)
                        .statement()
                        .await;
                    match inserted {
                        Ok(_) => Ok(()),
                        // The unique `(user_type, user_id)` index: a confirmed factor exists.
                        Err(e) if laravel::db::is_unique_violation(&e) => {
                            Err(Abort::Confirmed.into())
                        }
                        Err(e) => Err(e),
                    }
                })
                .await;
            match result {
                Ok(()) => Ok(true),
                Err(e) if matches!(e.downcast_ref::<Abort>(), Some(Abort::Confirmed)) => Ok(false),
                Err(e) => Err(recover(&e)),
            }
        })
    }

    fn confirm_factor<'a>(
        &'a self,
        id: Uuid,
        step: i64,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(TotpSql::render(d).confirm_factor))
                .bind(at)
                .bind(step)
                .bind(at)
                .bind(id)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }

    fn delete_factor<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let statements = [
                format!("DELETE FROM {RECOVERY} WHERE factor_id = {}", d.ph(1)),
                format!("DELETE FROM {FACTORS} WHERE id = {}", d.ph(1)),
            ];
            let statements = &statements;
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                for text in statements {
                    tx.query(sql(text.clone())).bind(id).update().await?;
                }
                Ok(())
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
        max_attempts: u16,
        lockout_secs: i64,
    ) -> BoxFuture<'a, SpJwtResult<TotpReservation>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let until = now.saturating_add(lockout_secs);
            let until_at = ts(until)?;
            let reserve = TotpSql::render(d).reserve_attempt;
            let read = format!(
                "SELECT failed_attempts, locked_until FROM {FACTORS} WHERE id = {}",
                d.ph(1)
            );
            let (reserve, read) = (&reserve, &read);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let changed = tx
                    .query(sql(reserve.clone()))
                    .bind(small(max_attempts))
                    .bind(until_at)
                    .bind(small(max_attempts))
                    .bind(at)
                    .bind(id)
                    .bind(small(max_attempts))
                    .bind(at)
                    .update()
                    .await?;
                if changed != 1 {
                    return Ok(TotpReservation::Locked);
                }
                let row = tx
                    .query(sql(read.clone()))
                    .bind(id)
                    .select_one()
                    .await?
                    .ok_or_else(query_error)?;
                // The row is locked by our own write until the transaction ends, so what it
                // holds is what this attempt did: a lock at exactly our deadline means this
                // attempt was the one that reached the cap (a lock that was already in force
                // would have failed the `WHERE` above).
                if read_ts(&row, "locked_until")? == Some(until) {
                    return Ok(TotpReservation::Exhausted { until });
                }
                Ok(TotpReservation::Reserved {
                    count: small_from(&row, "failed_attempts")?,
                })
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn release_lock<'a>(&'a self, id: Uuid, until: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(format!(
                "UPDATE {FACTORS} SET locked_until = NULL WHERE id = {} AND locked_until = {}",
                d.ph(1),
                d.ph(2)
            )))
            .bind(id)
            .bind(ts(until)?)
            .update()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn accept_step<'a>(&'a self, id: Uuid, step: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let changed = conn
                .query(sql(TotpSql::render(d).accept_step))
                .bind(step)
                .bind(id)
                .bind(step)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }

    fn reset_failures<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(format!(
                "UPDATE {FACTORS} SET failed_attempts = 0 WHERE id = {}",
                d.ph(1)
            )))
            .bind(id)
            .update()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn replace_recovery_codes<'a>(
        &'a self,
        factor_id: Uuid,
        rows: Vec<TotpRecoveryRecord>,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if rows.iter().any(|r| r.factor_id != factor_id) {
                return Err(SpJwtError::Store("recovery code of another factor".into()));
            }
            let (conn, d) = connect(self.connection.as_deref())?;
            let delete = format!("DELETE FROM {RECOVERY} WHERE factor_id = {}", d.ph(1));
            let columns = RECOVERY_COLUMNS;
            let insert_row = format!(
                "INSERT INTO {RECOVERY} ({}) VALUES ({})",
                columns.join(", "),
                d.list(columns.len())
            );
            let (delete, insert_row, rows) = (&delete, &insert_row, &rows);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                tx.query(sql(delete.clone()))
                    .bind(factor_id)
                    .update()
                    .await?;
                // The foreign key refuses rows of a factor that does not exist.
                for r in rows {
                    tx.query(sql(insert_row.clone()))
                        .bind(r.id)
                        .bind(r.factor_id)
                        .bind(r.code_hash.as_str())
                        .bind(r.hash_key_id.as_deref())
                        .bind(opt_ts(r.used_at)?)
                        .statement()
                        .await?;
                }
                Ok(())
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn open_recovery_codes<'a>(
        &'a self,
        factor_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Vec<TotpRecoveryRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let text = format!(
                "{} ORDER BY id",
                select(
                    RECOVERY,
                    &RECOVERY_COLUMNS,
                    &format!("factor_id = {} AND used_at IS NULL", d.ph(1)),
                )
            );
            let rows = conn
                .query(sql(text))
                .bind(factor_id)
                .select()
                .await
                .map_err(|_| query_error())?;
            rows.iter().map(recovery_from).collect()
        })
    }

    fn consume_recovery_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(TotpSql::render(d).consume_recovery_code))
                .bind(at)
                .bind(at)
                .bind(id)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }
}
