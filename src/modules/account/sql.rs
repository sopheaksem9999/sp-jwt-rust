//! [`SqlAccountTokenStore`]: email-verification and password-reset tokens in
//! `sp_jwt_email_verification_tokens` / `sp_jwt_password_reset_tokens` over `laravel::db`
//! (PostgreSQL, MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. Each race is decided by one
//! conditional `UPDATE` whose `rows_affected` is the winner test: consumption is `... AND
//! used_at IS NULL AND expires_at > ?`, the attempt reservation `... AND attempts <
//! max_attempts`. A new reset and a winning consume sweep the subject's other unused rows in the
//! same transaction. Database errors become a fixed `SpJwtError::Store` text: never the SQL, a
//! parameter or a driver message.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyQuery, AnyRow, Value};
use serde_json::Value as Json;
use uuid::Uuid;

use super::{AccountTokenStore, EmailVerificationRecord, PasswordResetRecord};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::store::sql::{
    ATTEMPTS, Dialect, PgSchema, PgSchemaCache, connect, get, opt_ts, read_ts, recover,
    required_ts, ts,
};

const EMAIL: &str = "sp_jwt_email_verification_tokens";
const RESET: &str = "sp_jwt_password_reset_tokens";

const EMAIL_COLUMNS: [&str; 12] = [
    "id",
    "user_type",
    "user_id",
    "email_hash",
    "email_masked",
    "token_hash",
    "hash_key_id",
    "metadata",
    "sent_at",
    "verified_at",
    "expires_at",
    "created_at",
];

const RESET_COLUMNS: [&str; 14] = [
    "id",
    "user_type",
    "user_id",
    "email_hash",
    "email_masked",
    "token_hash",
    "hash_key_id",
    "attempts",
    "max_attempts",
    "metadata",
    "sent_at",
    "used_at",
    "expires_at",
    "created_at",
];

fn query_error() -> SpJwtError {
    SpJwtError::Store("account token store query failed".into())
}

fn row_error() -> SpJwtError {
    SpJwtError::Store("account token store row is invalid".into())
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn small_from(row: &AnyRow, column: &str) -> SpJwtResult<u16> {
    u16::try_from(get::<i64>(row, column)?).map_err(|_| row_error())
}

fn metadata_from(row: &AnyRow) -> SpJwtResult<Json> {
    Ok(get::<Option<Json>>(row, "metadata")?.unwrap_or(Json::Null))
}

fn select(table: &str, columns: &[&str], filter: &str) -> String {
    format!("SELECT {} FROM {table} WHERE {filter}", columns.join(", "))
}

fn insert(d: Dialect, table: &str, columns: &[&str], pg: &PgSchema) -> String {
    let all: Vec<&str> = columns.iter().copied().chain(["updated_at"]).collect();
    format!(
        "INSERT INTO {table} ({}) VALUES ({})",
        all.join(", "),
        pg.list_cols(d, table, &all)
    )
}

/// Statements of the store rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountSql {
    pub insert_email: String,
    pub select_email: String,
    pub consume_email: String,
    pub revoke_email_subject: String,
    pub delete_email: String,
    pub insert_reset: String,
    pub select_reset: String,
    pub reserve_reset: String,
    pub release_reset: String,
    pub consume_reset: String,
    /// Marks every unused reset row of one subject used (new reset, winning consume, revoke).
    pub mark_subject_reset_used: String,
    pub select_reset_subject: String,
    pub delete_reset: String,
}

impl AccountSql {
    pub fn render(d: Dialect) -> Self {
        Self::render_with(d, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, pg: &PgSchema) -> Self {
        let ph = |n| d.ph(n);
        let exact = |n| d.exact(n);
        Self {
            insert_email: insert(d, EMAIL, &EMAIL_COLUMNS, pg),
            select_email: select(EMAIL, &EMAIL_COLUMNS, &format!("id = {}", ph(1))),
            consume_email: format!(
                "UPDATE {EMAIL} SET verified_at = {}, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            revoke_email_subject: format!(
                "UPDATE {EMAIL} SET verified_at = {}, updated_at = {} \
                 WHERE user_type = {} AND user_id = {} AND verified_at IS NULL",
                ph(1),
                ph(2),
                exact(3),
                pg.exact(d, EMAIL, "user_id", 4)
            ),
            delete_email: format!("DELETE FROM {EMAIL} WHERE id = {}", ph(1)),
            insert_reset: insert(d, RESET, &RESET_COLUMNS, pg),
            select_reset: select(RESET, &RESET_COLUMNS, &format!("id = {}", ph(1))),
            reserve_reset: format!(
                "UPDATE {RESET} SET attempts = attempts + 1, updated_at = {} \
                 WHERE id = {} AND used_at IS NULL AND expires_at > {} AND attempts < max_attempts",
                ph(1),
                ph(2),
                ph(3)
            ),
            release_reset: format!(
                "UPDATE {RESET} SET attempts = attempts - 1 WHERE id = {} AND attempts > 0",
                ph(1)
            ),
            consume_reset: format!(
                "UPDATE {RESET} SET used_at = {}, updated_at = {} \
                 WHERE id = {} AND used_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            mark_subject_reset_used: format!(
                "UPDATE {RESET} SET used_at = {}, updated_at = {} \
                 WHERE user_type = {} AND user_id = {} AND used_at IS NULL",
                ph(1),
                ph(2),
                exact(3),
                pg.exact(d, RESET, "user_id", 4)
            ),
            select_reset_subject: format!(
                "SELECT user_type, user_id FROM {RESET} WHERE id = {}",
                ph(1)
            ),
            delete_reset: format!("DELETE FROM {RESET} WHERE id = {}", ph(1)),
        }
    }
}

/// Email-verification and password-reset tokens.
#[derive(Debug, Clone)]
pub struct SqlAccountTokenStore {
    connection: Option<String>,
    pg_schema: PgSchemaCache,
}

impl SqlAccountTokenStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
            pg_schema: PgSchemaCache::new(),
        }
    }

    pub fn render_sql(dialect: Dialect) -> AccountSql {
        AccountSql::render(dialect)
    }
}

fn email_from(row: &AnyRow) -> SpJwtResult<EmailVerificationRecord> {
    Ok(EmailVerificationRecord {
        id: get(row, "id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        email_hash: get(row, "email_hash")?,
        email_masked: get(row, "email_masked")?,
        token_hash: get(row, "token_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        metadata: metadata_from(row)?,
        sent_at: read_ts(row, "sent_at")?,
        verified_at: read_ts(row, "verified_at")?,
        expires_at: required_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn reset_from(row: &AnyRow) -> SpJwtResult<PasswordResetRecord> {
    Ok(PasswordResetRecord {
        id: get(row, "id")?,
        user_type: get(row, "user_type")?,
        user_id: get(row, "user_id")?,
        email_hash: get(row, "email_hash")?,
        email_masked: get(row, "email_masked")?,
        token_hash: get(row, "token_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        attempts: small_from(row, "attempts")?,
        max_attempts: small_from(row, "max_attempts")?,
        metadata: metadata_from(row)?,
        sent_at: read_ts(row, "sent_at")?,
        used_at: read_ts(row, "used_at")?,
        expires_at: required_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn bind_email<'q>(query: AnyQuery<'q>, r: &EmailVerificationRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(r.id)
        .bind(r.user_type.as_str())
        .bind(r.user_id.as_str())
        .bind(r.email_hash.as_str())
        .bind(r.email_masked.as_str())
        .bind(r.token_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(Value::json(&r.metadata))
        .bind(opt_ts(r.sent_at)?)
        .bind(opt_ts(r.verified_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

fn bind_reset<'q>(query: AnyQuery<'q>, r: &PasswordResetRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(r.id)
        .bind(r.user_type.as_str())
        .bind(r.user_id.as_str())
        .bind(r.email_hash.as_str())
        .bind(r.email_masked.as_str())
        .bind(r.token_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(i64::from(r.attempts))
        .bind(i64::from(r.max_attempts))
        .bind(Value::json(&r.metadata))
        .bind(opt_ts(r.sent_at)?)
        .bind(opt_ts(r.used_at)?)
        .bind(ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

impl AccountTokenStore for SqlAccountTokenStore {
    fn insert_email<'a>(&'a self, r: EmailVerificationRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let pg = self.pg_schema.get(&conn, d).await?;
            bind_email(
                conn.query(sql(AccountSql::render_with(d, pg).insert_email)),
                &r,
            )?
            .statement()
            .await
            .map(|_| ())
            .map_err(|_| query_error())
        })
    }

    fn find_email<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<EmailVerificationRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(AccountSql::render(d).select_email))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(email_from).transpose()
        })
    }

    fn consume_email<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(AccountSql::render(d).consume_email))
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

    fn revoke_email_for_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            conn.query(sql(AccountSql::render_with(d, pg).revoke_email_subject))
                .bind(at)
                .bind(at)
                .bind(user_type)
                .bind(user_id)
                .update()
                .await
                .map_err(|_| query_error())
        })
    }

    fn delete_email<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(AccountSql::render(d).delete_email))
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn insert_reset<'a>(&'a self, r: PasswordResetRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = AccountSql::render_with(d, pg);
            let at = ts(r.created_at)?;
            let (text, r) = (&text, &r);
            // The older rows die and the new row appears in one step: a failed insert (a
            // duplicate id) leaves the pending links alone.
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                tx.query(sql(text.mark_subject_reset_used.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(r.user_type.as_str())
                    .bind(r.user_id.as_str())
                    .update()
                    .await?;
                bind_reset(tx.query(sql(text.insert_reset.clone())), r)
                    .map_err(|_| query_error())?
                    .statement()
                    .await?;
                Ok(())
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn find_reset<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<PasswordResetRecord>>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let row = conn
                .query(sql(AccountSql::render(d).select_reset))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(reset_from).transpose()
        })
    }

    fn reserve_reset_attempt<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(AccountSql::render(d).reserve_reset))
                .bind(at)
                .bind(id)
                .bind(at)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }

    fn release_reset_attempt<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(AccountSql::render(d).release_reset))
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn consume_reset<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = AccountSql::render_with(d, pg);
            let at = ts(now)?;
            let text = &text;
            // The conditional UPDATE names the winner; the winner sweeps the subject's other
            // unused rows before the transaction ends, so a link a racing create left alive dies
            // with it.
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let changed = tx
                    .query(sql(text.consume_reset.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(id)
                    .bind(at)
                    .update()
                    .await?;
                if changed != 1 {
                    return Ok(false);
                }
                let row = tx
                    .query(sql(text.select_reset_subject.clone()))
                    .bind(id)
                    .select_one()
                    .await?
                    .ok_or_else(query_error)?;
                let user_type: String = get(&row, "user_type")?;
                let user_id: String = get(&row, "user_id")?;
                tx.query(sql(text.mark_subject_reset_used.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(user_type.as_str())
                    .bind(user_id.as_str())
                    .update()
                    .await?;
                Ok(true)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn revoke_reset_for_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let at = ts(now)?;
            conn.query(sql(AccountSql::render_with(d, pg).mark_subject_reset_used))
                .bind(at)
                .bind(at)
                .bind(user_type)
                .bind(user_id)
                .update()
                .await
                .map_err(|_| query_error())
        })
    }

    fn delete_reset<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = connect(self.connection.as_deref())?;
            conn.query(sql(AccountSql::render(d).delete_reset))
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }
}
