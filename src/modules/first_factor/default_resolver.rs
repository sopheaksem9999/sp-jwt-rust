//! [`DefaultFirstFactorUserResolver`]: the SQL default of [`FirstFactorUserResolver`].
//!
//! There is no Eloquent here, so `first_factor_otp.user_model` is read as the **table name**
//! (a Rust-only meaning). The resolver looks users up by `destination_columns[channel]`, inserts
//! the destination (and `requested_type_column`) to create one, and reads the primary key
//! column `id`. Table and column names from config are validated against
//! `^[A-Za-z_][A-Za-z0-9_]{0,63}$` when the resolver is built and always quoted per dialect, so
//! config can never inject SQL; every value is bound.

use std::collections::HashSet;

use laravel::db::sqlx::AssertSqlSafe;
use tokio::sync::OnceCell;

use std::sync::Arc;

use super::FirstFactorUserResolver;
use crate::clock::{Clock, SystemClock};
use crate::config::SpFirstFactorOtpConfig;
use crate::contracts::JwtSubject;
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::modules::otp::OtpDestination;
use crate::store::sql::{Dialect, connect, ts};

/// The subject the default resolver returns: the row's `id` and the type name `user`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowSubject {
    pub id: String,
    pub subject_type: String,
}

impl JwtSubject for RowSubject {
    fn jwt_subject_id(&self) -> String {
        self.id.clone()
    }

    fn jwt_subject_type(&self) -> &str {
        &self.subject_type
    }
}

/// `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.
fn valid_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    name.len() <= 64
        && (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn quote(d: Dialect, name: &str) -> String {
    match d {
        Dialect::Mysql => format!("`{name}`"),
        Dialect::Postgres | Dialect::Sqlite => format!("\"{name}\""),
    }
}

fn query_error() -> SpJwtError {
    SpJwtError::Store("first-factor user query failed".into())
}

fn config_error(key: &str) -> SpJwtError {
    SpJwtError::Config(format!("{key} is not a valid identifier"))
}

pub struct DefaultFirstFactorUserResolver {
    connection: Option<String>,
    table: String,
    email_column: Option<String>,
    phone_column: Option<String>,
    requested_type_column: String,
    clock: Arc<dyn Clock>,
    /// The table's columns, read once (a failed read is retried, not cached).
    columns: OnceCell<HashSet<String>>,
}

impl std::fmt::Debug for DefaultFirstFactorUserResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultFirstFactorUserResolver")
            .field("table", &self.table)
            .finish_non_exhaustive()
    }
}

impl DefaultFirstFactorUserResolver {
    /// Validates the configured names. `connection: None` uses the default connection.
    pub fn new(cfg: &SpFirstFactorOtpConfig, connection: Option<&str>) -> SpJwtResult<Self> {
        let table = cfg
            .user_model
            .as_deref()
            .ok_or_else(|| SpJwtError::Config("first_factor_otp.user_model is not set".into()))?;
        if !valid_identifier(table) {
            return Err(config_error("first_factor_otp.user_model"));
        }
        let mapped = |key: &str, config_key: &str| -> SpJwtResult<Option<String>> {
            match cfg.destination_columns.get(key).map(String::as_str) {
                None | Some("") => Ok(None),
                Some(name) if valid_identifier(name) => Ok(Some(name.to_owned())),
                Some(_) => Err(config_error(config_key)),
            }
        };
        let email_column = mapped("email", "first_factor_otp.destination_columns.email")?;
        let phone_column = mapped("phone", "first_factor_otp.destination_columns.phone")?;
        if !valid_identifier(&cfg.requested_type_column) {
            return Err(config_error("first_factor_otp.requested_type_column"));
        }
        Ok(Self {
            connection: connection.map(str::to_owned),
            table: table.to_owned(),
            email_column,
            phone_column,
            requested_type_column: cfg.requested_type_column.clone(),
            clock: Arc::new(SystemClock),
            columns: OnceCell::new(),
        })
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// `email` uses the email column, every other channel the phone column (as PHP).
    fn column_for(&self, channel: &str) -> Option<&str> {
        match channel {
            "email" => self.email_column.as_deref(),
            _ => self.phone_column.as_deref(),
        }
    }

    /// The table's column names, read once with one introspection query.
    async fn table_columns(&self) -> SpJwtResult<&HashSet<String>> {
        self.columns
            .get_or_try_init(|| async {
                let (conn, d) = connect(self.connection.as_deref())?;
                let text = match d {
                    Dialect::Sqlite => "SELECT name FROM pragma_table_info(?)".to_owned(),
                    Dialect::Postgres => {
                        "SELECT column_name AS name FROM information_schema.columns \
                         WHERE table_schema = current_schema() AND table_name = $1"
                            .to_owned()
                    }
                    Dialect::Mysql => "SELECT column_name AS name FROM information_schema.columns \
                         WHERE table_schema = DATABASE() AND table_name = ?"
                        .to_owned(),
                };
                let rows = conn
                    .query(AssertSqlSafe(text))
                    .bind(self.table.as_str())
                    .select()
                    .await
                    .map_err(|_| query_error())?;
                let mut names = HashSet::new();
                for row in &rows {
                    let name: String = row.try_get("name").map_err(|_| query_error())?;
                    names.insert(name.to_ascii_lowercase());
                }
                Ok(names)
            })
            .await
    }

    async fn has_column(&self, column: &str) -> SpJwtResult<bool> {
        Ok(self
            .table_columns()
            .await?
            .contains(&column.to_ascii_lowercase()))
    }

    /// The column to match for `dest`, when there is one and the table has it.
    async fn usable_column(&self, dest: &OtpDestination) -> SpJwtResult<Option<&str>> {
        if dest.normalized.trim().is_empty() {
            return Ok(None);
        }
        let Some(column) = self.column_for(&dest.channel) else {
            return Ok(None);
        };
        Ok(self.has_column(column).await?.then_some(column))
    }

    async fn find_id(&self, column: &str, value: &str) -> SpJwtResult<Option<String>> {
        let (conn, d) = connect(self.connection.as_deref())?;
        let cast = match d {
            Dialect::Mysql => "CAST(id AS CHAR)",
            Dialect::Postgres | Dialect::Sqlite => "CAST(id AS TEXT)",
        };
        let text = format!(
            "SELECT {cast} AS id_text FROM {} WHERE {} = {} ORDER BY id LIMIT 1",
            quote(d, &self.table),
            quote(d, column),
            d.ph(1)
        );
        let row = conn
            .query(AssertSqlSafe(text))
            .bind(value)
            .select_one()
            .await
            .map_err(|_| query_error())?;
        row.map(|row| row.try_get::<String>("id_text").map_err(|_| query_error()))
            .transpose()
    }

    async fn resolve_inner(&self, dest: &OtpDestination) -> SpJwtResult<Option<RowSubject>> {
        let Some(column) = self.usable_column(dest).await? else {
            return Ok(None);
        };
        Ok(self
            .find_id(column, &dest.normalized)
            .await?
            .map(|id| RowSubject {
                id,
                subject_type: "user".to_owned(),
            }))
    }

    async fn create_inner(
        &self,
        dest: &OtpDestination,
        requested_type: Option<&str>,
    ) -> SpJwtResult<Option<RowSubject>> {
        let Some(column) = self.usable_column(dest).await? else {
            return Ok(None);
        };
        let (conn, d) = connect(self.connection.as_deref())?;
        let with_type =
            requested_type.is_some() && self.has_column(&self.requested_type_column).await?;
        let text = if with_type {
            format!(
                "INSERT INTO {} ({}, {}) VALUES ({})",
                quote(d, &self.table),
                quote(d, column),
                quote(d, &self.requested_type_column),
                d.list(2)
            )
        } else {
            format!(
                "INSERT INTO {} ({}) VALUES ({})",
                quote(d, &self.table),
                quote(d, column),
                d.list(1)
            )
        };
        let mut insert = conn
            .query(AssertSqlSafe(text))
            .bind(dest.normalized.as_str());
        if let (true, Some(kind)) = (with_type, requested_type) {
            insert = insert.bind(kind);
        }
        let inserted = insert.statement().await;
        // A unique violation (the destination exists, or a concurrent sign-up won) resolves to
        // the existing user; so does any other failed insert that left a matching row.
        let found = self.resolve_inner(dest).await?;
        match found {
            Some(subject) => Ok(Some(subject)),
            // The insert neither created nor found a user: a real failure.
            None => {
                let _ = inserted;
                Err(query_error())
            }
        }
    }

    async fn mark_inner(&self, subject: &dyn JwtSubject, channel: &str) -> SpJwtResult<()> {
        let column = if channel == "email" {
            "email_verified_at"
        } else {
            "phone_verified_at"
        };
        if !self.has_column(column).await? {
            return Ok(());
        }
        let (conn, d) = connect(self.connection.as_deref())?;
        let id = subject.jwt_subject_id();
        let at = ts(self.clock.now_unix())?;
        // An integer key is compared as an integer (index lookup); any other key type (uuid,
        // ulid, string) by its text form.
        let (filter, numeric) = match id.parse::<i64>() {
            Ok(n) => (format!("id = {}", d.ph(2)), Some(n)),
            Err(_) => (
                format!(
                    "{} = {}",
                    if d == Dialect::Mysql {
                        "CAST(id AS CHAR)"
                    } else {
                        "CAST(id AS TEXT)"
                    },
                    d.ph(2)
                ),
                None,
            ),
        };
        let text = format!(
            "UPDATE {} SET {} = {} WHERE {filter}",
            quote(d, &self.table),
            quote(d, column),
            d.ph(1)
        );
        let query = conn.query(AssertSqlSafe(text)).bind(at);
        let result = match numeric {
            Some(n) => query.bind(n).update().await,
            None => query.bind(id.as_str()).update().await,
        };
        result.map(|_| ()).map_err(|_| query_error())
    }
}

impl FirstFactorUserResolver for DefaultFirstFactorUserResolver {
    fn resolve<'a>(
        &'a self,
        dest: &'a OtpDestination,
        _purpose: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            Ok(self
                .resolve_inner(dest)
                .await?
                .map(|s| Arc::new(s) as Arc<dyn JwtSubject>))
        })
    }

    fn create<'a>(
        &'a self,
        dest: &'a OtpDestination,
        _purpose: &'a str,
        requested_type: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            Ok(self
                .create_inner(dest, requested_type)
                .await?
                .map(|s| Arc::new(s) as Arc<dyn JwtSubject>))
        })
    }

    fn mark_destination_verified<'a>(
        &'a self,
        subject: &'a dyn JwtSubject,
        channel: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(self.mark_inner(subject, channel))
    }
}
