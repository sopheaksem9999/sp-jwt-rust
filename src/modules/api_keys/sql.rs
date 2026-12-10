//! [`SqlApiKeyStore`]: API keys in `sp_jwt_api_keys` over `laravel::db` (PostgreSQL,
//! MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. A revoke is one conditional
//! `UPDATE ... WHERE id = ? [AND owner_type = ? AND owner_id = ?] AND revoked_at IS NULL`, so the
//! ownership predicate is part of the statement and `rows_affected` names the winner. A rotation
//! is one transaction: the same conditional revoke (plus the not-expired test), then the insert
//! of the successor; a concurrent rotation of the same key loses the revoke and inserts nothing.
//! `revoke_for_owner` first locks the owner's live rows `FOR UPDATE` (PostgreSQL and MySQL) so a
//! rotation that is inserting a successor either finishes before the revoke reads the owner's
//! rows or waits for it, and no successor outlives the revoke. Database errors become a fixed
//! `SpJwtError::Store` text: never the SQL, a parameter or a driver message.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyConnection, AnyQuery, AnyRow, Value};
use serde_json::Value as Json;
use uuid::Uuid;

use super::{ApiKeyInsertOutcome, ApiKeyRecord, ApiKeyRotateOutcome, ApiKeyStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::store::sql::{
    ATTEMPTS, Dialect, PgSchema, PgSchemaCache, REVOKE_ATTEMPTS, connect, get, json_map,
    json_strings, opt_ts, read_ts, recover, required_ts, ts,
};

const TABLE: &str = "sp_jwt_api_keys";

const COLUMNS: [&str; 19] = [
    "id",
    "owner_type",
    "owner_id",
    "created_by_type",
    "created_by_id",
    "name",
    "prefix",
    "environment",
    "public_id",
    "secret_hash",
    "hash_key_id",
    "key_preview",
    "scopes",
    "claims",
    "allowed_ips",
    "last_used_at",
    "revoked_at",
    "expires_at",
    "created_at",
];

fn query_error() -> SpJwtError {
    SpJwtError::Store("api key store query failed".into())
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn select(filter: &str) -> String {
    format!("SELECT {} FROM {TABLE} WHERE {filter}", COLUMNS.join(", "))
}

/// Statements of the store rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiKeySql {
    pub insert: String,
    pub select_by_public_id: String,
    pub select_by_id: String,
    pub touch: String,
    pub revoke: String,
    pub revoke_owned: String,
    pub revoke_for_owner: String,
    /// Locks the owner's live rows before `revoke_for_owner` (`None` on SQLite, whose single
    /// writer needs none).
    pub lock_owner: Option<String>,
    pub rotate_revoke: String,
    pub rotate_revoke_owned: String,
    pub public_id_exists: String,
    pub undo_revoke: String,
}

impl ApiKeySql {
    pub fn render(d: Dialect) -> Self {
        Self::render_with(d, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, pg: &PgSchema) -> Self {
        let ph = |n| d.ph(n);
        let exact = |n| d.exact(n);
        let all: Vec<&str> = COLUMNS.iter().copied().chain(["updated_at"]).collect();
        let rotate = format!(
            "UPDATE {TABLE} SET revoked_at = {}, updated_at = {} \
             WHERE id = {} AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > {})",
            ph(1),
            ph(2),
            ph(3),
            ph(4)
        );
        let revoke = format!(
            "UPDATE {TABLE} SET revoked_at = {}, updated_at = {} \
             WHERE id = {} AND revoked_at IS NULL",
            ph(1),
            ph(2),
            ph(3)
        );
        Self {
            insert: format!(
                "INSERT INTO {TABLE} ({}) VALUES ({})",
                all.join(", "),
                pg.list_cols(d, TABLE, &all)
            ),
            select_by_public_id: select(&format!("public_id = {}", exact(1))),
            select_by_id: select(&format!("id = {}", ph(1))),
            touch: format!(
                "UPDATE {TABLE} SET last_used_at = {}, updated_at = {} WHERE id = {}",
                ph(1),
                ph(2),
                ph(3)
            ),
            revoke_owned: format!(
                "{revoke} AND owner_type = {} AND owner_id = {}",
                exact(4),
                pg.exact(d, TABLE, "owner_id", 5)
            ),
            revoke,
            revoke_for_owner: format!(
                "UPDATE {TABLE} SET revoked_at = {}, updated_at = {} \
                 WHERE owner_type = {} AND owner_id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                exact(3),
                pg.exact(d, TABLE, "owner_id", 4)
            ),
            lock_owner: matches!(d, Dialect::Postgres | Dialect::Mysql).then(|| {
                format!(
                    "SELECT id FROM {TABLE} WHERE owner_type = {} AND owner_id = {} \
                     AND revoked_at IS NULL FOR UPDATE",
                    exact(1),
                    pg.exact(d, TABLE, "owner_id", 2)
                )
            }),
            rotate_revoke_owned: format!(
                "{rotate} AND owner_type = {} AND owner_id = {}",
                exact(5),
                pg.exact(d, TABLE, "owner_id", 6)
            ),
            rotate_revoke: rotate,
            public_id_exists: format!("SELECT id FROM {TABLE} WHERE public_id = {}", exact(1)),
            undo_revoke: format!(
                "UPDATE {TABLE} SET revoked_at = NULL, updated_at = {} WHERE id = {}",
                ph(1),
                ph(2)
            ),
        }
    }
}

/// API keys in `sp_jwt_api_keys`.
#[derive(Debug, Clone)]
pub struct SqlApiKeyStore {
    connection: Option<String>,
    pg_schema: PgSchemaCache,
    /// Renders statements for another dialect than the connection's (tests only).
    #[cfg(feature = "testing")]
    dialect: Option<Dialect>,
}

impl SqlApiKeyStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
            pg_schema: PgSchemaCache::new(),
            #[cfg(feature = "testing")]
            dialect: None,
        }
    }

    /// Tests only: render and run statements for `dialect` whatever the connection is, so a
    /// SQLite database rejects the `FOR UPDATE` of the PostgreSQL/MySQL owner lock and a test
    /// can prove the lock call site runs.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn with_dialect_for_tests(mut self, dialect: Dialect) -> Self {
        self.dialect = Some(dialect);
        self
    }

    pub fn render_sql(dialect: Dialect) -> ApiKeySql {
        ApiKeySql::render(dialect)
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

fn record_from(row: &AnyRow) -> SpJwtResult<ApiKeyRecord> {
    let allowed_ips = match get::<Option<Json>>(row, "allowed_ips")? {
        None | Some(Json::Null) => None,
        Some(other) => Some(
            serde_json::from_value(other)
                .map_err(|_| SpJwtError::Store("api key store row is invalid".into()))?,
        ),
    };
    Ok(ApiKeyRecord {
        id: get(row, "id")?,
        owner_type: get(row, "owner_type")?,
        owner_id: get(row, "owner_id")?,
        created_by_type: get(row, "created_by_type")?,
        created_by_id: get(row, "created_by_id")?,
        name: get(row, "name")?,
        prefix: get(row, "prefix")?,
        environment: get(row, "environment")?,
        public_id: get(row, "public_id")?,
        secret_hash: get(row, "secret_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        key_preview: get(row, "key_preview")?,
        scopes: json_strings(row, "scopes")?,
        claims: json_map(row, "claims")?,
        allowed_ips,
        last_used_at: read_ts(row, "last_used_at")?,
        revoked_at: read_ts(row, "revoked_at")?,
        expires_at: read_ts(row, "expires_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn bind_record<'q>(query: AnyQuery<'q>, r: &ApiKeyRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(r.id)
        .bind(r.owner_type.as_str())
        .bind(r.owner_id.as_str())
        .bind(r.created_by_type.as_deref())
        .bind(r.created_by_id.as_deref())
        .bind(r.name.as_str())
        .bind(r.prefix.as_str())
        .bind(r.environment.as_str())
        .bind(r.public_id.as_str())
        .bind(r.secret_hash.as_str())
        .bind(r.hash_key_id.as_deref())
        .bind(r.key_preview.as_str())
        .bind(Value::json(&r.scopes))
        .bind(Value::json(&r.claims))
        .bind(r.allowed_ips.clone())
        .bind(opt_ts(r.last_used_at)?)
        .bind(opt_ts(r.revoked_at)?)
        .bind(opt_ts(r.expires_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

impl ApiKeyStore for SqlApiKeyStore {
    fn insert<'a>(&'a self, r: ApiKeyRecord) -> BoxFuture<'a, SpJwtResult<ApiKeyInsertOutcome>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = ApiKeySql::render_with(d, pg);
            let inserted = bind_record(conn.query(sql(text.insert.clone())), &r)?
                .statement()
                .await;
            if inserted.is_ok() {
                return Ok(ApiKeyInsertOutcome::Inserted);
            }
            // A failed insert is a taken public id when that id now exists (the unique index);
            // anything else is a store error.
            let taken = conn
                .query(sql(text.public_id_exists))
                .bind(r.public_id.as_str())
                .select_one()
                .await
                .map_err(|_| query_error())?;
            match taken {
                Some(_) => Ok(ApiKeyInsertOutcome::DuplicatePublicId),
                None => Err(query_error()),
            }
        })
    }

    fn find_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(ApiKeySql::render(d).select_by_public_id))
                .bind(public_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            // MySQL's default collation compares text case-insensitively: only the exact id is
            // the key's id.
            let record = row.as_ref().map(record_from).transpose()?;
            Ok(record.filter(|r| r.public_id == public_id))
        })
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(ApiKeySql::render(d).select_by_id))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(record_from).transpose()
        })
    }

    fn touch_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            conn.query(sql(ApiKeySql::render(d).touch))
                .bind(at)
                .bind(at)
                .bind(id)
                .update()
                .await
                .map(|_| ())
                .map_err(|_| query_error())
        })
    }

    fn revoke<'a>(
        &'a self,
        id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = ApiKeySql::render_with(d, pg);
            let at = ts(now)?;
            let changed = match owner {
                Some((owner_type, owner_id)) => {
                    conn.query(sql(text.revoke_owned))
                        .bind(at)
                        .bind(at)
                        .bind(id)
                        .bind(owner_type)
                        .bind(owner_id)
                        .update()
                        .await
                }
                None => {
                    conn.query(sql(text.revoke))
                        .bind(at)
                        .bind(at)
                        .bind(id)
                        .update()
                        .await
                }
            }
            .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }

    fn revoke_for_owner<'a>(
        &'a self,
        owner_type: &'a str,
        owner_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = ApiKeySql::render_with(d, pg);
            let at = ts(now)?;
            let (lock, update) = (&text.lock_owner, &text.revoke_for_owner);
            conn.transaction_with_attempts(REVOKE_ATTEMPTS, async |tx| {
                // The lock is its own statement: a rotation holding the owner's key waits here
                // or has committed, so the UPDATE below (a fresh statement) sees its successor.
                if let Some(lock) = lock {
                    tx.query(sql(lock.clone()))
                        .bind(owner_type)
                        .bind(owner_id)
                        .select()
                        .await?;
                }
                let changed = tx
                    .query(sql(update.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(owner_type)
                    .bind(owner_id)
                    .update()
                    .await?;
                Ok(changed)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
        new_row: ApiKeyRecord,
    ) -> BoxFuture<'a, SpJwtResult<ApiKeyRotateOutcome>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = ApiKeySql::render_with(d, pg);
            let at = ts(now)?;
            let revoke = if owner.is_some() {
                &text.rotate_revoke_owned
            } else {
                &text.rotate_revoke
            };
            let (text, new_row) = (&text, &new_row);
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let mut query = tx
                    .query(sql(revoke.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(old_id)
                    .bind(at);
                if let Some((owner_type, owner_id)) = owner {
                    query = query.bind(owner_type).bind(owner_id);
                }
                // The conditional revoke names the one winner; it also holds the old row.
                if query.update().await? != 1 {
                    return Ok(ApiKeyRotateOutcome::Unavailable);
                }
                let taken = tx
                    .query(sql(text.public_id_exists.clone()))
                    .bind(new_row.public_id.as_str())
                    .select_one()
                    .await?;
                if taken.is_some() {
                    tx.query(sql(text.undo_revoke.clone()))
                        .bind(at)
                        .bind(old_id)
                        .update()
                        .await?;
                    return Ok(ApiKeyRotateOutcome::DuplicatePublicId);
                }
                bind_record(tx.query(sql(text.insert.clone())), new_row)
                    .map_err(|_| query_error())?
                    .statement()
                    .await?;
                Ok(ApiKeyRotateOutcome::Rotated)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }
}
