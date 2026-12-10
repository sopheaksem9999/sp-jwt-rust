//! [`SqlDeviceStore`]: devices and links over `laravel::db` (PostgreSQL, MySQL/MariaDB, SQLite).
//!
//! Every value is bound; table and column names are constants. A revoke is one conditional
//! `UPDATE ... WHERE id = ? AND revoked_at IS NULL` (`rows_affected == 1` names the winner).
//! `upsert_link` runs in one transaction that first reads the device row (`FOR UPDATE` on
//! PostgreSQL/MySQL) and refuses a revoked one, so a link cannot be added after a concurrent
//! revoke. User identifiers (`user_type`, `user_id`) compare exactly (`BINARY` on MySQL/MariaDB,
//! whose default collation is case-insensitive). Database errors become a fixed
//! `SpJwtError::Store` text.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::db::{AnyConnection, AnyQuery, AnyRow, Value};
use uuid::Uuid;

use super::{DeviceRecord, DeviceStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::store::sql::{
    ATTEMPTS, Dialect, PgSchema, PgSchemaCache, connect, get, json_map, opt_ts, read_ts, recover,
    required_ts, ts,
};

const DEVICES: &str = "sp_jwt_devices";
const LINKS: &str = "sp_jwt_device_users";
const LIST_CAP: usize = 500;
const DELETE_CHUNK: usize = 500;

const COLUMNS: [&str; 12] = [
    "id",
    "public_id",
    "platform",
    "name",
    "client_version",
    "secret_hash",
    "hash_key_id",
    "metadata",
    "attested_at",
    "last_seen_at",
    "revoked_at",
    "created_at",
];

fn query_error() -> SpJwtError {
    SpJwtError::Store("device store query failed".into())
}

fn sql(text: String) -> AssertSqlSafe<String> {
    AssertSqlSafe(text)
}

fn select(filter: &str) -> String {
    format!(
        "SELECT {} FROM {DEVICES} WHERE {filter}",
        COLUMNS.join(", ")
    )
}

/// The statements of the store rendered for one dialect (tests, diagnostics).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceSqlText {
    pub insert: String,
    pub select_by_id: String,
    pub select_by_public_id: String,
    pub touch: String,
    pub touch_attested: String,
    pub revoke: String,
    /// Reads the live device a link is added to (`FOR UPDATE` on PostgreSQL/MySQL).
    pub link_device: String,
    /// Params: `last_authenticated_at, updated_at, device_id, user_type, user_id`.
    pub link_update: String,
    pub link_insert: String,
    /// Params: `revoked_at, updated_at, device_id`.
    pub revoke_links: String,
    /// Params: `revoked_at, updated_at, device_id, user_type, user_id`.
    pub revoke_user_links: String,
    /// Params: `user_type, user_id, limit`.
    pub for_user: String,
    /// Params: `cutoff, cutoff, cutoff, limit`.
    pub prune: String,
}

impl DeviceSqlText {
    pub fn render(d: Dialect) -> Self {
        Self::render_with(d, PgSchema::empty())
    }

    pub(crate) fn render_with(d: Dialect, pg: &PgSchema) -> Self {
        let ph = |n| d.ph(n);
        let exact = |n| d.exact(n);
        let all: Vec<&str> = COLUMNS.iter().copied().chain(["updated_at"]).collect();
        let lock = if matches!(d, Dialect::Postgres | Dialect::Mysql) {
            " FOR UPDATE"
        } else {
            ""
        };
        let cols: Vec<String> = COLUMNS.iter().map(|c| format!("d.{c}")).collect();
        let revoke_links = format!(
            "UPDATE {LINKS} SET revoked_at = {}, updated_at = {} \
             WHERE device_id = {} AND revoked_at IS NULL",
            ph(1),
            ph(2),
            ph(3)
        );
        let link_cols = [
            "id",
            "device_id",
            "user_type",
            "user_id",
            "last_authenticated_at",
            "revoked_at",
            "created_at",
            "updated_at",
        ];
        Self {
            insert: format!(
                "INSERT INTO {DEVICES} ({}) VALUES ({})",
                all.join(", "),
                pg.list_cols(d, DEVICES, &all)
            ),
            select_by_id: select(&format!("id = {}", ph(1))),
            select_by_public_id: select(&format!("public_id = {}", ph(1))),
            touch: format!(
                "UPDATE {DEVICES} SET last_seen_at = {}, updated_at = {} WHERE id = {}",
                ph(1),
                ph(2),
                ph(3)
            ),
            touch_attested: format!(
                "UPDATE {DEVICES} SET last_seen_at = {}, attested_at = {}, updated_at = {} WHERE id = {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
            revoke: format!(
                "UPDATE {DEVICES} SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            ),
            link_device: format!(
                "SELECT id FROM {DEVICES} WHERE id = {} AND revoked_at IS NULL{lock}",
                ph(1)
            ),
            link_update: format!(
                "UPDATE {LINKS} SET last_authenticated_at = {}, revoked_at = NULL, updated_at = {} \
                 WHERE device_id = {} AND user_type = {} AND user_id = {}",
                ph(1),
                ph(2),
                ph(3),
                exact(4),
                pg.exact(d, LINKS, "user_id", 5)
            ),
            link_insert: format!(
                "INSERT INTO {LINKS} (id, device_id, user_type, user_id, last_authenticated_at, \
                 revoked_at, created_at, updated_at) VALUES ({})",
                pg.list_cols(d, LINKS, &link_cols)
            ),
            revoke_user_links: format!(
                "{revoke_links} AND user_type = {} AND user_id = {}",
                exact(4),
                pg.exact(d, LINKS, "user_id", 5)
            ),
            revoke_links,
            for_user: format!(
                "SELECT {} FROM {DEVICES} d JOIN {LINKS} u ON u.device_id = d.id \
                 WHERE u.user_type = {} AND u.user_id = {} AND u.revoked_at IS NULL \
                 AND d.revoked_at IS NULL \
                 ORDER BY CASE WHEN d.last_seen_at IS NULL THEN 1 ELSE 0 END, \
                 d.last_seen_at DESC, d.created_at DESC, d.id LIMIT {}",
                cols.join(", "),
                exact(1),
                pg.exact(d, LINKS, "user_id", 2),
                ph(3)
            ),
            prune: format!(
                "SELECT id FROM {DEVICES} WHERE last_seen_at < {} \
                 OR (last_seen_at IS NULL AND created_at < {}) \
                 OR (revoked_at IS NOT NULL AND revoked_at < {}) \
                 ORDER BY created_at, id LIMIT {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            ),
        }
    }

    /// `DELETE` of links, then devices, for `count` ids.
    pub fn delete(d: Dialect, count: usize) -> (String, String) {
        let ids = d.list(count);
        (
            format!("DELETE FROM {LINKS} WHERE device_id IN ({ids})"),
            format!("DELETE FROM {DEVICES} WHERE id IN ({ids})"),
        )
    }
}

/// Devices in `sp_jwt_devices` and links in `sp_jwt_device_users`.
#[derive(Debug, Clone)]
pub struct SqlDeviceStore {
    connection: Option<String>,
    pg_schema: PgSchemaCache,
    #[cfg(feature = "testing")]
    dialect: Option<Dialect>,
}

impl SqlDeviceStore {
    /// `None` uses the application's default connection. Queries run inside the application.
    pub fn new(connection: Option<&str>) -> Self {
        Self {
            connection: connection.map(str::to_owned),
            pg_schema: PgSchemaCache::new(),
            #[cfg(feature = "testing")]
            dialect: None,
        }
    }

    /// Tests only: render and run statements for `dialect` whatever the connection is.
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn with_dialect_for_tests(mut self, dialect: Dialect) -> Self {
        self.dialect = Some(dialect);
        self
    }

    pub fn render_sql(dialect: Dialect) -> DeviceSqlText {
        DeviceSqlText::render(dialect)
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

/// Row ids are uuids; anything else cannot exist in a table this crate created.
fn uuid_of(id: &str) -> Option<Uuid> {
    Uuid::parse_str(id).ok().filter(|u| u.to_string() == id)
}

fn record_from(row: &AnyRow) -> SpJwtResult<DeviceRecord> {
    Ok(DeviceRecord {
        id: get::<Uuid>(row, "id")?.to_string(),
        public_id: get(row, "public_id")?,
        platform: get(row, "platform")?,
        name: get(row, "name")?,
        client_version: get(row, "client_version")?,
        secret_hash: get(row, "secret_hash")?,
        hash_key_id: get(row, "hash_key_id")?,
        metadata: json_map(row, "metadata")?,
        attested_at: read_ts(row, "attested_at")?,
        last_seen_at: read_ts(row, "last_seen_at")?,
        revoked_at: read_ts(row, "revoked_at")?,
        created_at: required_ts(row, "created_at")?,
    })
}

fn bind_record<'q>(query: AnyQuery<'q>, id: Uuid, r: &DeviceRecord) -> SpJwtResult<AnyQuery<'q>> {
    Ok(query
        .bind(id)
        .bind(r.public_id)
        .bind(r.platform.clone())
        .bind(r.name.clone())
        .bind(r.client_version.clone())
        .bind(r.secret_hash.clone())
        .bind(r.hash_key_id.clone())
        .bind(Value::json(&r.metadata))
        .bind(opt_ts(r.attested_at)?)
        .bind(opt_ts(r.last_seen_at)?)
        .bind(opt_ts(r.revoked_at)?)
        .bind(ts(r.created_at)?)
        .bind(ts(r.created_at)?))
}

impl DeviceStore for SqlDeviceStore {
    fn insert<'a>(&'a self, r: DeviceRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let id = uuid_of(&r.id).ok_or_else(|| SpJwtError::Store("invalid device id".into()))?;
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            bind_record(
                conn.query(sql(DeviceSqlText::render_with(d, pg).insert)),
                id,
                &r,
            )?
            .statement()
            .await
            .map(|_| ())
            .map_err(|_| SpJwtError::Store("device store insert failed".into()))
        })
    }

    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>> {
        Box::pin(async move {
            let Some(id) = uuid_of(id) else {
                return Ok(None);
            };
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(DeviceSqlText::render(d).select_by_id))
                .bind(id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            row.as_ref().map(record_from).transpose()
        })
    }

    fn find_by_public_id<'a>(
        &'a self,
        public_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let row = conn
                .query(sql(DeviceSqlText::render(d).select_by_public_id))
                .bind(public_id)
                .select_one()
                .await
                .map_err(|_| query_error())?;
            // a uuid compares as a value, never as text: the stored id must be this uuid
            let record = row.as_ref().map(record_from).transpose()?;
            Ok(record.filter(|r| r.public_id == public_id))
        })
    }

    fn touch<'a>(
        &'a self,
        id: &'a str,
        last_seen_at: i64,
        attested_at: Option<i64>,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let Some(id) = uuid_of(id) else {
                return Ok(());
            };
            let (conn, d) = self.conn()?;
            let text = DeviceSqlText::render(d);
            let seen = ts(last_seen_at)?;
            let result = match attested_at {
                Some(at) => {
                    conn.query(sql(text.touch_attested))
                        .bind(seen)
                        .bind(ts(at)?)
                        .bind(seen)
                        .bind(id)
                        .update()
                        .await
                }
                None => {
                    conn.query(sql(text.touch))
                        .bind(seen)
                        .bind(seen)
                        .bind(id)
                        .update()
                        .await
                }
            };
            result.map(|_| ()).map_err(|_| query_error())
        })
    }

    fn revoke<'a>(&'a self, id: &'a str, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let Some(id) = uuid_of(id) else {
                return Ok(false);
            };
            let (conn, d) = self.conn()?;
            let at = ts(now)?;
            let changed = conn
                .query(sql(DeviceSqlText::render(d).revoke))
                .bind(at)
                .bind(at)
                .bind(id)
                .update()
                .await
                .map_err(|_| query_error())?;
            Ok(changed == 1)
        })
    }

    fn upsert_link<'a>(
        &'a self,
        device_id: &'a str,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let device = uuid_of(device_id).ok_or(SpJwtError::Unauthenticated)?;
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = DeviceSqlText::render_with(d, pg);
            let at = ts(now)?;
            let text = &text;
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                // The device must be live; reading it first (locked where rows can be locked)
                // makes a concurrent revoke either come before (refused here) or wait.
                if tx
                    .query(sql(text.link_device.clone()))
                    .bind(device)
                    .select_one()
                    .await?
                    .is_none()
                {
                    return Err(SpJwtError::Unauthenticated.into());
                }
                let updated = tx
                    .query(sql(text.link_update.clone()))
                    .bind(at)
                    .bind(at)
                    .bind(device)
                    .bind(user_type)
                    .bind(user_id)
                    .update()
                    .await?;
                if updated == 0 {
                    tx.query(sql(text.link_insert.clone()))
                        .bind(Uuid::new_v4())
                        .bind(device)
                        .bind(user_type)
                        .bind(user_id)
                        .bind(at)
                        .bind(None::<laravel::time::civil::DateTime>)
                        .bind(at)
                        .bind(at)
                        .statement()
                        .await?;
                }
                Ok(())
            })
            .await
            .map_err(|e| recover(&e))
        })
    }

    fn revoke_links<'a>(
        &'a self,
        device_id: &'a str,
        user: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let Some(device) = uuid_of(device_id) else {
                return Ok(0);
            };
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let text = DeviceSqlText::render_with(d, pg);
            let at = ts(now)?;
            match user {
                Some((user_type, user_id)) => {
                    conn.query(sql(text.revoke_user_links))
                        .bind(at)
                        .bind(at)
                        .bind(device)
                        .bind(user_type)
                        .bind(user_id)
                        .update()
                        .await
                }
                None => {
                    conn.query(sql(text.revoke_links))
                        .bind(at)
                        .bind(at)
                        .bind(device)
                        .update()
                        .await
                }
            }
            .map_err(|_| query_error())
        })
    }

    fn devices_for_user<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Vec<DeviceRecord>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let pg = self.pg_schema.get(&conn, d).await?;
            let rows = conn
                .query(sql(DeviceSqlText::render_with(d, pg).for_user))
                .bind(user_type)
                .bind(user_id)
                .bind(i64::try_from(LIST_CAP).unwrap_or(500))
                .select()
                .await
                .map_err(|_| query_error())?;
            rows.iter().map(record_from).collect()
        })
    }

    fn prune_candidates<'a>(
        &'a self,
        cutoff: i64,
        limit: u32,
    ) -> BoxFuture<'a, SpJwtResult<Vec<String>>> {
        Box::pin(async move {
            let (conn, d) = self.conn()?;
            let at = ts(cutoff)?;
            let rows = conn
                .query(sql(DeviceSqlText::render(d).prune))
                .bind(at)
                .bind(at)
                .bind(at)
                .bind(i64::from(limit))
                .select()
                .await
                .map_err(|_| query_error())?;
            rows.iter()
                .map(|row| get::<Uuid>(row, "id").map(|id| id.to_string()))
                .collect()
        })
    }

    fn delete<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let parsed: Vec<Uuid> = ids.iter().filter_map(|id| uuid_of(id)).collect();
            if parsed.is_empty() {
                return Ok(0);
            }
            let (conn, d) = self.conn()?;
            let chunks: Vec<((String, String), &[Uuid])> = parsed
                .chunks(DELETE_CHUNK)
                .map(|c| (DeviceSqlText::delete(d, c.len()), c))
                .collect();
            let chunks = &chunks;
            conn.transaction_with_attempts(ATTEMPTS, async |tx| {
                let mut deleted = 0;
                for ((links, devices), ids) in chunks {
                    let mut query = tx.query(sql(links.clone()));
                    for id in *ids {
                        query = query.bind(*id);
                    }
                    query.update().await?;
                    let mut query = tx.query(sql(devices.clone()));
                    for id in *ids {
                        query = query.bind(*id);
                    }
                    deleted += query.update().await?;
                }
                Ok(deleted)
            })
            .await
            .map_err(|e| recover(&e))
        })
    }
}
