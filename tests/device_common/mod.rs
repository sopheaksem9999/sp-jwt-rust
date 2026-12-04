//! Shared builders of the SPAPI-46 tests.
#![allow(dead_code)]

use std::cell::RefCell;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::Map;
use sp_jwt_rust::SpJwtRustServiceProvider;
use sp_jwt_rust::modules::devices::DeviceRecord;
use sp_jwt_rust::testing::test_builder;
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

pub fn device(n: u128) -> DeviceRecord {
    DeviceRecord {
        id: Uuid::from_u128(n).to_string(),
        public_id: Uuid::from_u128(n + 1_000_000).to_owned(),
        platform: "ios".into(),
        name: Some("Phone".into()),
        client_version: Some("1.2.3".into()),
        secret_hash: "ab".repeat(32),
        hash_key_id: Some("default".into()),
        metadata: Map::new(),
        attested_at: None,
        last_seen_at: Some(NOW - 100),
        revoked_at: None,
        created_at: NOW - 1000,
    }
}

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

/// An application over a file-backed SQLite database (WAL, busy timeout).
pub fn sqlite_app() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("devices.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

pub async fn migrated(app: &Application) {
    app.command("migrate").await.assert_successful();
}
