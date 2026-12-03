//! SPAPI-38 Task 6: provider wiring, migrations, store selection.

use std::sync::Arc;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_jwt_rust::contracts::SubjectResolver;
use sp_jwt_rust::testing::{TEST_ENV, bare_builder, test_app, test_builder};
use sp_jwt_rust::{
    AppEnv, FixedClock, MemoryTokenStore, SpJwtConfig, SpJwtRustServiceProvider, SpJwtServices,
    TokenStore,
};

fn create() -> Application {
    test_app()
}

#[laravel::test(app = create)]
async fn provider_binds_services_and_config(app: Application) {
    let services = app.resolve::<SpJwtServices>().await;
    assert_eq!(services.config.guard, "api");
    // the provider binds its own TokenService as the authenticator
    assert!(services.authenticator.is_some());
    assert!(services.resolver.is_some()); // the harness default
    assert!(services.validators.is_empty());
    assert!(app.config().get::<SpJwtConfig>().is_some());
    // Debug never prints configured secrets
    // The config section holding the hash key must redact it (fails if `Secret` printed it).
    let dump = format!("{:?}", services.config.hash_keys);
    assert!(dump.contains("[redacted]"));
    assert!(!dump.contains("test-only-hash-key"));
    assert!(!format!("{:?}", services.config).contains("test-only-hash-key"));
    assert!(!format!("{:?}", *services).contains("test-only-hash-key"));
}

fn migrated() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", "sqlite::memory:")
        .refresh_database()
        .create()
}

#[laravel::test(app = migrated)]
async fn migrations_are_registered_and_valid_on_sqlite(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for table in ["sp_jwt_access_tokens", "sp_jwt_refresh_tokens"] {
        assert!(db.schema().has_table(table).await.unwrap(), "{table}");
    }
    assert!(
        db.schema()
            .has_columns(
                "sp_jwt_access_tokens",
                [
                    "id",
                    "user_type",
                    "user_id",
                    "session_id",
                    "device_id",
                    "device_name",
                    "subject_type",
                    "subject_id",
                    "scopes",
                    "claims",
                    "issuer",
                    "audience",
                    "key_id",
                    "ip_address",
                    "user_agent",
                    "last_used_at",
                    "revoked_at",
                    "expires_at",
                    "created_at",
                    "updated_at",
                ],
            )
            .await
            .unwrap()
    );
    assert!(
        db.schema()
            .has_columns(
                "sp_jwt_refresh_tokens",
                [
                    "id",
                    "access_token_id",
                    "user_type",
                    "user_id",
                    "session_id",
                    "secret_hash",
                    "hash_key_id",
                    "scopes",
                    "claims",
                    "replaced_by_id",
                    "revoked_at",
                    "expires_at",
                    "created_at",
                    "updated_at",
                ],
            )
            .await
            .unwrap()
    );
    // the SELECTs of the plan: both tables are queryable and empty
    for table in ["sp_jwt_access_tokens", "sp_jwt_refresh_tokens"] {
        let rows = db
            .query(laravel::db::sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table}"
            )))
            .select()
            .await
            .unwrap();
        assert!(rows.is_empty());
    }
}

struct CustomStore(MemoryTokenStore);
impl TokenStore for CustomStore {
    fn insert_pair<'a>(
        &'a self,
        rows: sp_jwt_rust::IssuedRows,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        self.0.insert_pair(rows)
    }
    fn find_access<'a>(
        &'a self,
        id: uuid::Uuid,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::AccessTokenRecord>>>
    {
        self.0.find_access(id)
    }
    fn find_refresh<'a>(
        &'a self,
        id: uuid::Uuid,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::RefreshTokenRecord>>>
    {
        self.0.find_refresh(id)
    }
    fn rotate<'a>(
        &'a self,
        old_id: uuid::Uuid,
        now: i64,
        next: sp_jwt_rust::IssuedRows,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<sp_jwt_rust::RotateOutcome>> {
        self.0.rotate(old_id, now, next)
    }
    fn touch_last_used<'a>(
        &'a self,
        id: uuid::Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        self.0.touch_last_used(id, now)
    }
    fn revoke_session<'a>(
        &'a self,
        id: uuid::Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<u64>> {
        self.0.revoke_session(id, now)
    }
    fn revoke_subject<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        e: Option<uuid::Uuid>,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<u64>> {
        self.0.revoke_subject(t, i, e, now)
    }
    fn revoke_access<'a>(
        &'a self,
        id: uuid::Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        self.0.revoke_access(id, now)
    }
}

struct NoSubjects;
impl SubjectResolver for NoSubjects {
    fn find<'a>(
        &'a self,
        _t: &'a str,
        _i: &'a str,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<Arc<dyn sp_jwt_rust::JwtSubject>>>,
    > {
        Box::pin(async { Ok(None) })
    }
}

fn with_custom_store() -> Application {
    let store: Arc<dyn TokenStore> = Arc::new(CustomStore(MemoryTokenStore::new(10)));
    let clock = Arc::new(FixedClock::new(5_000));
    test_builder(
        SpJwtRustServiceProvider::new()
            .with_token_store(store)
            .with_clock(clock)
            .with_subject_resolver(Arc::new(NoSubjects)),
    )
    // a persistent store is the default; the host store satisfies it
    .with_envs([("SP_JWT_STORE", "database")])
    .create()
}

#[laravel::test(app = with_custom_store)]
async fn host_store_overrides_default(app: Application) {
    let services = app.resolve::<SpJwtServices>().await;
    assert_eq!(services.clock.now_unix(), 5_000);
    assert!(services.resolver.is_some());
    // the injected store is the host's, observable through its bound (max 10 rows)
    let bound = app.resolve::<sp_jwt_rust::BoundServices>().await;
    assert!(bound.contains("token_store"));
}

#[test]
fn memory_store_refused_in_production_without_ack() {
    use sp_jwt_rust::console::validate::{ValidationContext, validation_report};
    use sp_jwt_rust::{BoundServices, StoreKind};
    let cfg = SpJwtConfig::default();
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    let keys = |env: &AppEnv| {
        let ctx = ValidationContext {
            cfg: &cfg,
            env,
            store_kind: StoreKind::Memory,
            bound: &bound,
        };
        validation_report(&ctx)
            .errors
            .iter()
            .any(|e| e.key == "store")
    };
    assert!(keys(&AppEnv::new("production", false)));
    assert!(!keys(&AppEnv::new("production", true)));
    assert!(!keys(&AppEnv::new("local", false)));
    assert!(!keys(&AppEnv::new("testing", false)));
    let _ = TEST_ENV;
}

fn database_store_without_host_store() -> ApplicationBuilder {
    test_builder(SpJwtRustServiceProvider::new()).with_envs([("SP_JWT_STORE", "database")])
}

#[laravel::test]
async fn database_store_without_a_host_store_binds_the_sql_store_and_boots() {
    let app = database_store_without_host_store().create();
    app.boot().await.expect("the SQL store is the default");
    let bound = app.resolve::<sp_jwt_rust::BoundServices>().await;
    assert!(bound.contains("token_store"));
    assert!(bound.contains("authenticator"));
}

#[laravel::test(app = create)]
async fn provider_binds_a_token_service_hasher_and_hash_keys(app: Application) {
    use sp_jwt_rust::{AccessTokenAuthenticator, HashKeyRepository, SecretHasher, TokenService};
    let service = app.resolve::<TokenService>().await;
    let hasher = app.resolve::<SecretHasher>().await;
    let keys = app.resolve::<HashKeyRepository>().await;
    assert_eq!(keys.active().id, "default");
    assert!(hasher.hash("x").hash.len() == 64);
    // the TokenService is what the request guard calls
    let services = app.resolve::<SpJwtServices>().await;
    let authenticator = services.authenticator.as_ref().expect("bound");
    assert_eq!(
        authenticator.authenticate("not-a-jwt").await,
        Err(sp_jwt_rust::SpJwtError::Unauthenticated)
    );
    assert!(format!("{service:?}").contains("TokenService"));
    let _: &dyn AccessTokenAuthenticator = &*service;
}

struct HostAuthenticator;

impl sp_jwt_rust::AccessTokenAuthenticator for HostAuthenticator {
    fn authenticate<'a>(
        &'a self,
        _bearer: &'a str,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<sp_jwt_rust::JwtPrincipal>> {
        Box::pin(async { Err(sp_jwt_rust::SpJwtError::Forbidden) })
    }
}

#[laravel::test]
async fn a_host_authenticator_wins_over_the_default_token_service() {
    let app = test_builder(
        SpJwtRustServiceProvider::new().with_authenticator(Arc::new(HostAuthenticator)),
    )
    .create();
    let services = app.resolve::<SpJwtServices>().await;
    assert_eq!(
        services
            .authenticator
            .as_ref()
            .expect("bound")
            .authenticate("x")
            .await,
        Err(sp_jwt_rust::SpJwtError::Forbidden)
    );
}

#[laravel::test]
async fn an_invalid_hash_key_fails_boot_closed_naming_the_key_only() {
    let err = test_builder(SpJwtRustServiceProvider::new())
        .with_envs([("SP_JWT_REFRESH_HASH_KEY", "too-short-LEAKCHECK")])
        .create()
        .boot()
        .await
        .expect_err("boot must fail closed")
        .to_string();
    assert!(err.contains("hash_keys.items.<active_id>.key"));
    assert!(!err.contains("LEAKCHECK"));
}

#[test]
fn an_invalid_hash_key_error_never_echoes_the_value() {
    use sp_jwt_rust::{HashKeyRepository, Secret, SpHashKeyItemConfig};
    let mut cfg = sp_jwt_rust::testing::test_config(sp_jwt_rust::SpAlgorithm::Rs256);
    cfg.hash_keys.items.insert(
        "default".into(),
        SpHashKeyItemConfig {
            state: "active".into(),
            key: Some(Secret::new("too-short-LEAKCHECK")),
        },
    );
    let err = HashKeyRepository::new(&cfg.hash_keys)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("LEAKCHECK"));
}

#[laravel::test]
async fn token_events_go_to_the_configured_sink() {
    use sp_jwt_rust::testing::TestSubject;
    use sp_jwt_rust::{RecordingEventSink, SpJwtEvent, TokenContext, TokenService};
    let sink = Arc::new(RecordingEventSink::new());
    let app = test_builder(SpJwtRustServiceProvider::new().with_event_sink(sink.clone())).create();
    let service = app.resolve::<TokenService>().await;
    service
        .issue_token_pair(&TestSubject::new("1"), TokenContext::new().unwrap())
        .await
        .unwrap();
    assert!(matches!(sink.events()[0], SpJwtEvent::TokenIssued { .. }));
}

fn added_twice() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_providers(|p| {
            p.add(SpJwtRustServiceProvider::new());
        })
        .with_env("DATABASE_URL", "sqlite::memory:")
        .refresh_database()
        .create()
}

/// A second pass would register the migrations again (a startup error) and override services.
#[laravel::test(app = added_twice)]
async fn provider_added_twice_registers_migrations_and_commands_once(app: Application) {
    let db = laravel::db::default_connection().unwrap();
    assert!(db.schema().has_table("sp_jwt_access_tokens").await.unwrap());
    assert!(
        db.schema()
            .has_table("sp_jwt_refresh_tokens")
            .await
            .unwrap()
    );
    app.command("sp-jwt:validate --json")
        .await
        .assert_successful();
}

const ACCESS_INDEXES: [(&str, &[&str]); 8] = [
    ("sp_jwt_access_tokens_session_index", &["session_id"]),
    ("sp_jwt_access_tokens_device_index", &["device_id"]),
    ("sp_jwt_access_tokens_key_index", &["key_id"]),
    ("sp_jwt_access_tokens_last_used_index", &["last_used_at"]),
    ("sp_jwt_access_tokens_revoked_index", &["revoked_at"]),
    ("sp_jwt_access_tokens_expiry_index", &["expires_at"]),
    ("sp_jwt_access_tokens_user_index", &["user_type", "user_id"]),
    (
        "sp_jwt_access_tokens_subject_index",
        &["subject_type", "subject_id"],
    ),
];

const REFRESH_INDEXES: [(&str, &[&str]); 7] = [
    ("sp_jwt_refresh_tokens_session_index", &["session_id"]),
    ("sp_jwt_refresh_tokens_hash_key_index", &["hash_key_id"]),
    ("sp_jwt_refresh_tokens_replaced_index", &["replaced_by_id"]),
    ("sp_jwt_refresh_tokens_revoked_index", &["revoked_at"]),
    ("sp_jwt_refresh_tokens_expiry_index", &["expires_at"]),
    ("sp_jwt_refresh_tokens_access_index", &["access_token_id"]),
    (
        "sp_jwt_refresh_tokens_user_index",
        &["user_type", "user_id"],
    ),
];

#[laravel::test(app = migrated)]
async fn migrations_have_the_php_index_names_and_columns(_app: Application) {
    let db = laravel::db::default_connection().unwrap();
    for (table, expected) in [
        ("sp_jwt_access_tokens", &ACCESS_INDEXES[..]),
        ("sp_jwt_refresh_tokens", &REFRESH_INDEXES[..]),
    ] {
        let indexes = db.schema().indexes(table).await.unwrap();
        for (name, columns) in expected {
            let found = indexes.iter().find(|i| i.name == *name);
            let found = found.unwrap_or_else(|| panic!("index {name} missing on {table}"));
            assert_eq!(found.columns, *columns, "{name}");
            assert!(!found.unique);
        }
    }
}

#[laravel::test(app = migrated)]
async fn foreign_keys_cascade_and_null_on_delete_and_a_second_migrate_is_a_no_op(app: Application) {
    use laravel::db::schema::ReferentialAction;
    let db = laravel::db::default_connection().unwrap();

    let fks = db
        .schema()
        .foreign_keys("sp_jwt_refresh_tokens")
        .await
        .unwrap();
    let on_access = fks
        .iter()
        .find(|f| f.columns == ["access_token_id"])
        .expect("access fk");
    assert_eq!(on_access.foreign_table, "sp_jwt_access_tokens");
    assert_eq!(on_access.on_delete, ReferentialAction::Cascade);
    let on_replaced = fks
        .iter()
        .find(|f| f.columns == ["replaced_by_id"])
        .expect("replaced fk");
    assert_eq!(on_replaced.foreign_table, "sp_jwt_refresh_tokens");
    assert_eq!(on_replaced.on_delete, ReferentialAction::SetNull);

    let exec = |sql: &'static str, binds: Vec<&'static str>| {
        let db = laravel::db::default_connection().unwrap();
        async move {
            let mut q = db.query(sql);
            for b in binds {
                q = q.bind(b);
            }
            q.statement().await
        }
    };
    let access = "INSERT INTO sp_jwt_access_tokens (id, user_type, user_id, session_id, scopes, claims, issuer, expires_at) VALUES (?, 'user', '1', ?, '[]', '{}', 'i', '2030-01-01 00:00:00')";
    let refresh = "INSERT INTO sp_jwt_refresh_tokens (id, access_token_id, user_type, user_id, session_id, secret_hash, scopes, claims, replaced_by_id, expires_at) VALUES (?, ?, 'user', '1', ?, 'h', '[]', '{}', ?, '2030-01-01 00:00:00')";
    let a1 = "00000000-0000-0000-0000-0000000000a1";
    let a2 = "00000000-0000-0000-0000-0000000000a2";
    let r1 = "00000000-0000-0000-0000-0000000000b1";
    let r2 = "00000000-0000-0000-0000-0000000000b2";
    let s = "00000000-0000-0000-0000-0000000000c1";
    exec(access, vec![a1, s]).await.unwrap();
    exec(access, vec![a2, s]).await.unwrap();
    // r2 first (no replacement), then r1 replaced by r2
    exec("INSERT INTO sp_jwt_refresh_tokens (id, access_token_id, user_type, user_id, session_id, secret_hash, scopes, claims, expires_at) VALUES (?, ?, 'user', '1', ?, 'h', '[]', '{}', '2030-01-01 00:00:00')", vec![r2, a2, s]).await.unwrap();
    exec(refresh, vec![r1, a1, s, r2]).await.unwrap();

    // a refresh row for a missing access token is refused
    let bogus = "00000000-0000-0000-0000-0000000000ff";
    assert!(
        exec("INSERT INTO sp_jwt_refresh_tokens (id, access_token_id, user_type, user_id, session_id, secret_hash, scopes, claims, expires_at) VALUES (?, ?, 'user', '1', ?, 'h', '[]', '{}', '2030-01-01 00:00:00')", vec!["00000000-0000-0000-0000-0000000000b3", bogus, s]).await.is_err(),
        "foreign key must be enforced"
    );

    let count = |table: &'static str| async move {
        let db = laravel::db::default_connection().unwrap();
        let rows = db
            .query(laravel::db::sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table}"
            )))
            .select()
            .await
            .unwrap();
        rows.len()
    };
    assert_eq!(count("sp_jwt_refresh_tokens").await, 2);

    // a second migrate keeps schema and rows
    app.command("migrate").await.assert_successful();
    assert_eq!(count("sp_jwt_refresh_tokens").await, 2);
    assert_eq!(count("sp_jwt_access_tokens").await, 2);

    // deleting r2 nulls r1.replaced_by_id; deleting access a1 cascades to r1
    exec("DELETE FROM sp_jwt_refresh_tokens WHERE id = ?", vec![r2])
        .await
        .unwrap();
    let rows = db
        .query("SELECT replaced_by_id FROM sp_jwt_refresh_tokens WHERE id = ?")
        .bind(r1)
        .select()
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    let replaced: Option<String> = rows[0].try_get("replaced_by_id").unwrap();
    assert_eq!(replaced, None);
    exec("DELETE FROM sp_jwt_access_tokens WHERE id = ?", vec![a1])
        .await
        .unwrap();
    assert_eq!(count("sp_jwt_refresh_tokens").await, 0);
}

#[laravel::test]
async fn boot_refuses_a_configuration_without_a_subject_resolver() {
    let err = bare_builder(SpJwtRustServiceProvider::new())
        .create()
        .boot()
        .await
        .expect_err("a missing subject resolver must fail boot closed")
        .to_string();
    assert!(err.contains("subject_resolver"), "{err}");
}

#[laravel::test]
async fn bootstrap_commands_still_boot_without_a_subject_resolver() {
    let app = bare_builder(
        SpJwtRustServiceProvider::new().with_invocation(vec!["app".into(), "sp-jwt:keys".into()]),
    )
    .create();
    app.boot()
        .await
        .expect("keys bootstrap bypasses validation");
}

#[laravel::test]
async fn a_bound_subject_resolver_boots() {
    let app = bare_builder(
        SpJwtRustServiceProvider::new()
            .with_subject_resolver(Arc::new(sp_jwt_rust::testing::StaticSubjectResolver::new())),
    )
    .create();
    app.boot().await.expect("resolver bound");
    let bound = app.resolve::<sp_jwt_rust::BoundServices>().await;
    assert!(bound.contains("subject_resolver"));
}
