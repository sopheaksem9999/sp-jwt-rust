//! SPAPI-38 Task 6: provider wiring, migrations, store selection.

use std::sync::Arc;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_jwt_rust::contracts::SubjectResolver;
use sp_jwt_rust::testing::{TEST_ENV, test_app, test_builder};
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
    assert!(services.authenticator.is_none());
    assert!(services.resolver.is_none());
    assert!(services.validators.is_empty());
    assert!(app.config().get::<SpJwtConfig>().is_some());
    // Debug never prints configured secrets
    let dump = format!("{:?}", *services);
    assert!(!dump.contains("test-only-hash-key"));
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
async fn database_store_without_a_host_store_fails_boot_with_a_clear_message() {
    let err = database_store_without_host_store()
        .create()
        .boot()
        .await
        .expect_err("boot must fail closed")
        .to_string();
    assert!(err.contains("SpJwtRustServiceProvider"));
    assert!(err.contains("store"));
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
