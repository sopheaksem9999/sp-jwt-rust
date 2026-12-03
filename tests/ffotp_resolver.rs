//! SPAPI-43 Task 4: `DefaultFirstFactorUserResolver` against a real SQLite database.

mod ffotp_common;

use std::cell::RefCell;
use std::sync::Arc;

use ffotp_common::base_cfg;
use laravel::foundation::Application;
use sp_jwt_rust::modules::first_factor::{DefaultFirstFactorUserResolver, FirstFactorUserResolver};
use sp_jwt_rust::modules::otp::OtpDestination;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{SpFirstFactorOtpConfig, SpJwtRustServiceProvider};

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("users.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

async fn exec(sql: &str) {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .statement()
        .await
        .unwrap();
}

async fn rows(sql: &str) -> Vec<laravel::db::AnyRow> {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .select()
        .await
        .unwrap()
}

async fn setup() {
    exec(
        "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE, \
         phone TEXT UNIQUE, type TEXT, email_verified_at TEXT, phone_verified_at TEXT)",
    )
    .await;
}

fn cfg(table: &str) -> SpFirstFactorOtpConfig {
    let mut c = base_cfg();
    c.user_model = Some(table.to_owned());
    c
}

fn resolver(table: &str) -> DefaultFirstFactorUserResolver {
    DefaultFirstFactorUserResolver::new(&cfg(table), None).expect("resolver")
}

fn email(addr: &str) -> OtpDestination {
    OtpDestination::email(addr)
}

fn phone(number: &str) -> OtpDestination {
    OtpDestination::phone(number, "sms")
}

#[laravel::test(app = create)]
async fn default_resolver_resolves_by_phone_and_email_columns_with_normalized_values(
    _app: Application,
) {
    setup().await;
    exec("INSERT INTO users (email, phone) VALUES ('ann@example.com', '+85512345678'), ('bob@example.com', NULL)").await;
    let r = resolver("users");
    let ann = r
        .resolve(&email("  ANN@Example.com "), "login")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (ann.jwt_subject_id().as_str(), ann.jwt_subject_type()),
        ("1", "user")
    );
    let by_phone = r
        .resolve(&phone("+855 12 345 678"), "login")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_phone.jwt_subject_id(), "1");
    let bob = r
        .resolve(&email("bob@example.com"), "login")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob.jwt_subject_id(), "2");
    assert!(
        r.resolve(&email("nobody@example.com"), "login")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        r.resolve(&email("   "), "login").await.unwrap().is_none(),
        "an empty address matches nobody"
    );
    assert!(r.resolve(&phone(""), "login").await.unwrap().is_none());
}

#[laravel::test(app = create)]
async fn default_resolver_creates_with_requested_type_column_and_re_resolves_on_unique_violation(
    _app: Application,
) {
    setup().await;
    let r = resolver("users");
    let made = r
        .create(&email("New@Example.com"), "signup", Some("customer"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(made.jwt_subject_id(), "1");
    let stored = rows("SELECT email, type FROM users").await;
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].try_get::<String>("email").unwrap(),
        "new@example.com"
    );
    assert_eq!(stored[0].try_get::<String>("type").unwrap(), "customer");
    // no requested type: the column is left to its default
    let plain = r
        .create(&phone("+85599000111"), "signup", None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(plain.jwt_subject_id(), "2");
    // a duplicate (unique violation) resolves to the existing user
    let again = r
        .create(&email("new@example.com"), "signup", Some("other"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(again.jwt_subject_id(), "1");
    assert_eq!(rows("SELECT id FROM users").await.len(), 2);
    assert!(
        r.create(&email(" "), "signup", None)
            .await
            .unwrap()
            .is_none()
    );
}

#[laravel::test(app = create)]
async fn concurrent_creates_of_one_destination_make_one_user(_app: Application) {
    setup().await;
    let r = Arc::new(resolver("users"));
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let r = r.clone();
            laravel::task::spawn(async move {
                let dest = email("race@example.com");
                r.create(&dest, "signup", None)
                    .await
                    .unwrap()
                    .unwrap()
                    .jwt_subject_id()
            })
        })
        .collect();
    let mut ids = std::collections::HashSet::new();
    for t in tasks {
        ids.insert(t.await.unwrap());
    }
    assert_eq!(ids.len(), 1);
    assert_eq!(rows("SELECT id FROM users").await.len(), 1);
}

#[laravel::test(app = create)]
async fn missing_column_or_unmapped_channel_resolves_to_none(_app: Application) {
    setup().await;
    exec("INSERT INTO users (email, phone) VALUES ('ann@example.com', '+85512345678')").await;
    // the channel's column is not mapped
    let mut c = cfg("users");
    c.destination_columns.remove("phone");
    let r = DefaultFirstFactorUserResolver::new(&c, None).unwrap();
    assert!(
        r.resolve(&phone("+85512345678"), "login")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        r.create(&phone("+85500000000"), "login", None)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        r.resolve(&email("ann@example.com"), "login")
            .await
            .unwrap()
            .is_some()
    );
    // the mapped column does not exist in the table
    let mut c = cfg("users");
    c.destination_columns
        .insert("phone".into(), "mobile".into());
    let r = DefaultFirstFactorUserResolver::new(&c, None).unwrap();
    assert!(
        r.resolve(&phone("+85512345678"), "login")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        r.create(&phone("+85500000000"), "login", None)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(rows("SELECT id FROM users").await.len(), 1);
}

#[test]
fn hostile_table_or_column_names_fail_construction() {
    let long = "a".repeat(65);
    for bad in [
        "users; DROP TABLE x",
        "a b",
        "",
        &long,
        "1users",
        "us-ers",
        "users\"",
        "us`ers",
        "ü",
    ] {
        let err = DefaultFirstFactorUserResolver::new(&cfg(bad), None).unwrap_err();
        assert!(
            err.to_string().contains("first_factor_otp.user_model"),
            "{err}"
        );
        assert!(
            !err.to_string().contains("DROP"),
            "the value is never echoed: {err}"
        );
        // an empty destination column means "channel not mapped" (as PHP); anything else is checked
        let mut c = cfg("users");
        c.destination_columns.insert("email".into(), bad.to_owned());
        assert_eq!(
            DefaultFirstFactorUserResolver::new(&c, None).is_err(),
            !bad.is_empty(),
            "{bad:?}"
        );
        let mut c = cfg("users");
        c.requested_type_column = bad.to_owned();
        assert!(
            DefaultFirstFactorUserResolver::new(&c, None).is_err(),
            "{bad:?}"
        );
    }
    // not configured at all
    let mut c = base_cfg();
    c.user_model = None;
    assert!(DefaultFirstFactorUserResolver::new(&c, None).is_err());
    // a name of exactly 64 characters is fine
    DefaultFirstFactorUserResolver::new(&cfg(&"a".repeat(64)), None).unwrap();
}

#[laravel::test(app = create)]
async fn mark_destination_verified_sets_column_only_when_present(_app: Application) {
    setup().await;
    exec("CREATE TABLE people (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT, phone TEXT, type TEXT)").await;
    exec("INSERT INTO users (email, phone) VALUES ('ann@example.com', '+85512345678')").await;
    exec("INSERT INTO people (email, phone) VALUES ('ann@example.com', '+85512345678')").await;
    let r = resolver("users");
    let ann = r
        .resolve(&email("ann@example.com"), "login")
        .await
        .unwrap()
        .unwrap();
    r.mark_destination_verified(ann.as_ref(), "email")
        .await
        .unwrap();
    let row = &rows("SELECT email_verified_at, phone_verified_at FROM users").await[0];
    assert!(
        row.try_get::<Option<String>>("email_verified_at")
            .unwrap()
            .is_some()
    );
    assert!(
        row.try_get::<Option<String>>("phone_verified_at")
            .unwrap()
            .is_none(),
        "only the proved channel"
    );
    r.mark_destination_verified(ann.as_ref(), "sms")
        .await
        .unwrap();
    let row = &rows("SELECT phone_verified_at FROM users").await[0];
    assert!(
        row.try_get::<Option<String>>("phone_verified_at")
            .unwrap()
            .is_some()
    );
    // a table without the columns: nothing happens, no error
    let people = resolver("people");
    let ann = people
        .resolve(&email("ann@example.com"), "login")
        .await
        .unwrap()
        .unwrap();
    people
        .mark_destination_verified(ann.as_ref(), "email")
        .await
        .unwrap();
    people
        .mark_destination_verified(ann.as_ref(), "sms")
        .await
        .unwrap();
}

#[laravel::test(app = create)]
async fn values_are_bound_not_interpolated(_app: Application) {
    setup().await;
    exec("INSERT INTO users (email, phone) VALUES ('ann@example.com', '+85512345678')").await;
    let r = resolver("users");
    for hostile in [
        "x' OR '1'='1",
        "ann@example.com' --",
        "'; DROP TABLE users; --",
    ] {
        assert!(
            r.resolve(&email(hostile), "login").await.unwrap().is_none(),
            "{hostile}"
        );
    }
    // creating with a hostile value stores it literally
    let made = r
        .create(
            &email("a'; DELETE FROM users; --@x.co"),
            "signup",
            Some("t'); DROP TABLE users; --"),
        )
        .await
        .unwrap();
    assert!(made.is_some());
    let stored = rows("SELECT email, type FROM users ORDER BY id").await;
    assert_eq!(stored.len(), 2, "the table is intact");
    assert_eq!(
        stored[1].try_get::<String>("type").unwrap(),
        "t'); DROP TABLE users; --"
    );
}

#[laravel::test(app = create)]
async fn string_primary_keys_resolve_and_are_marked_verified(_app: Application) {
    exec("CREATE TABLE members (id TEXT PRIMARY KEY, email TEXT, phone TEXT, email_verified_at TEXT)").await;
    exec("INSERT INTO members (id, email) VALUES ('0192f0aa-7c00-7000-8000-000000000001', 'ann@example.com'), ('0192f0aa-7c00-7000-8000-000000000002', 'bob@example.com')").await;
    let r = resolver("members");
    let bob = r
        .resolve(&email("bob@example.com"), "login")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bob.jwt_subject_id(), "0192f0aa-7c00-7000-8000-000000000002");
    r.mark_destination_verified(bob.as_ref(), "email")
        .await
        .unwrap();
    let marked = rows("SELECT email, email_verified_at FROM members ORDER BY id").await;
    assert!(
        marked[0]
            .try_get::<Option<String>>("email_verified_at")
            .unwrap()
            .is_none()
    );
    assert!(
        marked[1]
            .try_get::<Option<String>>("email_verified_at")
            .unwrap()
            .is_some()
    );
}

// Review M7: identifiers are quoted (reserved words work) and the duplicate tie-break is numeric.
#[laravel::test(app = create)]
async fn reserved_word_table_and_columns_are_quoted(_app: Application) {
    exec(
        "CREATE TABLE \"order\" (id INTEGER PRIMARY KEY AUTOINCREMENT, \"group\" TEXT, \
         phone TEXT, \"select\" TEXT, email_verified_at TEXT)",
    )
    .await;
    exec("INSERT INTO \"order\" (\"group\") VALUES ('ann@example.com')").await;
    let mut c = cfg("order");
    c.destination_columns
        .insert("email".to_owned(), "group".to_owned());
    c.requested_type_column = "select".to_owned();
    let r = DefaultFirstFactorUserResolver::new(&c, None).unwrap();
    let found = r
        .resolve(&email("ann@example.com"), "login")
        .await
        .unwrap()
        .expect("found through quoted identifiers");
    assert_eq!(found.jwt_subject_id(), "1");
    let created = r
        .create(&email("bob@example.com"), "login", Some("admin"))
        .await
        .unwrap()
        .expect("created");
    r.mark_destination_verified(created.as_ref(), "email")
        .await
        .unwrap();
    let all = rows("SELECT \"select\", email_verified_at FROM \"order\" WHERE id = 2").await;
    assert_eq!(all[0].try_get::<String>("select").unwrap(), "admin");
    assert!(
        all[0]
            .try_get::<Option<String>>("email_verified_at")
            .unwrap()
            .is_some()
    );
}

#[laravel::test(app = create)]
async fn duplicate_addresses_resolve_to_the_numerically_lowest_id(_app: Application) {
    exec("CREATE TABLE dupes (id INTEGER PRIMARY KEY, email TEXT, phone TEXT)").await;
    for id in [10, 9, 100] {
        exec(&format!(
            "INSERT INTO dupes (id, email) VALUES ({id}, 'ann@example.com')"
        ))
        .await;
    }
    let found = resolver("dupes")
        .resolve(&email("ann@example.com"), "login")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.jwt_subject_id(), "9");
}
