//! SPAPI-46 Task 3: `DeviceStore` (memory and SQLite share every scenario), the subject
//! resolvers, the migration and the rendered PostgreSQL / MySQL statements.

mod device_common;

use std::sync::Arc;

use device_common::*;
use laravel::foundation::Application;
use sp_jwt_rust::modules::devices::{
    ChainedSubjectResolver, DeviceRecord, DeviceStore, DeviceSubject, DeviceSubjectResolver,
    MemoryDeviceStore, SqlDeviceStore,
};
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject};
use sp_jwt_rust::{BoxFuture, Dialect, JwtSubject, SpJwtError, SpJwtResult, SubjectResolver};
use uuid::Uuid;

async fn roundtrip_and_debug_hides_secret_hash(s: &dyn DeviceStore) {
    let mut d = device(1);
    d.metadata
        .insert("k".into(), serde_json::json!({"a": [1, "é"]}));
    d.attested_at = Some(NOW - 5);
    s.insert(d.clone()).await.unwrap();
    assert_eq!(s.find(&d.id).await.unwrap(), Some(d.clone()));
    assert_eq!(
        s.find_by_public_id(d.public_id).await.unwrap(),
        Some(d.clone())
    );
    assert_eq!(
        s.find(&Uuid::from_u128(99).to_string()).await.unwrap(),
        None
    );
    assert_eq!(s.find("not-an-id").await.unwrap(), None);
    assert_eq!(
        s.find_by_public_id(Uuid::from_u128(98)).await.unwrap(),
        None
    );
    let debug = format!("{d:?}");
    assert!(!debug.contains(&d.secret_hash) && debug.contains("[redacted]"));
    let json = serde_json::to_string(&d).unwrap();
    assert!(!json.contains(&d.secret_hash) && !json.contains("secret_hash"));
    // optional columns stay empty
    let mut bare = device(2);
    bare.name = None;
    bare.client_version = None;
    bare.hash_key_id = None;
    bare.last_seen_at = None;
    s.insert(bare.clone()).await.unwrap();
    assert_eq!(s.find(&bare.id).await.unwrap(), Some(bare));
}

async fn duplicate_public_id_is_rejected(s: &dyn DeviceStore) {
    let a = device(1);
    s.insert(a.clone()).await.unwrap();
    let mut b = device(2);
    b.public_id = a.public_id;
    assert!(matches!(s.insert(b).await, Err(SpJwtError::Store(_))));
    assert!(matches!(s.insert(a).await, Err(SpJwtError::Store(_))));
}

async fn touch_keeps_attested_at_when_none(s: &dyn DeviceStore) {
    let mut d = device(1);
    d.attested_at = Some(NOW - 50);
    s.insert(d.clone()).await.unwrap();
    s.touch(&d.id, NOW, None).await.unwrap();
    let after = s.find(&d.id).await.unwrap().unwrap();
    assert_eq!(
        (after.last_seen_at, after.attested_at),
        (Some(NOW), Some(NOW - 50))
    );
    s.touch(&d.id, NOW + 1, Some(NOW + 1)).await.unwrap();
    let after = s.find(&d.id).await.unwrap().unwrap();
    assert_eq!(
        (after.last_seen_at, after.attested_at),
        (Some(NOW + 1), Some(NOW + 1))
    );
    // an unknown id is a no-op
    s.touch(&Uuid::from_u128(77).to_string(), NOW, None)
        .await
        .unwrap();
}

async fn revoke_is_idempotent_and_reports_first_time_only(s: &dyn DeviceStore) {
    let d = device(1);
    s.insert(d.clone()).await.unwrap();
    assert!(s.revoke(&d.id, NOW).await.unwrap());
    assert!(!s.revoke(&d.id, NOW + 9).await.unwrap());
    let row = s.find(&d.id).await.unwrap().unwrap();
    assert_eq!(row.revoked_at, Some(NOW), "the first revoke time stays");
    assert!(row.is_revoked());
    assert!(
        !s.revoke(&Uuid::from_u128(5).to_string(), NOW)
            .await
            .unwrap()
    );
}

async fn revoke_has_one_winner_under_contention(s: Arc<dyn DeviceStore>, in_app: bool) {
    let d = device(1);
    s.insert(d.clone()).await.unwrap();
    let mut handles = Vec::new();
    for _ in 0..20 {
        let (s, id) = (s.clone(), d.id.clone());
        let job = async move { s.revoke(&id, NOW).await.unwrap() };
        handles.push(if in_app {
            laravel::task::spawn(job)
        } else {
            tokio::spawn(job)
        });
    }
    let mut winners = 0;
    for h in handles {
        winners += usize::from(h.await.unwrap());
    }
    assert_eq!(winners, 1);
}

async fn upsert_link_twice_keeps_one_row_and_clears_revoked_at(s: &dyn DeviceStore) {
    let d = device(1);
    s.insert(d.clone()).await.unwrap();
    s.upsert_link(&d.id, "user", "7", NOW).await.unwrap();
    s.upsert_link(&d.id, "user", "7", NOW + 1).await.unwrap();
    assert_eq!(s.devices_for_user("user", "7").await.unwrap().len(), 1);
    assert_eq!(
        s.revoke_links(&d.id, Some(("user", "7")), NOW + 2)
            .await
            .unwrap(),
        1
    );
    assert!(s.devices_for_user("user", "7").await.unwrap().is_empty());
    // linking again revives the same row
    s.upsert_link(&d.id, "user", "7", NOW + 3).await.unwrap();
    assert_eq!(s.devices_for_user("user", "7").await.unwrap().len(), 1);
    assert_eq!(
        s.revoke_links(&d.id, None, NOW + 4).await.unwrap(),
        1,
        "one live row"
    );
    assert_eq!(s.revoke_links(&d.id, None, NOW + 5).await.unwrap(), 0);
}

async fn upsert_link_refuses_a_revoked_or_unknown_device(s: &dyn DeviceStore) {
    let d = device(1);
    s.insert(d.clone()).await.unwrap();
    s.revoke(&d.id, NOW).await.unwrap();
    assert!(matches!(
        s.upsert_link(&d.id, "user", "7", NOW).await,
        Err(SpJwtError::Unauthenticated)
    ));
    assert!(matches!(
        s.upsert_link(&Uuid::from_u128(5).to_string(), "user", "7", NOW)
            .await,
        Err(SpJwtError::Unauthenticated)
    ));
    assert!(s.devices_for_user("user", "7").await.unwrap().is_empty());
}

async fn links_compare_user_identifiers_exactly(s: &dyn DeviceStore) {
    let d = device(1);
    s.insert(d.clone()).await.unwrap();
    s.upsert_link(&d.id, "user", "Acme", NOW).await.unwrap();
    s.upsert_link(&d.id, "user", "acme", NOW).await.unwrap();
    assert_eq!(
        s.revoke_links(&d.id, Some(("user", "ACME")), NOW)
            .await
            .unwrap(),
        0
    );
    assert_eq!(s.devices_for_user("user", "ACME").await.unwrap().len(), 0);
    assert_eq!(
        s.revoke_links(&d.id, Some(("user", "acme")), NOW)
            .await
            .unwrap(),
        1
    );
    assert_eq!(s.devices_for_user("user", "Acme").await.unwrap().len(), 1);
    assert_eq!(
        s.revoke_links(&d.id, Some(("User", "Acme")), NOW)
            .await
            .unwrap(),
        0
    );
}

async fn devices_for_user_hides_revoked_and_orders_by_last_seen(s: &dyn DeviceStore) {
    let (mut a, mut b, mut c, mut never, revoked_dev, revoked_link) = (
        device(1),
        device(2),
        device(3),
        device(4),
        device(5),
        device(6),
    );
    a.last_seen_at = Some(NOW - 300);
    b.last_seen_at = Some(NOW - 10);
    c.last_seen_at = Some(NOW - 100);
    never.last_seen_at = None;
    for d in [&a, &b, &c, &never, &revoked_dev, &revoked_link] {
        s.insert((*d).clone()).await.unwrap();
        s.upsert_link(&d.id, "user", "7", NOW).await.unwrap();
    }
    // another user's device and another type with the same id
    let other = device(7);
    s.insert(other.clone()).await.unwrap();
    s.upsert_link(&other.id, "user", "8", NOW).await.unwrap();
    s.upsert_link(&other.id, "service", "7", NOW).await.unwrap();
    s.revoke(&revoked_dev.id, NOW).await.unwrap();
    s.revoke_links(&revoked_link.id, Some(("user", "7")), NOW)
        .await
        .unwrap();
    let ids: Vec<String> = s
        .devices_for_user("user", "7")
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(
        ids,
        vec![b.id.clone(), c.id.clone(), a.id.clone(), never.id.clone()]
    );
}

async fn prune_candidates_cover_the_three_cases_but_not_fresh(s: &dyn DeviceStore) {
    let cutoff = NOW - 180 * 86_400;
    let mut stale = device(1);
    stale.last_seen_at = Some(cutoff - 1);
    let mut never_old = device(2);
    never_old.last_seen_at = None;
    never_old.created_at = cutoff - 5;
    let mut revoked_old = device(3);
    revoked_old.revoked_at = Some(cutoff - 9);
    let fresh = device(4);
    let mut never_new = device(5);
    never_new.last_seen_at = None;
    never_new.created_at = cutoff + 5;
    let mut revoked_new = device(6);
    revoked_new.revoked_at = Some(cutoff + 1);
    let mut on_edge = device(7);
    on_edge.last_seen_at = Some(cutoff);
    for d in [
        &stale,
        &never_old,
        &revoked_old,
        &fresh,
        &never_new,
        &revoked_new,
        &on_edge,
    ] {
        s.insert((*d).clone()).await.unwrap();
    }
    let mut got = s.prune_candidates(cutoff, 100).await.unwrap();
    got.sort();
    let mut want = vec![
        stale.id.clone(),
        never_old.id.clone(),
        revoked_old.id.clone(),
    ];
    want.sort();
    assert_eq!(got, want);
    assert_eq!(s.prune_candidates(cutoff, 2).await.unwrap().len(), 2);
    assert!(s.prune_candidates(cutoff, 0).await.unwrap().is_empty());
}

async fn delete_removes_links(s: &dyn DeviceStore) {
    let (a, b) = (device(1), device(2));
    for d in [&a, &b] {
        s.insert((*d).clone()).await.unwrap();
        s.upsert_link(&d.id, "user", "7", NOW).await.unwrap();
    }
    assert_eq!(s.delete(&[a.id.clone(), "junk".into()]).await.unwrap(), 1);
    assert_eq!(s.find(&a.id).await.unwrap(), None);
    assert_eq!(s.find_by_public_id(a.public_id).await.unwrap(), None);
    let left = s.devices_for_user("user", "7").await.unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].id, b.id);
    assert_eq!(s.delete(&[a.id]).await.unwrap(), 0);
    assert_eq!(s.delete(&[]).await.unwrap(), 0);
    // the id can be reused after deletion
    let mut again = device(1);
    again.public_id = Uuid::from_u128(555);
    s.insert(again).await.unwrap();
}

macro_rules! shared {
    ($($name:ident),* $(,)?) => {
        mod memory_store { use super::*; $(
            #[tokio::test]
            async fn $name() { super::$name(&MemoryDeviceStore::default()).await; }
        )* }
        mod sqlite_store { use super::*; $(
            #[laravel::test(app = sqlite_app)]
            async fn $name(app: Application) {
                migrated(&app).await;
                super::$name(&SqlDeviceStore::new(None)).await;
            }
        )* }
    };
}

shared!(
    roundtrip_and_debug_hides_secret_hash,
    duplicate_public_id_is_rejected,
    touch_keeps_attested_at_when_none,
    revoke_is_idempotent_and_reports_first_time_only,
    upsert_link_twice_keeps_one_row_and_clears_revoked_at,
    upsert_link_refuses_a_revoked_or_unknown_device,
    links_compare_user_identifiers_exactly,
    devices_for_user_hides_revoked_and_orders_by_last_seen,
    prune_candidates_cover_the_three_cases_but_not_fresh,
    delete_removes_links,
);

#[tokio::test]
async fn memory_revoke_has_one_winner_under_contention() {
    revoke_has_one_winner_under_contention(Arc::new(MemoryDeviceStore::default()), false).await;
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_revoke_has_one_winner_under_contention(app: Application) {
    migrated(&app).await;
    revoke_has_one_winner_under_contention(Arc::new(SqlDeviceStore::new(None)), true).await;
}

#[tokio::test]
async fn memory_store_refuses_rows_beyond_max() {
    let s = MemoryDeviceStore::new(2);
    s.insert(device(1)).await.unwrap();
    s.insert(device(2)).await.unwrap();
    assert!(matches!(
        s.insert(device(3)).await,
        Err(SpJwtError::Store(_))
    ));
    assert_eq!(s.find(&device(3).id).await.unwrap(), None);
}

// ---- resolvers ------------------------------------------------------------------------------

struct Host(StaticSubjectResolver);

impl SubjectResolver for Host {
    fn find<'a>(
        &'a self,
        t: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        self.0.find(t, id)
    }
}

/// A host resolver that wrongly answers "device" for anything it is asked.
struct Rogue;

impl SubjectResolver for Rogue {
    fn find<'a>(
        &'a self,
        _t: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        let mut s = TestSubject::new(id);
        s.subject_type = "device".into();
        Box::pin(async move { Ok(Some(Arc::new(s) as Arc<dyn JwtSubject>)) })
    }
}

#[tokio::test]
async fn chained_resolver_routes_device_type_and_never_lets_host_resolve_device() {
    let store = Arc::new(MemoryDeviceStore::default());
    let live = device(1);
    let dead = device(2);
    store.insert(live.clone()).await.unwrap();
    store.insert(dead.clone()).await.unwrap();
    store.revoke(&dead.id, NOW).await.unwrap();
    let host = StaticSubjectResolver::new();
    host.add(TestSubject::new("7"));
    // the host also (wrongly) knows a subject of type "device" with the live device's id
    let mut sneaky = TestSubject::new(&live.id);
    sneaky.subject_type = "device".into();
    host.add(sneaky);
    let devices: Arc<dyn SubjectResolver> =
        Arc::new(DeviceSubjectResolver::new(store, vec!["device".into()]));
    let chain = ChainedSubjectResolver::new(Some(devices.clone()), Some(Arc::new(Host(host))));

    let found = chain.find("device", &live.id).await.unwrap().unwrap();
    assert_eq!(found.jwt_subject_type(), "device");
    assert_eq!(found.jwt_subject_id(), live.id);
    assert_eq!(found.jwt_scopes(), vec!["device".to_owned()]);
    assert!(found.jwt_custom_claims().is_empty());
    assert!(
        chain.find("device", &dead.id).await.unwrap().is_none(),
        "revoked"
    );
    assert!(
        chain
            .find("device", &Uuid::from_u128(9).to_string())
            .await
            .unwrap()
            .is_none()
    );
    assert!(chain.find("device", "nonsense").await.unwrap().is_none());
    assert!(chain.find("user", "7").await.unwrap().is_some());
    // a host subject answering as a device for another type is refused
    let rogue = ChainedSubjectResolver::new(Some(devices), Some(Arc::new(Rogue)));
    assert!(rogue.find("user", "7").await.unwrap().is_none());
    // no device resolver: "device" is never handed to the host
    let no_devices = ChainedSubjectResolver::new(None, Some(Arc::new(Rogue)));
    assert!(no_devices.find("device", "7").await.unwrap().is_none());
    // no host resolver
    let only = ChainedSubjectResolver::new(None, None);
    assert!(only.find("user", "7").await.unwrap().is_none());
    // the DeviceSubjectResolver itself answers only for its own type
    assert!(
        DeviceSubjectResolver::new(Arc::new(MemoryDeviceStore::default()), vec![])
            .find("user", "1")
            .await
            .unwrap()
            .is_none()
    );
    let _ = DeviceSubject::new(live, vec![]);
}

// ---- sqlite schema and rendered SQL ---------------------------------------------------------

#[laravel::test(app = sqlite_app)]
async fn sqlite_migration_creates_both_tables_with_unique_constraint(app: Application) {
    migrated(&app).await;
    let s = SqlDeviceStore::new(None);
    let d = device(1);
    s.insert(d.clone()).await.unwrap();
    s.upsert_link(&d.id, "user", "7", NOW).await.unwrap();
    let db = laravel::db::default_connection().unwrap();
    let q = |text: &str| laravel::db::sqlx::AssertSqlSafe(text.to_owned());
    // the (device, type, user) triple is unique at the database level
    let dup = db
        .query(q(
            "INSERT INTO sp_jwt_device_users (id, device_id, user_type, user_id, last_authenticated_at, created_at, updated_at) \
             SELECT 'dup', device_id, user_type, user_id, last_authenticated_at, created_at, updated_at FROM sp_jwt_device_users",
        ))
        .statement()
        .await;
    assert!(dup.is_err(), "the unique index must reject a second row");
    // and so is the public id
    let dup = db
        .query(q(
            "INSERT INTO sp_jwt_devices (id, public_id, platform, secret_hash, created_at, updated_at) \
             SELECT 'other', public_id, platform, secret_hash, created_at, updated_at FROM sp_jwt_devices",
        ))
        .statement()
        .await;
    assert!(dup.is_err());
    // deleting the device cascades to its links
    db.query(q("DELETE FROM sp_jwt_devices"))
        .update()
        .await
        .unwrap();
    let left = db
        .query(q("SELECT id FROM sp_jwt_device_users"))
        .select()
        .await
        .unwrap();
    assert!(left.is_empty());
}

#[test]
fn rendered_sql_pins_exact_identifier_comparison_and_the_device_lock() {
    let pg = SqlDeviceStore::render_sql(Dialect::Postgres);
    assert_eq!(
        pg.revoke,
        "UPDATE sp_jwt_devices SET revoked_at = $1, updated_at = $2 WHERE id = $3 AND revoked_at IS NULL"
    );
    assert_eq!(
        pg.link_device,
        "SELECT id FROM sp_jwt_devices WHERE id = $1 AND revoked_at IS NULL FOR UPDATE"
    );
    assert!(
        pg.link_update
            .ends_with("device_id = $3 AND user_type = $4 AND user_id = $5")
    );
    let my = SqlDeviceStore::render_sql(Dialect::Mysql);
    assert!(my.link_device.ends_with("FOR UPDATE"));
    assert!(
        my.link_update
            .ends_with("user_type = BINARY ? AND user_id = BINARY ?")
    );
    assert!(
        my.revoke_user_links
            .ends_with("user_type = BINARY ? AND user_id = BINARY ?")
    );
    assert!(
        my.for_user
            .contains("u.user_type = BINARY ? AND u.user_id = BINARY ?")
    );
    let lite = SqlDeviceStore::render_sql(Dialect::Sqlite);
    assert!(!lite.link_device.contains("FOR UPDATE"));
    assert!(
        pg.prune
            .contains("revoked_at IS NOT NULL AND revoked_at < $3")
    );
}

/// The link's device check is its own statement inside the transaction, on the locking dialects:
/// forcing their rendering onto SQLite makes the `FOR UPDATE` fail, which proves the call site.
#[laravel::test(app = sqlite_app)]
async fn upsert_link_reads_the_device_with_a_row_lock_on_the_locking_dialects(app: Application) {
    migrated(&app).await;
    let s = SqlDeviceStore::new(None);
    let d: DeviceRecord = device(1);
    s.insert(d.clone()).await.unwrap();
    for dialect in [Dialect::Postgres, Dialect::Mysql] {
        let forced = SqlDeviceStore::new(None).with_dialect_for_tests(dialect);
        assert!(forced.upsert_link(&d.id, "user", "7", NOW).await.is_err());
    }
    s.upsert_link(&d.id, "user", "7", NOW).await.unwrap();
}
