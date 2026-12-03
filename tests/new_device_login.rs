//! SPAPI-44 Task 4: `NewDeviceLogin` through `StoreDeviceHistory` and the real `TokenService`.

mod session_common;

use laravel::testing::prelude::*;
use session_common::http::{app_with, handles, tokens};
use sp_jwt_rust::testing::TestSubject;

use std::sync::Arc;

use serde_json::{Map, Value};
use session_common::*;
use sp_jwt_rust::store::session::{SessionRow, SessionStore};
use sp_jwt_rust::{BoxFuture, SpJwtError, SpJwtEvent, SpJwtResult, TokenContext, TokenStore};
use uuid::Uuid;

/// A *login* context: no session id (`TokenContext::new()` presets one, as PHP `make()` does, and
/// that makes the issue "into an existing session", which never fires the event).
fn ctx(device: Option<&str>, ip: Option<&str>, ua: Option<&str>) -> TokenContext {
    let mut c = TokenContext::new().unwrap();
    c.session_id = None;
    if let Some(d) = device {
        c = c.with_device(d, None);
    }
    let mut meta = Map::new();
    if let Some(ip) = ip {
        meta.insert("ip_address".into(), Value::String(ip.into()));
    }
    if let Some(ua) = ua {
        meta.insert("user_agent".into(), Value::String(ua.into()));
    }
    c.with_metadata(meta)
}

fn new_device_events(r: &Rig) -> Vec<SpJwtEvent> {
    r.events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::NewDeviceLogin { .. }))
        .collect()
}

#[tokio::test]
async fn first_sign_in_ever_is_not_a_new_device() {
    let r = rig_device(true);
    r.login_ctx("1", ctx(Some("phone"), Some("203.0.113.1"), Some("UA")))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
    // the same holds without a device id
    r.login_ctx("2", ctx(None, Some("203.0.113.1"), Some("UA")))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
}

#[tokio::test]
async fn new_device_id_fires_once_and_same_device_again_does_not() {
    let r = rig_device(true);
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    let tablet = r
        .login_ctx("1", ctx(Some("tablet"), None, None))
        .await
        .unwrap();
    let events = new_device_events(&r);
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0],
        SpJwtEvent::NewDeviceLogin {
            subject_type: "user".into(),
            subject_id: "1".into(),
            access_token_id: tablet.access_id,
            session_id: tablet.session_id,
        }
    );
    r.login_ctx("1", ctx(Some("tablet"), None, None))
        .await
        .unwrap();
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
    // the event follows TokenIssued
    let order: Vec<&str> = r.events.events().iter().map(|e| e.name()).collect();
    assert_eq!(
        &order[..4],
        [
            "TokenIssued",
            "TokenIssued",
            "NewDeviceLogin",
            "TokenIssued"
        ]
    );
}

#[tokio::test]
async fn known_device_after_its_session_was_revoked_or_expired_does_not_fire() {
    let r = rig_device(true);
    let phone = r
        .login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    let old = r
        .login_ctx("1", ctx(Some("watch"), None, None))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
    r.tokens.revoke_session(phone.session_id).await.unwrap();
    r.clock.advance(400 * 86_400); // the watch session expired long ago
    let _ = old;
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    r.login_ctx("1", ctx(Some("watch"), None, None))
        .await
        .unwrap();
    assert_eq!(
        new_device_events(&r).len(),
        1,
        "revoked and expired rows still count as known"
    );
}

#[tokio::test]
async fn without_device_id_new_user_agent_fires_and_same_ip_and_ua_does_not() {
    let r = rig_device(true);
    r.login_ctx("1", ctx(None, Some("203.0.113.1"), Some("UA-1")))
        .await
        .unwrap();
    r.login_ctx("1", ctx(None, Some("203.0.113.1"), Some("UA-1")))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
    r.login_ctx("1", ctx(None, Some("203.0.113.1"), Some("UA-2")))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
    // the IP is part of the identity too, and a login with neither matches only such a login
    r.login_ctx("1", ctx(None, Some("203.0.113.9"), Some("UA-1")))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 2);
    r.login_ctx("1", ctx(None, None, None)).await.unwrap();
    assert_eq!(new_device_events(&r).len(), 3);
    r.login_ctx("1", ctx(None, None, None)).await.unwrap();
    assert_eq!(new_device_events(&r).len(), 3);
}

#[tokio::test]
async fn device_id_present_with_changed_ip_does_not_fire() {
    let r = rig_device(true);
    r.login_ctx("1", ctx(Some("phone"), Some("203.0.113.1"), Some("UA-1")))
        .await
        .unwrap();
    r.login_ctx("1", ctx(Some("phone"), Some("198.51.100.4"), Some("UA-2")))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
}

#[tokio::test]
async fn another_users_history_does_not_make_a_device_known() {
    let r = rig_device(true);
    r.login_ctx("1", ctx(Some("phone"), Some("203.0.113.1"), Some("UA")))
        .await
        .unwrap();
    // user 2's first sign-in is on user 1's device: first ever, no event
    r.login_ctx("2", ctx(Some("phone"), Some("203.0.113.1"), Some("UA")))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
    r.login_ctx("2", ctx(Some("tablet"), Some("203.0.113.1"), Some("UA")))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
    // the tablet is known to user 2, not to user 1
    r.login_ctx("1", ctx(Some("tablet"), Some("203.0.113.1"), Some("UA")))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 2);
}

#[tokio::test]
async fn refresh_never_fires_and_explicit_session_id_never_fires() {
    let r = rig_device(true);
    let first = r
        .login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    // a refresh carrying a context for a device the user never used
    r.tokens
        .rotate_refresh_token(
            first.refresh_token.expose(),
            Some(ctx(Some("brand-new"), Some("198.51.100.4"), Some("UA-9"))),
        )
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
    // an issue into an existing session is not a new login
    r.login_ctx(
        "1",
        ctx(Some("another-new"), None, None).with_session_id(first.session_id),
    )
    .await
    .unwrap();
    assert!(new_device_events(&r).is_empty());
}

#[tokio::test]
async fn a_context_from_new_carries_a_session_id_and_is_not_a_login_for_the_event() {
    let r = rig_device(true);
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    let preset = TokenContext::new().unwrap().with_device("tablet", None);
    assert!(preset.session_id.is_some());
    r.login_ctx("1", preset).await.unwrap();
    assert!(new_device_events(&r).is_empty());
}

#[tokio::test]
async fn event_is_off_by_default_and_fires_nothing_when_option_false() {
    let r = rig_device(false);
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    r.login_ctx("1", ctx(Some("tablet"), None, None))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
    assert_eq!(r.spy.total(), 0, "history is not even consulted");
    // and the shipped default is off
    assert!(!sp_jwt_rust::SpJwtConfig::default().new_device_event);
}

#[tokio::test]
async fn event_carries_ids_only_never_ip_ua_or_tokens() {
    let r = rig_device(true);
    r.login_ctx(
        "1",
        ctx(Some("phone"), Some("203.0.113.77"), Some("SecretAgent/9")),
    )
    .await
    .unwrap();
    let tablet = r
        .login_ctx(
            "1",
            ctx(Some("tablet"), Some("203.0.113.88"), Some("OtherAgent/3")),
        )
        .await
        .unwrap();
    let text = format!("{:?}", new_device_events(&r));
    for secret in [
        "203.0.113.88",
        "OtherAgent",
        "203.0.113.77",
        "SecretAgent",
        "tablet",
        tablet.access_token.expose(),
        tablet.refresh_token.expose(),
    ] {
        assert!(!text.contains(secret), "NewDeviceLogin leaked {secret}");
    }
}

#[tokio::test]
async fn ip_and_user_agent_are_truncated_to_45_and_1000_chars_when_stored_and_compared() {
    let r = rig_device(true);
    let ip_a = format!("{}A", "1".repeat(45));
    let ip_b = format!("{}B", "1".repeat(45));
    let ua_a = format!("{}A", "u".repeat(1000));
    let ua_b = format!("{}B", "u".repeat(1000));
    let first = r
        .login_ctx("1", ctx(None, Some(&ip_a), Some(&ua_a)))
        .await
        .unwrap();
    let row = r.store.find_access(first.access_id).await.unwrap().unwrap();
    assert_eq!(row.ip_address.as_deref(), Some("1".repeat(45).as_str()));
    assert_eq!(row.user_agent.unwrap().chars().count(), 1000);
    // values that differ only after the cut compare equal, as PHP's mb_substr does
    r.login_ctx("1", ctx(None, Some(&ip_b), Some(&ua_b)))
        .await
        .unwrap();
    assert!(new_device_events(&r).is_empty());
    // multi-byte characters are cut by characters, not bytes
    let wide = "é".repeat(60);
    r.login_ctx("1", ctx(None, Some(&wide), Some("UA")))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
    r.login_ctx("1", ctx(None, Some(&wide), Some("UA")))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
}

struct Failing;
impl SessionStore for Failing {
    fn active_sessions<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: i64,
        _: usize,
    ) -> BoxFuture<'a, SpJwtResult<Vec<SessionRow>>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
    fn revoke_owned_session<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Uuid,
        _: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
    fn revoke_device_sessions<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
        _: Option<Uuid>,
        _: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
    fn device_known<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
    fn has_login_history<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
    fn ip_ua_known<'a>(
        &'a self,
        _: &'a str,
        _: &'a str,
        _: Option<&'a str>,
        _: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
}

#[tokio::test]
async fn history_store_error_does_not_fail_the_login() {
    let r = rig_with(
        |cfg| cfg.new_device_event = true,
        Some(Arc::new(|_| {
            Arc::new(sp_jwt_rust::modules::sessions::StoreDeviceHistory::new(
                Arc::new(Failing),
            )) as Arc<dyn sp_jwt_rust::token::DeviceHistory>
        })),
    );
    let pair = r
        .login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    assert!(r.access_works(&pair).await);
    assert!(new_device_events(&r).is_empty());
}

#[tokio::test]
async fn history_is_read_before_the_new_rows_exist() {
    // If the history were read after the insert, the new device would already be known and the
    // second sign-in could never fire.
    let r = rig_device(true);
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    r.login_ctx("1", ctx(Some("tablet"), None, None))
        .await
        .unwrap();
    assert_eq!(new_device_events(&r).len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ten_concurrent_first_logins_from_one_new_device_never_panic_and_each_login_gets_its_tokens()
 {
    let r = Arc::new(rig_device(true));
    r.login_ctx("1", ctx(Some("phone"), None, None))
        .await
        .unwrap();
    let mut tasks = Vec::new();
    for _ in 0..10 {
        let r = r.clone();
        tasks.push(tokio::spawn(async move {
            r.login_ctx("1", ctx(Some("tablet"), None, None))
                .await
                .unwrap()
        }));
    }
    let mut sessions = std::collections::HashSet::new();
    for task in tasks {
        let pair = task.await.unwrap();
        assert!(r.access_works(&pair).await);
        sessions.insert(pair.session_id);
    }
    assert_eq!(sessions.len(), 10);
    let fired = new_device_events(&r).len();
    assert!(
        (1..=10).contains(&fired),
        "at most one event per issued login, got {fired}"
    );
}

fn on_app() -> Application {
    app_with(&[("SP_JWT_NEW_DEVICE_EVENT", "true")])
}
fn off_app() -> Application {
    app_with(&[])
}

async fn app_login(app: &Application, device: &str) {
    tokens(app)
        .await
        .issue_token_pair(&TestSubject::new("1"), ctx(Some(device), None, None))
        .await
        .unwrap();
}

fn app_events() -> usize {
    handles()
        .events
        .events()
        .iter()
        .filter(|e| matches!(e, SpJwtEvent::NewDeviceLogin { .. }))
        .count()
}

#[laravel::test(app = on_app)]
async fn provider_wires_the_store_history_when_new_device_event_is_on(app: Application) {
    app_login(&app, "phone").await;
    assert_eq!(app_events(), 0);
    app_login(&app, "tablet").await;
    assert_eq!(app_events(), 1);
    app_login(&app, "tablet").await;
    assert_eq!(app_events(), 1);
}

#[laravel::test(app = off_app)]
async fn provider_does_not_fire_the_event_by_default(app: Application) {
    app_login(&app, "phone").await;
    app_login(&app, "tablet").await;
    assert_eq!(app_events(), 0);
}
