//! SPAPI-48 Task 3: `HookRegistry` and the `TokenService` hook seam.

mod common;

use std::sync::{Arc, Mutex};

use common::{CountingStore, NOW};
use serde_json::{Value, json};
use sp_jwt_rust::hooks::{HookRegistry, after_hook, before_hook};
use sp_jwt_rust::testing::{TestSubject, test_builder, test_config, token_service_with};
use sp_jwt_rust::{
    BoxFuture, FixedClock, JwtSubject, RecordingEventSink, SpAlgorithm, SpJwtError, SpJwtResult,
    SpJwtRustServiceProvider, TokenContext, TokenContextValidator, TokenService, TokenStore,
};
use uuid::Uuid;

type Log = Arc<Mutex<Vec<String>>>;
type Seen = Arc<Mutex<Option<(Uuid, Uuid, Uuid, String)>>>;

struct Rig {
    service: Arc<TokenService>,
    store: Arc<CountingStore>,
    events: Arc<RecordingEventSink>,
    log: Log,
    failures: Log,
}

fn push(log: &Log, entry: &str) {
    log.lock().unwrap().push(entry.to_owned());
}

fn entries(log: &Log) -> Vec<String> {
    log.lock().unwrap().clone()
}

struct Validator {
    name: &'static str,
    log: Log,
    fail: bool,
}

impl TokenContextValidator for Validator {
    fn validate<'a>(
        &'a self,
        _subject: &'a dyn JwtSubject,
        _ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            push(&self.log, self.name);
            if self.fail {
                Err(SpJwtError::Forbidden)
            } else {
                Ok(())
            }
        })
    }
}

fn rig(
    build: impl FnOnce(&mut HookRegistry, &Log, &Arc<CountingStore>, &Arc<RecordingEventSink>),
) -> Rig {
    let cfg = test_config(SpAlgorithm::Rs256);
    let store = Arc::new(CountingStore::default());
    let events = Arc::new(RecordingEventSink::new());
    let log: Log = Arc::default();
    let failures: Log = Arc::default();
    let mut hooks = HookRegistry::new();
    {
        let sink = failures.clone();
        hooks.on_after_hook_failure(Arc::new(move |message: &str| push(&sink, message)));
    }
    build(&mut hooks, &log, &store, &events);
    let service = token_service_with(
        &cfg,
        Arc::new(FixedClock::new(NOW)),
        store.clone(),
        events.clone(),
    )
    .with_validators(vec![Arc::new(Validator {
        name: "service-validator",
        log: log.clone(),
        fail: false,
    })])
    .with_hooks(Arc::new(hooks));
    Rig {
        service: Arc::new(service),
        store,
        events,
        log,
        failures,
    }
}

fn ctx() -> TokenContext {
    TokenContext::new().unwrap()
}

fn user() -> TestSubject {
    TestSubject::new("1")
}

#[tokio::test]
async fn order_is_validators_then_before_then_issue_then_after() {
    let r = rig(|hooks, log, store, events| {
        hooks.validate_token_context(Arc::new(Validator {
            name: "registry-validator",
            log: log.clone(),
            fail: false,
        }));
        for name in ["before-1", "before-2"] {
            let (log, store) = (log.clone(), store.clone());
            hooks.before_token_issue(before_hook(move |_s, c| {
                let (log, store) = (log.clone(), store.clone());
                Box::pin(async move {
                    // nothing is stored while the before hooks run
                    push(&log, &format!("{name}:rows={}", store.count("insert_pair")));
                    Ok(c)
                })
            }));
        }
        for name in ["after-1", "after-2"] {
            let (log, store, events) = (log.clone(), store.clone(), events.clone());
            hooks.after_token_issue(after_hook(move |_s, _p| {
                let (log, store, events) = (log.clone(), store.clone(), events.clone());
                Box::pin(async move {
                    push(
                        &log,
                        &format!(
                            "{name}:rows={}:events={}",
                            store.count("insert_pair"),
                            events.events().len()
                        ),
                    );
                    Ok(())
                })
            }));
        }
    });
    r.service.issue_token_pair(&user(), ctx()).await.unwrap();
    assert_eq!(
        entries(&r.log),
        [
            "service-validator",
            "registry-validator",
            "before-1:rows=0",
            "before-2:rows=0",
            // second pass on the context the before hooks produced
            "service-validator",
            "registry-validator",
            "after-1:rows=1:events=1",
            "after-2:rows=1:events=1",
        ]
    );
}

#[tokio::test]
async fn validator_error_aborts_issuance_and_inserts_nothing() {
    let r = rig(|hooks, log, store, _| {
        hooks.validate_token_context(Arc::new(Validator {
            name: "refusing",
            log: log.clone(),
            fail: true,
        }));
        let log2 = log.clone();
        hooks.before_token_issue(before_hook(move |_s, c| {
            let log = log2.clone();
            Box::pin(async move {
                push(&log, "before");
                Ok(c)
            })
        }));
        let (log3, _store) = (log.clone(), store.clone());
        hooks.after_token_issue(after_hook(move |_s, _p| {
            let log = log3.clone();
            Box::pin(async move {
                push(&log, "after");
                Ok(())
            })
        }));
    });
    let err = r
        .service
        .issue_token_pair(&user(), ctx())
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Forbidden);
    assert_eq!(entries(&r.log), ["service-validator", "refusing"]);
    assert_eq!(r.store.count("insert_pair"), 0);
    assert!(r.events.events().is_empty());
}

#[tokio::test]
async fn before_hook_can_add_scopes_and_claims_that_end_up_in_the_token() {
    let r = rig(|hooks, _, _, _| {
        hooks.before_token_issue(before_hook(|_s, mut c| {
            Box::pin(async move {
                c.scopes = vec!["orders:read".into(), "orders:write".into()];
                c.claims.insert("tenant".into(), json!("acme"));
                c.device_name = Some("Hooked phone".into());
                Ok(c)
            })
        }));
        // a second hook sees the first one's result
        hooks.before_token_issue(before_hook(|_s, mut c| {
            Box::pin(async move {
                let tenant = c.claims.get("tenant").cloned().unwrap_or(Value::Null);
                c.claims.insert("seen".into(), tenant);
                Ok(c)
            })
        }));
    });
    let pair = r.service.issue_token_pair(&user(), ctx()).await.unwrap();
    let row = r
        .service
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(row.scopes, ["orders:read", "orders:write"]);
    assert_eq!(row.claims["tenant"], "acme");
    assert_eq!(row.claims["seen"], "acme");
    assert_eq!(row.device_name.as_deref(), Some("Hooked phone"));
    let refresh = r
        .store
        .find_refresh(pair.refresh_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refresh.scopes, ["orders:read", "orders:write"]);
    // the principal the guard sees carries them too
    let principal = {
        use sp_jwt_rust::AccessTokenAuthenticator;
        r.service
            .authenticate(pair.access_token.expose())
            .await
            .unwrap()
    };
    assert_eq!(principal.claims["tenant"], "acme");
}

#[tokio::test]
async fn before_hook_returning_reserved_claims_is_rejected() {
    for reserved in [
        "sub", "iss", "aud", "exp", "nbf", "iat", "jti", "sid", "scopes", "subject",
    ] {
        let r = rig(|hooks, _, _, _| {
            hooks.before_token_issue(before_hook(move |_s, mut c| {
                Box::pin(async move {
                    c.claims.insert(reserved.to_owned(), json!("evil"));
                    Ok(c)
                })
            }));
        });
        let err = r
            .service
            .issue_token_pair(&user(), ctx())
            .await
            .unwrap_err();
        assert_eq!(
            err,
            SpJwtError::InvalidInput { field: "claims" },
            "{reserved}"
        );
        assert_eq!(r.store.count("insert_pair"), 0, "{reserved}");
        assert!(r.events.events().is_empty());
    }
    // invalid scopes are re-checked too
    for bad in [
        vec!["a b".to_owned()],
        vec![String::new()],
        vec!["x".repeat(300)],
        vec!["s".to_owned(); 65],
    ] {
        let r = rig(|hooks, _, _, _| {
            hooks.before_token_issue(before_hook(move |_s, mut c| {
                let bad = bad.clone();
                Box::pin(async move {
                    c.scopes = bad;
                    Ok(c)
                })
            }));
        });
        let err = r
            .service
            .issue_token_pair(&user(), ctx())
            .await
            .unwrap_err();
        assert_eq!(err, SpJwtError::InvalidInput { field: "scopes" });
        assert_eq!(r.store.count("insert_pair"), 0);
    }
}

#[tokio::test]
async fn before_hook_cannot_change_session_id() {
    let own = Uuid::new_v4();
    let victim = Uuid::new_v4();
    for (start, forced) in [
        (Some(own), Some(victim)),
        (Some(own), None),
        (None, Some(victim)),
    ] {
        let r = rig(|hooks, _, _, _| {
            hooks.before_token_issue(before_hook(move |_s, mut c| {
                Box::pin(async move {
                    c.session_id = forced;
                    Ok(c)
                })
            }));
        });
        let mut c = ctx();
        c.session_id = start;
        let err = r.service.issue_token_pair(&user(), c).await.unwrap_err();
        assert_eq!(
            err,
            SpJwtError::InvalidInput {
                field: "session_id"
            },
            "{start:?} -> {forced:?}"
        );
        assert_eq!(r.store.count("insert_pair"), 0);
        assert!(r.events.events().is_empty());
    }
    // a hook that leaves the session alone is fine, and the session is the caller's
    let r = rig(|hooks, _, _, _| {
        hooks.before_token_issue(before_hook(|_s, c| Box::pin(async move { Ok(c) })));
    });
    let pair = r
        .service
        .issue_token_pair(&user(), ctx().with_session_id(own))
        .await
        .unwrap();
    assert_eq!(pair.session_id, own);
    // a second hook cannot undo a first one's attempt either (each result is checked)
    let r = rig(|hooks, _, _, _| {
        hooks.before_token_issue(before_hook(move |_s, mut c| {
            Box::pin(async move {
                c.session_id = Some(victim);
                Ok(c)
            })
        }));
        hooks.before_token_issue(before_hook(move |_s, mut c| {
            Box::pin(async move {
                c.session_id = Some(own);
                Ok(c)
            })
        }));
    });
    assert!(
        r.service
            .issue_token_pair(&user(), ctx().with_session_id(own))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn before_hook_error_aborts_issuance() {
    let r = rig(|hooks, log, _, _| {
        hooks.before_token_issue(before_hook(|_s, _c| {
            Box::pin(async { Err(SpJwtError::Forbidden) })
        }));
        let log = log.clone();
        hooks.after_token_issue(after_hook(move |_s, _p| {
            let log = log.clone();
            Box::pin(async move {
                push(&log, "after");
                Ok(())
            })
        }));
    });
    let err = r
        .service
        .issue_token_pair(&user(), ctx())
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Forbidden);
    assert_eq!(r.store.count("insert_pair"), 0);
    assert!(r.events.events().is_empty());
    assert_eq!(entries(&r.log), ["service-validator"]);
}

#[tokio::test]
async fn after_hook_error_is_logged_and_swallowed_and_the_pair_is_returned() {
    let r = rig(|hooks, log, _, _| {
        hooks.after_token_issue(after_hook(|_s, _p| {
            Box::pin(async { Err(SpJwtError::Store("SECRET-DETAIL token=abc".into())) })
        }));
        let log = log.clone();
        hooks.after_token_issue(after_hook(move |_s, _p| {
            let log = log.clone();
            Box::pin(async move {
                push(&log, "second-after");
                Ok(())
            })
        }));
    });
    let pair = r.service.issue_token_pair(&user(), ctx()).await.unwrap();
    // the pair is valid and persisted
    r.service
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(r.store.count("insert_pair"), 1);
    // the next hook still ran
    assert_eq!(
        entries(&r.log).last().map(String::as_str),
        Some("second-after")
    );
    // exactly one failure line, naming the hook index, never the error's text or any token
    let failures = entries(&r.failures);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].contains("after_token_issue") && failures[0].contains('0'));
    assert!(!failures[0].contains("SECRET-DETAIL") && !failures[0].contains("abc"));
    assert!(!failures[0].contains(pair.access_token.expose()));
}

#[tokio::test]
async fn after_hook_receives_the_pair_that_was_persisted() {
    let seen: Seen = Arc::default();
    let r = rig(|hooks, _, store, _| {
        let (seen, store) = (seen.clone(), store.clone());
        hooks.after_token_issue(after_hook(move |s, p| {
            let (seen, store) = (seen.clone(), store.clone());
            let (access_id, refresh_id, session_id) = (p.access_id, p.refresh_id, p.session_id);
            let jwt = p.access_token.expose().to_owned();
            let subject_id = s.jwt_subject_id();
            Box::pin(async move {
                let row = store
                    .find_access(access_id)
                    .await?
                    .expect("access row exists");
                assert_eq!(row.user_id, subject_id);
                assert!(store.find_refresh(refresh_id).await?.is_some());
                *seen.lock().unwrap() = Some((access_id, refresh_id, session_id, jwt));
                Ok(())
            })
        }));
    });
    let pair = r.service.issue_token_pair(&user(), ctx()).await.unwrap();
    let seen = seen.lock().unwrap().clone().expect("hook ran");
    assert_eq!(seen.0, pair.access_id);
    assert_eq!(seen.1, pair.refresh_id);
    assert_eq!(seen.2, pair.session_id);
    assert_eq!(seen.3, pair.access_token.expose());
}

#[tokio::test]
async fn hooks_run_on_issue_token_pair_but_not_on_refresh_rotation() {
    let counts = Arc::new(Mutex::new((0usize, 0usize, 0usize)));
    let r = rig(|hooks, log, _, _| {
        hooks.validate_token_context(Arc::new(Validator {
            name: "registry-validator",
            log: log.clone(),
            fail: false,
        }));
        let c = counts.clone();
        hooks.before_token_issue(before_hook(move |_s, ctx| {
            let c = c.clone();
            Box::pin(async move {
                c.lock().unwrap().0 += 1;
                Ok(ctx)
            })
        }));
        let c = counts.clone();
        hooks.after_token_issue(after_hook(move |_s, _p| {
            let c = c.clone();
            Box::pin(async move {
                c.lock().unwrap().1 += 1;
                Ok(())
            })
        }));
    });
    let resolver = sp_jwt_rust::testing::StaticSubjectResolver::new();
    resolver.add(TestSubject::new("1"));
    // rebuild with a resolver so rotation can find the subject
    let service = Arc::try_unwrap(r.service)
        .unwrap()
        .with_resolver(Arc::new(resolver));
    let pair = service.issue_token_pair(&user(), ctx()).await.unwrap();
    assert_eq!(*counts.lock().unwrap(), (1, 1, 0));
    let registry_validators = || {
        entries(&r.log)
            .iter()
            .filter(|e| *e == "registry-validator")
            .count()
    };
    assert_eq!(
        registry_validators(),
        2,
        "before and after the before hooks"
    );
    let rotated = service
        .rotate_refresh_token(pair.refresh_token.expose(), None)
        .await
        .unwrap();
    assert_ne!(rotated.access_id, pair.access_id);
    assert_eq!(*counts.lock().unwrap(), (1, 1, 0), "rotation runs no hooks");
    assert_eq!(registry_validators(), 2, "nor the registry's validators");
    // a second issue runs them again
    service.issue_token_pair(&user(), ctx()).await.unwrap();
    assert_eq!(*counts.lock().unwrap(), (2, 2, 0));
}

#[test]
fn registry_collects_hooks_in_registration_order() {
    let mut hooks = HookRegistry::new();
    assert!(
        hooks.validators().is_empty()
            && hooks.before_hooks().is_empty()
            && hooks.after_hooks().is_empty()
    );
    let log: Log = Arc::default();
    hooks
        .before_token_issue(before_hook(|_s, c| Box::pin(async move { Ok(c) })))
        .after_token_issue(after_hook(|_s, _p| Box::pin(async { Ok(()) })))
        .validate_token_context(Arc::new(Validator {
            name: "v",
            log,
            fail: false,
        }))
        .before_token_issue(before_hook(|_s, c| Box::pin(async move { Ok(c) })));
    assert_eq!(hooks.validators().len(), 1);
    assert_eq!(hooks.before_hooks().len(), 2);
    assert_eq!(hooks.after_hooks().len(), 1);
    assert!(format!("{hooks:?}").contains("before"));
}

fn hooked_app() -> laravel::foundation::Application {
    let mut hooks = HookRegistry::new();
    hooks.before_token_issue(before_hook(|_s, mut c| {
        Box::pin(async move {
            c.claims.insert("via_provider".into(), json!(true));
            Ok(c)
        })
    }));
    test_builder(SpRustProvider::new().with_hooks(hooks)).create()
}

use SpJwtRustServiceProvider as SpRustProvider;

#[laravel::test(app = hooked_app)]
async fn the_provider_wires_the_registry_into_the_container_token_service(
    app: laravel::foundation::Application,
) {
    let service: Arc<TokenService> = app.resolve::<TokenService>().await.into();
    let pair = service.issue_token_pair(&user(), ctx()).await.unwrap();
    let row = service
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(row.claims["via_provider"], true);
}

struct RefusesScope(&'static str);

impl TokenContextValidator for RefusesScope {
    fn validate<'a>(
        &'a self,
        _subject: &'a dyn JwtSubject,
        ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if ctx.scopes.iter().any(|s| s == self.0) {
                Err(SpJwtError::Forbidden)
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn a_before_hook_cannot_bypass_a_registry_validator() {
    let r = rig(|hooks, _, _, _| {
        hooks.validate_token_context(Arc::new(RefusesScope("admin")));
        hooks.before_token_issue(before_hook(|_s, ctx| {
            Box::pin(async move { Ok(ctx.with_scopes(vec!["admin".into()])) })
        }));
    });
    let err = r
        .service
        .issue_token_pair(&user(), ctx())
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Forbidden), "{err:?}");
    assert_eq!(r.store.count("insert_pair"), 0);
    // the same hook without the validator is fine (the validator is what refused)
    let ok = rig(|hooks, _, _, _| {
        hooks.before_token_issue(before_hook(|_s, ctx| {
            Box::pin(async move { Ok(ctx.with_scopes(vec!["admin".into()])) })
        }));
    });
    ok.service.issue_token_pair(&user(), ctx()).await.unwrap();
}

#[tokio::test]
async fn a_panicking_after_hook_is_logged_and_swallowed_and_the_pair_is_returned() {
    let r = rig(|hooks, log, _, _| {
        hooks.after_token_issue(after_hook(|_s, _p| {
            Box::pin(async { panic!("SECRET-PANIC token=abc") })
        }));
        hooks.after_token_issue(after_hook(|_s, _p| panic!("SECRET-PANIC-SYNC")));
        let log = log.clone();
        hooks.after_token_issue(after_hook(move |_s, _p| {
            let log = log.clone();
            Box::pin(async move {
                push(&log, "third-after");
                Ok(())
            })
        }));
    });
    let pair = r.service.issue_token_pair(&user(), ctx()).await.unwrap();
    r.service
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(r.store.count("insert_pair"), 1);
    assert_eq!(
        entries(&r.log).last().map(String::as_str),
        Some("third-after")
    );
    let failures = entries(&r.failures);
    assert_eq!(failures.len(), 2, "{failures:?}");
    assert!(failures.iter().all(|f| !f.contains("SECRET")));
}
