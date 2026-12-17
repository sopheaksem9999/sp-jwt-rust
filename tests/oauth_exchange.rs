//! SPAPI-47b Task 11: token exchange (RFC 8693).

mod oauth_common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use oauth_common::http_rig::{self, FORM, basic, client_data, make_client};
use oauth_common::rig::{NOW, Rig};
use serde_json::{Value, json};
use sp_jwt_rust::modules::oauth::{
    ACCESS_TOKEN_TYPE, ClientCredentials, GRANT_TOKEN_EXCHANGE, OAuthClientData, OAuthClientSecret,
    OAuthConsentContext, OAuthError, OAuthRequest, OAuthServerService, OAuthTokenResponse,
    TOKEN_EXCHANGE_GRANT,
};
use sp_jwt_rust::{JwtSubject, SpJwtEvent};
use uuid::Uuid;

struct User;
impl JwtSubject for User {
    fn jwt_subject_id(&self) -> String {
        "42".into()
    }
}

struct Env {
    rig: Rig,
    svc: Arc<OAuthServerService>,
    /// The client that exchanges (and owns the planted subject tokens unless said otherwise).
    client: OAuthClientSecret,
    creds: ClientCredentials,
}

fn exchange_data(name: &str) -> OAuthClientData {
    OAuthClientData {
        name: name.into(),
        allowed_grants: vec![GRANT_TOKEN_EXCHANGE.into(), "client_credentials".into()],
        allowed_scopes: vec!["orders:read".into(), "orders:write".into()],
        ..OAuthClientData::default()
    }
}

fn credentials(c: &OAuthClientSecret) -> ClientCredentials {
    ClientCredentials {
        client_id: c.client.id.to_string(),
        client_secret: c.secret.clone(),
    }
}

async fn env_with(tweak: impl FnOnce(&mut sp_jwt_rust::SpOauthServerConfig)) -> Env {
    let rig = Rig::new();
    let mut cfg = rig.cfg.oauth_server.clone();
    cfg.enabled = true;
    cfg.token_exchange.enabled = true;
    tweak(&mut cfg);
    let svc = Arc::new(OAuthServerService::new(
        rig.store.clone(),
        rig.store.clone(),
        rig.store.clone(),
        rig.hasher.clone(),
        Arc::new(sp_jwt_rust::security::MemoryRateLimitStore::default()),
        rig.clock.clone(),
        rig.events.clone(),
        cfg,
        rig.cfg.last_used_interval_minutes,
    ));
    let client = rig.client(exchange_data("exchanger")).await;
    let creds = credentials(&client);
    Env {
        rig,
        svc,
        client,
        creds,
    }
}

async fn env() -> Env {
    env_with(|_| {}).await
}

fn req(pairs: &[(&str, &str)]) -> OAuthRequest {
    let mut map = serde_json::Map::new();
    for (k, v) in pairs {
        map.insert((*k).to_owned(), Value::String((*v).to_owned()));
    }
    OAuthRequest::parse(
        Some("application/json"),
        Value::Object(map).to_string().as_bytes(),
    )
    .unwrap()
}

impl Env {
    /// A planted access token of the exchanging client for user 42 with `scopes`.
    async fn subject(&self, scopes: &[&str]) -> String {
        self.rig
            .plant_access(&self.client.client, scopes, Some(("user", "42")), |_| {})
            .await
            .0
    }

    async fn exchange_with(
        &self,
        creds: &ClientCredentials,
        pairs: &[(&str, &str)],
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let mut all = vec![("grant_type", GRANT_TOKEN_EXCHANGE)];
        all.extend_from_slice(pairs);
        self.svc.issue_token(&req(&all), creds).await
    }

    async fn exchange(
        &self,
        subject: &str,
        extra: &[(&str, &str)],
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let mut pairs = vec![
            ("subject_token", subject),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ];
        pairs.extend_from_slice(extra);
        self.exchange_with(&self.creds, &pairs).await
    }

    fn hmacs(&self) -> u64 {
        self.rig.hasher.verify_count() + self.rig.hasher.dummy_verify_count()
    }
}

#[test]
fn the_constants_are_the_rfc_8693_urns() {
    assert_eq!(
        TOKEN_EXCHANGE_GRANT,
        "urn:ietf:params:oauth:grant-type:token-exchange"
    );
    assert_eq!(
        ACCESS_TOKEN_TYPE,
        "urn:ietf:params:oauth:token-type:access_token"
    );
    assert_eq!(TOKEN_EXCHANGE_GRANT, GRANT_TOKEN_EXCHANGE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchange_off_by_default_and_needs_the_client_grant() {
    // off: unsupported_grant_type, before the client is even looked at
    let off = env_with(|cfg| cfg.token_exchange.enabled = false).await;
    let subject = off.subject(&["orders:read"]).await;
    assert_eq!(
        off.exchange(&subject, &[]).await.unwrap_err(),
        OAuthError::UnsupportedGrantType
    );
    let bad = ClientCredentials {
        client_id: "x".into(),
        client_secret: None,
    };
    assert_eq!(
        off.exchange_with(&bad, &[]).await.unwrap_err(),
        OAuthError::UnsupportedGrantType
    );
    // the default configuration is off
    assert!(!Rig::new().cfg.oauth_server.token_exchange.enabled);

    // on, but the client lacks the grant: invalid_client
    let e = env().await;
    let plain = e
        .rig
        .client(OAuthClientData {
            name: "no exchange".into(),
            allowed_grants: vec!["client_credentials".into()],
            allowed_scopes: vec!["orders:read".into()],
            ..OAuthClientData::default()
        })
        .await;
    let (token, _) = e
        .rig
        .plant_access(&plain.client, &["orders:read"], None, |_| {})
        .await;
    assert_eq!(
        e.exchange_with(
            &credentials(&plain),
            &[
                ("subject_token", &token),
                ("subject_token_type", ACCESS_TOKEN_TYPE)
            ]
        )
        .await
        .unwrap_err(),
        OAuthError::InvalidClient
    );
    // a wrong secret is invalid_client too
    let wrong = ClientCredentials {
        client_secret: Some(sp_jwt_rust::Secret::new("nope")),
        ..e.creds.clone()
    };
    let subject = e.subject(&["orders:read"]).await;
    assert_eq!(
        e.exchange_with(
            &wrong,
            &[
                ("subject_token", &subject),
                ("subject_token_type", ACCESS_TOKEN_TYPE)
            ]
        )
        .await
        .unwrap_err(),
        OAuthError::InvalidClient
    );
    // and the happy path works
    assert!(e.exchange(&subject, &[]).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scope_only_shrinks_requested_must_be_subset_of_subject_and_client() {
    let e = env().await;
    let subject = e.subject(&["orders:read"]).await;
    // narrower or equal is fine
    let out = e
        .exchange(&subject, &[("scope", "orders:read")])
        .await
        .unwrap();
    assert_eq!(out.scopes, ["orders:read"]);
    // wider than the subject (the client could hold it) is invalid_scope
    assert_eq!(
        e.exchange(&subject, &[("scope", "orders:read orders:write")])
            .await
            .unwrap_err(),
        OAuthError::InvalidScope
    );
    // a scope the client may not hold at all, even if the subject has it
    let wide = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read", "admin"],
            Some(("user", "42")),
            |_| {},
        )
        .await
        .0;
    assert_eq!(
        e.exchange(&wide, &[("scope", "admin")]).await.unwrap_err(),
        OAuthError::InvalidScope
    );
    // `*` is not a wildcard
    assert_eq!(
        e.exchange(&subject, &[("scope", "*")]).await.unwrap_err(),
        OAuthError::InvalidScope
    );
    // illegal scope tokens
    assert_eq!(
        e.exchange(&subject, &[("scope", "orders:read\tadmin")])
            .await
            .unwrap_err(),
        OAuthError::InvalidScope
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_scope_param_gets_subject_scopes_the_client_allows() {
    let e = env().await;
    let subject = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read", "admin", "orders:write"],
            Some(("user", "42")),
            |_| {},
        )
        .await
        .0;
    let out = e.exchange(&subject, &[]).await.unwrap();
    assert_eq!(
        out.scopes,
        ["orders:read", "orders:write"],
        "admin is not the client's"
    );
    // an empty scope parameter means the same
    let out = e.exchange(&subject, &[("scope", "")]).await.unwrap();
    assert_eq!(out.scopes, ["orders:read", "orders:write"]);
    // a subject without scopes exchanges into no scopes (never into the client's)
    let none = e.subject(&[]).await;
    assert!(e.exchange(&none, &[]).await.unwrap().scopes.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lifetime_never_exceeds_subject_expiry() {
    let e = env().await;
    // a subject with 100 seconds left
    let short = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |r| {
                r.expires_at = NOW + 100;
            },
        )
        .await
        .0;
    let out = e.exchange(&short, &[]).await.unwrap();
    assert_eq!(out.expires_in, 100);
    let principal = e
        .svc
        .validate_resource_token(out.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.expires_at, NOW + 100);
    // a long subject gets the normal lifetime
    let long = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |r| {
                r.expires_at = NOW + 86_400;
            },
        )
        .await
        .0;
    assert_eq!(e.exchange(&long, &[]).await.unwrap().expires_in, 3600);
    // one second left is one second
    let tiny = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |r| {
                r.expires_at = NOW + 1;
            },
        )
        .await
        .0;
    assert_eq!(e.exchange(&tiny, &[]).await.unwrap().expires_in, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_user_claims_kept_act_and_exchanged_from_and_depth_added() {
    let e = env().await;
    let (subject, row) = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    let out = e.exchange(&subject, &[]).await.unwrap();
    let principal = e
        .svc
        .validate_resource_token(out.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        (principal.user_type.as_deref(), principal.user_id.as_deref()),
        (Some("user"), Some("42"))
    );
    assert_eq!(principal.grant_type, GRANT_TOKEN_EXCHANGE);
    assert_eq!(
        principal.claims["tenant"], 7,
        "the subject's claims survive"
    );
    assert_eq!(
        principal.claims["act"],
        json!({ "client_id": e.client.client.id.to_string() })
    );
    assert_eq!(principal.claims["exchanged_from"], row.id.to_string());
    assert_eq!(principal.claims["exchange_depth"], 1);
    // the subject itself is untouched
    assert!(e.svc.validate_resource_token(&subject).await.is_ok());
    // claims never reach introspection
    let client = e
        .rig
        .clients()
        .find_active(e.client.client.id)
        .await
        .unwrap()
        .unwrap();
    let body = e
        .svc
        .introspect(out.access_token.expose(), &client)
        .await
        .unwrap()
        .to_rfc_json();
    assert!(body.get("act").is_none() && body.get("claims").is_none());
    assert_eq!(body["active"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_subject_exchanges_into_a_machine_token() {
    let e = env().await;
    let (machine, _) = e
        .rig
        .plant_access(&e.client.client, &["orders:read"], None, |_| {})
        .await;
    let out = e.exchange(&machine, &[]).await.unwrap();
    let principal = e
        .svc
        .validate_resource_token(out.access_token.expose())
        .await
        .unwrap();
    assert!(principal.user_id.is_none() && principal.user_type.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn depth_limit_two_refuses_the_third_exchange_with_invalid_grant() {
    for (max, allowed) in [(2, 2), (1, 1), (0, 1), (3, 3)] {
        let e = env_with(|cfg| cfg.token_exchange.max_depth = max).await;
        let mut token = e.subject(&["orders:read"]).await;
        for depth in 1..=allowed {
            let out = e
                .exchange(&token, &[])
                .await
                .unwrap_or_else(|err| panic!("max {max} depth {depth}: {err:?}"));
            token = out.access_token.expose().to_owned();
        }
        assert_eq!(
            e.exchange(&token, &[]).await.unwrap_err(),
            OAuthError::InvalidGrant,
            "max_depth {max}"
        );
    }
    // a huge configured depth is capped at 5
    let e = env_with(|cfg| cfg.token_exchange.max_depth = 1_000).await;
    let mut token = e.subject(&["orders:read"]).await;
    for _ in 0..5 {
        token = e
            .exchange(&token, &[])
            .await
            .unwrap()
            .access_token
            .expose()
            .to_owned();
    }
    assert_eq!(
        e.exchange(&token, &[]).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn act_nests_one_level_per_exchange() {
    let e = env_with(|cfg| cfg.token_exchange.max_depth = 3).await;
    let other = e.rig.client(exchange_data("second actor")).await;
    // the second client may exchange the first one's tokens
    let mut data = exchange_data("hop");
    data.exchange_subject_clients = vec![e.client.client.id, other.client.id];
    let hop = e.rig.client(data).await;
    let subject = e.subject(&["orders:read"]).await;
    let first = e.exchange(&subject, &[]).await.unwrap();
    let second = e
        .exchange_with(
            &credentials(&hop),
            &[
                ("subject_token", first.access_token.expose()),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        )
        .await
        .unwrap();
    let principal = e
        .svc
        .validate_resource_token(second.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        principal.claims["act"],
        json!({
            "client_id": hop.client.id.to_string(),
            "act": { "client_id": e.client.client.id.to_string() }
        })
    );
    assert_eq!(principal.claims["exchange_depth"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_refresh_token_is_issued() {
    let e = env().await;
    // even for a client that holds refresh_token
    let c = e
        .rig
        .client(OAuthClientData {
            name: "refresher".into(),
            allowed_grants: vec![GRANT_TOKEN_EXCHANGE.into(), "refresh_token".into()],
            allowed_scopes: vec!["orders:read".into()],
            ..OAuthClientData::default()
        })
        .await;
    let (subject, _) = e
        .rig
        .plant_access(&c.client, &["orders:read"], Some(("user", "42")), |_| {})
        .await;
    let before = e.rig.store.token_counts();
    let out = e
        .exchange_with(
            &credentials(&c),
            &[
                ("subject_token", &subject),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        )
        .await
        .unwrap();
    assert!(out.refresh_token.is_none());
    assert!(out.to_json().get("refresh_token").is_none());
    assert_eq!(e.rig.store.token_counts(), (before.0 + 1, before.1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn subject_of_a_client_not_in_the_allowlist_is_the_same_invalid_grant_as_an_invalid_token() {
    let e = env().await;
    let stranger = e.rig.client(exchange_data("stranger")).await;
    let (foreign, _) = e
        .rig
        .plant_access(
            &stranger.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    let garbage = "spoat_aaaaaaaaaaaaaaaaaaaaaaaa.".to_owned() + &"0".repeat(64);
    let mut bodies = Vec::new();
    for token in [foreign.as_str(), garbage.as_str(), "nonsense"] {
        let before = e.hmacs();
        let err = e.exchange(token, &[]).await.unwrap_err();
        assert_eq!(err, OAuthError::InvalidGrant);
        bodies.push((
            err.status(),
            err.body(false).to_string(),
            e.hmacs() - before,
        ));
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "{bodies:?}");
    assert_eq!(
        bodies[0].2, 2,
        "client auth plus the subject check, whatever failed"
    );
    // now list the stranger: allowed
    let mut data = exchange_data("listing");
    data.exchange_subject_clients = vec![stranger.client.id];
    let listing = e.rig.client(data).await;
    let out = e
        .exchange_with(
            &credentials(&listing),
            &[
                ("subject_token", &foreign),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        )
        .await;
    assert!(out.is_ok(), "{out:?}");
    // and the stranger cannot exchange the lister's tokens (the list is one-directional)
    let (lister_token, _) = e
        .rig
        .plant_access(
            &listing.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    assert_eq!(
        e.exchange_with(
            &credentials(&stranger),
            &[
                ("subject_token", &lister_token),
                ("subject_token_type", ACCESS_TOKEN_TYPE)
            ]
        )
        .await
        .unwrap_err(),
        OAuthError::InvalidGrant
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn listed_exchange_subject_client_is_allowed_and_own_tokens_always() {
    let e = env().await;
    let subject = e.subject(&["orders:read"]).await;
    assert!(e.exchange(&subject, &[]).await.is_ok(), "own tokens");
    // a revoked subject client no longer validates its tokens
    let stranger = e.rig.client(exchange_data("stranger")).await;
    let (foreign, _) = e
        .rig
        .plant_access(
            &stranger.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    let mut data = exchange_data("listing");
    data.exchange_subject_clients = vec![stranger.client.id];
    let listing = e.rig.client(data).await;
    e.rig
        .clients()
        .revoke_client(stranger.client.id)
        .await
        .unwrap();
    assert_eq!(
        e.exchange_with(
            &credentials(&listing),
            &[
                ("subject_token", &foreign),
                ("subject_token_type", ACCESS_TOKEN_TYPE)
            ]
        )
        .await
        .unwrap_err(),
        OAuthError::InvalidGrant
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_revoked_malformed_or_other_secret_subject_is_invalid_grant() {
    let e = env().await;
    let (token, row) = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    // other secret: same public id, wrong secret
    let (public, _) = token.split_once('.').unwrap();
    let wrong = format!("{public}.{}", "1".repeat(64));
    assert_eq!(
        e.exchange(&wrong, &[]).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    // the real one still works afterwards (a wrong secret changed nothing)
    assert!(e.exchange(&token, &[]).await.is_ok());
    // expired, at the boundary: expires_at == now is expired
    let expired = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |r| {
                r.expires_at = NOW;
            },
        )
        .await
        .0;
    assert_eq!(
        e.exchange(&expired, &[]).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    let old = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |r| {
                r.expires_at = NOW - 10;
            },
        )
        .await
        .0;
    assert_eq!(
        e.exchange(&old, &[]).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    // revoked
    use sp_jwt_rust::modules::oauth::OAuthTokenStore;
    e.rig.store.revoke_access(row.id, NOW).await.unwrap();
    assert_eq!(
        e.exchange(&token, &[]).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    // malformed
    for bad in ["", "x", "spoat_.", &"a".repeat(300), &format!("{token}\0")] {
        let err = e
            .exchange_with(
                &e.creds,
                &[
                    ("subject_token", bad),
                    ("subject_token_type", ACCESS_TOKEN_TYPE),
                ],
            )
            .await
            .unwrap_err();
        // an empty value is a missing parameter
        assert!(
            err == OAuthError::InvalidGrant
                || (bad.is_empty() && err == OAuthError::InvalidRequest),
            "{bad:?} {err:?}"
        );
    }
    // a refresh token is not an access token
    let made = e
        .rig
        .clients()
        .create_client(exchange_data("z"))
        .await
        .unwrap();
    let _ = made;
    let (_, secret) = oauth_common::rig::fresh_parts("sport_");
    assert_eq!(
        e.exchange(&format!("sport_{}.{secret}", "a".repeat(24)), &[])
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    // a store outage is a server error, never "invalid" and never an exchange
    let fresh = e.subject(&["orders:read"]).await;
    e.rig.store.set_failing_for_tests(true);
    assert_eq!(
        e.exchange(&fresh, &[]).await.unwrap_err(),
        OAuthError::ServerError
    );
    e.rig.store.set_failing_for_tests(false);
    assert!(e.exchange(&fresh, &[]).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subject_with_a_corrupt_depth_claim_is_refused() {
    let e = env().await;
    for bad in [
        json!("1"),
        json!(-1),
        json!(1.5),
        json!(null),
        json!([1]),
        json!(u64::MAX),
    ] {
        let (token, _) = e
            .rig
            .plant_access(
                &e.client.client,
                &["orders:read"],
                Some(("user", "42")),
                |r| {
                    r.claims.insert("exchange_depth".into(), bad.clone());
                },
            )
            .await;
        assert_eq!(
            e.exchange(&token, &[]).await.unwrap_err(),
            OAuthError::InvalidGrant,
            "{bad}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn actor_token_audience_resource_and_wrong_requested_token_type_are_invalid_request() {
    let e = env().await;
    let subject = e.subject(&["orders:read"]).await;
    for extra in [
        ("actor_token", "x"),
        ("actor_token_type", ACCESS_TOKEN_TYPE),
        ("audience", "https://api.example.test"),
        ("resource", "https://api.example.test"),
        (
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:refresh_token",
        ),
        (
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:jwt",
        ),
        // present but empty still counts as present
        ("audience", ""),
        ("actor_token", ""),
        ("resource", ""),
        ("requested_token_type", ""),
    ] {
        assert_eq!(
            e.exchange(&subject, &[extra]).await.unwrap_err(),
            OAuthError::InvalidRequest,
            "{extra:?}"
        );
    }
    // the matching requested_token_type is fine
    let out = e
        .exchange(&subject, &[("requested_token_type", ACCESS_TOKEN_TYPE)])
        .await;
    assert!(out.is_ok());
    // none of the refusals consumed or changed the subject
    assert!(e.svc.validate_resource_token(&subject).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn missing_or_wrong_subject_token_type_is_invalid_request_with_fixed_text() {
    let e = env().await;
    let subject = e.subject(&["orders:read"]).await;
    let cases: Vec<Vec<(&str, &str)>> = vec![
        vec![],
        vec![("subject_token", &subject)],
        vec![("subject_token_type", ACCESS_TOKEN_TYPE)],
        vec![
            ("subject_token", &subject),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
        ],
        vec![
            ("subject_token", &subject),
            ("subject_token_type", "access_token"),
        ],
        vec![
            ("subject_token", &subject),
            (
                "subject_token_type",
                "URN:IETF:PARAMS:OAUTH:TOKEN-TYPE:ACCESS_TOKEN",
            ),
        ],
    ];
    for pairs in cases {
        let err = e.exchange_with(&e.creds, &pairs).await.unwrap_err();
        assert_eq!(err, OAuthError::InvalidRequest, "{pairs:?}");
        let body = err.body(false).to_string();
        assert!(body.contains("The request is invalid."));
        assert!(!body.contains(&subject) && !body.contains("jwt"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchanged_token_cannot_gain_owner_claims_or_reset_depth_via_consent_claims() {
    let e = env().await;
    // consent claims with the reserved keys are refused at approval (Task 7), so a code can
    // never carry a forged exchange depth or owner into an exchange
    let client = e
        .rig
        .client(OAuthClientData {
            name: "code client".into(),
            redirect_uris: vec!["https://app.example.test/cb".into()],
            allowed_grants: vec!["authorization_code".into(), GRANT_TOKEN_EXCHANGE.into()],
            allowed_scopes: vec!["orders:read".into()],
            ..OAuthClientData::default()
        })
        .await;
    let params = sp_jwt_rust::modules::oauth::AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(client.client.id.to_string()),
        redirect_uri: Some("https://app.example.test/cb".into()),
        scope: Some("orders:read".into()),
        code_challenge: Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into()),
        code_challenge_method: Some("S256".into()),
        ..Default::default()
    };
    let request = e.svc.validate_authorization_request(&params).await.unwrap();
    for key in [
        "exchange_depth",
        "act",
        "exchanged_from",
        "owner_type",
        "owner_id",
    ] {
        let mut ctx = OAuthConsentContext::default();
        ctx.claims.insert(key.into(), json!(0));
        assert!(
            e.svc
                .approve_authorization_request(&request, &User, ctx)
                .await
                .is_err(),
            "{key}"
        );
    }
    // with owner_claims on, the exchanging client's owner is NOT added to the exchanged token
    let e = env_with(|cfg| cfg.owner_claims = true).await;
    let owner = e
        .rig
        .client(OAuthClientData {
            owner_type: Some("tenant".into()),
            owner_id: Some("99".into()),
            ..exchange_data("owned")
        })
        .await;
    let (subject, _) = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    let mut data = exchange_data("lister");
    data.owner_type = Some("tenant".into());
    data.owner_id = Some("99".into());
    data.exchange_subject_clients = vec![e.client.client.id];
    let lister = e.rig.client(data).await;
    let out = e
        .exchange_with(
            &credentials(&lister),
            &[
                ("subject_token", &subject),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        )
        .await
        .unwrap();
    let principal = e
        .svc
        .validate_resource_token(out.access_token.expose())
        .await
        .unwrap();
    assert!(principal.claims.get("owner_type").is_none());
    assert!(principal.claims.get("owner_id").is_none());
    let _ = owner;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exchange_event_has_ids_only() {
    let e = env().await;
    let (subject, row) = e
        .rig
        .plant_access(
            &e.client.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    let out = e.exchange(&subject, &[]).await.unwrap();
    let events = e.rig.events.events();
    let exchanged: Vec<_> = events
        .iter()
        .filter_map(|ev| match ev {
            SpJwtEvent::OAuthTokenExchanged {
                client_id,
                token_id,
                subject_token_id,
            } => Some((*client_id, *token_id, *subject_token_id)),
            _ => None,
        })
        .collect();
    assert_eq!(exchanged.len(), 1);
    let (client_id, token_id, subject_token_id) = exchanged[0];
    assert_eq!(client_id, e.client.client.id);
    assert_eq!(subject_token_id, row.id);
    let principal = e
        .svc
        .validate_resource_token(out.access_token.expose())
        .await
        .unwrap();
    assert_eq!(token_id, principal.token_id);
    assert!(events.iter().any(|ev| ev.name() == "OAuthTokenExchanged"));
    // the issued-token event names the exchange grant
    assert!(events.iter().any(|ev| matches!(
        ev,
        SpJwtEvent::OAuthTokenIssued { grant_type, .. } if grant_type == GRANT_TOKEN_EXCHANGE
    )));
    let dump = format!("{events:?}");
    assert!(!dump.contains(&subject) && !dump.contains(out.access_token.expose()));
    // refused exchanges emit nothing
    e.rig.events.clear();
    let _ = e.exchange("nonsense", &[]).await;
    assert!(e.rig.events.events().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_failure_while_issuing_is_a_server_error() {
    let e = env().await;
    let subject = e.subject(&["orders:read"]).await;
    // a full token table: the exchange fails closed and issues nothing
    let rig = Rig::new();
    let tiny = Arc::new(sp_jwt_rust::modules::oauth::MemoryOAuthStore::new(1));
    let mut cfg = rig.cfg.oauth_server.clone();
    cfg.enabled = true;
    cfg.token_exchange.enabled = true;
    let svc = OAuthServerService::new(
        tiny.clone(),
        tiny.clone(),
        tiny.clone(),
        rig.hasher.clone(),
        Arc::new(sp_jwt_rust::security::MemoryRateLimitStore::default()),
        rig.clock.clone(),
        rig.events.clone(),
        cfg,
        5,
    );
    let client = svc
        .clients()
        .create_client(exchange_data("tiny"))
        .await
        .unwrap();
    use sp_jwt_rust::modules::oauth::OAuthTokenStore;
    let planted = {
        let (public, secret) = oauth_common::rig::fresh_parts("spoat_");
        let hashed = rig.hasher.hash(&secret);
        let row = sp_jwt_rust::modules::oauth::OAuthAccessRecord {
            id: Uuid::new_v4(),
            client_id: client.client.id,
            user_type: Some("user".into()),
            user_id: Some("42".into()),
            grant_type: "authorization_code".into(),
            public_id: public.clone(),
            secret_hash: hashed.hash,
            hash_key_id: Some(hashed.hash_key_id),
            scopes: vec!["orders:read".into()],
            claims: serde_json::Map::new(),
            resource: None,
            family_id: None,
            last_used_at: None,
            revoked_at: None,
            expires_at: NOW + 3600,
            created_at: NOW,
        };
        assert!(tiny.insert_access(row).await.unwrap());
        format!("{public}.{secret}")
    };
    let err = svc
        .issue_token(
            &req(&[
                ("grant_type", GRANT_TOKEN_EXCHANGE),
                ("subject_token", &planted),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ]),
            &credentials(&client),
        )
        .await
        .unwrap_err();
    assert_eq!(err, OAuthError::ServerError);
    assert_eq!(tiny.token_counts().0, 1);
    let _ = subject;
}

// ---- HTTP -----------------------------------------------------------------------------

fn http_app() -> Application {
    http_rig::build(&[("SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED", "true")])
}

fn http_off() -> Application {
    http_rig::build(&[])
}

#[laravel::test(app = http_app)]
async fn http_exchange_end_to_end(app: Application) {
    let made = make_client(
        &app,
        client_data(
            &[GRANT_TOKEN_EXCHANGE, "client_credentials"],
            &["orders:read", "orders:write"],
        ),
    )
    .await;
    let id = made.client.id.to_string();
    let secret = made.secret.as_ref().unwrap().expose().to_owned();
    let machine = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body("grant_type=client_credentials&scope=orders%3Aread".to_owned())
        .await;
    machine.assert_ok();
    let subject = machine.json()["access_token"].as_str().unwrap().to_owned();
    let body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
         &subject_token={subject}\
         &subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token\
         &scope=orders%3Aread"
    );
    let res = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body(body.clone())
        .await;
    res.assert_ok();
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let out = res.json();
    assert_eq!(out["token_type"], "Bearer");
    assert_eq!(out["scope"], "orders:read");
    assert!(out["access_token"].as_str().unwrap().starts_with("spoat_"));
    assert_ne!(out["access_token"], subject.as_str());
    assert!(out.get("refresh_token").is_none());
    assert_eq!(
        out["issued_token_type"], "urn:ietf:params:oauth:token-type:access_token",
        "RFC 8693 2.2.1 response member"
    );
    // introspection shows the narrowed scope and the same client
    let res = app
        .post("/oauth/introspect")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body(format!("token={}", out["access_token"].as_str().unwrap()))
        .await;
    let intro = res.json();
    assert_eq!(intro["active"], true);
    assert_eq!(intro["scope"], "orders:read");
    // a wider scope is invalid_scope, a bad subject invalid_grant, with the RFC bodies
    let res = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body(format!("{body}%20orders%3Awrite"))
        .await;
    assert_eq!(res.status().as_u16(), 400);
    let res = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange\
             &subject_token=nope&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token"
                .to_owned(),
        )
        .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(res.json()["error"], "invalid_grant");
    assert!(!res.text().contains("nope"));
}

#[laravel::test(app = http_off)]
async fn http_exchange_is_unsupported_when_disabled(app: Application) {
    let made = make_client(&app, client_data(&[GRANT_TOKEN_EXCHANGE], &["orders:read"])).await;
    let res = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .header(
            "authorization",
            basic(
                &made.client.id.to_string(),
                made.secret.as_ref().unwrap().expose(),
            ),
        )
        .body("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange".to_owned())
        .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(res.json()["error"], "unsupported_grant_type");
}
