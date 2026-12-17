//! SPAPI-47a Task 6: the OAuth resource middlewares.

mod oauth_common;

use laravel::http::Request;
use laravel::testing::prelude::*;
use oauth_common::http_rig::{basic, build_with, client_data, handles, make_client, service};
use serde_json::{Value, json};
use sp_jwt_rust::guards::AuthenticateJwt;
use sp_jwt_rust::modules::oauth::{
    AuthenticateOAuthToken, OAuthPrincipal, RequireAnyOAuthScope, RequireOAuthClient,
    RequireOAuthScope,
};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{TokenContext, TokenService};
use uuid::Uuid;

fn js(res: &laravel::testing::TestResponse) -> Value {
    res.json()
}

async fn ok() -> &'static str {
    "ok"
}

async fn whoami(request: Request) -> String {
    request
        .extension::<OAuthPrincipal>()
        .map_or_else(|| "none".to_owned(), |p| format!("client={}", p.client_id))
}

fn routed() -> Application {
    build_with(&[("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true")], |builder| {
        builder.with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/authed", ok).middleware(AuthenticateOAuthToken);
                route
                    .get("/whoami", whoami)
                    .middleware(AuthenticateOAuthToken);
                route.get("/jwt-only", ok).middleware(AuthenticateJwt);
                route
                    .get("/all", ok)
                    .middleware(AuthenticateOAuthToken)
                    .middleware(RequireOAuthScope::new(["orders:read", "orders:write"]));
                route
                    .get("/any", ok)
                    .middleware(AuthenticateOAuthToken)
                    .middleware(RequireAnyOAuthScope::new(["orders:read", "orders:write"]));
                route
                    .get("/any-empty", ok)
                    .middleware(AuthenticateOAuthToken)
                    .middleware(RequireAnyOAuthScope::new(Vec::<String>::new()));
                route
                    .get("/all-empty", ok)
                    .middleware(AuthenticateOAuthToken)
                    .middleware(RequireOAuthScope::new(Vec::<String>::new()));
                route
                    .get("/bare-all", ok)
                    .middleware(RequireOAuthScope::new(["orders:read"]));
                route
                    .get("/bare-any", ok)
                    .middleware(RequireAnyOAuthScope::new(["orders:read"]));
                route
                    .get("/bare-all-empty", ok)
                    .middleware(RequireOAuthScope::new(Vec::<String>::new()));
                route
                    .get("/exact", ok)
                    .middleware(AuthenticateOAuthToken)
                    .middleware(RequireOAuthScope::new(["orders"]));
                route
                    .get("/star", ok)
                    .middleware(AuthenticateOAuthToken)
                    .middleware(RequireOAuthScope::new(["orders:read"]));
            });
        })
    })
}

async fn issue(app: &Application, scopes: &[&str]) -> (String, Uuid) {
    let c = make_client(app, client_data(&["client_credentials"], scopes)).await;
    let scope = scopes.join(" ");
    let token = service(app)
        .await
        .issue_token(
            &sp_jwt_rust::modules::oauth::OAuthRequest::parse(
                Some("application/x-www-form-urlencoded"),
                format!(
                    "grant_type=client_credentials&scope={}",
                    scope.replace(' ', "+")
                )
                .as_bytes(),
            )
            .unwrap(),
            &sp_jwt_rust::modules::oauth::ClientCredentials {
                client_id: c.client.id.to_string(),
                client_secret: c.secret,
            },
        )
        .await
        .unwrap()
        .access_token
        .expose()
        .to_owned();
    (token, c.client.id)
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[laravel::test(app = routed)]
async fn valid_token_sets_principal_missing_garbage_expired_revoked_is_401(app: Application) {
    let (token, client) = issue(&app, &["orders:read"]).await;
    let res = app
        .get("/whoami")
        .header("authorization", bearer(&token))
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.text(), format!("client={client}"));
    for header in [
        None,
        Some("Bearer garbage".to_owned()),
        Some("Basic abc".to_owned()),
        Some("Bearer".to_owned()),
        Some(format!("Bearer {token} extra")),
    ] {
        let mut req = app.get("/authed");
        if let Some(h) = header {
            req = req.header("authorization", h);
        }
        let res = req.await;
        assert_eq!(res.status().as_u16(), 401);
        assert_eq!(js(&res), json!({"message": "Unauthenticated."}));
        assert_eq!(res.header("www-authenticate"), Some("Bearer"));
    }
    // expired
    handles().clock.advance(3600);
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&token))
            .await
            .status()
            .as_u16(),
        401
    );
    handles().clock.advance(-3600);
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&token))
            .await
            .status()
            .as_u16(),
        200
    );
    // revoked client
    service(&app)
        .await
        .clients()
        .revoke_client(client)
        .await
        .unwrap();
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&token))
            .await
            .status()
            .as_u16(),
        401
    );
}

#[laravel::test(app = routed)]
async fn first_party_jwt_is_not_an_oauth_token_and_oauth_token_is_not_a_first_party_jwt(
    app: Application,
) {
    let (oauth_token, _) = issue(&app, &["orders:read"]).await;
    let tokens: std::sync::Arc<TokenService> = app.resolve::<TokenService>().await.into();
    let pair = tokens
        .issue_token_pair(&TestSubject::new("1"), TokenContext::new().unwrap())
        .await
        .unwrap();
    let jwt = pair.access_token.expose().to_owned();
    // the JWT does not pass the OAuth guard, the opaque token does not pass the JWT guard
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&jwt))
            .await
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        app.get("/jwt-only")
            .header("authorization", bearer(&oauth_token))
            .await
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&oauth_token))
            .await
            .status()
            .as_u16(),
        200
    );
    assert_eq!(
        app.get("/jwt-only")
            .header("authorization", bearer(&jwt))
            .await
            .status()
            .as_u16(),
        200
    );
    // the OAuth refresh-token shape is not an access token either
    let refresh = format!("sport_{}.{}", "a".repeat(24), "b".repeat(64));
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&refresh))
            .await
            .status()
            .as_u16(),
        401
    );
}

/// Puts a planted principal in the request, so `RequireOAuthClient` can be tried on known ids.
struct Plant(OAuthPrincipal);

impl laravel::http::Middleware for Plant {
    async fn handle(
        &self,
        mut request: Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        request.extensions_mut().insert(self.0.clone());
        Ok(next.run(request).await)
    }
}

fn principal_of(client: Uuid) -> OAuthPrincipal {
    OAuthPrincipal {
        client_id: client,
        user_type: None,
        user_id: None,
        grant_type: "client_credentials".into(),
        scopes: vec![],
        claims: serde_json::Map::new(),
        token_id: Uuid::new_v4(),
        expires_at: 0,
        resource: None,
    }
}

#[test]
fn require_client_empty_list_is_a_construction_error() {
    assert!(RequireOAuthClient::new(Vec::<Uuid>::new()).is_err());
    assert!(RequireOAuthClient::new([Uuid::new_v4()]).is_ok());
}

#[laravel::test(app = routed)]
async fn require_client_matches_listed_ids_only(_app: Application) {
    let (listed, listed2, stranger) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    let app = build_with(&[], move |b| {
        b.with_routing(move |routing, _| {
            routing.routes(move |route| {
                let ids = [listed, listed2];
                route
                    .get("/listed", ok)
                    .middleware(Plant(principal_of(listed2)))
                    .middleware(RequireOAuthClient::new(ids).unwrap());
                route
                    .get("/stranger", ok)
                    .middleware(Plant(principal_of(stranger)))
                    .middleware(RequireOAuthClient::new(ids).unwrap());
                route
                    .get("/anonymous", ok)
                    .middleware(RequireOAuthClient::new(ids).unwrap());
            });
        })
    });
    assert_eq!(app.get("/listed").await.status().as_u16(), 200);
    let res = app.get("/stranger").await;
    assert_eq!(res.status().as_u16(), 403);
    assert_eq!(js(&res), json!({"message": "Forbidden."}));
    assert_eq!(app.get("/anonymous").await.status().as_u16(), 403);
}

#[laravel::test(app = routed)]
async fn require_scope_requires_all_exact_matches_and_star_is_not_a_wildcard(app: Application) {
    let (both, _) = issue(&app, &["orders:read", "orders:write"]).await;
    let (one, _) = issue(&app, &["orders:read"]).await;
    let (star, _) = issue(&app, &["*"]).await;
    let get = |path: &'static str, token: String| {
        let app = app.clone();
        async move {
            app.get(path)
                .header("authorization", bearer(&token))
                .await
                .status()
                .as_u16()
        }
    };
    assert_eq!(get("/all", both.clone()).await, 200);
    assert_eq!(get("/all", one.clone()).await, 403);
    assert_eq!(
        get("/all", star.clone()).await,
        403,
        "`*` is not a wildcard in OAuth"
    );
    assert_eq!(get("/star", star.clone()).await, 403);
    assert_eq!(get("/exact", both.clone()).await, 403, "no prefix matching");
    assert_eq!(get("/star", one).await, 200);
    // an empty requirement passes (PHP)
    assert_eq!(get("/all-empty", both).await, 200);
}

#[laravel::test(app = routed)]
async fn require_any_scope_requires_one_and_empty_is_403(app: Application) {
    let (one, _) = issue(&app, &["orders:write"]).await;
    let (none, _) = issue(&app, &[]).await;
    let (star, _) = issue(&app, &["*"]).await;
    let get = |path: &'static str, token: String| {
        let app = app.clone();
        async move {
            app.get(path)
                .header("authorization", bearer(&token))
                .await
                .status()
                .as_u16()
        }
    };
    assert_eq!(get("/any", one.clone()).await, 200);
    assert_eq!(get("/any", none).await, 403);
    assert_eq!(get("/any", star).await, 403);
    assert_eq!(get("/any-empty", one).await, 403);
}

#[laravel::test(app = routed)]
async fn anonymous_request_to_scope_middlewares_is_403_not_panic(app: Application) {
    for path in ["/bare-all", "/bare-any"] {
        let res = app.get(path).await;
        assert_eq!(res.status().as_u16(), 403, "{path}");
        assert_eq!(js(&res), json!({"message": "Forbidden."}));
    }
    // a Bearer token that is garbage does not create a principal either
    assert_eq!(
        app.get("/bare-any")
            .header("authorization", "Bearer x")
            .await
            .status()
            .as_u16(),
        403
    );
    // an empty scope list passes without a principal (PHP's foreach over nothing)
    assert_eq!(app.get("/bare-all-empty").await.status().as_u16(), 200);
    // even a valid token is not enough without AuthenticateOAuthToken in front
    let (token, _) = issue(&app, &["orders:read"]).await;
    assert_eq!(
        app.get("/bare-all")
            .header("authorization", bearer(&token))
            .await
            .status()
            .as_u16(),
        403
    );
    let _ = basic("a", "b");
}

#[laravel::test(app = routed)]
async fn oversized_authorization_header_is_401_before_the_store(app: Application) {
    let (token, _) = issue(&app, &["orders:read"]).await;
    let before = handles().store.token_counts();
    let long = format!("Bearer {}", "a".repeat(20_000));
    let res = app.get("/authed").header("authorization", long).await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(handles().store.token_counts(), before);
    // and a token with a huge trailing part is malformed, never looked up
    let padded = format!("Bearer {token}{}", "0".repeat(500));
    assert_eq!(
        app.get("/authed")
            .header("authorization", padded)
            .await
            .status()
            .as_u16(),
        401
    );
}

#[laravel::test(app = routed)]
async fn a_store_outage_is_500_never_401_and_never_a_pass(app: Application) {
    let (token, _) = issue(&app, &["orders:read"]).await;
    handles().store.set_failing_for_tests(true);
    let res = app
        .get("/authed")
        .header("authorization", bearer(&token))
        .await;
    assert_eq!(res.status().as_u16(), 500);
    assert_eq!(js(&res), json!({"message": "Server Error."}));
    assert!(
        !res.text().contains("down"),
        "no store detail leaves the process"
    );
    handles().store.set_failing_for_tests(false);
    assert_eq!(
        app.get("/authed")
            .header("authorization", bearer(&token))
            .await
            .status()
            .as_u16(),
        200
    );
}
