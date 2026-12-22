//! OAuth 2.1 MCP Authorization Server tests:
//! - RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server` &
//!   `/.well-known/openid-configuration`)
//! - RFC 7591 Dynamic Client Registration (`POST /{prefix}/register`)
//! - RFC 8707 Resource Indicators (`resource` validation, persistence, refresh & `OAuthPrincipal`)

mod oauth_common;

use base64::Engine;
use laravel::testing::prelude::*;
use oauth_common::http_rig::{FORM, app as base_app, build, service};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sp_jwt_rust::contracts::JwtSubject;
use sp_jwt_rust::modules::oauth::{AuthorizeParams, OAuthConsentContext};

struct User;
impl JwtSubject for User {
    fn jwt_subject_type(&self) -> &str {
        "user"
    }
    fn jwt_subject_id(&self) -> String {
        "42".into()
    }
}

fn s256(verifier: &str) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

// ---------------------------------------------------------------------------
// RFC 8414: Authorization Server Metadata
// ---------------------------------------------------------------------------

#[laravel::test(app = base_app)]
async fn metadata_endpoints_return_rfc8414_when_enabled_and_404_when_disabled(_app: Application) {
    // Disabled -> 404 on both well-known paths.
    let disabled = build(&[("SP_JWT_OAUTH_SERVER_ENABLED", "false")]);
    disabled
        .get("/.well-known/oauth-authorization-server")
        .await
        .assert_status(404);
    disabled
        .get("/.well-known/openid-configuration")
        .await
        .assert_status(404);

    // Enabled without DCR -> no registration_endpoint.
    let enabled = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_ISSUER", "https://api.example.test"),
        (
            "SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT",
            "https://app.example.test/oauth/authorize",
        ),
        ("SP_JWT_OAUTH_SCOPES", "mcp:read,mcp:write"),
        ("SP_JWT_OAUTH_PKCE_STRICT", "true"),
    ]);
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let res = enabled.get(path).await;
        res.assert_status(200);
        let body: Value = res.json();
        assert_eq!(body["issuer"], "https://api.example.test");
        assert_eq!(
            body["authorization_endpoint"],
            "https://app.example.test/oauth/authorize"
        );
        assert_eq!(
            body["token_endpoint"],
            "https://api.example.test/oauth/token"
        );
        assert_eq!(
            body["revocation_endpoint"],
            "https://api.example.test/oauth/revoke"
        );
        assert!(body.get("registration_endpoint").is_none());
        assert_eq!(body["response_types_supported"], json!(["code"]));
        assert_eq!(
            body["grant_types_supported"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(body["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(
            body["token_endpoint_auth_methods_supported"],
            json!(["none", "client_secret_post", "client_secret_basic"])
        );
        assert_eq!(body["scopes_supported"], json!(["mcp:read", "mcp:write"]));
    }

    // Enabled with DCR -> includes registration_endpoint.
    let with_dcr = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_ISSUER", "https://api.example.test/"),
        ("SP_JWT_OAUTH_DCR_ENABLED", "true"),
    ]);
    let res = with_dcr
        .get("/.well-known/oauth-authorization-server")
        .await;
    res.assert_status(200);
    let body: Value = res.json();
    assert_eq!(
        body["registration_endpoint"],
        "https://api.example.test/oauth/register"
    );
}

// ---------------------------------------------------------------------------
// RFC 7591: Dynamic Client Registration (DCR)
// ---------------------------------------------------------------------------

#[laravel::test(app = base_app)]
async fn dcr_is_404_when_disabled(_app: Application) {
    let app = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_DCR_ENABLED", "false"),
    ]);
    let res = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "client_name": "Claude",
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]
            })
            .to_string(),
        )
        .await;
    res.assert_status(404);
}

#[laravel::test(app = base_app)]
async fn dcr_creates_public_pkce_client_and_validates_redirects_and_scopes(_app: Application) {
    let app = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_DCR_ENABLED", "true"),
        ("SP_JWT_OAUTH_DCR_ALLOWED_SCOPES", "mcp:read,mcp:write"),
        ("SP_JWT_OAUTH_PKCE_STRICT", "true"),
    ]);

    // Valid registration: scopes are capped to dcr_allowed_scopes.
    let res = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "client_name": "Cursor MCP",
                "redirect_uris": ["http://127.0.0.1:54321/callback", "https://cursor.sh/callback"],
                "token_endpoint_auth_method": "none",
                "scope": "mcp:read admin:all"
            })
            .to_string(),
        )
        .await;
    res.assert_status(201);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let body: Value = res.json();
    assert_eq!(body["client_name"], "Cursor MCP");
    assert_eq!(body["token_endpoint_auth_method"], "none");
    assert_eq!(body["scope"], "mcp:read");
    assert_eq!(
        body["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let client_id = body["client_id"].as_str().unwrap().to_owned();
    assert!(uuid::Uuid::parse_str(&client_id).is_ok());

    // Invalid redirect URIs -> 400 invalid_redirect_uri
    for bad_uri in [
        "http://evil.example.com/callback",
        "https://*.example.com/callback",
        "https://app.example.com/callback#frag",
        "https://user@app.example.com/callback",
        "ftp://app.example.com/callback",
    ] {
        let bad = app
            .post("/oauth/register")
            .header("content-type", "application/json")
            .body(
                json!({
                    "redirect_uris": [bad_uri]
                })
                .to_string(),
            )
            .await;
        bad.assert_status(400);
        assert_eq!(bad.json()["error"], "invalid_redirect_uri");
    }

    // Empty redirect_uris -> 400
    let empty_ru = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(json!({ "redirect_uris": [] }).to_string())
        .await;
    empty_ru.assert_status(400);

    // Confidential auth method -> 400 invalid_client_metadata
    let confidential = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "redirect_uris": ["https://claude.ai/callback"],
                "token_endpoint_auth_method": "client_secret_post"
            })
            .to_string(),
        )
        .await;
    confidential.assert_status(400);
    assert_eq!(confidential.json()["error"], "invalid_client_metadata");
}

#[laravel::test(app = base_app)]
async fn dcr_enforces_allowed_redirect_hosts_and_rate_limit(_app: Application) {
    let app = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_DCR_ENABLED", "true"),
        (
            "SP_JWT_OAUTH_DCR_ALLOWED_REDIRECT_HOSTS",
            "claude.ai,localhost",
        ),
        ("SP_JWT_OAUTH_DCR_RATE_LIMIT_MAX", "2"),
        ("SP_JWT_OAUTH_DCR_RATE_LIMIT_WINDOW_SECONDS", "60"),
    ]);

    // Disallowed host -> 400 invalid_redirect_uri (consumes 1 rate-limit hit).
    let disallowed = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "redirect_uris": ["https://other.example.com/cb"]
            })
            .to_string(),
        )
        .await;
    disallowed.assert_status(400);
    assert_eq!(disallowed.json()["error"], "invalid_redirect_uri");

    // Allowed host -> 201 Created (consumes 2nd hit).
    let allowed = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "redirect_uris": ["https://claude.ai/api/mcp/auth_callback"]
            })
            .to_string(),
        )
        .await;
    allowed.assert_status(201);

    // 3rd request in same window -> 429 Too Many Requests with Retry-After.
    let limited = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "redirect_uris": ["http://localhost:8080/cb"]
            })
            .to_string(),
        )
        .await;
    limited.assert_status(429);
    assert!(limited.header("retry-after").is_some());
}

// ---------------------------------------------------------------------------
// RFC 8707: Resource Indicators + Full OAuth 2.1 DCR -> PKCE -> Refresh Flow
// ---------------------------------------------------------------------------

#[laravel::test(app = base_app)]
async fn resource_indicator_end_to_end_dcr_pkce_refresh_and_principal(_app: Application) {
    let app = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_DCR_ENABLED", "true"),
        ("SP_JWT_OAUTH_PKCE_STRICT", "true"),
        ("SP_JWT_OAUTH_DCR_ALLOWED_SCOPES", "mcp:read,mcp:write"),
        ("SP_JWT_OAUTH_REQUIRE_RESOURCE", "true"),
        (
            "SP_JWT_OAUTH_ALLOWED_RESOURCES",
            "https://api.example.test/mcp",
        ),
    ]);

    // 1. Register public PKCE client via DCR.
    let reg = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "client_name": "ChatGPT MCP",
                "redirect_uris": ["https://chatgpt.com/connector_platform_oauth_redirect"],
                "scope": "mcp:read"
            })
            .to_string(),
        )
        .await;
    reg.assert_status(201);
    let client_id = reg.json()["client_id"].as_str().unwrap().to_owned();

    let svc = service(&app).await;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = s256(verifier);

    // 2. Missing resource when require_resource=true -> invalid_target redirect.
    let missing_res = svc
        .validate_authorization_request(&AuthorizeParams {
            response_type: Some("code".into()),
            client_id: Some(client_id.clone()),
            redirect_uri: Some("https://chatgpt.com/connector_platform_oauth_redirect".into()),
            scope: Some("mcp:read".into()),
            state: Some("st1".into()),
            code_challenge: Some(challenge.clone()),
            code_challenge_method: Some("S256".into()),
            resource: None,
        })
        .await
        .unwrap_err();
    assert_eq!(missing_res.error().code(), "invalid_target");
    assert!(
        missing_res
            .redirect_url()
            .unwrap()
            .contains("error=invalid_target")
    );

    // 3. Disallowed / fragment resource -> invalid_target redirect.
    for bad_res in [
        "https://evil.example.test/mcp",
        "https://api.example.test/mcp#frag",
        "not-a-uri",
    ] {
        let err = svc
            .validate_authorization_request(&AuthorizeParams {
                response_type: Some("code".into()),
                client_id: Some(client_id.clone()),
                redirect_uri: Some("https://chatgpt.com/connector_platform_oauth_redirect".into()),
                scope: Some("mcp:read".into()),
                state: Some("st1".into()),
                code_challenge: Some(challenge.clone()),
                code_challenge_method: Some("S256".into()),
                resource: Some(bad_res.into()),
            })
            .await
            .unwrap_err();
        assert_eq!(err.error().code(), "invalid_target", "{bad_res}");
    }

    // 4. Valid resource -> approve authorization code.
    let auth_req = svc
        .validate_authorization_request(&AuthorizeParams {
            response_type: Some("code".into()),
            client_id: Some(client_id.clone()),
            redirect_uri: Some("https://chatgpt.com/connector_platform_oauth_redirect".into()),
            scope: Some("mcp:read".into()),
            state: Some("st1".into()),
            code_challenge: Some(challenge.clone()),
            code_challenge_method: Some("S256".into()),
            resource: Some("https://api.example.test/mcp".into()),
        })
        .await
        .unwrap();
    assert_eq!(
        auth_req.resource.as_deref(),
        Some("https://api.example.test/mcp")
    );

    let code = svc
        .approve_authorization_request(&auth_req, &User, OAuthConsentContext::default())
        .await
        .unwrap();

    // 5. Exchange code with matching resource -> 200 OK, principal carries resource.
    let token_res = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=authorization_code&client_id={}&code={}&redirect_uri={}&code_verifier={}&resource={}",
            client_id,
            code.code.expose(),
            "https%3A%2F%2Fchatgpt.com%2Fconnector_platform_oauth_redirect",
            verifier,
            "https%3A%2F%2Fapi.example.test%2Fmcp"
        ))
        .await;
    token_res.assert_status(200);
    let tok_json: Value = token_res.json();
    let access_token = tok_json["access_token"].as_str().unwrap();
    let refresh_token = tok_json["refresh_token"].as_str().unwrap();

    let principal = svc.validate_resource_token(access_token).await.unwrap();
    assert_eq!(
        principal.resource.as_deref(),
        Some("https://api.example.test/mcp")
    );

    // 6. Refresh with mismatched resource -> 400 invalid_target.
    let bad_refresh = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=refresh_token&client_id={}&refresh_token={}&resource={}",
            client_id, refresh_token, "https%3A%2F%2Fother.example.test%2Fmcp"
        ))
        .await;
    bad_refresh.assert_status(400);
    assert_eq!(bad_refresh.json()["error"], "invalid_target");

    // 7. Refresh without resource preserves bound resource.
    let good_refresh = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=refresh_token&client_id={}&refresh_token={}",
            client_id, refresh_token
        ))
        .await;
    good_refresh.assert_status(200);
    let refreshed_access = good_refresh.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let refreshed_principal = svc
        .validate_resource_token(&refreshed_access)
        .await
        .unwrap();
    assert_eq!(
        refreshed_principal.resource.as_deref(),
        Some("https://api.example.test/mcp")
    );
}

#[laravel::test(app = base_app)]
async fn code_exchange_rejects_mismatched_resource_and_burns_code(_app: Application) {
    let app = build(&[
        ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
        ("SP_JWT_OAUTH_DCR_ENABLED", "true"),
        ("SP_JWT_OAUTH_PKCE_STRICT", "true"),
    ]);
    let reg = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(
            json!({
                "redirect_uris": ["http://localhost:9000/cb"]
            })
            .to_string(),
        )
        .await;
    reg.assert_status(201);
    let client_id = reg.json()["client_id"].as_str().unwrap().to_owned();

    let svc = service(&app).await;
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let auth_req = svc
        .validate_authorization_request(&AuthorizeParams {
            response_type: Some("code".into()),
            client_id: Some(client_id.clone()),
            redirect_uri: Some("http://localhost:9000/cb".into()),
            scope: None,
            state: None,
            code_challenge: Some(s256(verifier)),
            code_challenge_method: Some("S256".into()),
            resource: Some("https://mcp-a.example.test".into()),
        })
        .await
        .unwrap();
    let code = svc
        .approve_authorization_request(&auth_req, &User, OAuthConsentContext::default())
        .await
        .unwrap();

    // Mismatched resource on /token -> 400 invalid_target, and burns the code.
    let mismatch = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=authorization_code&client_id={}&code={}&redirect_uri=http%3A%2F%2Flocalhost%3A9000%2Fcb&code_verifier={}&resource=https%3A%2F%2Fmcp-b.example.test",
            client_id,
            code.code.expose(),
            verifier
        ))
        .await;
    mismatch.assert_status(400);
    assert_eq!(mismatch.json()["error"], "invalid_target");

    // Re-trying with the right resource fails because the code was burned.
    let retry = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=authorization_code&client_id={}&code={}&redirect_uri=http%3A%2F%2Flocalhost%3A9000%2Fcb&code_verifier={}&resource=https%3A%2F%2Fmcp-a.example.test",
            client_id,
            code.code.expose(),
            verifier
        ))
        .await;
    retry.assert_status(400);
    assert_eq!(retry.json()["error"], "invalid_grant");
}

// ---------------------------------------------------------------------------
// SPAPI-179: unlisted scopes when the server publishes no scope list
// ---------------------------------------------------------------------------

const CB: &str = "http://localhost:9000/cb";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

async fn register(app: &Application, scope: Option<&str>) -> String {
    let mut body = json!({ "redirect_uris": [CB] });
    if let Some(scope) = scope {
        body["scope"] = json!(scope);
    }
    let reg = app
        .post("/oauth/register")
        .header("content-type", "application/json")
        .body(body.to_string())
        .await;
    reg.assert_status(201);
    reg.json()["client_id"].as_str().unwrap().to_owned()
}

fn authorize_params(client_id: &str, scope: &str) -> AuthorizeParams {
    AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(client_id.into()),
        redirect_uri: Some(CB.into()),
        scope: Some(scope.into()),
        state: Some("st".into()),
        code_challenge: Some(s256(VERIFIER)),
        code_challenge_method: Some("S256".into()),
        resource: None,
    }
}

const DCR: [(&str, &str); 3] = [
    ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
    ("SP_JWT_OAUTH_DCR_ENABLED", "true"),
    ("SP_JWT_OAUTH_PKCE_STRICT", "true"),
];
const LENIENT: (&str, &str) = ("SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES", "true");

#[laravel::test(app = base_app)]
async fn unlisted_scopes_are_rejected_by_default(_app: Application) {
    let app = build(&DCR);
    let client_id = register(&app, None).await;
    let err = service(&app)
        .await
        .validate_authorization_request(&authorize_params(&client_id, "mcp:read"))
        .await
        .unwrap_err();
    assert_eq!(err.error().code(), "invalid_scope");
}

#[laravel::test(app = base_app)]
async fn accept_unlisted_scopes_drops_them_through_consent_exchange_and_refresh(_app: Application) {
    let app = build(&[DCR[0], DCR[1], DCR[2], LENIENT]);
    let client_id = register(&app, None).await;
    let svc = service(&app).await;

    let auth_req = svc
        .validate_authorization_request(&authorize_params(&client_id, "mcp:read"))
        .await
        .unwrap();
    assert!(auth_req.scopes.is_empty(), "nothing unlisted is granted");

    // Consent can still only reduce what was granted.
    let widened = OAuthConsentContext {
        scopes: vec!["mcp:read".into()],
        ..Default::default()
    };
    assert!(
        svc.approve_authorization_request(&auth_req, &User, widened)
            .await
            .is_err()
    );
    let code = svc
        .approve_authorization_request(&auth_req, &User, OAuthConsentContext::default())
        .await
        .unwrap();

    let token = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=authorization_code&client_id={client_id}&code={}&redirect_uri=http%3A%2F%2Flocalhost%3A9000%2Fcb&code_verifier={VERIFIER}",
            code.code.expose(),
        ))
        .await;
    token.assert_status(200);
    let refresh_token = token.json()["refresh_token"].as_str().unwrap().to_owned();

    let refreshed = app
        .post("/oauth/token")
        .header("content-type", FORM)
        .body(format!(
            "grant_type=refresh_token&client_id={client_id}&refresh_token={refresh_token}&scope=mcp%3Aread"
        ))
        .await;
    refreshed.assert_status(200);
    let access = refreshed.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(
        svc.validate_resource_token(&access)
            .await
            .unwrap()
            .scopes
            .is_empty()
    );
}

#[laravel::test(app = base_app)]
async fn accept_unlisted_scopes_stays_strict_when_a_scope_list_exists(_app: Application) {
    // The client has its own list.
    let app = build(&[DCR[0], DCR[1], DCR[2], LENIENT]);
    let client_id = register(&app, Some("mcp:read")).await;
    let svc = service(&app).await;
    let err = svc
        .validate_authorization_request(&authorize_params(&client_id, "admin:all"))
        .await
        .unwrap_err();
    assert_eq!(err.error().code(), "invalid_scope");
    let ok = svc
        .validate_authorization_request(&authorize_params(&client_id, "mcp:read"))
        .await
        .unwrap();
    assert_eq!(ok.scopes, vec!["mcp:read".to_owned()]);

    // The server has a list.
    let listed = build(&[
        DCR[0],
        DCR[1],
        DCR[2],
        LENIENT,
        ("SP_JWT_OAUTH_SCOPES", "mcp:read"),
    ]);
    let client_id = register(&listed, None).await;
    let err = service(&listed)
        .await
        .validate_authorization_request(&authorize_params(&client_id, "admin:all"))
        .await
        .unwrap_err();
    assert_eq!(err.error().code(), "invalid_scope");
}

// ---------------------------------------------------------------------------
// SPAPI-180: discovery must not offer methods that registration refuses
// ---------------------------------------------------------------------------

#[laravel::test(app = base_app)]
async fn discovery_lists_only_none_when_dcr_is_enabled(_app: Application) {
    let app = build(&DCR);
    let res = app.get("/.well-known/oauth-authorization-server").await;
    res.assert_status(200);
    assert_eq!(
        res.json()["token_endpoint_auth_methods_supported"],
        json!(["none"])
    );
}
