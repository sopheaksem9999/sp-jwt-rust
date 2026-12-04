//! SPAPI-47a Task 5: `/oauth/token`, `/oauth/revoke`, `/oauth/introspect` and `client_credentials`.

mod oauth_common;

use laravel::testing::prelude::*;
use oauth_common::http_rig::{
    FORM, NOW, app, basic, build, client_data, handles, make_client, service,
};
use serde_json::{Value, json};
use sp_jwt_rust::modules::oauth::OAuthClientData;

fn js(res: &laravel::testing::TestResponse) -> Value {
    res.json()
}

const CC: &str = "client_credentials";

async fn form_post(
    app: &Application,
    path: &str,
    body: &str,
    auth: Option<String>,
) -> laravel::testing::TestResponse {
    let mut req = app.post(path).header("content-type", FORM);
    if let Some(auth) = auth {
        req = req.header("authorization", auth);
    }
    req.body(body.to_owned()).await
}

async fn machine_client(app: &Application) -> (String, String) {
    let c = make_client(app, client_data(&[CC], &["orders:read", "orders:write"])).await;
    (
        c.client.id.to_string(),
        c.secret.unwrap().expose().to_owned(),
    )
}

#[laravel::test(app = app)]
async fn client_credentials_issues_bearer_token_with_scope_and_expires_in_from_config(
    app: Application,
) {
    let (id, secret) = machine_client(&app).await;
    let res = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials&scope=orders%3Aread",
        Some(basic(&id, &secret)),
    )
    .await;
    assert_eq!(res.status().as_u16(), 200);
    let body: Value = res.json();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(
        body["expires_in"],
        json!(3600),
        "access_token_ttl_minutes * 60"
    );
    assert_eq!(body["scope"], "orders:read");
    assert!(
        body.get("refresh_token").is_none(),
        "no refresh token for client_credentials"
    );
    let token = body["access_token"].as_str().unwrap();
    assert!(token.starts_with("spoat_"));
    let principal = service(&app)
        .await
        .validate_resource_token(token)
        .await
        .unwrap();
    assert_eq!(principal.grant_type, "client_credentials");
    assert_eq!(principal.scopes, ["orders:read"]);
    assert!(principal.user_id.is_none());
    // the TTL follows the config
    let ttl = build(&[("SP_JWT_OAUTH_ACCESS_TOKEN_TTL_MINUTES", "2")]);
    let (id, secret) = machine_client(&ttl).await;
    let body: Value = form_post(
        &ttl,
        "/oauth/token",
        "grant_type=client_credentials",
        Some(basic(&id, &secret)),
    )
    .await
    .json();
    assert_eq!(body["expires_in"], json!(120));
    assert_eq!(body["scope"], "", "no scope is an empty string");
}

#[laravel::test(app = app)]
async fn client_credentials_carries_owner_claims_only_when_enabled_and_owner_set(app: Application) {
    let make = |app: &Application, owner: bool| {
        let app = app.clone();
        async move {
            let mut d = client_data(&[CC], &[]);
            if owner {
                d.owner_type = Some("tenant".into());
                d.owner_id = Some("7".into());
            }
            let c = make_client(&app, d).await;
            (
                c.client.id.to_string(),
                c.secret.unwrap().expose().to_owned(),
            )
        }
    };
    let claims = |app: &Application, id: String, secret: String| {
        let app = app.clone();
        async move {
            let body: Value = form_post(
                &app,
                "/oauth/token",
                "grant_type=client_credentials",
                Some(basic(&id, &secret)),
            )
            .await
            .json();
            service(&app)
                .await
                .validate_resource_token(body["access_token"].as_str().unwrap())
                .await
                .unwrap()
                .claims
        }
    };
    let (id, secret) = make(&app, true).await;
    assert!(
        claims(&app, id, secret).await.is_empty(),
        "owner_claims is off by default"
    );
    let on = build(&[("SP_JWT_OAUTH_OWNER_CLAIMS", "true")]);
    let (id, secret) = make(&on, true).await;
    let c = claims(&on, id, secret).await;
    assert_eq!(c["owner_type"], "tenant");
    assert_eq!(c["owner_id"], "7");
    let (id, secret) = make(&on, false).await;
    assert!(
        claims(&on, id, secret).await.is_empty(),
        "no owner, no claims"
    );
}

#[laravel::test(app = app)]
async fn client_credentials_refused_for_public_client_and_client_without_grant(app: Application) {
    let public = make_client(
        &app,
        OAuthClientData {
            confidential: false,
            ..client_data(&[CC], &[])
        },
    )
    .await;
    let res = form_post(
        &app,
        "/oauth/token",
        &format!(
            "grant_type=client_credentials&client_id={}",
            public.client.id
        ),
        None,
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(js(&res)["error"], "invalid_client");
    let no_grant = make_client(&app, client_data(&["authorization_code"], &[])).await;
    let res = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials",
        Some(basic(
            &no_grant.client.id.to_string(),
            no_grant.secret.unwrap().expose(),
        )),
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(js(&res)["error"], "invalid_client");
}

#[laravel::test(app = app)]
async fn client_credentials_scope_outside_allowed_is_invalid_scope(app: Application) {
    let (id, secret) = machine_client(&app).await;
    for scope in [
        "admin",
        "orders%3Aread+admin",
        "%2A",
        "orders%3Aread%09orders%3Awrite",
    ] {
        let res = form_post(
            &app,
            "/oauth/token",
            &format!("grant_type=client_credentials&scope={scope}"),
            Some(basic(&id, &secret)),
        )
        .await;
        assert_eq!(res.status().as_u16(), 400, "{scope}");
        assert_eq!(js(&res)["error"], "invalid_scope");
    }
}

#[laravel::test(app = app)]
async fn token_errors_follow_rfc_6749_statuses_and_bodies(app: Application) {
    let (id, secret) = machine_client(&app).await;
    let auth = Some(basic(&id, &secret));
    let cases: [(&str, Option<String>, u16, &str, &str); 6] = [
        (
            "grant_type=client_credentials",
            Some(basic(&id, "wrong")),
            401,
            "invalid_client",
            "OAuth client is invalid.",
        ),
        (
            "grant_type=client_credentials",
            None,
            401,
            "invalid_client",
            "OAuth client is invalid.",
        ),
        (
            "grant_type=password",
            auth.clone(),
            400,
            "unsupported_grant_type",
            "OAuth grant type is unsupported.",
        ),
        (
            "grant_type=urn:ietf:params:oauth:grant-type:device_code",
            auth.clone(),
            400,
            "unsupported_grant_type",
            "OAuth grant type is unsupported.",
        ),
        (
            "",
            auth.clone(),
            400,
            "invalid_request",
            "The request is invalid.",
        ),
        (
            "grant_type=client_credentials&scope=zzz",
            auth.clone(),
            400,
            "invalid_scope",
            "OAuth scope is not allowed for this client.",
        ),
    ];
    for (body, auth, status, code, text) in cases {
        let res = form_post(&app, "/oauth/token", body, auth).await;
        assert_eq!(res.status().as_u16(), status, "{body}");
        assert_eq!(
            js(&res),
            json!({"error": code, "error_description": text}),
            "{body}"
        );
        assert_eq!(res.header("cache-control"), Some("no-store"));
        assert_eq!(res.header("www-authenticate").is_some(), status == 401);
    }
    let res = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials",
        Some(basic(&id, "wrong")),
    )
    .await;
    assert_eq!(
        res.header("www-authenticate"),
        Some("Basic realm=\"oauth\"")
    );
    // an unknown id and a wrong secret are the same response, byte for byte
    let unknown = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials",
        Some(basic(&uuid::Uuid::new_v4().to_string(), &secret)),
    )
    .await;
    let wrong = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials",
        Some(basic(&id, &"0".repeat(64))),
    )
    .await;
    assert_eq!(unknown.text(), wrong.text());
    assert_eq!(unknown.status(), wrong.status());
}

#[laravel::test(app = app)]
async fn token_response_is_no_store_and_scope_is_a_space_separated_string(app: Application) {
    let (id, secret) = machine_client(&app).await;
    let res = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials&scope=orders%3Aread+orders%3Awrite",
        Some(basic(&id, &secret)),
    )
    .await;
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert_eq!(res.header("pragma"), Some("no-cache"));
    let body: Value = res.json();
    assert_eq!(body["scope"], "orders:read orders:write");
    assert!(body["scope"].is_string());
    assert_eq!(
        handles().events.events().len(),
        2,
        "client created + token issued"
    );
}

#[laravel::test(app = app)]
async fn form_json_and_basic_auth_all_work_and_query_secret_is_refused(app: Application) {
    let (id, secret) = machine_client(&app).await;
    // body credentials, form
    let res = form_post(
        &app,
        "/oauth/token",
        &format!("grant_type=client_credentials&client_id={id}&client_secret={secret}"),
        None,
    )
    .await;
    assert_eq!(res.status().as_u16(), 200);
    // body credentials, JSON
    let res = app
        .post("/oauth/token")
        .json(json!({"grant_type": CC, "client_id": id, "client_secret": secret}))
        .await;
    assert_eq!(res.status().as_u16(), 200);
    // basic, JSON body
    let res = app
        .post("/oauth/token")
        .header("authorization", basic(&id, &secret))
        .json(json!({"grant_type": CC}))
        .await;
    assert_eq!(res.status().as_u16(), 200);
    // a non-string JSON value is invalid_request
    let res = app
        .post("/oauth/token")
        .header("authorization", basic(&id, &secret))
        .json(json!({"grant_type": CC, "scope": ["a"]}))
        .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(js(&res)["error"], "invalid_request");
    // the secret in the query string is refused even with valid credentials elsewhere
    let res = form_post(
        &app,
        &format!("/oauth/token?client_secret={secret}"),
        "grant_type=client_credentials",
        Some(basic(&id, &secret)),
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(js(&res)["error"], "invalid_client");
    // other query parameters (a grant type there) are ignored
    let res = form_post(
        &app,
        "/oauth/token?grant_type=client_credentials",
        "",
        Some(basic(&id, &secret)),
    )
    .await;
    assert_eq!(js(&res)["error"], "invalid_request");
    // a JSON body that does not parse
    let res = app
        .post("/oauth/token")
        .header("content-type", "application/json")
        .body("{not json")
        .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(js(&res)["error"], "invalid_request");
}

#[laravel::test(app = app)]
async fn revoke_and_introspect_require_client_authentication_and_isolate_clients(app: Application) {
    let (a_id, a_secret) = machine_client(&app).await;
    let (b_id, b_secret) = machine_client(&app).await;
    let token_of = |id: String, secret: String| {
        let app = app.clone();
        async move {
            let body: Value = form_post(
                &app,
                "/oauth/token",
                "grant_type=client_credentials&scope=orders%3Aread",
                Some(basic(&id, &secret)),
            )
            .await
            .json();
            body["access_token"].as_str().unwrap().to_owned()
        }
    };
    let a_token = token_of(a_id.clone(), a_secret.clone()).await;
    // no client authentication: 401 on both
    for path in ["/oauth/revoke", "/oauth/introspect"] {
        let res = form_post(&app, path, &format!("token={a_token}"), None).await;
        assert_eq!(res.status().as_u16(), 401, "{path}");
        let res = form_post(
            &app,
            path,
            &format!("token={a_token}"),
            Some(basic(&a_id, "bad")),
        )
        .await;
        assert_eq!(res.status().as_u16(), 401, "{path}");
    }
    // the owner introspects it
    let body: Value = form_post(
        &app,
        "/oauth/introspect",
        &format!("token={a_token}"),
        Some(basic(&a_id, &a_secret)),
    )
    .await
    .json();
    assert_eq!(body["active"], true);
    assert_eq!(body["client_id"], a_id);
    assert_eq!(body["scope"], "orders:read");
    assert_eq!(body["token_type"], "Bearer");
    assert!(
        body.get("sub").is_none() && body["jti"].is_string() && body["exp"] == json!(NOW + 3600)
    );
    // client B learns nothing, and cannot revoke it
    let other: Value = form_post(
        &app,
        "/oauth/introspect",
        &format!("token={a_token}"),
        Some(basic(&b_id, &b_secret)),
    )
    .await
    .json();
    assert_eq!(other, json!({"active": false}));
    let res = form_post(
        &app,
        "/oauth/revoke",
        &format!("token={a_token}"),
        Some(basic(&b_id, &b_secret)),
    )
    .await;
    assert_eq!((res.status().as_u16(), js(&res)), (200, json!({})));
    let still: Value = form_post(
        &app,
        "/oauth/introspect",
        &format!("token={a_token}"),
        Some(basic(&a_id, &a_secret)),
    )
    .await
    .json();
    assert_eq!(still["active"], true);
    // the owner revokes it
    let res = form_post(
        &app,
        "/oauth/revoke",
        &format!("token={a_token}&token_type_hint=access_token"),
        Some(basic(&a_id, &a_secret)),
    )
    .await;
    assert_eq!((res.status().as_u16(), js(&res)), (200, json!({})));
    let gone: Value = form_post(
        &app,
        "/oauth/introspect",
        &format!("token={a_token}"),
        Some(basic(&a_id, &a_secret)),
    )
    .await
    .json();
    assert_eq!(gone, json!({"active": false}));
    assert!(
        service(&app)
            .await
            .validate_resource_token(&a_token)
            .await
            .is_err()
    );
}

#[laravel::test(app = app)]
async fn malformed_tokens_are_inactive_noop_ok_and_never_401_after_client_auth(app: Application) {
    let (id, secret) = machine_client(&app).await;
    let auth = || Some(basic(&id, &secret));
    let long = "x".repeat(10_000);
    for token in ["", "garbage", "spoat_x.y", ".", long.as_str(), "a.b.c"] {
        let res = form_post(&app, "/oauth/revoke", &format!("token={token}"), auth()).await;
        assert_eq!(
            (res.status().as_u16(), js(&res)),
            (200, json!({})),
            "{token:.10}"
        );
        let res = form_post(&app, "/oauth/introspect", &format!("token={token}"), auth()).await;
        assert_eq!(
            (res.status().as_u16(), js(&res)),
            (200, json!({"active": false})),
            "{token:.10}"
        );
    }
    // no token parameter at all
    let res = form_post(&app, "/oauth/revoke", "", auth()).await;
    assert_eq!(res.status().as_u16(), 200);
    let res = form_post(&app, "/oauth/introspect", "", auth()).await;
    assert_eq!(js(&res), json!({"active": false}));
    assert_eq!(res.header("cache-control"), Some("no-store"));
}

#[laravel::test(app = app)]
async fn legacy_responses_flag_restores_old_introspection_and_message_error_bodies(
    _app: Application,
) {
    let app = build(&[("SP_JWT_OAUTH_LEGACY_RESPONSES", "true")]);
    let (id, secret) = machine_client(&app).await;
    let body: Value = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials&scope=orders%3Aread",
        Some(basic(&id, &secret)),
    )
    .await
    .json();
    let token = body["access_token"].as_str().unwrap();
    let i: Value = form_post(
        &app,
        "/oauth/introspect",
        &format!("token={token}"),
        Some(basic(&id, &secret)),
    )
    .await
    .json();
    assert_eq!(i["active"], true);
    assert_eq!(i["clientId"], id);
    assert_eq!(i["grantType"], "client_credentials");
    assert_eq!(i["scopes"], json!(["orders:read"]));
    assert!(i["userId"].is_null() && i.get("client_id").is_none());
    let res = form_post(
        &app,
        "/oauth/token",
        "grant_type=client_credentials",
        Some(basic(&id, "bad")),
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(js(&res), json!({"message": "OAuth client is invalid."}));
    let res = form_post(
        &app,
        "/oauth/token",
        "grant_type=password",
        Some(basic(&id, &secret)),
    )
    .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(
        js(&res),
        json!({"message": "OAuth grant type is unsupported."})
    );
    // client authentication stays required in legacy mode
    let res = form_post(&app, "/oauth/introspect", &format!("token={token}"), None).await;
    assert_eq!(res.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn routes_are_absent_404_when_module_disabled(_app: Application) {
    let off = build(&[("SP_JWT_OAUTH_SERVER_ENABLED", "false")]);
    for path in ["/oauth/token", "/oauth/revoke", "/oauth/introspect"] {
        let res = form_post(&off, path, "grant_type=client_credentials", None).await;
        assert_eq!(res.status().as_u16(), 404, "{path}");
    }
    // a custom prefix moves the routes
    let moved = build(&[("SP_JWT_OAUTH_ROUTE_PREFIX", "idp/oauth2")]);
    let (id, secret) = machine_client(&moved).await;
    let res = form_post(
        &moved,
        "/idp/oauth2/token",
        "grant_type=client_credentials",
        Some(basic(&id, &secret)),
    )
    .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(
        form_post(
            &moved,
            "/oauth/token",
            "grant_type=client_credentials",
            Some(basic(&id, &secret))
        )
        .await
        .status()
        .as_u16(),
        404
    );
    // the module is off while its routes would not be mounted: the device endpoint is not a route yet
    assert_eq!(
        form_post(&app_for_device(), "/oauth/device_authorization", "", None)
            .await
            .status()
            .as_u16(),
        404
    );
}

fn app_for_device() -> Application {
    build(&[])
}

#[laravel::test(app = app)]
async fn body_over_16kib_is_413(app: Application) {
    let (id, secret) = machine_client(&app).await;
    let big = format!(
        "grant_type=client_credentials&junk={}",
        "x".repeat(17 * 1024)
    );
    for path in ["/oauth/token", "/oauth/revoke", "/oauth/introspect"] {
        let res = form_post(&app, path, &big, Some(basic(&id, &secret))).await;
        assert_eq!(res.status().as_u16(), 413, "{path}");
    }
    let ok = format!(
        "grant_type=client_credentials&junk={}",
        "x".repeat(8 * 1024)
    );
    assert_eq!(
        form_post(&app, "/oauth/token", &ok, Some(basic(&id, &secret)))
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test(app = app)]
async fn error_responses_for_secret_and_code_inputs_never_echo_them(app: Application) {
    let (id, _) = machine_client(&app).await;
    let probes = [
        "hunter2-wrong-secret",
        "spoat_zzzzzzzzzzzzzzzzzzzzzzzz.deadbeef",
        "abc123-code-value",
        "<b>x</b>",
    ];
    for probe in probes {
        let res = form_post(
            &app,
            "/oauth/token",
            &format!("grant_type=authorization_code&code={probe}&client_id={id}&client_secret={probe}&redirect_uri={probe}&scope={probe}&refresh_token={probe}"),
            None,
        )
        .await;
        let text = res.text();
        assert!(!text.contains(probe) && !text.contains(&id), "{text}");
        let res = form_post(
            &app,
            "/oauth/token",
            &format!("grant_type={probe}"),
            Some(basic(&id, probe)),
        )
        .await;
        assert!(!res.text().contains(probe));
        let res = form_post(
            &app,
            "/oauth/introspect",
            &format!("token={probe}"),
            Some(basic(&id, probe)),
        )
        .await;
        assert!(!res.text().contains(probe));
    }
}
