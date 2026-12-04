//! SPAPI-41 Task 6: the contract harness (`contract_app`), the host-style routes the client
//! suites use, and the loopback-only server arguments.

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::testing::{
    CONTRACT_USER_EMAIL, ContractEnv, ContractFlags, contract_app_for, parse_contract_args,
    seed_contract_user,
};

const ISSUER: &str = "http://127.0.0.1:18000";

fn app() -> Application {
    contract_app_for(ContractFlags::default(), ISSUER, "body")
}
fn cookie_app() -> Application {
    contract_app_for(ContractFlags::default(), ISSUER, "cookie")
}

async fn login(app: &Application, env: &ContractEnv) -> TestResponse {
    app.post("/auth/login")
        .json(json!({ "email": env.user_email, "password": env.user_password.expose() }))
        .await
}

async fn logged_in(app: &Application) -> (ContractEnv, Value) {
    let env = seed_contract_user(app).await;
    let res = login(app, &env).await;
    res.assert_ok();
    let body = res.json();
    (env, body)
}

#[laravel::test(app = app)]
async fn login_returns_user_and_token_pair_for_seeded_user_and_401_for_wrong_password(
    app: Application,
) {
    let (env, body) = logged_in(&app).await;
    assert_eq!(env.user_email, CONTRACT_USER_EMAIL);
    assert_eq!(body["user"]["email"], CONTRACT_USER_EMAIL);
    assert!(body["user"]["id"].is_string());
    let token = &body["token"];
    assert!(
        token["access_token"]
            .as_str()
            .is_some_and(|t| t.matches('.').count() == 2)
    );
    assert!(
        token["refresh_token"]
            .as_str()
            .is_some_and(|t| t.len() > 60)
    );
    assert_eq!(token["expires_in"], 900);

    for (email, password) in [
        (CONTRACT_USER_EMAIL, "wrong-password"),
        ("nobody@example.test", env.user_password.expose()),
        (CONTRACT_USER_EMAIL, ""),
        ("", ""),
    ] {
        let res = app
            .post("/auth/login")
            .json(json!({ "email": email, "password": password }))
            .await;
        assert_eq!(res.status().as_u16(), 401, "{email} / {password}");
        assert!(!res.text().contains(env.user_password.expose()));
    }
    // missing fields / non-JSON are 401 too (never a 500)
    assert_eq!(app.post("/auth/login").await.status().as_u16(), 401);
    assert_eq!(
        app.post("/auth/login")
            .json(json!({ "email": 5, "password": [1] }))
            .await
            .status()
            .as_u16(),
        401
    );
}

#[laravel::test(app = app)]
async fn me_requires_bearer_and_returns_user(app: Application) {
    assert_eq!(app.get("/me").await.status().as_u16(), 401);
    let (_env, body) = logged_in(&app).await;
    let access = body["token"]["access_token"].as_str().unwrap().to_owned();
    let res = app.get("/me").token(&access).await;
    res.assert_ok();
    assert_eq!(res.json()["email"], CONTRACT_USER_EMAIL);
    assert_eq!(app.get("/me").token("garbage").await.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn refresh_alias_ignores_case_query_and_rotates(app: Application) {
    let (_env, body) = logged_in(&app).await;
    let first = body["token"]["refresh_token"].as_str().unwrap().to_owned();
    let res = app
        .post("/auth/refresh?case=refresh-once")
        .json(json!({ "refresh_token": first }))
        .await;
    res.assert_ok();
    let rotated = res.json();
    let second = rotated["refresh_token"].as_str().unwrap().to_owned();
    assert_ne!(first, second);
    assert_eq!(rotated["token_type"], "Bearer");
    // the same handler as the package route: a replay is a 401 and kills the session
    let res = app
        .post("/auth/refresh?case=revoked")
        .json(json!({ "refresh_token": first }))
        .await;
    assert_eq!(res.status().as_u16(), 401);
    let res = app
        .post("/auth/token/refresh")
        .json(json!({ "refresh_token": second }))
        .await;
    assert_eq!(res.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn logout_alias_revokes_session(app: Application) {
    let (_env, body) = logged_in(&app).await;
    let access = body["token"]["access_token"].as_str().unwrap().to_owned();
    let refresh = body["token"]["refresh_token"].as_str().unwrap().to_owned();
    app.post("/auth/logout")
        .token(&access)
        .json(json!({ "refresh_token": refresh }))
        .await
        .assert_ok();
    assert_eq!(app.get("/me").token(&access).await.status().as_u16(), 401);
    assert_eq!(
        app.post("/auth/token/refresh")
            .json(json!({ "refresh_token": refresh }))
            .await
            .status()
            .as_u16(),
        401
    );
    // the package route works too
    let (_env2, body2) = logged_in(&app).await;
    app.post("/auth/token/revoke")
        .token(body2["token"]["access_token"].as_str().unwrap())
        .await
        .assert_ok();
}

#[laravel::test(app = app)]
async fn jwks_lists_only_the_ephemeral_active_key_and_no_private_member(app: Application) {
    let res = app.get("/.well-known/sp-jwt-auth/jwks.json").await;
    res.assert_ok();
    let body = res.json();
    let keys = body["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0]["kty"], "RSA");
    assert_eq!(keys[0]["alg"], "RS256");
    for private in ["d", "p", "q", "dp", "dq", "qi"] {
        assert!(keys[0].get(private).is_none(), "{private}");
    }
    // the issuer of an issued token is the configured one
    let (_env, body) = logged_in(&app).await;
    let access = body["token"]["access_token"].as_str().unwrap();
    use base64::Engine as _;
    let payload = access.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["iss"], ISSUER);
}

#[laravel::test(app = app)]
async fn env_lines_carry_a_working_throwaway_token_and_never_the_hash_key(app: Application) {
    let env = seed_contract_user(&app).await;
    assert_eq!(env.base_url, "http://127.0.0.1:18000");
    assert_eq!(env.issuer, ISSUER);
    assert!(
        app.get("/me")
            .token(env.access_token.expose())
            .await
            .status()
            .is_success()
    );
    let lines = env.lines();
    assert!(lines.iter().any(|l| l.starts_with("SP_CONTRACT_URL=")));
    assert!(lines.iter().any(|l| l.starts_with("SP_CONTRACT_TOKEN=")));
    assert!(lines.iter().any(|l| l.starts_with("SP_CONTRACT_ISSUER=")));
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("SP_CONTRACT_USER_EMAIL="))
    );
    assert!(
        lines
            .iter()
            .any(|l| l.starts_with("SP_CONTRACT_USER_PASSWORD="))
    );
    // Debug never prints the secrets
    let dbg = format!("{env:?}");
    assert!(!dbg.contains(env.access_token.expose()));
    assert!(!dbg.contains(env.user_password.expose()));
}

#[laravel::test(app = cookie_app)]
async fn cookie_transport_login_sets_cookies_and_omits_the_refresh_token_from_the_body(
    app: Application,
) {
    let env = seed_contract_user(&app).await;
    let res = login(&app, &env).await;
    res.assert_ok();
    let body = res.json();
    assert!(body["token"].get("refresh_token").is_none());
    assert!(body["token"]["access_token"].is_string());
    let cookies: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("sp_refresh_token=") && c.contains("HttpOnly"))
    );
    assert!(cookies.iter().any(|c| c.starts_with("sp_csrf=")));
}

#[test]
fn harness_binds_loopback_only() {
    let ok = parse_contract_args(["--port", "18000", "--print-env"]).unwrap();
    assert_eq!(ok.addr.to_string(), "127.0.0.1:18000");
    assert!(ok.print_env);
    assert_eq!(
        parse_contract_args(["--port=18001"]).unwrap().addr.port(),
        18001
    );
    assert_eq!(
        parse_contract_args(Vec::<&str>::new()).unwrap().addr.port(),
        18000
    );
    // a loopback --bind is accepted, anything else refused
    assert!(parse_contract_args(["--bind", "127.0.0.1"]).is_ok());
    for bind in [
        "0.0.0.0",
        "::",
        "::1",
        "localhost",
        "192.168.1.5",
        "10.0.0.1",
        "",
    ] {
        assert!(parse_contract_args(["--bind", bind]).is_err(), "{bind}");
        assert!(
            parse_contract_args([format!("--bind={bind}")]).is_err(),
            "{bind}"
        );
    }
    for bad in [
        vec!["--port"],
        vec!["--port", "x"],
        vec!["--port", "70000"],
        vec!["--host", "0.0.0.0"],
        vec!["--bogus"],
        vec!["--port", "0"],
    ] {
        assert!(parse_contract_args(bad.clone()).is_err(), "{bad:?}");
    }
}

/// A chunked body (no Content-Length) bypasses the framework's header check and reaches the
/// body reader's own 413, which is JSON and `no-store`. Needs a real socket.
#[tokio::test(flavor = "multi_thread")]
async fn chunked_oversize_body_is_json_413_over_a_real_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The framework binds the address itself, so a port picked by binding port 0 can be taken
    // by someone else before the server gets it: pick again when the server answers
    // address-in-use, and never wait for a connection without a limit.
    let mut attempt = 0;
    let (mut stream, server) = loop {
        attempt += 1;
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let app = contract_app_for(
            ContractFlags::default(),
            &format!("http://127.0.0.1:{port}"),
            "body",
        );
        let server = tokio::spawn(async move { app.serve(("127.0.0.1", port)).await });
        let connect = async {
            loop {
                if server.is_finished() {
                    return None;
                }
                if let Ok(s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    return Some(s);
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        };
        match tokio::time::timeout(std::time::Duration::from_secs(10), connect).await {
            Ok(Some(stream)) => break (stream, server),
            Ok(None) => {
                // the server stopped: only an address-in-use start is worth another try
                let result = server.await;
                assert!(
                    attempt < 5
                        && matches!(&result, Ok(Err(e)) if e.kind() == std::io::ErrorKind::AddrInUse),
                    "the harness server stopped: {result:?}"
                );
            }
            Err(_) => {
                server.abort();
                panic!("the harness server never accepted a connection");
            }
        }
    };
    let chunk = "a".repeat(8 * 1024);
    let mut req = String::from(
        "POST /auth/token/refresh HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    );
    req.push_str("2\r\n{\"\r\n");
    for _ in 0..4 {
        req.push_str(&format!("{:x}\r\n{chunk}\r\n", chunk.len()));
    }
    req.push_str("0\r\n\r\n");
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        stream.read_to_end(&mut out),
    )
    .await;
    let text = String::from_utf8_lossy(&out).to_string();
    server.abort();
    assert!(text.starts_with("HTTP/1.1 413"), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{text}"
    );
    assert!(
        text.contains("{\"message\":\"Payload too large.\"}"),
        "{text}"
    );
}

#[test]
fn harness_refuses_to_start_in_production() {
    use sp_jwt_rust::testing::refuse_production;
    for env in ["production", "Production", " PRODUCTION ", "prod", "live"] {
        assert!(refuse_production(Some(env)).is_err(), "{env}");
    }
    for env in [
        None,
        Some(""),
        Some("local"),
        Some("testing"),
        Some("development"),
    ] {
        assert!(refuse_production(env).is_ok(), "{env:?}");
    }
}
