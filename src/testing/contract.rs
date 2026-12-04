// projects/sp-jwt-rust/src/testing/contract.rs
//! The contract harness (SPAPI-41 Task 6): a loopback-only application the JS and Dart client
//! suites run against.
//!
//! Everything secret is ephemeral: the RSA signing key is generated once per process and handed
//! to the configuration inline (never written to disk), the refresh-token HMAC key is random, and
//! the seeded user's password and the throwaway access token only live in memory (and in the
//! `--print-env` output the caller asked for). The server binds loopback only; the argument
//! parser refuses anything else.
//!
//! Routes: the package's `GET /.well-known/sp-jwt-auth/jwks.json`, `POST /auth/token/refresh`
//! and `POST /auth/token/revoke`, plus the host-style routes the client suites call:
//! `POST /auth/login`, `POST /auth/refresh` (the refresh handler; `?case=` is ignored),
//! `POST /auth/logout` (the revoke handler) and `GET /me` behind [`AuthenticateJwt`].

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};

use laravel::container::Inject;
use laravel::foundation::Application;
use laravel::http::header::{CACHE_CONTROL, PRAGMA};
use laravel::http::middleware::LimitBody;
use laravel::http::{HeaderValue, IntoResponse, Json, Request, Response};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use subtle::ConstantTimeEq;

use super::{StaticSubjectResolver, TestSubject, bare_builder};
use crate::SpJwtRustServiceProvider;
use crate::config::{
    RefreshTransport, ResponseEnvelopeMode, SpHashKeyItemConfig, SpJwtConfig, SpKeyItemConfig,
};
use crate::contracts::{JwtPrincipal, JwtSubject, SubjectResolver, TokenContext};
use crate::error::{BoxFuture, SpJwtResult};
use crate::guards::AuthenticateJwt;
use crate::http::{RefreshCookie, failure_body, register_host_token_routes, token_payload};
use crate::provider::SpJwtServices;
use crate::secret::Secret;
use crate::signing::{SpAlgorithm, generate_pair};
use crate::token::TokenService;

/// The seeded user (overridable with `SP_CONTRACT_USER_EMAIL`).
pub const CONTRACT_USER_EMAIL: &str = "contract@example.test";

/// The seeded user whose login asks for a second factor (overridable with
/// `SP_CONTRACT_MFA_EMAIL`; only with `CONTRACT_MFA=1`).
#[cfg(feature = "mfa")]
pub const CONTRACT_MFA_EMAIL: &str = "mfa@example.test";

/// The port `contract_server` listens on unless `--port` says otherwise.
pub const DEFAULT_CONTRACT_PORT: u16 = 18000;

const KID: &str = "contract-key";
const MAX_LOGIN_BODY: usize = 16 * 1024;

/// Which optional suites a run enables. Only the base (`auth` / `verify`) suites are wired in
/// Phase 1; the flags are read and recorded so the later phases can switch features on without
/// changing the command line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ContractFlags {
    pub mfa: bool,
    pub first_factor_otp: bool,
    pub sessions: bool,
    pub account: bool,
    pub api_keys: bool,
    pub devices: bool,
    pub oauth: bool,
}

impl ContractFlags {
    /// `CONTRACT_MFA`, `CONTRACT_OTP`, `CONTRACT_SESSIONS`, `CONTRACT_ACCOUNT`,
    /// `CONTRACT_API_KEYS`, `CONTRACT_DEVICES`, `CONTRACT_OAUTH`; a flag is on for `1`.
    pub fn from_env() -> Self {
        let on = |name: &str| std::env::var(name).is_ok_and(|v| v == "1");
        Self {
            mfa: on("CONTRACT_MFA"),
            first_factor_otp: on("CONTRACT_OTP"),
            sessions: on("CONTRACT_SESSIONS"),
            account: on("CONTRACT_ACCOUNT"),
            api_keys: on("CONTRACT_API_KEYS"),
            devices: on("CONTRACT_DEVICES"),
            oauth: on("CONTRACT_OAUTH"),
        }
    }
}

/// What the client suites need to reach the harness. Secrets are [`Secret`]s: `Debug` redacts
/// them and only [`lines`](Self::lines) writes them out, for the caller that asked.
#[derive(Clone)]
pub struct ContractEnv {
    pub base_url: String,
    pub issuer: String,
    /// A valid access token of the seeded user.
    pub access_token: Secret,
    pub user_email: String,
    pub user_password: Secret,
    /// The second seeded user (a login that asks for a second factor), when `CONTRACT_MFA=1`.
    pub mfa_user: Option<(String, Secret)>,
    /// The first-factor OTP destination and its fixed test code, when `CONTRACT_OTP=1`.
    pub otp: Option<(String, Secret)>,
    /// A throwaway API key with the `ping` scope, when `CONTRACT_API_KEYS=1`.
    pub api_key: Option<Secret>,
    /// The seeded OAuth clients, when `CONTRACT_OAUTH=1`.
    pub oauth: Option<ContractOAuth>,
}

/// The OAuth clients the harness seeds (`CONTRACT_OAUTH=1`). Client ids are UUIDs.
#[derive(Clone)]
pub struct ContractOAuth {
    /// A confidential client holding every grant, with the scopes `contract:read` and
    /// `contract:write`.
    pub client_id: String,
    pub client_secret: Secret,
    /// A public client (authorization code with PKCE, device code).
    pub public_client_id: String,
    /// A public client that only holds the device grant.
    pub device_client_id: String,
}

impl ContractEnv {
    /// `KEY=value` lines for `--print-env`. Contains secrets: print only on request.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = vec![
            format!("SP_CONTRACT_URL={}", self.base_url),
            format!("SP_CONTRACT_TOKEN={}", self.access_token.expose()),
            format!("SP_CONTRACT_ISSUER={}", self.issuer),
            format!("SP_CONTRACT_USER_EMAIL={}", self.user_email),
            format!("SP_CONTRACT_USER_PASSWORD={}", self.user_password.expose()),
        ];
        if let Some((email, password)) = &self.mfa_user {
            lines.push(format!("SP_CONTRACT_MFA_EMAIL={email}"));
            lines.push(format!("SP_CONTRACT_MFA_PASSWORD={}", password.expose()));
        }
        if let Some((destination, code)) = &self.otp {
            lines.push(format!("SP_CONTRACT_OTP_DESTINATION={destination}"));
            lines.push(format!("SP_CONTRACT_OTP_CODE={}", code.expose()));
        }
        if let Some(key) = &self.api_key {
            lines.push(format!("SP_CONTRACT_API_KEY={}", key.expose()));
        }
        if let Some(oauth) = &self.oauth {
            lines.push(format!("SP_CONTRACT_OAUTH_CLIENT_ID={}", oauth.client_id));
            lines.push(format!(
                "SP_CONTRACT_OAUTH_CLIENT_SECRET={}",
                oauth.client_secret.expose()
            ));
            lines.push(format!(
                "SP_CONTRACT_OAUTH_PUBLIC_CLIENT_ID={}",
                oauth.public_client_id
            ));
            lines.push(format!(
                "SP_CONTRACT_OAUTH_DEVICE_CLIENT_ID={}",
                oauth.device_client_id
            ));
        }
        lines
    }
}

impl fmt::Debug for ContractEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContractEnv")
            .field("base_url", &self.base_url)
            .field("issuer", &self.issuer)
            .field("access_token", &"[redacted]")
            .field("user_email", &self.user_email)
            .field("user_password", &"[redacted]")
            .field("mfa_user", &self.mfa_user.as_ref().map(|(e, _)| e))
            .field("otp", &self.otp.as_ref().map(|(d, _)| d))
            .field("api_key", &self.api_key.as_ref().map(|_| "[redacted]"))
            .field("oauth_client", &self.oauth.as_ref().map(|o| &o.client_id))
            .finish()
    }
}

/// The in-memory user directory: the subject resolver and the credential check.
pub struct ContractDirectory {
    issuer: String,
    users: Mutex<HashMap<String, ContractUser>>,
    resolver: StaticSubjectResolver,
    /// The seeded base user (the one `seed_contract_user` logs in).
    primary: Mutex<Option<String>>,
    /// The seeded user whose login asks for a second factor (`CONTRACT_MFA=1`).
    mfa: Mutex<Option<String>>,
    /// Whether the first-factor OTP routes are on (`CONTRACT_OTP=1`).
    otp: std::sync::atomic::AtomicBool,
    /// Whether the API key route is on (`CONTRACT_API_KEYS=1`).
    api_keys: std::sync::atomic::AtomicBool,
    /// Whether the OAuth server is on (`CONTRACT_OAUTH=1`).
    oauth: std::sync::atomic::AtomicBool,
}

#[derive(Clone)]
struct ContractUser {
    id: String,
    password: Secret,
    /// The bcrypt hash a password reset stored; once set, the seeded plaintext no longer works.
    hashed: Option<String>,
}

impl ContractDirectory {
    fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            users: Mutex::new(HashMap::new()),
            resolver: StaticSubjectResolver::new(),
            primary: Mutex::new(None),
            mfa: Mutex::new(None),
            otp: std::sync::atomic::AtomicBool::new(false),
            api_keys: std::sync::atomic::AtomicBool::new(false),
            oauth: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether `email` is the seeded user whose login asks for a second factor.
    #[cfg_attr(not(feature = "mfa"), allow(dead_code))]
    fn is_mfa_user(&self, email: &str) -> bool {
        self.mfa
            .lock()
            .ok()
            .is_some_and(|mfa| mfa.as_deref() == Some(email))
    }

    fn add(&self, email: &str, password: Secret) -> String {
        let id = uuid::Uuid::new_v4().to_string();
        self.resolver.add(TestSubject::new(&id));
        if let Ok(mut users) = self.users.lock() {
            users.insert(
                email.to_owned(),
                ContractUser {
                    id: id.clone(),
                    password,
                    hashed: None,
                },
            );
        }
        id
    }

    /// The user id when `email` / `password` match; the comparison is constant time and an
    /// unknown email costs the same as a wrong password. A user whose password a reset set is
    /// checked against the bcrypt hash, never against the seeded plaintext.
    async fn authenticate(&self, email: &str, password: &str) -> Option<String> {
        let user = self.users.lock().ok().and_then(|u| u.get(email).cloned());
        let Some(user) = user else {
            let _equal: bool = b"unknown-user-placeholder"
                .ct_eq(password.as_bytes())
                .into();
            return None;
        };
        let matches = match &user.hashed {
            Some(hash) => laravel::hash::check(password, hash).await,
            None => user
                .password
                .expose()
                .as_bytes()
                .ct_eq(password.as_bytes())
                .into(),
        };
        matches.then_some(user.id)
    }

    /// Replaces the password of user `id` by a bcrypt hash (a completed reset).
    #[cfg(feature = "account")]
    pub(super) fn set_hashed_password(&self, id: &str, hash: &str) {
        if let Ok(mut users) = self.users.lock() {
            for user in users.values_mut().filter(|u| u.id == id) {
                user.hashed = Some(hash.to_owned());
                user.password = Secret::new("");
            }
        }
    }

    /// The id of the user with `email`, if any.
    #[cfg(any(feature = "first-factor-otp", feature = "account"))]
    pub(super) fn id_of(&self, email: &str) -> Option<String> {
        self.users.lock().ok()?.get(email).map(|u| u.id.clone())
    }

    /// Adds a user with an unguessable password (a passwordless sign-in created it). An address
    /// that already exists keeps its user.
    #[cfg(feature = "first-factor-otp")]
    pub(super) fn add_random(&self, email: &str) -> String {
        if let Some(id) = self.id_of(email) {
            return id;
        }
        self.add(email, Secret::new(random_hex(32)))
    }

    pub(super) fn email_of(&self, id: &str) -> Option<String> {
        let users = self.users.lock().ok()?;
        users
            .iter()
            .find(|(_, user)| user.id == id)
            .map(|(email, _)| email.clone())
    }
}

impl SubjectResolver for ContractDirectory {
    fn find<'a>(
        &'a self,
        subject_type: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        self.resolver.find(subject_type, id)
    }
}

/// One RSA pair for the whole process (generation is slow in debug builds); never written out.
fn process_key_pair() -> Option<&'static (Secret, String)> {
    static PAIR: OnceLock<Option<(Secret, String)>> = OnceLock::new();
    PAIR.get_or_init(|| {
        generate_pair(SpAlgorithm::Rs256)
            .ok()
            .map(|pair| (pair.private_pem, pair.public_pem))
    })
    .as_ref()
}

pub(super) fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn apply_contract_config(cfg: &mut SpJwtConfig, issuer: &str, transport: RefreshTransport) {
    cfg.issuer = Some(issuer.to_owned());
    cfg.algorithm = SpAlgorithm::Rs256.as_str().to_owned();
    cfg.keys.active_kid = Some(KID.to_owned());
    cfg.keys.items.clear();
    if let Some((private_pem, public_pem)) = process_key_pair() {
        cfg.keys.items.insert(
            KID.to_owned(),
            SpKeyItemConfig {
                state: "active".to_owned(),
                private_key: Some(private_pem.clone()),
                public_key: Some(public_pem.clone()),
                ..SpKeyItemConfig::default()
            },
        );
    }
    cfg.hash_keys.active_id = "default".to_owned();
    cfg.hash_keys.items.clear();
    cfg.hash_keys.items.insert(
        "default".to_owned(),
        SpHashKeyItemConfig {
            state: "active".to_owned(),
            key: Some(Secret::new(random_hex(32))),
        },
    );
    cfg.token_endpoints.enabled = true;
    cfg.token_endpoints.response_envelope = ResponseEnvelopeMode::Raw;
    cfg.token_endpoints.refresh_transport = transport;
    // The host aliases (`/auth/refresh`, `/auth/logout`) sit beside `/auth/token/*`, so a browser
    // must send the refresh cookie to all of `/auth`.
    cfg.token_endpoints.refresh_cookie.path = Some("/auth".to_owned());
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

pub(super) fn json_response(status: u16, body: &Value) -> Response {
    no_store(Json(body).into_response().with_status(status))
}

pub(super) fn unauthenticated() -> Response {
    json_response(
        401,
        &failure_body(&ResponseEnvelopeMode::Raw, 401, "Unauthenticated."),
    )
}

pub(super) fn server_error() -> Response {
    json_response(
        500,
        &failure_body(&ResponseEnvelopeMode::Raw, 500, "Server Error."),
    )
}

/// `POST /auth/login`: `{email, password}` -> `{user:{id,email}, token:{...}}`. Every failure
/// (missing field, wrong type, wrong password, unknown user) is the same `401`.
async fn login(
    services: Inject<SpJwtServices>,
    tokens: Inject<TokenService>,
    directory: Inject<ContractDirectory>,
    mut request: Request,
) -> Response {
    let services: Arc<SpJwtServices> = services.into();
    let tokens: Arc<TokenService> = tokens.into();
    let directory: Arc<ContractDirectory> = directory.into();
    let _ = request.load_input().await;
    let credentials = request
        .content()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes.as_ref()).ok());
    let field = |name: &str| {
        credentials
            .as_ref()
            .and_then(|v| v.get(name))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    let (Some(email), Some(password)) = (field("email"), field("password")) else {
        return unauthenticated();
    };
    let Some(id) = directory.authenticate(&email, &password).await else {
        return unauthenticated();
    };
    #[cfg(feature = "mfa")]
    if directory.is_mfa_user(&email) {
        return super::contract_mfa::start_challenge(&services, &id, &email).await;
    }
    let Ok(context) = login_context(&request) else {
        return server_error();
    };
    issue_login_response(&services, &tokens, &id, &email, context).await
}

/// The context of a first-step login: a *new* session (no session id, which `TokenContext::new`
/// presets) carrying the request's `User-Agent` and the optional `X-Contract-Device-Id` header,
/// so the sessions module can list them and tell a new device from a known one.
fn login_context(request: &Request) -> SpJwtResult<TokenContext> {
    let mut context = TokenContext::new()?;
    context.session_id = None;
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    };
    if let Some(device) = header("x-contract-device-id") {
        context = context.with_device(&device, header("x-contract-device-name").as_deref());
    }
    if let Some(agent) = header("user-agent") {
        let mut meta = serde_json::Map::new();
        meta.insert("user_agent".to_owned(), Value::String(agent));
        context = context.with_metadata(meta);
    }
    Ok(context)
}

/// The `{user, token}` answer of a completed login (first or second step), with the refresh
/// cookie when the transport asks for one.
pub(super) async fn issue_login_response(
    services: &SpJwtServices,
    tokens: &TokenService,
    id: &str,
    email: &str,
    context: TokenContext,
) -> Response {
    let Ok(cookie) = RefreshCookie::new(&services.config.token_endpoints) else {
        return server_error();
    };
    let cookie = cookie.with_clock(services.clock.clone());
    let Ok(pair) = tokens
        .issue_token_pair(&TestSubject::new(id), context)
        .await
    else {
        return server_error();
    };
    let now = services.clock.now_unix();
    let body = json!({
        "user": { "id": id, "email": email },
        "token": token_payload(&pair, now, cookie.uses_body()),
    });
    let mut response = json_response(200, &body);
    if cookie.try_attach(response.headers_mut(), &pair).is_err() {
        return server_error();
    }
    response
}

/// `GET /me` (behind [`AuthenticateJwt`]).
async fn me(directory: Inject<ContractDirectory>, request: Request) -> Response {
    let directory: Arc<ContractDirectory> = directory.into();
    let Some(principal) = request.extension::<JwtPrincipal>() else {
        return unauthenticated();
    };
    match directory.email_of(&principal.subject_id) {
        Some(email) => json_response(200, &json!({ "id": principal.subject_id, "email": email })),
        None => unauthenticated(),
    }
}

/// `GET /integrations/ping` (behind `AuthenticateApiKey` and the `ping` scope): the key's owner.
#[cfg(feature = "api-keys")]
async fn ping(request: Request) -> Response {
    use crate::modules::api_keys::ApiKeyPrincipal;
    match request.extension::<ApiKeyPrincipal>() {
        Some(principal) => json_response(
            200,
            &json!({
                "message": "pong",
                "owner_type": principal.owner_type,
                "owner_id": principal.owner_id,
            }),
        ),
        None => unauthenticated(),
    }
}

/// The harness application: refresh transport `body`, the default issuer and no optional suite.
pub fn contract_app() -> Application {
    contract_app_with(ContractFlags::from_env())
}

/// The harness application for `flags` (transport from `CONTRACT_TRANSPORT`, default `body`).
pub fn contract_app_with(flags: ContractFlags) -> Application {
    let transport = std::env::var("CONTRACT_TRANSPORT").unwrap_or_else(|_| "body".to_owned());
    contract_app_for(
        flags,
        &format!("http://127.0.0.1:{DEFAULT_CONTRACT_PORT}"),
        &transport,
    )
}

/// The harness application with an explicit `issuer` and refresh `transport` (`body`, `cookie`
/// or `both`; anything else is `body`). Panics only when the in-process crypto is unusable.
pub fn contract_app_for(flags: ContractFlags, issuer: &str, transport: &str) -> Application {
    // The harness answers the JS resend contract right after a login, as the PHP host does
    // (PHP never enforced a resend cooldown); the package default is enforced elsewhere.
    contract_app_mfa(flags, issuer, transport, 0)
}

/// Like [`contract_app_for`] with the OTP resend cooldown (seconds) the MFA routes enforce.
pub fn contract_app_mfa(
    flags: ContractFlags,
    issuer: &str,
    transport: &str,
    resend_cooldown_secs: i64,
) -> Application {
    contract_app_events(flags, issuer, transport, resend_cooldown_secs, None)
}

/// Like [`contract_app_mfa`] with an explicit event sink (tests read what the harness emitted).
pub fn contract_app_events(
    flags: ContractFlags,
    issuer: &str,
    transport: &str,
    resend_cooldown_secs: i64,
    events: Option<Arc<dyn crate::events::EventSink>>,
) -> Application {
    #[cfg(not(feature = "mfa"))]
    assert!(
        !flags.mfa,
        "CONTRACT_MFA=1 needs the `mfa` feature (cargo run --features testing,mfa ...)"
    );
    #[cfg(not(feature = "first-factor-otp"))]
    assert!(
        !flags.first_factor_otp,
        "CONTRACT_OTP=1 needs the `first-factor-otp` feature (cargo run --features testing,first-factor-otp ...)"
    );
    #[cfg(not(feature = "sessions"))]
    assert!(
        !flags.sessions,
        "CONTRACT_SESSIONS=1 needs the `sessions` feature (cargo run --features testing,sessions ...)"
    );
    #[cfg(not(feature = "account"))]
    assert!(
        !flags.account,
        "CONTRACT_ACCOUNT=1 needs the `account` feature (cargo run --features testing,account ...)"
    );
    #[cfg(not(feature = "api-keys"))]
    assert!(
        !flags.api_keys,
        "CONTRACT_API_KEYS=1 needs the `api-keys` feature (cargo run --features testing,api-keys ...)"
    );
    #[cfg(not(feature = "devices"))]
    assert!(
        !flags.devices,
        "CONTRACT_DEVICES=1 needs the `devices` feature (cargo run --features testing,devices ...)"
    );
    #[cfg(not(feature = "oauth-server"))]
    assert!(
        !flags.oauth,
        "CONTRACT_OAUTH=1 needs the `oauth-server` feature (cargo run --features testing,oauth-server ...)"
    );
    let _ = (flags, resend_cooldown_secs);
    let transport = match transport {
        "cookie" => RefreshTransport::Cookie,
        "both" => RefreshTransport::Both,
        _ => RefreshTransport::Body,
    };
    let issuer = issuer.trim_end_matches('/').to_owned();
    let directory = Arc::new(ContractDirectory::new(&issuer));
    let email = std::env::var("SP_CONTRACT_USER_EMAIL")
        .ok()
        .filter(|e| !e.trim().is_empty())
        .unwrap_or_else(|| CONTRACT_USER_EMAIL.to_owned());
    let password = std::env::var("SP_CONTRACT_USER_PASSWORD")
        .ok()
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| random_hex(16));
    directory.add(&email, Secret::new(password));
    if let Ok(mut primary) = directory.primary.lock() {
        *primary = Some(email);
    }
    #[cfg(feature = "mfa")]
    if flags.mfa {
        let mfa_email = std::env::var("SP_CONTRACT_MFA_EMAIL")
            .ok()
            .filter(|e| !e.trim().is_empty())
            .unwrap_or_else(|| CONTRACT_MFA_EMAIL.to_owned());
        let mfa_password = std::env::var("SP_CONTRACT_MFA_PASSWORD")
            .ok()
            .filter(|p| !p.is_empty())
            .unwrap_or_else(|| random_hex(16));
        directory.add(&mfa_email, Secret::new(mfa_password));
        if let Ok(mut mfa) = directory.mfa.lock() {
            *mfa = Some(mfa_email);
        }
    }

    #[allow(unused_mut)]
    let mut provider = SpJwtRustServiceProvider::new().with_subject_resolver(directory.clone());
    if let Some(events) = events {
        provider = provider.with_event_sink(events);
    }
    #[cfg(feature = "account")]
    let account_capture = Arc::new(super::contract_account::AccountCapture::default());
    #[cfg(feature = "account")]
    if flags.account {
        provider = provider
            .with_password_reset_sender(account_capture.clone())
            .with_email_verification_sender(account_capture.clone());
    }
    #[cfg(feature = "mfa")]
    let capture = Arc::new(super::contract_mfa::OtpCapture::default());
    #[cfg(feature = "mfa")]
    if flags.mfa {
        provider = provider.with_otp_sender(capture.clone());
    }
    #[cfg(feature = "first-factor-otp")]
    if flags.first_factor_otp {
        // The provider has one OTP sender slot shared by both modules: with the MFA routes on,
        // their capturing sender serves first-factor requests too (test mode never delivers).
        #[cfg(not(feature = "mfa"))]
        let mfa_on = false;
        #[cfg(feature = "mfa")]
        let mfa_on = flags.mfa;
        if !mfa_on {
            provider = provider.with_otp_sender(Arc::new(super::contract_otp::NoDelivery));
        }
        provider = provider.with_first_factor_user_resolver(Arc::new(
            super::contract_otp::DirectoryResolver(directory.clone()),
        ));
        directory.add_random(&super::contract_otp::destination());
        directory
            .otp
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }
    directory
        .api_keys
        .store(flags.api_keys, std::sync::atomic::Ordering::SeqCst);
    directory
        .oauth
        .store(flags.oauth, std::sync::atomic::Ordering::SeqCst);
    let config_issuer = issuer.clone();
    let services_directory = directory.clone();
    bare_builder(provider)
        .with_config(move |config, _| {
            let cfg = config.section_mut::<SpJwtConfig>();
            apply_contract_config(cfg, &config_issuer, transport);
            #[cfg(feature = "mfa")]
            if flags.mfa {
                super::contract_mfa::configure(cfg, resend_cooldown_secs);
            }
            #[cfg(feature = "first-factor-otp")]
            if flags.first_factor_otp {
                super::contract_otp::configure(cfg);
            }
            #[cfg(feature = "account")]
            if flags.account {
                cfg.email_verification.enabled = true;
                cfg.password_reset.enabled = true;
            }
            #[cfg(feature = "api-keys")]
            if flags.api_keys {
                cfg.api_keys.enabled = true;
            }
            #[cfg(feature = "devices")]
            if flags.devices {
                cfg.devices.enabled = true;
            }
            #[cfg(feature = "oauth-server")]
            if flags.oauth {
                let oauth = &mut cfg.oauth_server;
                oauth.enabled = true;
                oauth.issuer = Some(config_issuer.clone());
                oauth.pkce_strict = true;
                oauth.device.enabled = true;
                oauth.device.verification_uri = Some(format!("{config_issuer}/device"));
                oauth.token_exchange.enabled = true;
            }
            #[cfg(feature = "sessions")]
            if flags.sessions {
                cfg.session_routes.enabled = true;
                cfg.new_device_event = true;
            }
        })
        .with_services(move |app| {
            app.instance_as(services_directory);
            #[cfg(feature = "mfa")]
            app.instance_as(capture);
            #[cfg(feature = "account")]
            app.instance_as(account_capture);
            app.routing().routes(move |route| {
                route
                    .post("/auth/login", login)
                    .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                route.get("/me", me).middleware(AuthenticateJwt);
                register_host_token_routes(
                    route,
                    "/auth/refresh",
                    "/auth/logout",
                    ResponseEnvelopeMode::Raw,
                );
                #[cfg(feature = "account")]
                if flags.account {
                    route
                        .post(
                            "/auth/forgot-password",
                            super::contract_account::forgot_password,
                        )
                        .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                    route
                        .post(
                            "/auth/reset-password",
                            super::contract_account::reset_password,
                        )
                        .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                    route
                        .post(
                            "/auth/resend-email-verification",
                            super::contract_account::resend_verification,
                        )
                        .middleware(AuthenticateJwt);
                    route
                        .post("/auth/verify-email", super::contract_account::verify_email)
                        .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                    route.get(
                        "/__contract/last-reset-token",
                        super::contract_account::last_reset_token,
                    );
                    route.get(
                        "/__contract/last-verification-token",
                        super::contract_account::last_verification_token,
                    );
                }
                #[cfg(feature = "api-keys")]
                if flags.api_keys {
                    route
                        .get("/integrations/ping", ping)
                        .middleware(crate::guards::AuthenticateApiKey)
                        .middleware(crate::guards::RequireApiKeyScope::new(["ping"]));
                }
                #[cfg(feature = "mfa")]
                if flags.mfa {
                    route
                        .post("/auth/login/2fa", super::contract_mfa::login_2fa)
                        .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                    // The Dart client's `MfaModule.verify` posts here.
                    route
                        .post("/auth/mfa/verify", super::contract_mfa::login_2fa)
                        .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                    route
                        .post("/auth/login/2fa/resend", super::contract_mfa::resend)
                        .middleware(LimitBody::bytes(MAX_LOGIN_BODY));
                    route.get("/__contract/last-otp", super::contract_mfa::last_otp);
                }
            });
        })
        .create()
}

/// Issues a throwaway access token for the seeded user and describes the harness. The
/// `base_url` is the issuer (the harness serves on it).
pub async fn seed_contract_user(app: &Application) -> ContractEnv {
    let directory: Arc<ContractDirectory> = app.resolve::<ContractDirectory>().await.into();
    let tokens: Arc<TokenService> = app.resolve::<TokenService>().await.into();
    let primary = directory.primary.lock().ok().and_then(|p| p.clone());
    let (email, user) = directory
        .users
        .lock()
        .ok()
        .and_then(|users| {
            primary
                .and_then(|email| users.get(&email).map(|u| (email, u.clone())))
                .or_else(|| users.iter().next().map(|(e, u)| (e.clone(), u.clone())))
        })
        .unwrap_or_default_user();
    let mfa_user = directory
        .mfa
        .lock()
        .ok()
        .and_then(|m| m.clone())
        .and_then(|email| {
            directory
                .users
                .lock()
                .ok()
                .and_then(|users| users.get(&email).map(|u| (email, u.password.clone())))
        });
    let access_token = match TokenContext::new() {
        Ok(context) => tokens
            .issue_token_pair(&TestSubject::new(&user.id), context)
            .await
            .map(|pair| pair.access_token)
            .unwrap_or_else(|_| Secret::new("")),
        Err(_) => Secret::new(""),
    };
    ContractEnv {
        base_url: directory.issuer.clone(),
        issuer: directory.issuer.clone(),
        access_token,
        user_email: email,
        user_password: user.password,
        mfa_user,
        otp: flags_otp(directory.otp.load(std::sync::atomic::Ordering::SeqCst)),
        api_key: seed_api_key(app, &directory).await,
        oauth: seed_oauth(app, &directory).await,
    }
}

/// A throwaway API key with the `ping` scope (`CONTRACT_API_KEYS=1`); in memory like everything
/// else of the harness.
#[cfg(feature = "api-keys")]
async fn seed_api_key(app: &Application, directory: &ContractDirectory) -> Option<Secret> {
    use crate::modules::api_keys::{ApiKeyContext, ApiKeyService};
    if !directory.api_keys.load(std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    let service: Arc<ApiKeyService> = app.resolve::<ApiKeyService>().await.into();
    service
        .create_api_key(ApiKeyContext {
            owner_type: "tenant".to_owned(),
            owner_id: "contract".to_owned(),
            name: "contract harness".to_owned(),
            scopes: vec!["ping".to_owned()],
            claims: serde_json::Map::new(),
            expires_at: None,
            allowed_ips: None,
            created_by_type: None,
            created_by_id: None,
        })
        .await
        .ok()
        .map(|made| made.plaintext_key)
}

/// The OAuth clients of `CONTRACT_OAUTH=1`, in memory like everything else of the harness.
#[cfg(feature = "oauth-server")]
async fn seed_oauth(app: &Application, directory: &ContractDirectory) -> Option<ContractOAuth> {
    use crate::modules::oauth::{
        GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN,
        GRANT_TOKEN_EXCHANGE, OAuthClientData, OAuthServerService,
    };
    if !directory.oauth.load(std::sync::atomic::Ordering::SeqCst) {
        return None;
    }
    let service: Arc<OAuthServerService> = app.resolve::<OAuthServerService>().await.into();
    let scopes = vec!["contract:read".to_owned(), "contract:write".to_owned()];
    let redirect = vec!["https://app.example.test/callback".to_owned()];
    let grants = |names: &[&str]| names.iter().map(|g| (*g).to_owned()).collect::<Vec<_>>();
    let confidential = service
        .clients()
        .create_client(OAuthClientData {
            name: "contract confidential".to_owned(),
            redirect_uris: redirect.clone(),
            allowed_grants: grants(&[
                GRANT_CLIENT_CREDENTIALS,
                GRANT_AUTHORIZATION_CODE,
                GRANT_REFRESH_TOKEN,
                GRANT_DEVICE_CODE,
                GRANT_TOKEN_EXCHANGE,
            ]),
            allowed_scopes: scopes.clone(),
            ..OAuthClientData::default()
        })
        .await
        .ok()?;
    let public = service
        .clients()
        .create_client(OAuthClientData {
            name: "contract public".to_owned(),
            redirect_uris: redirect,
            allowed_grants: grants(&[
                GRANT_AUTHORIZATION_CODE,
                GRANT_REFRESH_TOKEN,
                GRANT_DEVICE_CODE,
            ]),
            allowed_scopes: scopes.clone(),
            confidential: false,
            ..OAuthClientData::default()
        })
        .await
        .ok()?;
    let device = service
        .clients()
        .create_client(OAuthClientData {
            name: "contract device".to_owned(),
            allowed_grants: grants(&[GRANT_DEVICE_CODE]),
            allowed_scopes: scopes,
            confidential: false,
            ..OAuthClientData::default()
        })
        .await
        .ok()?;
    Some(ContractOAuth {
        client_id: confidential.client.id.to_string(),
        client_secret: confidential.secret?,
        public_client_id: public.client.id.to_string(),
        device_client_id: device.client.id.to_string(),
    })
}

#[cfg(not(feature = "oauth-server"))]
async fn seed_oauth(_app: &Application, _directory: &ContractDirectory) -> Option<ContractOAuth> {
    None
}

#[cfg(not(feature = "api-keys"))]
async fn seed_api_key(_app: &Application, _directory: &ContractDirectory) -> Option<Secret> {
    None
}

trait OrDefaultUser {
    fn unwrap_or_default_user(self) -> (String, ContractUser);
}

impl OrDefaultUser for Option<(String, ContractUser)> {
    fn unwrap_or_default_user(self) -> (String, ContractUser) {
        self.unwrap_or_else(|| {
            (
                String::new(),
                ContractUser {
                    id: String::new(),
                    password: Secret::new(""),
                    hashed: None,
                },
            )
        })
    }
}

/// The parsed `contract_server` command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractArgs {
    pub addr: SocketAddr,
    pub print_env: bool,
}

/// Parses `--port N` / `--port=N` (1-65535, default 18000), `--bind <ipv4 loopback>` and
/// `--print-env`. Anything that is not an IPv4 loopback address is refused, so the harness (which
/// hands out a working token) can never listen on a reachable interface.
pub fn parse_contract_args<I, S>(args: I) -> Result<ContractArgs, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut port = DEFAULT_CONTRACT_PORT;
    let mut bind = Ipv4Addr::LOCALHOST;
    let mut print_env = false;
    let mut iter = args.into_iter();
    while let Some(arg) = iter.next() {
        let arg = arg.as_ref();
        let (name, inline) = match arg.split_once('=') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (arg, None),
        };
        let mut value = |what: &str| -> Result<String, String> {
            match inline.clone() {
                Some(value) => Ok(value),
                None => iter
                    .next()
                    .map(|v| v.as_ref().to_owned())
                    .ok_or_else(|| format!("{what} needs a value")),
            }
        };
        match name {
            "--port" => {
                port = value("--port")?
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or("--port must be 1-65535")?;
            }
            "--bind" => {
                let text = value("--bind")?;
                bind = text
                    .parse::<Ipv4Addr>()
                    .ok()
                    .filter(Ipv4Addr::is_loopback)
                    .ok_or("--bind accepts only an IPv4 loopback address (127.0.0.1)")?;
            }
            "--print-env" if inline.is_none() => print_env = true,
            _ => return Err(format!("unknown argument: {name}")),
        }
    }
    Ok(ContractArgs {
        addr: SocketAddr::new(IpAddr::V4(bind), port),
        print_env,
    })
}

/// Refuses `APP_ENV` values that name a production environment: the harness hands out a working
/// token and a known user, so it must never run there. The example calls this before it boots.
pub fn refuse_production(app_env: Option<&str>) -> Result<(), String> {
    let value = app_env.unwrap_or("").trim().to_ascii_lowercase();
    if matches!(value.as_str(), "production" | "prod" | "live") {
        return Err("the contract harness refuses to run with APP_ENV=production".to_owned());
    }
    Ok(())
}

/// The OTP destination and fixed code the harness was started with (`CONTRACT_OTP=1`).
#[cfg(feature = "first-factor-otp")]
fn flags_otp(on: bool) -> Option<(String, Secret)> {
    on.then(|| {
        (
            super::contract_otp::destination(),
            Secret::new(super::contract_otp::code()),
        )
    })
}

#[cfg(not(feature = "first-factor-otp"))]
fn flags_otp(_on: bool) -> Option<(String, Secret)> {
    None
}
