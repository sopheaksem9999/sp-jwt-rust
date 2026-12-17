//! The device authorization grant (RFC 8628).
//!
//! A device asks for a device code and a user code; the user types the user code on a page the
//! host serves (`resolve_device_user_code`, `approve_device_code`, `deny_device_code`) while the
//! device polls the token endpoint. Both codes are stored only as HMACs.
//!
//! Every state change is one compare-and-set on the row ([`OAuthGrantStore::cas_device_code`]),
//! so concurrent polls of an approved code have exactly one winner and a lost race never issues.
//! A store failure is a `server_error` and never a "pending" or "invalid" answer.
//!
//! User-code guessing is limited by a per-key bucket that counts **every** attempt (a right code
//! never gives its hit back) and a global bucket that counts misses, both reserved *before* the
//! lookup so an attempt over the limit learns nothing, right or wrong.

use std::fmt;

use uuid::Uuid;

use super::{IssueSpec, MINT_ATTEMPTS, OAuthConsentContext, OAuthServerService, server_error};
use crate::contracts::JwtSubject;
use crate::events::SpJwtEvent;
use crate::modules::oauth::client_auth::ClientCredentials;
use crate::modules::oauth::clients::{GRANT_DEVICE_CODE, valid_redirect_uri};
use crate::modules::oauth::consents::check_user;
use crate::modules::oauth::error::OAuthError;
use crate::modules::oauth::http_parse::OAuthRequest;
use crate::modules::oauth::principal::OAuthTokenResponse;
use crate::modules::oauth::records::{
    DeviceCodePatch, DeviceStatus, OAuthClientRecord, OAuthDeviceCodeRecord,
};
use crate::modules::oauth::scopes::OAuthScopeRepository;
use crate::modules::oauth::tokens::{DEVICE_PREFIX, mint_opaque, parse_token};
use crate::modules::oauth::util::{has_control, random_from};
use crate::secret::Secret;
use crate::security::{LimitSpec, RateReservation};

/// Tries at an approve or deny write that lost to a poll of the same code.
const CAS_ATTEMPTS: usize = 3;

/// RFC 8628 6.1 (letters without vowels or lookalikes).
const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const USER_CODE_LEN: usize = 8;
/// Longest typed user code looked at (a dash and spaces may pad the 8 letters).
const MAX_TYPED_USER_CODE_BYTES: usize = 64;
const MAX_THROTTLE_KEY_BYTES: usize = 128;
/// Pending device codes one client may hold.
const PENDING_CAP: u64 = 1000;
/// Misses all clients together may make per window.
const GLOBAL_MISS_MAX: u32 = 1000;
const THROTTLE_WINDOW_SECS: u64 = 900;
const GLOBAL_KEY: &str = "sp-oauth-device-global";
const INTERVAL_STEP: u32 = 5;
const INTERVAL_CAP: u32 = 300;

/// What a device shows its user.
#[derive(Clone)]
pub struct OAuthDeviceAuthorization {
    pub device_code: Secret,
    /// `XXXX-XXXX`.
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: i64,
    pub interval: u32,
}

impl fmt::Debug for OAuthDeviceAuthorization {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthDeviceAuthorization")
            .field("expires_in", &self.expires_in)
            .field("interval", &self.interval)
            .finish_non_exhaustive()
    }
}

/// What the verification page shows the user after a user code was typed.
#[derive(Debug, Clone)]
pub struct OAuthDeviceCodeRequest {
    pub client: OAuthClientRecord,
    pub scopes: Vec<String>,
    pub expires_at: i64,
}

/// A typed user code reduced to its 8 letters: ASCII case ignored, spaces and dashes dropped,
/// everything else (control characters, other scripts, a ninth letter) refused.
fn normalize_user_code(typed: &str) -> Option<String> {
    if typed.len() > MAX_TYPED_USER_CODE_BYTES {
        return None;
    }
    let letters: String = typed
        .chars()
        .filter(|c| *c != ' ' && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    (letters.len() == USER_CODE_LEN && letters.bytes().all(|b| USER_CODE_ALPHABET.contains(&b)))
        .then_some(letters)
}

fn device_event_user(user: &dyn JwtSubject) -> (String, String) {
    (user.jwt_subject_type().to_owned(), user.jwt_subject_id())
}

impl OAuthServerService {
    fn assert_device_enabled(&self) -> Result<(), OAuthError> {
        if self.cfg.device.enabled {
            Ok(())
        } else {
            Err(OAuthError::UnsupportedGrantType)
        }
    }

    fn device_ttl_secs(&self) -> i64 {
        self.cfg.device.ttl_minutes.clamp(1, 60) * 60
    }

    fn device_interval(&self) -> u32 {
        u32::try_from(self.cfg.device.interval_seconds.clamp(1, 60)).unwrap_or(5)
    }

    fn max_user_code_attempts(&self) -> u32 {
        u32::try_from(self.cfg.device.max_user_code_attempts.clamp(1, 20)).unwrap_or(5)
    }

    /// The configured verification URI: absolute `https` (or loopback `http`). Without a valid
    /// one the grant cannot work, which is a server fault (`sp-jwt:validate` refuses to boot).
    fn verification_uri(&self) -> Result<&str, OAuthError> {
        self.cfg
            .device
            .verification_uri
            .as_deref()
            .filter(|uri| valid_redirect_uri(uri))
            .ok_or(OAuthError::ServerError)
    }

    /// `POST /device_authorization` (RFC 8628 3.1).
    pub async fn request_device_authorization(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthDeviceAuthorization, OAuthError> {
        self.assert_device_enabled()?;
        let client = self
            .authenticate_grant_client(creds, GRANT_DEVICE_CODE)
            .await?;
        let scopes = OAuthScopeRepository::validate_for_client(
            &client,
            &OAuthScopeRepository::parse(req.get("scope"))?,
        )?;
        let uri = self.verification_uri()?.to_owned();
        let now = self.clock.now_unix();
        let pending = self
            .grant_store
            .count_pending_for_client(client.id, now)
            .await
            .map_err(server_error)?;
        if pending >= PENDING_CAP {
            return Err(OAuthError::InvalidRequest);
        }
        let ttl = self.device_ttl_secs();
        let interval = self.device_interval();
        for _ in 0..MINT_ATTEMPTS {
            let (public_id, secret, device_code) = mint_opaque(DEVICE_PREFIX);
            let user_code = random_from(USER_CODE_ALPHABET, USER_CODE_LEN);
            let user_hash = self.hasher.hash(&user_code).hash;
            // A live code with the same hash would make both unusable: draw another.
            if self
                .grant_store
                .find_pending_by_user_code_hash(&user_hash, now)
                .await
                .map_err(server_error)?
                .is_some()
            {
                continue;
            }
            let hashed = self.hasher.hash(secret.expose());
            let stored = self
                .grant_store
                .insert_device_code(OAuthDeviceCodeRecord {
                    id: Uuid::new_v4(),
                    client_id: client.id,
                    device_public_id: public_id,
                    device_secret_hash: hashed.hash,
                    user_code_hash: user_hash,
                    hash_key_id: Some(hashed.hash_key_id),
                    scopes: scopes.clone(),
                    status: DeviceStatus::Pending,
                    user_type: None,
                    user_id: None,
                    interval_seconds: interval,
                    last_polled_at: None,
                    consumed_at: None,
                    expires_at: now.saturating_add(ttl),
                    created_at: now,
                })
                .await
                .map_err(server_error)?;
            if !stored {
                continue;
            }
            let shown = format!("{}-{}", &user_code[..4], &user_code[4..]);
            let separator = if uri.contains('?') { '&' } else { '?' };
            return Ok(OAuthDeviceAuthorization {
                device_code,
                verification_uri_complete: format!("{uri}{separator}user_code={shown}"),
                user_code: shown,
                verification_uri: uri,
                expires_in: ttl,
                interval,
            });
        }
        Err(OAuthError::ServerError)
    }

    /// Reserves the attempt, then finds the one pending row for the typed code. A miss, a
    /// malformed code, an ambiguous code and a throttled attempt are the same `invalid_grant`.
    async fn pending_for_user_code(
        &self,
        typed: &str,
        throttle_key: &str,
    ) -> Result<OAuthDeviceCodeRecord, OAuthError> {
        if throttle_key.is_empty()
            || throttle_key.len() > MAX_THROTTLE_KEY_BYTES
            || has_control(throttle_key)
        {
            return Err(OAuthError::InvalidRequest);
        }
        let now = self.clock.now_unix();
        let specs = [
            LimitSpec {
                key: format!("sp-oauth-device:{throttle_key}"),
                max: self.max_user_code_attempts(),
                decay_secs: THROTTLE_WINDOW_SECS,
            },
            LimitSpec {
                key: GLOBAL_KEY.to_owned(),
                max: GLOBAL_MISS_MAX,
                decay_secs: THROTTLE_WINDOW_SECS,
            },
        ];
        match self.rate_limits.reserve(&specs, now).await {
            Err(_) => return Err(OAuthError::ServerError),
            Ok(Err(_retry_after)) => {
                self.hasher.dummy_verify();
                return Err(OAuthError::InvalidGrant);
            }
            Ok(Ok(_)) => {}
        }
        let found = match normalize_user_code(typed) {
            None => {
                self.hasher.dummy_verify();
                None
            }
            Some(letters) => {
                let hash = self.hasher.hash(&letters).hash;
                self.grant_store
                    .find_pending_by_user_code_hash(&hash, now)
                    .await
                    .map_err(server_error)?
            }
        };
        let Some(row) = found else {
            return Err(OAuthError::InvalidGrant);
        };
        // A right code is not a miss: give the global hit back. The per-key hit stays, so a
        // right code never resets what the key has already spent.
        let global = RateReservation {
            keys: vec![(GLOBAL_KEY.to_owned(), THROTTLE_WINDOW_SECS)],
        };
        let _ = self.rate_limits.release(&global, now).await;
        Ok(row)
    }

    /// The row's client, still active and still holding the device grant.
    async fn device_client(
        &self,
        row: &OAuthDeviceCodeRecord,
    ) -> Result<OAuthClientRecord, OAuthError> {
        self.clients
            .find_active(row.client_id)
            .await
            .map_err(server_error)?
            .filter(|c| c.allows_grant(GRANT_DEVICE_CODE))
            .ok_or(OAuthError::InvalidGrant)
    }

    /// Moves a still pending, unexpired code on. The compare-and-set also checks the poll
    /// bookkeeping the row was read with, so a device poll between the lookup and this write
    /// loses it; approve and deny only care that the code is still pending, so the row is read
    /// again (a few times at most) and the write retried while that holds.
    async fn cas_pending(
        &self,
        row: &OAuthDeviceCodeRecord,
        patch: DeviceCodePatch,
    ) -> Result<bool, OAuthError> {
        let mut current = row.clone();
        for _ in 0..CAS_ATTEMPTS {
            if self
                .grant_store
                .cas_device_code(&current, patch.clone())
                .await
                .map_err(server_error)?
            {
                return Ok(true);
            }
            let fresh = self
                .grant_store
                .find_device_by_public_id(&row.device_public_id)
                .await
                .map_err(server_error)?;
            match fresh {
                Some(f)
                    if f.id == row.id
                        && f.status == DeviceStatus::Pending
                        && f.consumed_at.is_none()
                        && f.expires_at > self.clock.now_unix() =>
                {
                    current = f;
                }
                _ => return Ok(false),
            }
        }
        Ok(false)
    }

    /// What to show on the verification page after the user typed a code.
    pub async fn resolve_device_user_code(
        &self,
        user_code: &str,
        throttle_key: &str,
    ) -> Result<OAuthDeviceCodeRequest, OAuthError> {
        self.assert_device_enabled()?;
        let row = self.pending_for_user_code(user_code, throttle_key).await?;
        let client = self.device_client(&row).await?;
        Ok(OAuthDeviceCodeRequest {
            client,
            scopes: row.scopes,
            expires_at: row.expires_at,
        })
    }

    /// The user approved. `consent` can only narrow the scopes the device asked for (an empty list is
    /// `invalid_scope`; no consent at all means all of them); claims cannot be carried by a device token and are refused.
    pub async fn approve_device_code(
        &self,
        user_code: &str,
        user: &dyn JwtSubject,
        consent: Option<OAuthConsentContext>,
        throttle_key: &str,
    ) -> Result<(), OAuthError> {
        self.assert_device_enabled()?;
        let (user_type, user_id) = device_event_user(user);
        check_user(&user_type, &user_id).map_err(|_| OAuthError::InvalidRequest)?;
        if consent.as_ref().is_some_and(|c| !c.claims.is_empty()) {
            return Err(OAuthError::InvalidRequest);
        }
        let row = self.pending_for_user_code(user_code, throttle_key).await?;
        let client = self.device_client(&row).await?;
        // A missing consent means "as requested" (PHP). A supplied one can only narrow, and an
        // empty list is a refusal, never "everything": a user who ticked nothing approves nothing.
        let scopes = match consent.as_ref() {
            None => row.scopes.clone(),
            Some(c) if c.scopes.is_empty() => return Err(OAuthError::InvalidScope),
            Some(c) => {
                let narrowed = OAuthScopeRepository::validate_for_client(&client, &c.scopes)?;
                if !narrowed.iter().all(|s| row.scopes.contains(s)) {
                    return Err(OAuthError::InvalidScope);
                }
                narrowed
            }
        };
        let won = self
            .cas_pending(
                &row,
                DeviceCodePatch {
                    status: Some(DeviceStatus::Approved),
                    user: Some((user_type.clone(), user_id.clone())),
                    scopes: Some(scopes),
                    ..DeviceCodePatch::default()
                },
            )
            .await?;
        if !won {
            return Err(OAuthError::InvalidGrant);
        }
        self.events.dispatch(SpJwtEvent::OAuthDeviceCodeApproved {
            client_id: row.client_id,
            device_code_id: row.id,
            subject_type: user_type,
            subject_id: user_id,
        });
        Ok(())
    }

    /// The user refused: the device's next poll is `access_denied`.
    pub async fn deny_device_code(
        &self,
        user_code: &str,
        user: Option<&dyn JwtSubject>,
        throttle_key: &str,
    ) -> Result<(), OAuthError> {
        self.assert_device_enabled()?;
        let row = self.pending_for_user_code(user_code, throttle_key).await?;
        let won = self
            .cas_pending(
                &row,
                DeviceCodePatch {
                    status: Some(DeviceStatus::Denied),
                    ..DeviceCodePatch::default()
                },
            )
            .await?;
        if !won {
            return Err(OAuthError::InvalidGrant);
        }
        self.events.dispatch(SpJwtEvent::OAuthDeviceCodeDenied {
            client_id: row.client_id,
            device_code_id: row.id,
            user: user.map(device_event_user),
        });
        Ok(())
    }

    /// `POST /token` with the device grant (RFC 8628 3.4). Order: unknown, other client's,
    /// consumed or wrong-secret (all `invalid_grant`, one HMAC each) -> expired -> too fast ->
    /// denied / pending / approved. An approved code gives tokens to exactly one poll.
    pub(crate) async fn issue_device_code_token(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        self.assert_device_enabled()?;
        let client = self
            .authenticate_grant_client(creds, GRANT_DEVICE_CODE)
            .await?;
        let device_code = req.require("device_code")?;
        let Some((public_id, secret)) = parse_token(device_code, DEVICE_PREFIX) else {
            self.hasher.dummy_verify();
            return Err(OAuthError::InvalidGrant);
        };
        let row = self
            .grant_store
            .find_device_by_public_id(public_id)
            .await
            .map_err(server_error)?;
        let Some(row) = row.filter(|r| r.client_id == client.id) else {
            self.hasher.dummy_verify();
            return Err(OAuthError::InvalidGrant);
        };
        if !self
            .hasher
            .verify(secret, &row.device_secret_hash, row.hash_key_id.as_deref())
            || row.consumed_at.is_some()
        {
            return Err(OAuthError::InvalidGrant);
        }
        let now = self.clock.now_unix();
        if row.expires_at <= now {
            return Err(OAuthError::ExpiredToken);
        }
        let interval = i64::from(row.interval_seconds.max(1));
        if row
            .last_polled_at
            .is_some_and(|last| (now - last).abs() < interval)
        {
            // Too fast: wait longer next time. A lost race changes nothing that matters.
            self.grant_store
                .cas_device_code(
                    &row,
                    DeviceCodePatch {
                        interval_seconds: Some(
                            row.interval_seconds
                                .saturating_add(INTERVAL_STEP)
                                .min(INTERVAL_CAP),
                        ),
                        last_polled_at: Some(now),
                        ..DeviceCodePatch::default()
                    },
                )
                .await
                .map_err(server_error)?;
            return Err(OAuthError::SlowDown);
        }
        let polled = DeviceCodePatch {
            last_polled_at: Some(now),
            ..DeviceCodePatch::default()
        };
        let consume = DeviceCodePatch {
            last_polled_at: Some(now),
            consumed_at: Some(now),
            ..DeviceCodePatch::default()
        };
        match row.status {
            DeviceStatus::Denied => {
                let won = self
                    .grant_store
                    .cas_device_code(&row, consume)
                    .await
                    .map_err(server_error)?;
                Err(if won {
                    OAuthError::AccessDenied
                } else {
                    OAuthError::InvalidGrant
                })
            }
            DeviceStatus::Pending => {
                let won = self
                    .grant_store
                    .cas_device_code(&row, polled)
                    .await
                    .map_err(server_error)?;
                Err(if won {
                    OAuthError::AuthorizationPending
                } else {
                    // someone polled this very code at the same moment
                    OAuthError::SlowDown
                })
            }
            DeviceStatus::Approved => {
                let user = row.user_type.clone().zip(row.user_id.clone());
                let scopes = OAuthScopeRepository::validate_for_client(&client, &row.scopes);
                let (Some(user), Ok(scopes)) = (user, scopes) else {
                    // The client lost a scope since the approval (or the row is corrupt): never
                    // issue, and burn the code so it cannot be retried.
                    let lost_scope =
                        OAuthScopeRepository::validate_for_client(&client, &row.scopes).is_err();
                    self.grant_store
                        .cas_device_code(&row, consume)
                        .await
                        .map_err(server_error)?;
                    return Err(if lost_scope {
                        OAuthError::InvalidScope
                    } else {
                        OAuthError::InvalidGrant
                    });
                };
                let won = self
                    .grant_store
                    .cas_device_code(&row, consume)
                    .await
                    .map_err(server_error)?;
                if !won {
                    return Err(OAuthError::InvalidGrant);
                }
                self.issue_pair(IssueSpec {
                    client: &client,
                    user: Some(user),
                    grant_type: GRANT_DEVICE_CODE,
                    scopes,
                    claims: serde_json::Map::new(),
                    resource: None,
                    family_id: Some(Uuid::new_v4()),
                    not_after: None,
                })
                .await
            }
        }
    }
}
