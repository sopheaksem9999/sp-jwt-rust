//! [`DeviceService`]: registration, credential exchange and token issue for devices (PHP
//! `Services/DeviceService`). A device is a `JwtSubject` of type `"device"`, so signing,
//! rotation, reuse detection and `/auth/token/refresh|revoke` work unchanged.

use std::sync::Arc;

use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::attestation::{ATTESTATION_TIMEOUT, AttestationSubject};
use super::resolver::DeviceSubject;
use super::{AttestationVerifier, DeviceProof, DeviceRecord, DeviceStore, NullAttestationVerifier};
use crate::clock::Clock;
use crate::config::SpDevicesConfig;
use crate::contracts::TokenContext;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::{SecretHasher, to_hex};
use crate::store::session::SessionStore;
use crate::token::{TokenPair, TokenService};

/// A credential is `"{uuid}.{64 hex}"`: 36 + 1 + 64 bytes. Longer is refused before any work.
pub(super) const MAX_CREDENTIAL_BYTES: usize = 128;
const MAX_NAME_CHARS: usize = 255;
const MAX_VERSION_CHARS: usize = 50;
/// The serialized attestation object may not exceed this.
pub const MAX_ATTESTATION_BYTES: usize = 8 * 1024;

/// What a client sends to register (PHP `DeviceRegistration`).
#[derive(Debug, Clone, Default)]
pub struct DeviceRegistration {
    pub platform: String,
    pub name: Option<String>,
    pub client_version: Option<String>,
    pub attestation: Option<Map<String, Value>>,
    pub metadata: Map<String, Value>,
}

impl DeviceRegistration {
    pub fn new(platform: &str) -> Self {
        Self {
            platform: platform.to_owned(),
            ..Self::default()
        }
    }
}

/// The result of a registration. The credential is shown once and only its hash is stored.
#[derive(Debug)]
pub struct DeviceRegistrationResult {
    pub device: DeviceRecord,
    pub credential: Secret,
    pub tokens: TokenPair,
}

/// Why a device request was refused, with the fixed text the route answers (`401`). Unknown
/// device, wrong secret, revoked device and a malformed credential are all `Credential`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceFailure {
    Credential,
    AttestationRequired,
    NoVerifier,
    AttestationFailed,
    Revoked,
}

impl DeviceFailure {
    pub fn message(self) -> &'static str {
        match self {
            Self::Credential => "Device credential is invalid.",
            Self::AttestationRequired => "Device attestation is required.",
            Self::NoVerifier => "Device attestation is required but no verifier is bound.",
            Self::AttestationFailed => "Device attestation failed.",
            Self::Revoked => "Device is revoked.",
        }
    }
}

/// A refusal ([`DeviceFailure`], a `401`) or any other error (input, store, crypto).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    Rejected(DeviceFailure),
    Error(SpJwtError),
}

impl std::fmt::Display for DeviceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(failure) => f.write_str(failure.message()),
            Self::Error(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for DeviceError {}

impl From<SpJwtError> for DeviceError {
    fn from(error: SpJwtError) -> Self {
        Self::Error(error)
    }
}

impl From<DeviceError> for SpJwtError {
    fn from(error: DeviceError) -> Self {
        match error {
            DeviceError::Rejected(_) => SpJwtError::Unauthenticated,
            DeviceError::Error(error) => error,
        }
    }
}

pub struct DeviceService {
    pub(super) cfg: SpDevicesConfig,
    pub(super) store: Arc<dyn DeviceStore>,
    pub(super) tokens: Arc<TokenService>,
    #[allow(dead_code)] // read by `revoke_for_user` (next task)
    pub(super) sessions: Arc<dyn SessionStore>,
    pub(super) hasher: Arc<SecretHasher>,
    pub(super) attestation: Arc<dyn AttestationVerifier>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) events: Arc<dyn EventSink>,
}

impl std::fmt::Debug for DeviceService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceService").finish_non_exhaustive()
    }
}

/// `{uuid}.{secret}` as its two parts: canonical lowercase uuid, 64 lowercase hex, one dot,
/// at most 128 bytes. Anything else is `None`.
fn parse_credential(credential: &str) -> Option<(Uuid, &str)> {
    if credential.len() > MAX_CREDENTIAL_BYTES {
        return None;
    }
    let (public, secret) = credential.split_once('.')?;
    let id = Uuid::parse_str(public)
        .ok()
        .filter(|u| u.to_string() == public)?;
    let hex = secret.len() == 64
        && secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    hex.then_some((id, secret))
}

fn random_secret() -> SpJwtResult<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| SpJwtError::Crypto("the random source is unavailable".into()))?;
    Ok(to_hex(&bytes))
}

impl DeviceService {
    pub fn new(
        cfg: SpDevicesConfig,
        store: Arc<dyn DeviceStore>,
        tokens: Arc<TokenService>,
        sessions: Arc<dyn SessionStore>,
        hasher: Arc<SecretHasher>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
    ) -> Self {
        Self {
            cfg,
            store,
            tokens,
            sessions,
            hasher,
            attestation: Arc::new(NullAttestationVerifier),
            clock,
            events,
        }
    }

    /// Binds the host's attestation verifier (default: [`NullAttestationVerifier`]).
    #[must_use]
    pub fn with_attestation(mut self, verifier: Arc<dyn AttestationVerifier>) -> Self {
        self.attestation = verifier;
        self
    }

    /// The device config this service runs with.
    pub fn config(&self) -> &SpDevicesConfig {
        &self.cfg
    }

    fn validate(&self, reg: &DeviceRegistration) -> SpJwtResult<()> {
        let invalid = |field| SpJwtError::InvalidInput { field };
        if !self.cfg.platforms.contains(&reg.platform) {
            return Err(invalid("platform"));
        }
        if reg
            .name
            .as_ref()
            .is_some_and(|n| n.chars().count() > MAX_NAME_CHARS)
        {
            return Err(invalid("name"));
        }
        if reg
            .client_version
            .as_ref()
            .is_some_and(|v| v.chars().count() > MAX_VERSION_CHARS)
        {
            return Err(invalid("client_version"));
        }
        if let Some(attestation) = &reg.attestation {
            let size = serde_json::to_vec(attestation).map_or(usize::MAX, |v| v.len());
            if size > MAX_ATTESTATION_BYTES {
                return Err(invalid("attestation"));
            }
        }
        Ok(())
    }

    /// `Ok(true)` when a real verifier accepted, `Ok(false)` when attestation was optional and
    /// not performed. Fails closed: required with no verifier, absent data, a rejection, an
    /// error or a timeout is a refusal. A present verifier checks any data it is given, even
    /// when not required (PHP).
    async fn attest(
        &self,
        subject: AttestationSubject<'_>,
        attestation: Option<&Map<String, Value>>,
        required: bool,
    ) -> Result<bool, DeviceError> {
        if self.attestation.is_null() {
            return if required {
                Err(DeviceError::Rejected(DeviceFailure::NoVerifier))
            } else {
                Ok(false)
            };
        }
        let Some(data) = attestation.filter(|a| !a.is_empty()) else {
            return if required {
                Err(DeviceError::Rejected(DeviceFailure::AttestationRequired))
            } else {
                Ok(false)
            };
        };
        match tokio::time::timeout(ATTESTATION_TIMEOUT, self.attestation.verify(subject, data))
            .await
        {
            Ok(Ok(true)) => Ok(true),
            _ => Err(DeviceError::Rejected(DeviceFailure::AttestationFailed)),
        }
    }

    /// Registers a device: validate, attest (before anything is written), store the hashed
    /// credential, issue the device's first token pair. A refusal is a [`DeviceError`].
    pub async fn register_checked(
        &self,
        reg: DeviceRegistration,
    ) -> Result<DeviceRegistrationResult, DeviceError> {
        self.validate(&reg)?;
        let attested = self
            .attest(
                AttestationSubject::Registration(&reg),
                reg.attestation.as_ref(),
                self.cfg.attestation_required,
            )
            .await?;
        let now = self.clock.now_unix();
        let secret = random_secret()?;
        let hashed = self.hasher.hash(&secret);
        let record = DeviceRecord {
            id: Uuid::new_v4().to_string(),
            public_id: Uuid::new_v4(),
            platform: reg.platform,
            name: reg.name,
            client_version: reg.client_version,
            secret_hash: hashed.hash,
            hash_key_id: Some(hashed.hash_key_id),
            metadata: reg.metadata,
            attested_at: attested.then_some(now),
            last_seen_at: Some(now),
            revoked_at: None,
            created_at: now,
        };
        self.store.insert(record.clone()).await?;
        let proof = DeviceProof::new(record.clone());
        let tokens = match self.issue_token_pair(&proof, None).await {
            Ok(tokens) => tokens,
            Err(error) => {
                // no credential was handed out: do not leave the row behind
                let _ = self.store.delete(std::slice::from_ref(&record.id)).await;
                return Err(error.into());
            }
        };
        self.events.dispatch(SpJwtEvent::DeviceRegistered {
            device_id: record.public_id,
        });
        Ok(DeviceRegistrationResult {
            credential: Secret::new(format!("{}.{secret}", record.public_id)),
            device: record,
            tokens,
        })
    }

    pub async fn register(&self, reg: DeviceRegistration) -> SpJwtResult<DeviceRegistrationResult> {
        self.register_checked(reg).await.map_err(Into::into)
    }

    /// Verifies `{public_id}.{secret}` and returns a [`DeviceProof`]. Malformed, oversized,
    /// unknown, wrong-secret and revoked are all [`DeviceFailure::Credential`]; every failing
    /// path spends one HMAC (the dummy for malformed and unknown ids) and the secret of a
    /// known device is checked before its revoked state is looked at.
    pub async fn authenticate_checked(
        &self,
        credential: &str,
        attestation: Option<Map<String, Value>>,
    ) -> Result<DeviceProof, DeviceError> {
        let refused = || DeviceError::Rejected(DeviceFailure::Credential);
        let Some((public_id, secret)) = parse_credential(credential) else {
            self.hasher.dummy_verify();
            return Err(refused());
        };
        let Some(mut device) = self.store.find_by_public_id(public_id).await? else {
            self.hasher.dummy_verify();
            return Err(refused());
        };
        let secret_ok =
            self.hasher
                .verify(secret, &device.secret_hash, device.hash_key_id.as_deref());
        if !secret_ok || device.is_revoked() {
            return Err(refused());
        }
        let required = self.cfg.attestation_required && self.cfg.attestation_on_authenticate;
        let attested = self
            .attest(
                AttestationSubject::Device(&device),
                attestation.as_ref(),
                required,
            )
            .await?;
        let now = self.clock.now_unix();
        self.store
            .touch(&device.id, now, attested.then_some(now))
            .await?;
        device.last_seen_at = Some(now);
        if attested {
            device.attested_at = Some(now);
        }
        Ok(DeviceProof::new(device))
    }

    pub async fn authenticate(
        &self,
        credential: &str,
        attestation: Option<Map<String, Value>>,
    ) -> SpJwtResult<DeviceProof> {
        self.authenticate_checked(credential, attestation)
            .await
            .map_err(Into::into)
    }

    /// Issues the device's token pair: scopes `devices.default_scopes`, then the device's
    /// public id and name on the context (also when the caller supplies one).
    pub async fn issue_token_pair(
        &self,
        proof: &DeviceProof,
        ctx: Option<TokenContext>,
    ) -> SpJwtResult<TokenPair> {
        let ctx = match ctx {
            Some(ctx) => ctx,
            None => TokenContext::new()?.with_scopes(self.cfg.default_scopes.clone()),
        }
        .with_device(&proof.public_id.to_string(), proof.name.as_deref());
        let subject = DeviceSubject::new((**proof).clone(), self.cfg.default_scopes.clone());
        self.tokens.issue_token_pair(&subject, ctx).await
    }
}
