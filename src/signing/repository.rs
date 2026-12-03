//! [`SigningKeyRepository`] and its configuration-backed implementation.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};

use super::algorithm::SpAlgorithm;
use super::key::{KeyState, SigningKey, build, valid_kid};
use crate::config::{ConfigIssue, SpJwtConfig, SpKeyItemConfig, SpKeysConfig};
use crate::error::{SpJwtError, SpJwtResult};

/// Key files larger than this are refused.
const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;

pub trait SigningKeyRepository: Send + Sync {
    /// The key that signs new tokens (carries the private key; use only to sign).
    fn active(&self) -> SpJwtResult<SigningKey>;
    /// The verify-capable key for `kid`. Unknown, malformed, compromised and removed kids all
    /// answer `Unauthenticated`. The returned key carries no private material.
    fn for_verification(&self, kid: &str) -> SpJwtResult<SigningKey>;
    /// Active then previous keys (never compromised), without private material.
    fn public_keys(&self, active_only: bool) -> SpJwtResult<Vec<SigningKey>>;
    /// Re-reads key files (rotation without restart). A failed re-read keeps the last good keys.
    fn flush(&self);
}

#[derive(Clone)]
struct Snapshot {
    algorithm: String,
    keys: SpKeysConfig,
}

struct Loaded {
    /// Active first, then previous keys.
    keys: Vec<SigningKey>,
}

pub struct ConfigSigningKeyRepository {
    snapshot: RwLock<Snapshot>,
    loaded: RwLock<Arc<Loaded>>,
}

impl std::fmt::Debug for ConfigSigningKeyRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.loaded.read().map(|l| l.keys.len()).unwrap_or_default();
        f.debug_struct("ConfigSigningKeyRepository")
            .field("keys", &n)
            .finish()
    }
}

fn read_capped(path: &str, key: &'static str) -> Result<String, ConfigIssue> {
    let unreadable = ConfigIssue::error(
        key,
        "key file is missing, unreadable, not text or over 64 KiB",
    );
    let file = File::open(path).map_err(|_| unreadable)?;
    let mut text = String::new();
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| unreadable)?;
    if text.len() as u64 > MAX_KEY_FILE_BYTES {
        return Err(unreadable);
    }
    Ok(text)
}

fn effective_state(
    kid: &str,
    item: &SpKeyItemConfig,
    keys: &SpKeysConfig,
) -> Result<KeyState, ConfigIssue> {
    if keys.compromised_kids.iter().any(|k| k == kid) {
        return Ok(KeyState::Compromised);
    }
    let state = KeyState::parse(item.state.trim()).ok_or(ConfigIssue::error(
        "keys.items.state",
        "must be active, previous or compromised",
    ))?;
    if state == KeyState::Active && keys.previous_kids.iter().any(|k| k == kid) {
        return Ok(KeyState::Previous);
    }
    Ok(state)
}

fn load_item(
    kid: &str,
    item: &SpKeyItemConfig,
    algorithm: SpAlgorithm,
    state: KeyState,
) -> Result<SigningKey, ConfigIssue> {
    let private = match (&item.private_key, &item.private_key_path) {
        (Some(inline), _) => Some(inline.expose().to_owned()),
        (None, Some(path)) => Some(read_capped(path, "keys.items.private_key_path")?),
        (None, None) => None,
    };
    let public = match (&item.public_key, &item.public_key_path) {
        (Some(inline), _) => Some(inline.clone()),
        (None, Some(path)) => Some(read_capped(path, "keys.items.public_key_path")?),
        (None, None) => None,
    };
    build(kid, algorithm, state, private.as_deref(), public.as_deref())
}

fn load(snapshot: &Snapshot) -> Result<Loaded, ConfigIssue> {
    let algorithm = SpAlgorithm::from_str(&snapshot.algorithm).map_err(|_| {
        ConfigIssue::error(
            "algorithm",
            "must be one of RS256, RS384, RS512, ES256, ES384, EdDSA",
        )
    })?;
    let keys = &snapshot.keys;
    let active_kid = keys
        .active_kid
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .ok_or(ConfigIssue::error("keys.active_kid", "must be set"))?;
    if keys.compromised_kids.iter().any(|k| k == active_kid) {
        return Err(ConfigIssue::error(
            "keys.active_kid",
            "must not be listed in compromised_kids",
        ));
    }

    let mut loaded: Vec<SigningKey> = Vec::new();
    for (kid, item) in &keys.items {
        if !valid_kid(kid) {
            return Err(ConfigIssue::error(
                "keys.items",
                "key ids must match [A-Za-z0-9._:-] and be at most 100 characters",
            ));
        }
        let state = effective_state(kid, item, keys)?;
        if state == KeyState::Compromised {
            continue;
        }
        loaded.push(load_item(kid, item, algorithm, state)?);
    }

    let active = loaded
        .iter()
        .find(|k| k.kid == active_kid)
        .ok_or(ConfigIssue::error(
            "keys.active_kid",
            "does not name a configured key",
        ))?;
    if !active.can_sign() {
        return Err(ConfigIssue::error(
            "keys.active_kid",
            "must name an active key that has a private key",
        ));
    }

    // Active first, then previous keys in `previous_kids` order, then the rest by kid.
    let position = |k: &SigningKey| -> (u8, usize) {
        if k.kid == active_kid {
            (0, 0)
        } else {
            (
                1,
                keys.previous_kids
                    .iter()
                    .position(|p| *p == k.kid)
                    .unwrap_or(usize::MAX),
            )
        }
    };
    loaded.sort_by_key(position);
    let mut seen = BTreeSet::new();
    loaded.retain(|k| seen.insert(k.kid.clone()));
    Ok(Loaded { keys: loaded })
}

/// The first problem the key configuration has, as a key-name-only finding (`None` when it
/// loads). Used by `sp-jwt:validate`.
pub fn key_issues(cfg: &SpJwtConfig) -> Option<ConfigIssue> {
    load(&Snapshot {
        algorithm: cfg.algorithm.clone(),
        keys: cfg.keys.clone(),
    })
    .err()
}

impl ConfigSigningKeyRepository {
    /// Loads every non-compromised key once; fails closed when the active key cannot sign.
    pub fn new(cfg: &SpJwtConfig) -> SpJwtResult<Self> {
        let snapshot = Snapshot {
            algorithm: cfg.algorithm.clone(),
            keys: cfg.keys.clone(),
        };
        let loaded = load(&snapshot).map_err(config_error)?;
        Ok(Self {
            snapshot: RwLock::new(snapshot),
            loaded: RwLock::new(Arc::new(loaded)),
        })
    }

    /// Replaces the configuration (for example a new `compromised_kids` list) and reloads.
    /// An invalid configuration is refused and the previous keys stay in place.
    pub fn reconfigure(&self, cfg: &SpJwtConfig) -> SpJwtResult<()> {
        let snapshot = Snapshot {
            algorithm: cfg.algorithm.clone(),
            keys: cfg.keys.clone(),
        };
        let loaded = load(&snapshot).map_err(config_error)?;
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = snapshot;
        *self.loaded.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(loaded);
        Ok(())
    }

    fn current(&self) -> Arc<Loaded> {
        self.loaded
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

fn config_error(issue: ConfigIssue) -> SpJwtError {
    SpJwtError::Config(format!("{}: {}", issue.key, issue.message))
}

impl SigningKeyRepository for ConfigSigningKeyRepository {
    fn active(&self) -> SpJwtResult<SigningKey> {
        self.current()
            .keys
            .iter()
            .find(|k| k.can_sign())
            .cloned()
            .ok_or_else(|| SpJwtError::Config("keys.active_kid: no signing key".into()))
    }

    fn for_verification(&self, kid: &str) -> SpJwtResult<SigningKey> {
        if !valid_kid(kid) {
            return Err(SpJwtError::Unauthenticated);
        }
        self.current()
            .keys
            .iter()
            .find(|k| k.kid == kid && k.can_verify())
            .map(SigningKey::without_private)
            .ok_or(SpJwtError::Unauthenticated)
    }

    fn public_keys(&self, active_only: bool) -> SpJwtResult<Vec<SigningKey>> {
        Ok(self
            .current()
            .keys
            .iter()
            .filter(|k| k.can_verify() && (!active_only || k.state == KeyState::Active))
            .map(SigningKey::without_private)
            .collect())
    }

    fn flush(&self) {
        let snapshot = self
            .snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Ok(loaded) = load(&snapshot) {
            *self.loaded.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(loaded);
        }
    }
}
