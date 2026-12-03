//! [`HashKey`] and [`HashKeyRepository`]: the HMAC keys that hash refresh-token secrets
//! (PHP `Security/HashKey`, `HashKeyRepository`, config `hash_keys`).

use std::collections::BTreeMap;
use std::fmt;

use crate::config::SpHashKeysConfig;
use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;

/// Shortest accepted HMAC key, in bytes.
pub const MIN_HASH_KEY_BYTES: usize = 32;

/// `active` hashes new secrets and verifies; `legacy` (alias `previous`) only verifies;
/// `compromised` never verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKeyState {
    Active,
    Legacy,
    Compromised,
}

impl HashKeyState {
    /// An empty state is `active` (PHP default); an unknown state is `None`.
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "" | "active" => Some(Self::Active),
            "legacy" | "previous" => Some(Self::Legacy),
            "compromised" => Some(Self::Compromised),
            _ => None,
        }
    }
}

/// One HMAC key. `Debug` never shows the key.
#[derive(Clone)]
pub struct HashKey {
    pub id: String,
    pub state: HashKeyState,
    key: Secret,
}

impl HashKey {
    pub(crate) fn key(&self) -> &Secret {
        &self.key
    }
}

impl fmt::Debug for HashKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashKey")
            .field("id", &self.id)
            .field("state", &self.state)
            .field("key", &"[redacted]")
            .finish()
    }
}

/// The configured hash keys. Built once; a key shorter than 32 bytes, an unknown `state`, a
/// missing active key or a compromised active key is a construction error (the message names
/// the config key only).
#[derive(Debug, Clone)]
pub struct HashKeyRepository {
    active_id: String,
    keys: BTreeMap<String, HashKey>,
}

impl HashKeyRepository {
    pub fn new(cfg: &SpHashKeysConfig) -> SpJwtResult<Self> {
        let mut keys = BTreeMap::new();
        for (id, item) in &cfg.items {
            let state = HashKeyState::parse(&item.state)
                .ok_or_else(|| SpJwtError::Config("hash_keys.items.<id>.state".into()))?;
            let key = item
                .key
                .clone()
                .filter(|k| k.len() >= MIN_HASH_KEY_BYTES)
                .ok_or_else(|| SpJwtError::Config("hash_keys.items.<id>.key".into()))?;
            keys.insert(
                id.clone(),
                HashKey {
                    id: id.clone(),
                    state,
                    key,
                },
            );
        }
        match keys.get(&cfg.active_id) {
            None => return Err(SpJwtError::Config("hash_keys.active_id".into())),
            Some(k) if k.state == HashKeyState::Compromised => {
                return Err(SpJwtError::Config("hash_keys.active_id".into()));
            }
            Some(_) => {}
        }
        Ok(Self {
            active_id: cfg.active_id.clone(),
            keys,
        })
    }

    /// The key that hashes new secrets.
    pub fn active(&self) -> &HashKey {
        // `new` proved the active id is present.
        &self.keys[&self.active_id]
    }

    pub fn find(&self, id: &str) -> Option<&HashKey> {
        self.keys.get(id)
    }
}
