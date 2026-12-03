//! [`LaravelPayloadCipher`]: AES-256-GCM in the payload format of Laravel's `Encrypter`
//! (`base64(json{iv, value, mac:"", tag})`), so a value written by the PHP package can be read
//! here and the other way round.

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};

use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;

const KEY_BYTES: usize = 32;
const IV_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
/// Longest payload that is even looked at (a TOTP secret payload is about 150 bytes).
const MAX_PAYLOAD_BYTES: usize = 8 * 1024;

pub struct LaravelPayloadCipher {
    cipher: Aes256Gcm,
}

impl std::fmt::Debug for LaravelPayloadCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LaravelPayloadCipher([redacted])")
    }
}

fn decrypt_error() -> SpJwtError {
    SpJwtError::Crypto("payload could not be decrypted".into())
}

impl LaravelPayloadCipher {
    /// `key` is 32 raw bytes or `base64:` followed by 32 base64-encoded bytes. The error names
    /// no value.
    pub fn new(key: &Secret) -> SpJwtResult<Self> {
        let invalid =
            || SpJwtError::Config("cipher key must be 32 bytes (raw or base64: prefixed)".into());
        let raw: Vec<u8> = match key.expose().strip_prefix("base64:") {
            Some(encoded) => STANDARD.decode(encoded).map_err(|_| invalid())?,
            None => key.expose().as_bytes().to_vec(),
        };
        if raw.len() != KEY_BYTES {
            return Err(invalid());
        }
        let cipher = Aes256Gcm::new_from_slice(&raw).map_err(|_| invalid())?;
        Ok(Self { cipher })
    }

    /// A fresh random IV per call.
    pub fn encrypt(&self, plaintext: &Secret) -> SpJwtResult<String> {
        let mut iv = [0u8; IV_BYTES];
        OsRng.fill_bytes(&mut iv);
        let mut buffer = plaintext.expose().as_bytes().to_vec();
        let tag = self
            .cipher
            .encrypt_in_place_detached(Nonce::from_slice(&iv), b"", &mut buffer)
            .map_err(|_| SpJwtError::Crypto("payload could not be encrypted".into()))?;
        let payload = json!({
            "iv": STANDARD.encode(iv),
            "value": STANDARD.encode(&buffer),
            "mac": "",
            "tag": STANDARD.encode(tag),
        });
        Ok(STANDARD.encode(payload.to_string()))
    }

    /// Fails closed (one fixed `Crypto` error) on a wrong key, any tampering, a truncated or
    /// malformed payload.
    pub fn decrypt(&self, payload: &str) -> SpJwtResult<Secret> {
        if payload.is_empty() || payload.len() > MAX_PAYLOAD_BYTES {
            return Err(decrypt_error());
        }
        let raw = STANDARD.decode(payload).map_err(|_| decrypt_error())?;
        let json: Value = serde_json::from_slice(&raw).map_err(|_| decrypt_error())?;
        let field = |name: &str| json.get(name).and_then(Value::as_str);
        // GCM payloads carry an empty `mac`; anything else is not what `encrypt` writes.
        if field("mac") != Some("") {
            return Err(decrypt_error());
        }
        let decode = |name: &str| {
            field(name)
                .and_then(|text| STANDARD.decode(text).ok())
                .ok_or_else(decrypt_error)
        };
        let iv = decode("iv")?;
        let tag = decode("tag")?;
        let mut buffer = decode("value")?;
        if iv.len() != IV_BYTES || tag.len() != TAG_BYTES || buffer.is_empty() {
            return Err(decrypt_error());
        }
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&iv),
                b"",
                &mut buffer,
                Tag::from_slice(&tag),
            )
            .map_err(|_| decrypt_error())?;
        String::from_utf8(buffer)
            .map(Secret::new)
            .map_err(|_| decrypt_error())
    }
}
