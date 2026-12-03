//! The wire format of an API key: `<prefix>_<environment>_<public_id>.<secret>`.

use rand::RngCore;
use rand::rngs::OsRng;

use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;
use crate::security::to_hex;

/// Longest key the parser looks at.
pub const MAX_KEY_BYTES: usize = 256;
const MAX_PUBLIC_ID: usize = 64;
/// 16..=64 random bytes (the range the configuration allows) as hex.
const MIN_SECRET_HEX: usize = 32;
const MAX_SECRET_HEX: usize = 128;

/// A parsed presented key. The secret never appears in `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKey {
    pub prefix: String,
    pub environment: String,
    pub public_id: String,
    pub secret: Secret,
}

/// `[a-z0-9]+`.
pub(crate) fn is_slug(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

impl ParsedKey {
    /// Exact shape: at most 256 bytes; `head.secret` with one dot; `head` is three non-empty
    /// `[a-z0-9]` parts joined by `_`; the public id at most 64 characters; the secret an even
    /// number (32..=128) of lowercase hex digits. Everything else is `Unauthenticated`.
    pub fn parse(key: &str) -> SpJwtResult<Self> {
        let invalid = || SpJwtError::Unauthenticated;
        if key.len() > MAX_KEY_BYTES {
            return Err(invalid());
        }
        let (head, secret) = key.split_once('.').ok_or_else(invalid)?;
        let parts: Vec<&str> = head.split('_').collect();
        let [prefix, environment, public_id] = parts[..] else {
            return Err(invalid());
        };
        let secret_ok = (MIN_SECRET_HEX..=MAX_SECRET_HEX).contains(&secret.len())
            && secret.len() % 2 == 0
            && secret
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !(is_slug(prefix) && is_slug(environment) && is_slug(public_id))
            || public_id.len() > MAX_PUBLIC_ID
            || !secret_ok
        {
            return Err(invalid());
        }
        Ok(Self {
            prefix: prefix.to_owned(),
            environment: environment.to_owned(),
            public_id: public_id.to_owned(),
            secret: Secret::new(secret),
        })
    }
}

/// `len` characters of `[a-z0-9]`, drawn uniformly from `fill` (rejection sampling: no modulo
/// bias).
fn public_id_from(len: usize, mut fill: impl FnMut(&mut [u8])) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        fill(&mut buf);
        for byte in buf {
            // 252 = 36 * 7: bytes at or above it would favour the first characters
            if byte < 252 && out.len() < len {
                out.push(char::from(ALPHABET[usize::from(byte % 36)]));
            }
        }
    }
    out
}

/// A fresh public id from the operating system's random source.
pub(crate) fn random_public_id(len: usize) -> String {
    public_id_from(len, |buf| OsRng.fill_bytes(buf))
}

/// `bytes` random bytes as lowercase hex.
pub(crate) fn random_secret(bytes: usize) -> Secret {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    Secret::new(to_hex(&buf))
}

/// First `min(18, length of "<prefix>_<env>_<public id>.")` characters, `...`, last 4 characters
/// (PHP `key_preview`; ASCII by construction). The head stops at the `.`, so with a short
/// prefix, environment or public id it never reaches into the secret; the last four secret
/// characters are the only ones shown.
pub(crate) fn key_preview(plaintext: &str) -> String {
    let head_len = plaintext.find('.').map_or(0, |dot| dot + 1).min(18);
    let head: String = plaintext.chars().take(head_len).collect();
    let count = plaintext.chars().count();
    let tail: String = plaintext.chars().skip(count.saturating_sub(4)).collect();
    format!("{head}...{tail}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_preview_never_reaches_into_the_secret_beyond_the_last_four() {
        // short prefix/env/public id: the head is `k_p_abcdefgh.` (13 characters), not 18
        let key = "k_p_abcdefgh.0123456789abcdef0123456789abcdef";
        assert_eq!(key_preview(key), "k_p_abcdefgh....cdef");
        // default shape: 18 characters of `spak_live_<public id>` then the last four
        let key = "spak_live_abcdefghij012345.0123456789abcdef0123456789abcdef";
        assert_eq!(key_preview(key), "spak_live_abcdefgh...cdef");
        // every secret character other than the last four stays out
        let secret = "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";
        let key = format!("k_p_abcdefgh.{secret}");
        assert_eq!(key_preview(&key).matches('z').count(), 4);
    }

    #[test]
    fn public_id_sampling_is_uniform_bytes_at_or_above_252_are_rejected() {
        // a source that cycles through every byte value: each of the 36 characters must come out
        // exactly the same number of times (252 usable bytes = 7 per character)
        let mut next = 0u8;
        let id = public_id_from(36 * 7 * 4, |buf| {
            for slot in buf.iter_mut() {
                *slot = next;
                next = next.wrapping_add(1);
            }
        });
        let mut counts = std::collections::HashMap::new();
        for c in id.chars() {
            *counts.entry(c).or_insert(0usize) += 1;
        }
        assert_eq!(counts.len(), 36);
        assert!(counts.values().all(|n| *n == 28), "{counts:?}");
        assert!(
            id.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        );
        // a source of only rejected bytes then good ones still terminates with the right length
        let mut calls = 0;
        let id = public_id_from(5, |buf| {
            calls += 1;
            buf.fill(if calls < 3 { 255 } else { 7 });
        });
        assert_eq!(id, "hhhhh");
    }
}
