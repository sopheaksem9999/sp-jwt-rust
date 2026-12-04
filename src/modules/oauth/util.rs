//! Random material and small validators shared by the OAuth modules.

use rand::RngCore;
use rand::rngs::OsRng;

use crate::security::to_hex;

/// `bytes` random bytes as lowercase hex.
pub(crate) fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0_u8; bytes];
    OsRng.fill_bytes(&mut buffer);
    to_hex(&buffer)
}

/// Whether the text holds a control character (C0, DEL or C1).
pub(crate) fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}
/// `len` characters from `[a-z0-9]`, uniformly (rejection sampling, no modulo bias).
pub(crate) fn random_alnum(len: usize) -> String {
    const ALPHABET: &[u8; 36] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let mut out = String::with_capacity(len);
    let mut buffer = [0_u8; 64];
    while out.len() < len {
        OsRng.fill_bytes(&mut buffer);
        for byte in buffer {
            // 252 = 7 * 36: the largest multiple of 36 that fits in a byte
            if byte < 252 && out.len() < len {
                out.push(char::from(ALPHABET[usize::from(byte % 36)]));
            }
        }
    }
    out
}

/// `len` bytes drawn uniformly from `alphabet` (rejection sampling, no modulo bias).
pub(crate) fn random_from(alphabet: &[u8], len: usize) -> String {
    let n = alphabet.len();
    debug_assert!((1..=256).contains(&n));
    let limit = 256 - 256 % n;
    let mut out = String::with_capacity(len);
    let mut buffer = [0_u8; 64];
    while out.len() < len {
        OsRng.fill_bytes(&mut buffer);
        for byte in buffer {
            if usize::from(byte) < limit && out.len() < len {
                out.push(char::from(alphabet[usize::from(byte) % n]));
            }
        }
    }
    out
}
