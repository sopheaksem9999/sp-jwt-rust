use rand::Rng;
use rand::rngs::OsRng;

use crate::secret::Secret;

const ALPHABET: &[u8; 31] = b"abcdefghjkmnpqrstuvwxyz23456789";
/// Characters of a recovery code without the dash.
pub(crate) const RECOVERY_CHARS: usize = 10;
/// Longest raw input considered before normalizing.
pub(crate) const MAX_INPUT_BYTES: usize = 32;

/// `xxxxx-xxxxx` over the 31-character alphabet; each character is a uniform draw from the OS
/// CSPRNG (rejection sampling, no modulo bias).
pub(crate) fn generate_recovery_code() -> Secret {
    let mut text = String::with_capacity(RECOVERY_CHARS + 1);
    for i in 0..RECOVERY_CHARS {
        if i == RECOVERY_CHARS / 2 {
            text.push('-');
        }
        text.push(char::from(ALPHABET[OsRng.gen_range(0..ALPHABET.len())]));
    }
    Secret::new(text)
}

/// Trim, drop `-` and spaces, ASCII-lowercase (what is hashed and compared).
pub(crate) fn normalize_recovery(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|c| *c != '-' && *c != ' ')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Whether `normalized` can be a recovery code at all.
pub(crate) fn is_recovery_shape(normalized: &str) -> bool {
    normalized.len() == RECOVERY_CHARS && normalized.bytes().all(|b| ALPHABET.contains(&b))
}

/// The normalized recovery code in `code`, or `None` when the input cannot be one (oversize,
/// wrong length or alphabet).
pub(crate) fn recovery_candidate(code: &str) -> Option<String> {
    if code.len() > MAX_INPUT_BYTES {
        return None;
    }
    let normalized = normalize_recovery(code);
    is_recovery_shape(&normalized).then_some(normalized)
}
