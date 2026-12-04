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
