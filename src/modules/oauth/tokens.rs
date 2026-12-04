//! Opaque OAuth token strings: `<prefix><24 [a-z0-9]>.<64 hex>`. The part before the dot is the
//! unique `public_id` column; only the HMAC of the 64 hex characters is stored.

use super::util::{random_alnum, random_hex};
use crate::secret::Secret;

pub(crate) const ACCESS_PREFIX: &str = "spoat_";
pub(crate) const REFRESH_PREFIX: &str = "sport_";
pub(crate) const DEVICE_PREFIX: &str = "spdc_";
/// A presented token longer than this is malformed and never reaches the store.
pub(crate) const MAX_TOKEN_BYTES: usize = 256;
const PUBLIC_RANDOM_CHARS: usize = 24;
const SECRET_HEX_CHARS: usize = 64;

/// A fresh `(public_id, secret, full token)`.
pub(crate) fn mint_opaque(prefix: &str) -> (String, Secret, Secret) {
    let public_id = format!("{prefix}{}", random_alnum(PUBLIC_RANDOM_CHARS));
    let secret = random_hex(SECRET_HEX_CHARS / 2);
    let full = format!("{public_id}.{secret}");
    (public_id, Secret::new(secret), Secret::new(full))
}

/// Splits a presented token into `(public_id, secret)`: at most 256 bytes, exactly one dot, the
/// expected prefix, 24 `[a-z0-9]` characters, then 64 lowercase hex digits. `None` for anything
/// else; that is the single "malformed" outcome.
pub(crate) fn parse_token<'a>(token: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    if token.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let (public_id, secret) = token.split_once('.')?;
    let random = public_id.strip_prefix(prefix)?;
    let ok = random.len() == PUBLIC_RANDOM_CHARS
        && random
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && secret.len() == SECRET_HEX_CHARS
        && secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    ok.then_some((public_id, secret))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minted_tokens_have_prefix_24_lowercase_alnum_dot_64_hex_and_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..500 {
            let (public_id, secret, full) = mint_opaque(ACCESS_PREFIX);
            assert!(public_id.starts_with("spoat_") && public_id.len() == 6 + 24);
            assert!(
                public_id[6..]
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            );
            assert_eq!(secret.len(), 64);
            assert!(
                secret
                    .expose()
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            assert_eq!(full.expose(), format!("{public_id}.{}", secret.expose()));
            assert_eq!(
                parse_token(full.expose(), ACCESS_PREFIX),
                Some((public_id.as_str(), secret.expose()))
            );
            assert!(seen.insert(full.expose().to_owned()));
        }
        let (public_id, _, _) = mint_opaque(REFRESH_PREFIX);
        assert!(public_id.starts_with("sport_"));
    }

    #[test]
    fn parse_is_strict() {
        let (_, _, full) = mint_opaque(ACCESS_PREFIX);
        let full = full.expose().to_owned();
        assert!(parse_token(&full, ACCESS_PREFIX).is_some());
        assert!(parse_token(&full, REFRESH_PREFIX).is_none(), "wrong prefix");
        for bad in [
            String::new(),
            ".".into(),
            "spoat_.".into(),
            format!("{full}."),
            format!("{full}0"),
            full[..full.len() - 1].to_owned(),
            full.to_uppercase(),
            full.replacen('.', "..", 1),
            full.replacen('.', "", 1),
            format!("{full}\0"),
            format!(" {full}"),
            "x".repeat(300),
        ] {
            assert!(parse_token(&bad, ACCESS_PREFIX).is_none(), "{bad:?}");
        }
        // 256 bytes is the cap; a well-formed token is far below it
        assert!(full.len() < MAX_TOKEN_BYTES);
    }
}
