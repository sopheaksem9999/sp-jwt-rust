use crate::config::SpMfaTotpConfig;
use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;
use crate::security::LaravelPayloadCipher;

/// Encrypts the base32 TOTP secret at rest with the `mfa.totp.encryption_key` (a
/// `LaravelPayloadCipher`). `APP_KEY` is never a fallback: a leaked application key must not
/// also unlock every authenticator secret.
pub struct TotpSecretCipher {
    inner: LaravelPayloadCipher,
}

impl std::fmt::Debug for TotpSecretCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TotpSecretCipher([redacted])")
    }
}

impl TotpSecretCipher {
    /// The error names `mfa.totp.encryption_key`, never its value.
    pub fn new(key: &Secret) -> SpJwtResult<Self> {
        LaravelPayloadCipher::new(key)
            .map(|inner| Self { inner })
            .map_err(|_| {
                SpJwtError::Config(
                    "mfa.totp.encryption_key must be set to 32 bytes (use a base64: prefixed key)"
                        .into(),
                )
            })
    }

    pub fn from_config(cfg: &SpMfaTotpConfig) -> SpJwtResult<Self> {
        match &cfg.encryption_key {
            Some(key) => Self::new(key),
            None => Err(SpJwtError::Config(
                "mfa.totp.encryption_key must be set (SP_JWT_TOTP_ENCRYPTION_KEY)".into(),
            )),
        }
    }

    pub fn encrypt(&self, base32_secret: &Secret) -> SpJwtResult<String> {
        self.inner.encrypt(base32_secret)
    }

    pub fn decrypt(&self, payload: &str) -> SpJwtResult<Secret> {
        self.inner.decrypt(payload)
    }
}
