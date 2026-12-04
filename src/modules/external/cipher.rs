use laravel::crypt::Encrypter;

use crate::error::{SpJwtError, SpJwtResult};

/// Longest `enc` payload that is even looked at (16 KiB of JSON is about 30 KiB encrypted).
const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;

/// Encrypts the JSON of the provider tokens (PHP `Crypt::encryptString`). Implementations must
/// not put the plaintext into their errors; the service replaces any error with a fixed one
/// anyway.
pub trait ProviderTokenCipher: Send + Sync {
    fn encrypt(&self, plaintext: &str) -> SpJwtResult<String>;
    fn decrypt(&self, ciphertext: &str) -> SpJwtResult<String>;
}

pub(crate) fn encrypt_error() -> SpJwtError {
    SpJwtError::Crypto("provider tokens could not be encrypted".into())
}

pub(crate) fn decrypt_error() -> SpJwtError {
    SpJwtError::Crypto("provider tokens could not be decrypted".into())
}

/// The default cipher: the application's own `Encrypter` (`APP_KEY`, `APP_CIPHER`,
/// `APP_PREVIOUS_KEYS`), the Rust equivalent of PHP's `Crypt` facade. Its payload format is
/// Laravel's, so a row written by the PHP package decrypts when the key and the cipher
/// (`AES-256-CBC` is Laravel's default, `AES-256-GCM` the other common one) match.
#[derive(Clone)]
pub struct AppKeyCipher {
    encrypter: Encrypter,
}

impl std::fmt::Debug for AppKeyCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AppKeyCipher([redacted])")
    }
}

impl AppKeyCipher {
    pub fn new(encrypter: Encrypter) -> Self {
        Self { encrypter }
    }

    /// From the application's `app.key`, `app.cipher` and `app.previous_keys`. The error names
    /// the config key only.
    pub fn from_config(config: &laravel::config::Config) -> SpJwtResult<Self> {
        Encrypter::from_config(config.section::<laravel::config::app::App>())
            .map(Self::new)
            .map_err(|_| SpJwtError::Config("app.key is missing or invalid".into()))
    }
}

impl ProviderTokenCipher for AppKeyCipher {
    fn encrypt(&self, plaintext: &str) -> SpJwtResult<String> {
        self.encrypter
            .encrypt_string(plaintext)
            .map_err(|_| encrypt_error())
    }

    fn decrypt(&self, ciphertext: &str) -> SpJwtResult<String> {
        if ciphertext.is_empty() || ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(decrypt_error());
        }
        self.encrypter
            .decrypt_string(ciphertext)
            .map_err(|_| decrypt_error())
    }
}
