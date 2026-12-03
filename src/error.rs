//! [`SpJwtError`]: the crate error. Variants never carry token, key or secret text, and every
//! `Display` string is fixed or names a config key / field only.

use std::future::Future;
use std::pin::Pin;

/// Object-safe async return type used by every trait in this crate (no `async_trait`).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub type SpJwtResult<T> = Result<T, SpJwtError>;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpJwtError {
    #[error("Unauthenticated.")]
    Unauthenticated,
    #[error("Forbidden.")]
    Forbidden,
    #[error("CSRF token mismatch.")]
    CsrfMismatch,
    #[error("Invalid input: {field}.")]
    InvalidInput { field: &'static str },
    /// The message names a config key only, never a value.
    #[error("Configuration error: {0}")]
    Config(String),
    #[error("Store error: {0}")]
    Store(String),
    #[error("Crypto error: {0}")]
    Crypto(String),
    #[error("Too many requests.")]
    RateLimited { retry_after_secs: u64 },
    /// OTP/message delivery failed (the PHP `OtpDeliveryFailedException` analogue). `reason` is a
    /// sender-supplied reason or a fixed error-kind string; it is not part of `Display`.
    #[error("Delivery failed.")]
    DeliveryFailed { reason: String },
}

impl SpJwtError {
    /// HTTP status of the error.
    pub fn status(&self) -> u16 {
        match self {
            Self::Unauthenticated => 401,
            Self::Forbidden | Self::CsrfMismatch => 403,
            Self::InvalidInput { .. } => 422,
            Self::Config(_) | Self::Store(_) | Self::Crypto(_) => 500,
            Self::RateLimited { .. } => 429,
            Self::DeliveryFailed { .. } => 502,
        }
    }

    /// `sp-laravel-api` envelope `error_code` (`10002` INVALID_ACCESS, `10008` PERMISSION_DENIED,
    /// `10004` INVALID_REQUEST, `10000` GENERAL_ERROR, `10010` INTERNAL_SERVER_ERROR).
    pub fn error_code(&self) -> u32 {
        match self {
            Self::Unauthenticated => 10002,
            Self::Forbidden | Self::CsrfMismatch => 10008,
            Self::InvalidInput { .. } => 10004,
            Self::RateLimited { .. } => 10000,
            Self::Config(_) | Self::Store(_) | Self::Crypto(_) | Self::DeliveryFailed { .. } => {
                10010
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_display_never_includes_input() {
        let e = SpJwtError::Config("keys.active_kid is empty".into());
        assert!(!e.to_string().contains("BEGIN"));
        assert!(e.to_string().contains("keys.active_kid"));
    }

    #[test]
    fn unauthenticated_maps_to_401_10002() {
        assert_eq!(
            (
                SpJwtError::Unauthenticated.status(),
                SpJwtError::Unauthenticated.error_code()
            ),
            (401, 10002)
        );
    }

    #[test]
    fn delivery_failed_is_502_and_display_never_contains_reason_text_beyond_the_fixed_kind() {
        let e = SpJwtError::DeliveryFailed {
            reason: "smtp password hunter2 rejected".into(),
        };
        assert_eq!(e.status(), 502);
        assert_eq!(e.to_string(), "Delivery failed.");
        assert!(!e.to_string().contains("hunter2"));
    }

    #[test]
    fn statuses_cover_every_variant() {
        assert_eq!(SpJwtError::Forbidden.status(), 403);
        assert_eq!(SpJwtError::CsrfMismatch.status(), 403);
        assert_eq!(SpJwtError::InvalidInput { field: "x" }.status(), 422);
        assert_eq!(SpJwtError::Store("x".into()).status(), 500);
        assert_eq!(SpJwtError::Crypto("x".into()).status(), 500);
        assert_eq!(
            SpJwtError::RateLimited {
                retry_after_secs: 3
            }
            .status(),
            429
        );
    }
}
