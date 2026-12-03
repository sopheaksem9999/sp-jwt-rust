use std::fmt;

use uuid::Uuid;

use crate::error::{BoxFuture, SpJwtResult};
use crate::secret::Secret;

/// What a sender gets to deliver an email-verification link. `Debug` redacts the token and the
/// email; the sender is the only place the plaintext token and address meet.
#[derive(Clone)]
pub struct EmailVerificationDispatch {
    pub token_id: Uuid,
    /// `"<id>.<secret>"`.
    pub token: Secret,
    pub subject_type: String,
    pub subject_id: String,
    /// The normalized plaintext address, for the sender only.
    pub email: String,
    pub expires_at: i64,
}

/// What a sender gets to deliver a password-reset link (same shape as
/// [`EmailVerificationDispatch`]).
#[derive(Clone)]
pub struct PasswordResetDispatch {
    pub token_id: Uuid,
    pub token: Secret,
    pub subject_type: String,
    pub subject_id: String,
    pub email: String,
    pub expires_at: i64,
}

macro_rules! redacted_debug {
    ($ty:ident) => {
        impl fmt::Debug for $ty {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($ty))
                    .field("token_id", &self.token_id)
                    .field("token", &"[redacted]")
                    .field("subject_type", &self.subject_type)
                    .field("subject_id", &self.subject_id)
                    .field("email", &"[redacted]")
                    .field("expires_at", &self.expires_at)
                    .finish()
            }
        }
    };
}
redacted_debug!(EmailVerificationDispatch);
redacted_debug!(PasswordResetDispatch);

/// Delivers email-verification links (PHP `EmailVerificationSender`). An `Err` makes the broker
/// delete the new token and fail with `SpJwtError::DeliveryFailed`; the error text is dropped.
pub trait EmailVerificationSender: Send + Sync {
    fn send<'a>(&'a self, d: &'a EmailVerificationDispatch) -> BoxFuture<'a, SpJwtResult<()>>;
}

/// Delivers password-reset links (PHP `PasswordResetSender`).
pub trait PasswordResetSender: Send + Sync {
    fn send<'a>(&'a self, d: &'a PasswordResetDispatch) -> BoxFuture<'a, SpJwtResult<()>>;
}
