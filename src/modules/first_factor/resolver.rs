use std::sync::Arc;

use serde_json::{Value, json};

use crate::contracts::JwtSubject;
use crate::error::{BoxFuture, SpJwtResult};
use crate::modules::otp::OtpDestination;
use crate::token::TokenPair;

/// Finds or creates the user behind a proven destination (PHP `FirstFactorUserResolver`). The
/// broker calls it only after a code was proved, never on `request`, so the resolver cannot be
/// used to learn which destinations have accounts.
pub trait FirstFactorUserResolver: Send + Sync {
    /// The existing user of `dest`, or `None`.
    fn resolve<'a>(
        &'a self,
        dest: &'a OtpDestination,
        purpose: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>>;

    /// Creates the user of `dest` (sign-up). `None` rejects the sign-up (the code stays used).
    fn create<'a>(
        &'a self,
        dest: &'a OtpDestination,
        purpose: &'a str,
        requested_type: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>>;

    /// Records that `channel` (`email` or `sms`) of `subject` was proved. A no-op by default.
    fn mark_destination_verified<'a>(
        &'a self,
        _subject: &'a dyn JwtSubject,
        _channel: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// What a successful `verify` yields: the user and the new token pair.
#[derive(Clone)]
pub struct FirstFactorVerification {
    pub subject: Arc<dyn JwtSubject>,
    pub pair: TokenPair,
}

impl std::fmt::Debug for FirstFactorVerification {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirstFactorVerification")
            .field("subject_type", &self.subject.jwt_subject_type())
            .field("pair", &self.pair)
            .finish()
    }
}

/// Shapes the `user` member of a non-raw `verify` response (PHP `user_resource` /
/// `toArray()`).
pub trait FirstFactorUserSerializer: Send + Sync {
    fn serialize(&self, subject: &dyn JwtSubject) -> Value;
}

/// `{ "id": <subject id> }` and nothing else: no row is ever dumped.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultUserSerializer;

impl FirstFactorUserSerializer for DefaultUserSerializer {
    fn serialize(&self, subject: &dyn JwtSubject) -> Value {
        json!({ "id": subject.jwt_subject_id() })
    }
}
