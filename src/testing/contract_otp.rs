//! The first-factor OTP part of the contract harness (SPAPI-43 Task 7), compiled with the
//! `first-factor-otp` feature.
//!
//! The package's own `/otp/*` routes are mounted with `test_mode` on and a fixed test code
//! (`SP_CONTRACT_OTP_CODE`, default `123456`), so a client can complete a sign-in without any
//! delivery. A proven destination resolves to a user of the harness directory (created on first
//! use). Nothing is mounted under `/otp-disabled`, which is how the client suites reach "the
//! module is off". The harness refuses to start with `APP_ENV=production`
//! (`refuse_production`), and the module's own test-mode policy is fail-closed as well.

use std::sync::Arc;

use super::TestSubject;
use super::contract::ContractDirectory;
use crate::config::{ResponseEnvelopeMode, SpJwtConfig};
use crate::contracts::JwtSubject;
use crate::error::{BoxFuture, SpJwtResult};
use crate::modules::first_factor::FirstFactorUserResolver;
use crate::modules::otp::{OtpChannelSender, OtpDestination, OtpDispatch};
use crate::secret::Secret;

/// The destination the harness knows (overridable with `SP_CONTRACT_OTP_DESTINATION`).
pub const CONTRACT_OTP_DESTINATION: &str = "otp@example.test";

/// The fixed test code (overridable with `SP_CONTRACT_OTP_CODE`).
pub const CONTRACT_OTP_CODE: &str = "123456";

pub(super) fn destination() -> String {
    std::env::var("SP_CONTRACT_OTP_DESTINATION")
        .ok()
        .filter(|d| !d.trim().is_empty())
        .unwrap_or_else(|| CONTRACT_OTP_DESTINATION.to_owned())
        .trim()
        .to_lowercase()
}

pub(super) fn code() -> String {
    std::env::var("SP_CONTRACT_OTP_CODE")
        .ok()
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| CONTRACT_OTP_CODE.to_owned())
}

/// Turns the module on for the harness: test mode with one fixed code, no resend cooldown (the
/// client suites resend right after a request) and limits far above what a suite sends.
pub(super) fn configure(cfg: &mut SpJwtConfig) {
    let otp = &mut cfg.first_factor_otp;
    otp.enabled = true;
    otp.route_prefix = "otp".to_owned();
    otp.test_mode = true;
    otp.test_code = Some(Secret::new(code()));
    otp.resend_cooldown_seconds = 0;
    otp.response_envelope = ResponseEnvelopeMode::Raw;
    otp.limits.request_per_destination = 10_000;
    otp.limits.request_per_ip = 10_000;
    otp.limits.verify_per_ip = 10_000;
}

/// The harness delivers nothing: test mode answers with the fixed code.
#[derive(Debug, Default)]
pub struct NoDelivery;

impl OtpChannelSender for NoDelivery {
    fn send<'a>(&'a self, _dispatch: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async { Ok(()) })
    }
}

/// Resolves a destination to the harness directory's user of that address (created on first
/// use, with a random password nobody knows).
pub(super) struct DirectoryResolver(pub(super) Arc<ContractDirectory>);

impl FirstFactorUserResolver for DirectoryResolver {
    fn resolve<'a>(
        &'a self,
        dest: &'a OtpDestination,
        _purpose: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            Ok(self
                .0
                .id_of(&dest.normalized)
                .map(|id| Arc::new(TestSubject::new(&id)) as Arc<dyn JwtSubject>))
        })
    }

    fn create<'a>(
        &'a self,
        dest: &'a OtpDestination,
        _purpose: &'a str,
        _requested_type: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            let id = self.0.add_random(&dest.normalized);
            Ok(Some(Arc::new(TestSubject::new(&id)) as Arc<dyn JwtSubject>))
        })
    }
}
