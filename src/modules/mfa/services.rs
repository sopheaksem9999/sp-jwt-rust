use std::sync::Arc;

use super::{MfaChallengeBroker, OtpChallengeBroker, TotpFactorBroker};

/// The brokers the provider builds when MFA is configured (`SpJwtServices::mfa`). The package
/// ships brokers only; the host owns the routes, as in the PHP package.
#[derive(Debug, Clone)]
pub struct MfaServices {
    pub challenges: Arc<MfaChallengeBroker>,
    /// Present when `mfa.otp.enabled` and an OTP sender is registered.
    pub otp: Option<Arc<OtpChallengeBroker>>,
    /// Present when `mfa.totp.enabled`.
    pub totp: Option<Arc<TotpFactorBroker>>,
}
