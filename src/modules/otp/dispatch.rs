use std::fmt;

use uuid::Uuid;

use super::OtpDestination;
use crate::secret::Secret;

/// What a sender receives: the plaintext code (this is the only place it exists outside the
/// request) and the destination. `Debug` redacts the code.
#[derive(Clone)]
pub struct OtpDispatch {
    pub otp_id: Uuid,
    /// `None` for a first-factor code (no MFA challenge).
    pub challenge_id: Option<Uuid>,
    pub code: Secret,
    pub destination: OtpDestination,
}

impl fmt::Debug for OtpDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpDispatch")
            .field("otp_id", &self.otp_id)
            .field("challenge_id", &self.challenge_id)
            .field("code", &"[redacted]")
            .field("destination_masked", &self.destination.masked)
            .finish()
    }
}

/// What a broker returns to the host after creating a code: ids and the masked destination
/// only, never the code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpSent {
    pub otp_id: Uuid,
    pub destination_masked: String,
    /// Seconds until the code expires.
    pub expires_in: i64,
}

/// The outcome a result-aware sender reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtpDeliveryResult {
    pub successful: bool,
    pub provider_reference: Option<String>,
    pub failure_reason: Option<String>,
}

impl OtpDeliveryResult {
    pub fn success(provider_reference: Option<String>) -> Self {
        Self {
            successful: true,
            provider_reference,
            failure_reason: None,
        }
    }

    pub fn failure(reason: Option<String>, provider_reference: Option<String>) -> Self {
        Self {
            successful: false,
            provider_reference,
            failure_reason: reason,
        }
    }
}
