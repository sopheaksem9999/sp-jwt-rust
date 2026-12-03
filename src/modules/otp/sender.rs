use std::sync::Arc;

use super::{OtpDeliveryResult, OtpDispatch};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};

/// The legacy sender contract (PHP `OtpChannelSender`): it reports nothing but success or an
/// error, so the delivery outcome is unknown.
pub trait OtpChannelSender: Send + Sync {
    fn send<'a>(&'a self, d: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<()>>;
}

/// A sender that reports a delivery result (PHP `OtpDeliveryAwareSender`).
pub trait OtpDeliveryAwareSender: Send + Sync {
    fn deliver<'a>(&'a self, d: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<OtpDeliveryResult>>;
}

/// The registered senders. A result-aware sender wins over a legacy one (as in PHP).
#[derive(Clone, Default)]
pub struct OtpSenders {
    aware: Option<Arc<dyn OtpDeliveryAwareSender>>,
    legacy: Option<Arc<dyn OtpChannelSender>>,
}

impl std::fmt::Debug for OtpSenders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpSenders")
            .field("aware", &self.aware.is_some())
            .field("legacy", &self.legacy.is_some())
            .finish()
    }
}

/// Longest reason text an event or error carries.
const MAX_REASON_CHARS: usize = 120;

fn clean_reason(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_REASON_CHARS)
        .collect();
    let cleaned = cleaned.trim().to_owned();
    if cleaned.is_empty() {
        "delivery_failed".to_owned()
    } else {
        cleaned
    }
}

/// A fixed string per error kind. Never the error's message: gateway errors carry URLs and
/// credentials, and this text goes into a loggable event.
fn error_kind(error: &SpJwtError) -> String {
    let fixed = match error {
        SpJwtError::DeliveryFailed { reason } => return clean_reason(reason),
        SpJwtError::Unauthenticated => "unauthenticated",
        SpJwtError::Forbidden => "forbidden",
        SpJwtError::CsrfMismatch => "csrf_mismatch",
        SpJwtError::InvalidInput { .. } => "invalid_input",
        SpJwtError::Config(_) => "config",
        SpJwtError::Store(_) => "store",
        SpJwtError::Crypto(_) => "crypto",
        SpJwtError::RateLimited { .. } => "rate_limited",
    };
    fixed.to_owned()
}

impl OtpSenders {
    pub fn new(
        aware: Option<Arc<dyn OtpDeliveryAwareSender>>,
        legacy: Option<Arc<dyn OtpChannelSender>>,
    ) -> Self {
        Self { aware, legacy }
    }

    pub fn is_empty(&self) -> bool {
        self.aware.is_none() && self.legacy.is_none()
    }

    /// Delivers `d` (the Rust form of PHP `ResolvesOtpSender::deliverOtp`). On any failure it
    /// runs `rollback` (the caller deletes the code row, so a failed send does not arm the
    /// resend cooldown), emits `OtpDeliveryFailed` and returns `DeliveryFailed`; on success it
    /// emits `OtpCodeSent` (`delivered: None` for a legacy sender, whose outcome is unknown).
    /// With no sender registered it is a configuration error and sends nothing.
    pub async fn deliver(
        &self,
        d: &OtpDispatch,
        events: &dyn EventSink,
        rollback: impl AsyncFnOnce(),
    ) -> SpJwtResult<()> {
        let outcome: Result<Option<bool>, SpJwtError> = if let Some(aware) = &self.aware {
            match aware.deliver(d).await {
                Ok(result) if result.successful => Ok(Some(true)),
                Ok(result) => Err(SpJwtError::DeliveryFailed {
                    reason: clean_reason(result.failure_reason.as_deref().unwrap_or("")),
                }),
                Err(error) => Err(SpJwtError::DeliveryFailed {
                    reason: error_kind(&error),
                }),
            }
        } else if let Some(legacy) = &self.legacy {
            match legacy.send(d).await {
                Ok(()) => Ok(None),
                Err(error) => Err(SpJwtError::DeliveryFailed {
                    reason: error_kind(&error),
                }),
            }
        } else {
            return Err(SpJwtError::Config(
                "mfa.otp: no OTP sender is registered".into(),
            ));
        };
        match outcome {
            Ok(delivered) => {
                events.dispatch(SpJwtEvent::OtpCodeSent {
                    otp_id: d.otp_id,
                    challenge_id: d.challenge_id,
                    delivered,
                });
                Ok(())
            }
            Err(error) => {
                rollback().await;
                if let SpJwtError::DeliveryFailed { reason } = &error {
                    events.dispatch(SpJwtEvent::OtpDeliveryFailed {
                        otp_id: d.otp_id,
                        reason: reason.clone(),
                    });
                }
                Err(error)
            }
        }
    }
}
