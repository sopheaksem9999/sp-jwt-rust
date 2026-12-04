//! Events of the token lifecycle. Payloads hold ids only: never a token, a secret or a hash.

use std::sync::Arc;

use serde::Serialize;
use uuid::Uuid;

/// One event per state change (PHP `Events\*`). `#[non_exhaustive]`: later modules add variants.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[non_exhaustive]
#[serde(tag = "event")]
pub enum SpJwtEvent {
    TokenIssued {
        subject_type: String,
        subject_id: String,
        access_token_id: Uuid,
        refresh_token_id: Uuid,
        session_id: Uuid,
    },
    TokenRefreshed {
        subject_type: String,
        subject_id: String,
        previous_refresh_token_id: Uuid,
        refresh_token_id: Uuid,
        access_token_id: Uuid,
        session_id: Uuid,
    },
    TokenRevoked {
        access_token_id: Uuid,
    },
    RefreshTokenReuseDetected {
        refresh_token_id: Uuid,
        session_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    AllUserTokensRevoked {
        subject_type: String,
        subject_id: String,
        except_session: Option<Uuid>,
    },
    SessionRevoked {
        session_id: Uuid,
    },
    /// Emitted after `TokenIssued` when a wired `DeviceHistory` judged the device unknown.
    NewDeviceLogin {
        subject_type: String,
        subject_id: String,
        access_token_id: Uuid,
        session_id: Uuid,
    },
    MfaChallengeCreated {
        challenge_id: Uuid,
        session_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    MfaChallengeCompleted {
        challenge_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    TotpEnrolled {
        factor_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    TotpConfirmed {
        factor_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    TotpDisabled {
        factor_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    TotpCodeFailed {
        factor_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    TotpLocked {
        factor_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    TotpRecoveryCodeUsed {
        factor_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    OtpCodeCreated {
        otp_id: Uuid,
        challenge_id: Option<Uuid>,
    },
    /// `delivered` is `None` for a legacy sender, whose outcome is unknown.
    OtpCodeSent {
        otp_id: Uuid,
        challenge_id: Option<Uuid>,
        delivered: Option<bool>,
    },
    OtpCodeResent {
        otp_id: Uuid,
        challenge_id: Option<Uuid>,
    },
    OtpCodeVerified {
        otp_id: Uuid,
        challenge_id: Option<Uuid>,
    },
    OtpCodeFailed {
        otp_id: Uuid,
        challenge_id: Option<Uuid>,
    },
    OtpCodeExpired {
        otp_id: Uuid,
    },
    OtpCodeLocked {
        otp_id: Uuid,
        challenge_id: Option<Uuid>,
    },
    /// `reason` is the sender-supplied failure reason or a fixed error-kind string, never an
    /// error message.
    OtpDeliveryFailed {
        otp_id: Uuid,
        reason: String,
    },
    FirstFactorOtpVerified {
        otp_id: Uuid,
    },
    FirstFactorOtpFailed {
        otp_id: Uuid,
    },
    FirstFactorOtpExpired {
        otp_id: Uuid,
    },
    FirstFactorOtpLocked {
        otp_id: Uuid,
    },
    EmailVerificationTokenCreated {
        token_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    /// Emitted only when a sender ran and succeeded.
    EmailVerificationSent {
        token_id: Uuid,
    },
    EmailVerified {
        token_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    PasswordResetTokenCreated {
        token_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    /// Emitted only when a sender ran and succeeded.
    PasswordResetSent {
        token_id: Uuid,
    },
    PasswordResetTokenConsumed {
        token_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    ApiKeyCreated {
        api_key_id: Uuid,
        owner_type: String,
        owner_id: String,
    },
    ApiKeyUsed {
        api_key_id: Uuid,
    },
    ApiKeyRotated {
        old_api_key_id: Uuid,
        api_key_id: Uuid,
    },
    ApiKeyRevoked {
        api_key_id: Uuid,
    },
    /// `device_id` is the device's public id.
    DeviceRegistered {
        device_id: Uuid,
    },
    /// `user` is the `(subject_type, subject_id)` that was signed out of the device, or `None`
    /// when the whole device was revoked.
    DeviceRevoked {
        device_id: Uuid,
        user: Option<(String, String)>,
    },
    DeviceUpgradedToUser {
        device_id: Uuid,
        subject_type: String,
        subject_id: String,
        session_id: Uuid,
    },
    OAuthClientCreated {
        client_id: Uuid,
    },
    OAuthClientRevoked {
        client_id: Uuid,
    },
    OAuthClientSecretRotated {
        client_id: Uuid,
    },
    OAuthAuthorizationApproved {
        client_id: Uuid,
        subject_type: String,
        subject_id: String,
        code_id: Uuid,
    },
    /// `user` is the `(subject_type, subject_id)` that denied, when known.
    OAuthAuthorizationDenied {
        client_id: Uuid,
        user: Option<(String, String)>,
    },
    OAuthConsentRevoked {
        client_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    /// `user` is absent for a machine token (`client_credentials`).
    OAuthTokenIssued {
        client_id: Uuid,
        access_token_id: Uuid,
        grant_type: String,
        user: Option<(String, String)>,
    },
    /// A client revoked a token of its own: `token_id` is the row id (never the token).
    OAuthTokenRevoked {
        client_id: Uuid,
        token_id: Uuid,
    },
    /// A user approved a device code on the verification page: ids only, never a code.
    OAuthDeviceCodeApproved {
        client_id: Uuid,
        device_code_id: Uuid,
        subject_type: String,
        subject_id: String,
    },
    /// `user` is the `(subject_type, subject_id)` that denied, when known.
    OAuthDeviceCodeDenied {
        client_id: Uuid,
        device_code_id: Uuid,
        user: Option<(String, String)>,
    },
    /// RFC 8693: `token_id` is the new access token, `subject_token_id` the one it came from.
    OAuthTokenExchanged {
        client_id: Uuid,
        token_id: Uuid,
        subject_token_id: Uuid,
    },
    /// An external identity was stored. Ids only: never the profile, the email or any token.
    ExternalIdentityResolved {
        provider: String,
        provider_user_id: String,
        record_id: Uuid,
        linked: bool,
    },
}

/// Where events go. Dispatch is synchronous and must not fail: a sink that cannot deliver
/// drops the event (authentication never fails because of an event).
pub trait EventSink: Send + Sync {
    fn dispatch(&self, event: SpJwtEvent);
}

/// Discards every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullEventSink;

impl EventSink for NullEventSink {
    fn dispatch(&self, _event: SpJwtEvent) {}
}

impl SpJwtEvent {
    /// The variant name (what a warning may mention; never an id).
    pub fn name(&self) -> &'static str {
        match self {
            Self::TokenIssued { .. } => "TokenIssued",
            Self::TokenRefreshed { .. } => "TokenRefreshed",
            Self::TokenRevoked { .. } => "TokenRevoked",
            Self::RefreshTokenReuseDetected { .. } => "RefreshTokenReuseDetected",
            Self::AllUserTokensRevoked { .. } => "AllUserTokensRevoked",
            Self::SessionRevoked { .. } => "SessionRevoked",
            Self::NewDeviceLogin { .. } => "NewDeviceLogin",
            Self::MfaChallengeCreated { .. } => "MfaChallengeCreated",
            Self::MfaChallengeCompleted { .. } => "MfaChallengeCompleted",
            Self::TotpEnrolled { .. } => "TotpEnrolled",
            Self::TotpConfirmed { .. } => "TotpConfirmed",
            Self::TotpDisabled { .. } => "TotpDisabled",
            Self::TotpCodeFailed { .. } => "TotpCodeFailed",
            Self::TotpLocked { .. } => "TotpLocked",
            Self::TotpRecoveryCodeUsed { .. } => "TotpRecoveryCodeUsed",
            Self::OtpCodeCreated { .. } => "OtpCodeCreated",
            Self::OtpCodeSent { .. } => "OtpCodeSent",
            Self::OtpCodeResent { .. } => "OtpCodeResent",
            Self::OtpCodeVerified { .. } => "OtpCodeVerified",
            Self::OtpCodeFailed { .. } => "OtpCodeFailed",
            Self::OtpCodeExpired { .. } => "OtpCodeExpired",
            Self::OtpCodeLocked { .. } => "OtpCodeLocked",
            Self::OtpDeliveryFailed { .. } => "OtpDeliveryFailed",
            Self::FirstFactorOtpVerified { .. } => "FirstFactorOtpVerified",
            Self::FirstFactorOtpFailed { .. } => "FirstFactorOtpFailed",
            Self::FirstFactorOtpExpired { .. } => "FirstFactorOtpExpired",
            Self::FirstFactorOtpLocked { .. } => "FirstFactorOtpLocked",
            Self::EmailVerificationTokenCreated { .. } => "EmailVerificationTokenCreated",
            Self::EmailVerificationSent { .. } => "EmailVerificationSent",
            Self::EmailVerified { .. } => "EmailVerified",
            Self::PasswordResetTokenCreated { .. } => "PasswordResetTokenCreated",
            Self::PasswordResetSent { .. } => "PasswordResetSent",
            Self::PasswordResetTokenConsumed { .. } => "PasswordResetTokenConsumed",
            Self::ApiKeyCreated { .. } => "ApiKeyCreated",
            Self::ApiKeyUsed { .. } => "ApiKeyUsed",
            Self::ApiKeyRotated { .. } => "ApiKeyRotated",
            Self::ApiKeyRevoked { .. } => "ApiKeyRevoked",
            Self::DeviceRegistered { .. } => "DeviceRegistered",
            Self::DeviceRevoked { .. } => "DeviceRevoked",
            Self::DeviceUpgradedToUser { .. } => "DeviceUpgradedToUser",
            Self::OAuthClientCreated { .. } => "OAuthClientCreated",
            Self::OAuthClientRevoked { .. } => "OAuthClientRevoked",
            Self::OAuthClientSecretRotated { .. } => "OAuthClientSecretRotated",
            Self::OAuthAuthorizationApproved { .. } => "OAuthAuthorizationApproved",
            Self::OAuthAuthorizationDenied { .. } => "OAuthAuthorizationDenied",
            Self::OAuthConsentRevoked { .. } => "OAuthConsentRevoked",
            Self::OAuthTokenIssued { .. } => "OAuthTokenIssued",
            Self::OAuthTokenRevoked { .. } => "OAuthTokenRevoked",
            Self::OAuthDeviceCodeApproved { .. } => "OAuthDeviceCodeApproved",
            Self::OAuthDeviceCodeDenied { .. } => "OAuthDeviceCodeDenied",
            Self::OAuthTokenExchanged { .. } => "OAuthTokenExchanged",
            Self::ExternalIdentityResolved { .. } => "ExternalIdentityResolved",
        }
    }
}

/// Dispatches through the Laravel event dispatcher (`laravel::event`), so the host listens with
/// `Dispatcher::listen` on [`SpJwtEvent`]. Delivery is in the background and only works inside an
/// application scope (a request, a command or a scope). An event that cannot be delivered
/// (no scope, or the dispatcher refused it) is never dropped silently: one fixed-text warning
/// naming only the event is written to stderr, and authentication carries on.
#[derive(Debug, Clone, Copy, Default)]
pub struct LaravelEventSink;

impl LaravelEventSink {
    fn deliver(event: SpJwtEvent, warn: &dyn Fn(&str)) {
        let name = event.name();
        if laravel::context::Context::current().is_none() {
            warn(&format!(
                "sp-jwt-rust: event {name} was not delivered: no application scope"
            ));
        } else if laravel::event::dispatch_background(event).is_err() {
            warn(&format!(
                "sp-jwt-rust: event {name} was not delivered: the dispatcher refused it"
            ));
        }
    }
}

impl EventSink for LaravelEventSink {
    fn dispatch(&self, event: SpJwtEvent) {
        Self::deliver(event, &|message| eprintln!("{message}"));
    }
}

impl<T: EventSink + ?Sized> EventSink for Arc<T> {
    fn dispatch(&self, event: SpJwtEvent) {
        (**self).dispatch(event);
    }
}

/// Records every event (tests).
#[cfg(any(test, feature = "testing"))]
#[derive(Debug, Default)]
pub struct RecordingEventSink {
    events: std::sync::Mutex<Vec<SpJwtEvent>>,
}

#[cfg(any(test, feature = "testing"))]
impl RecordingEventSink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything dispatched so far, in order.
    pub fn events(&self) -> Vec<SpJwtEvent> {
        self.events
            .lock()
            .map(|e| e.clone())
            .unwrap_or_else(|poisoned| poisoned.into_inner().clone())
    }

    pub fn clear(&self) {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
    }
}

#[cfg(any(test, feature = "testing"))]
impl EventSink for RecordingEventSink {
    fn dispatch(&self, event: SpJwtEvent) {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(event);
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    #[test]
    fn undeliverable_event_warns_with_fixed_text_naming_only_the_event() {
        let seen = RefCell::new(Vec::new());
        let id = Uuid::from_u128(0x1234_5678_9abc_def0);
        let event = SpJwtEvent::RefreshTokenReuseDetected {
            refresh_token_id: id,
            session_id: id,
            subject_type: "user".into(),
            subject_id: "secret-subject-77".into(),
        };
        // outside any application scope
        LaravelEventSink::deliver(event, &|m| seen.borrow_mut().push(m.to_owned()));
        let seen = seen.into_inner();
        assert_eq!(seen.len(), 1);
        assert_eq!(
            seen[0],
            "sp-jwt-rust: event RefreshTokenReuseDetected was not delivered: no application scope"
        );
        assert!(!seen[0].contains("secret-subject-77") && !seen[0].contains(&id.to_string()));
    }
}
