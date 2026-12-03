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

/// Dispatches through the Laravel event dispatcher (`laravel::event`), so the host listens with
/// `Dispatcher::listen` on [`SpJwtEvent`]. Delivery is in the background; outside an
/// application context (no request, command or scope) the event is dropped.
#[derive(Debug, Clone, Copy, Default)]
pub struct LaravelEventSink;

impl EventSink for LaravelEventSink {
    fn dispatch(&self, event: SpJwtEvent) {
        if laravel::context::Context::current().is_some() {
            let _ = laravel::event::dispatch_background(event);
        }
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
