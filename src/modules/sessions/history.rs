//! [`StoreDeviceHistory`]: the `NewDeviceLogin` decision (PHP `isUnknownDevice`) answered from
//! the stored access rows.

use std::sync::Arc;

use serde_json::Value;

use crate::contracts::TokenContext;
use crate::error::{BoxFuture, SpJwtResult};
use crate::store::session::SessionStore;
use crate::token::DeviceHistory;

/// Same bounds as the columns the token service stores them in.
const MAX_IP_CHARS: usize = 45;
const MAX_USER_AGENT_CHARS: usize = 1000;

/// A device is unknown when the subject has signed in before, but never from this device (by
/// device id) or, without one, from this IP address **and** user agent. Revoked and expired
/// sessions still count as known: the user has been here. Another subject's history never makes
/// a device known.
///
/// The token service asks before it inserts the new rows, so the login that is being made is
/// never part of the history it is judged against.
pub struct StoreDeviceHistory {
    store: Arc<dyn SessionStore>,
}

impl StoreDeviceHistory {
    pub fn new(store: Arc<dyn SessionStore>) -> Self {
        Self { store }
    }
}

fn metadata_text(ctx: &TokenContext, key: &str, max_chars: usize) -> Option<String> {
    ctx.metadata
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(max_chars).collect())
}

impl DeviceHistory for StoreDeviceHistory {
    fn is_unknown_device<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if !self
                .store
                .has_login_history(subject_type, subject_id)
                .await?
            {
                return Ok(false);
            }
            if let Some(device) = ctx.device_id.as_deref().filter(|d| !d.is_empty()) {
                return Ok(!self
                    .store
                    .device_known(subject_type, subject_id, device)
                    .await?);
            }
            let ip = metadata_text(ctx, "ip_address", MAX_IP_CHARS);
            let user_agent = metadata_text(ctx, "user_agent", MAX_USER_AGENT_CHARS);
            Ok(!self
                .store
                .ip_ua_known(
                    subject_type,
                    subject_id,
                    ip.as_deref(),
                    user_agent.as_deref(),
                )
                .await?)
        })
    }
}
