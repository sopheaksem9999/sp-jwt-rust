//! [`OAuthConsentRepository`]: remembered consents, one row per client and user.

use std::sync::Arc;

use uuid::Uuid;

use super::records::OAuthConsentRecord;
use super::scopes::dedupe_scopes;
use super::store::OAuthGrantStore;
use super::util::has_control;
use crate::clock::Clock;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};

const MAX_USER_TYPE_BYTES: usize = 255;
const MAX_USER_ID_BYTES: usize = 64;

pub struct OAuthConsentRepository {
    store: Arc<dyn OAuthGrantStore>,
    events: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for OAuthConsentRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthConsentRepository")
            .finish_non_exhaustive()
    }
}

/// `(user_type, user_id)` that fit the columns.
pub(crate) fn check_user(user_type: &str, user_id: &str) -> SpJwtResult<()> {
    if user_type.is_empty()
        || user_type.len() > MAX_USER_TYPE_BYTES
        || has_control(user_type)
        || user_id.is_empty()
        || user_id.len() > MAX_USER_ID_BYTES
        || has_control(user_id)
    {
        return Err(SpJwtError::InvalidInput { field: "user" });
    }
    Ok(())
}

impl OAuthConsentRepository {
    pub fn new(
        store: Arc<dyn OAuthGrantStore>,
        events: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            events,
            clock,
        }
    }

    /// Stores (or replaces) the user's consent for `client_id`.
    pub async fn remember_consent(
        &self,
        client_id: Uuid,
        user_type: &str,
        user_id: &str,
        scopes: &[String],
    ) -> SpJwtResult<OAuthConsentRecord> {
        check_user(user_type, user_id)?;
        let scopes = dedupe_scopes(scopes.iter().map(String::as_str))
            .ok_or(SpJwtError::InvalidInput { field: "scopes" })?;
        self.store
            .upsert_consent(OAuthConsentRecord {
                id: Uuid::new_v4(),
                client_id,
                user_type: user_type.to_owned(),
                user_id: user_id.to_owned(),
                scopes,
                revoked_at: None,
            })
            .await
    }

    pub async fn find(
        &self,
        client_id: Uuid,
        user_type: &str,
        user_id: &str,
    ) -> SpJwtResult<Option<OAuthConsentRecord>> {
        check_user(user_type, user_id)?;
        self.store.find_consent(client_id, user_type, user_id).await
    }

    /// `true` (and one event) for the call that revoked it.
    pub async fn revoke_consent(
        &self,
        client_id: Uuid,
        user_type: &str,
        user_id: &str,
    ) -> SpJwtResult<bool> {
        check_user(user_type, user_id)?;
        let revoked = self
            .store
            .revoke_consent(client_id, user_type, user_id, self.clock.now_unix())
            .await?;
        if revoked {
            self.events.dispatch(SpJwtEvent::OAuthConsentRevoked {
                client_id,
                subject_type: user_type.to_owned(),
                subject_id: user_id.to_owned(),
            });
        }
        Ok(revoked)
    }
}
