use super::ExternalIdentityRecord;
use crate::error::{BoxFuture, SpJwtResult};

/// How an upsert treats the link to a local subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkMode {
    /// Keep the existing link (a new row is unlinked).
    Keep,
    /// Link to `(user_type, user_id)`. Refused when the row is already linked to someone else.
    LinkTo(String, String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum UpsertOutcome {
    /// This call inserted the row (the record is what is stored).
    Created(ExternalIdentityRecord),
    /// The row existed; its profile and tokens were replaced (and the link set by `LinkTo`).
    Updated(ExternalIdentityRecord),
    /// The row is linked to a different subject: nothing was changed.
    ForbiddenAlreadyLinked,
}

/// Storage of external identities. `provider` and `provider_user_id` (and the linked user type
/// and id) compare exactly, case and trailing space included.
pub trait ExternalIdentityStore: Send + Sync {
    /// One atomic insert-or-update by `(provider, provider_user_id)`. On an update every profile
    /// column (email, `email_verified`, name, avatar, raw profile, stored tokens,
    /// `last_resolved_at`) takes the new row's value, while `id` and `created_at` are kept; the
    /// row's own `user_type` / `user_id` are ignored (`link` decides). A conflicting link is
    /// `ForbiddenAlreadyLinked` and changes nothing, even under concurrency.
    fn upsert<'a>(
        &'a self,
        row: ExternalIdentityRecord,
        link: LinkMode,
    ) -> BoxFuture<'a, SpJwtResult<UpsertOutcome>>;

    fn find<'a>(
        &'a self,
        provider: &'a str,
        provider_user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ExternalIdentityRecord>>>;

    /// Clears `user_type` / `user_id` only; `true` when a row existed.
    fn unlink<'a>(
        &'a self,
        provider: &'a str,
        provider_user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;
}
