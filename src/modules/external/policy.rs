use super::ExternalIdentity;

/// Advisory only: the host decides whether to link by email. The service never calls it.
pub struct EmailLinkPolicy;

impl EmailLinkPolicy {
    /// True only when the provider asserted `email_verified`, the local address is verified, and
    /// both addresses are non-empty and equal ignoring case (no trimming: a stray space is a
    /// different address).
    pub fn may_auto_link(
        identity: &ExternalIdentity,
        local_email: &str,
        local_email_verified: bool,
    ) -> bool {
        if !(identity.email_verified && local_email_verified) || local_email.is_empty() {
            return false;
        }
        identity.email.as_deref().is_some_and(|email| {
            !email.is_empty() && email.to_lowercase() == local_email.to_lowercase()
        })
    }
}
