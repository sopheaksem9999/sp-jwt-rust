//! External (social / OIDC) identities: the `(provider, provider subject)` link to a local
//! subject, optionally encrypted provider tokens, and the link-takeover rules (PHP
//! `ExternalIdentityStore`).
//!
//! The service never searches subjects by email and never auto-links; [`EmailLinkPolicy`] is an
//! advisory predicate the host may consult. State, nonce and PKCE belong to the host's
//! [`ExternalIdentityProvider`] adapter.

mod cipher;
mod identity;
mod memory;
mod policy;
mod provider;
mod record;
mod service;
mod sql;
mod store;

pub use cipher::{AppKeyCipher, ProviderTokenCipher};
pub use identity::{
    ExternalIdentity, MAX_AVATAR_CHARS, MAX_BLOB_BYTES, MAX_EMAIL_CHARS, MAX_NAME_CHARS,
    MAX_PROVIDER_CHARS, MAX_SUBJECT_CHARS, valid_provider, valid_provider_user_id,
};
pub use memory::MemoryExternalIdentityStore;
pub use policy::EmailLinkPolicy;
pub use provider::ExternalIdentityProvider;
pub use record::ExternalIdentityRecord;
pub use service::ExternalIdentityService;
pub use sql::{ExternalIdentitySqlText, SqlExternalIdentityStore};
pub use store::{ExternalIdentityStore, LinkMode, UpsertOutcome};
