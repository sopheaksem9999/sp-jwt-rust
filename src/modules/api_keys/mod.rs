//! Scoped API keys (`spak_live_*`): HMAC-hashed secrets, public-id lookup, expiry policy, IP
//! allow-list, rotation that cannot escalate, and the bearer middlewares.

mod key;
mod memory;
mod policy;
mod principal;
mod records;
mod service;
mod sql;
mod store;

pub use key::{MAX_KEY_BYTES, ParsedKey};
pub use memory::MemoryApiKeyStore;
pub use policy::{ip_allowed, resolve_expiry, validate_allowed_ips};
pub use principal::ApiKeyPrincipal;
pub use records::ApiKeyRecord;
pub use service::{ApiKeyContext, ApiKeyPlaintextResult, ApiKeyService};
pub use sql::{ApiKeySql, SqlApiKeyStore};
pub use store::{ApiKeyInsertOutcome, ApiKeyRotateOutcome, ApiKeyStore};
