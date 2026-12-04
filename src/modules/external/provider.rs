use std::collections::BTreeMap;

use serde_json::{Map, Value};

use super::ExternalIdentity;
use crate::error::{BoxFuture, SpJwtResult};

/// The host's Socialite-style adapter. It owns state, nonce and PKCE for the provider round
/// trip: this crate neither generates nor checks them.
pub trait ExternalIdentityProvider: Send + Sync {
    fn authorize_url<'a>(
        &'a self,
        provider: &'a str,
        options: Map<String, Value>,
    ) -> BoxFuture<'a, SpJwtResult<String>>;

    /// Exchanges the callback parameters for the identity the provider asserts.
    fn callback<'a>(
        &'a self,
        provider: &'a str,
        params: BTreeMap<String, String>,
    ) -> BoxFuture<'a, SpJwtResult<ExternalIdentity>>;
}
