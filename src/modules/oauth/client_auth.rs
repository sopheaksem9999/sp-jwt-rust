//! Client credentials of a request: HTTP Basic (raw bytes, as the PHP package and the JS client
//! send them) wins over the body; `client_secret` in the query string is refused.

use base64::Engine;
use laravel::http::HeaderMap;
use laravel::http::header::AUTHORIZATION;

use super::error::OAuthError;
use super::http_parse::OAuthRequest;
use crate::secret::Secret;

/// Longest accepted client id (a UUID is 36).
pub const MAX_CLIENT_ID_BYTES: usize = 64;
/// Longest `Authorization` header value looked at.
const MAX_AUTHORIZATION_BYTES: usize = 4 * 1024;

#[derive(Debug, Clone)]
pub struct ClientCredentials {
    pub client_id: String,
    /// `None` for a public client (also an empty secret).
    pub client_secret: Option<Secret>,
}

fn basic(headers: &HeaderMap) -> Result<Option<(String, Option<Secret>)>, OAuthError> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(OAuthError::InvalidClient);
    }
    let Ok(text) = value.to_str() else {
        // not visible ASCII: not a scheme we know, and not something to parse
        return Ok(None);
    };
    let (scheme, rest) = text.split_once(' ').unwrap_or((text, ""));
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    if text.len() > MAX_AUTHORIZATION_BYTES {
        return Err(OAuthError::InvalidClient);
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(rest.trim())
        .map_err(|_| OAuthError::InvalidClient)?;
    let decoded = String::from_utf8(decoded).map_err(|_| OAuthError::InvalidClient)?;
    let (id, secret) = decoded.split_once(':').ok_or(OAuthError::InvalidClient)?;
    Ok(Some((
        id.to_owned(),
        (!secret.is_empty()).then(|| Secret::new(secret)),
    )))
}

/// The caller's credentials. Basic wins over the body; a `client_secret` parameter in the query
/// string is `invalid_client` (secrets belong in the header or the body); an id over
/// [`MAX_CLIENT_ID_BYTES`] or a missing id is `invalid_client`.
pub fn client_credentials(
    headers: &HeaderMap,
    req: &OAuthRequest,
    query: &str,
) -> Result<ClientCredentials, OAuthError> {
    if url::form_urlencoded::parse(query.as_bytes()).any(|(key, _)| key == "client_secret") {
        return Err(OAuthError::InvalidClient);
    }
    let (client_id, client_secret) = match basic(headers)? {
        Some(pair) => pair,
        None => (
            req.get("client_id")
                .ok_or(OAuthError::InvalidClient)?
                .to_owned(),
            req.get("client_secret").map(Secret::new),
        ),
    };
    if client_id.is_empty() || client_id.len() > MAX_CLIENT_ID_BYTES {
        return Err(OAuthError::InvalidClient);
    }
    Ok(ClientCredentials {
        client_id,
        client_secret,
    })
}
