//! Response shaping: token headers and error responses (RFC 6749 and the `legacy_responses`
//! shape).

use laravel::http::header::{CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE};
use laravel::http::{HeaderMap, HeaderValue, IntoResponse, Json, Response};

use super::error::OAuthError;

/// `Cache-Control: no-store` and `Pragma: no-cache`, on every response that carries or follows a
/// credential.
pub fn token_response_headers() -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers
}

/// The error response: `401` plus `WWW-Authenticate: Basic realm="oauth"` for `invalid_client`,
/// `400` otherwise; `legacy` swaps the body for `{ "message" }`.
pub fn error_response(error: OAuthError, legacy: bool) -> Response {
    let mut response = Json(error.body(legacy))
        .into_response()
        .with_status(error.status());
    response.headers_mut().extend(token_response_headers());
    if error == OAuthError::InvalidClient {
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"oauth\""),
        );
    }
    response
}
