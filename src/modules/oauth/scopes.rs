//! [`OAuthScopeRepository`]: scope strings. Matching is exact: `*` is not a wildcard in OAuth
//! (unlike a first-party `JwtPrincipal`).

use super::error::OAuthError;
use super::records::OAuthClientRecord;
use super::util::has_control;

/// Scope tokens per request.
pub const MAX_SCOPES: usize = 64;
/// Bytes per scope token.
pub const MAX_SCOPE_BYTES: usize = 256;

/// Whether `scope` is a legal scope token: non-empty, at most 256 bytes, no space and no
/// control character.
pub(crate) fn is_scope_token(scope: &str) -> bool {
    !scope.is_empty()
        && scope.len() <= MAX_SCOPE_BYTES
        && !scope.contains(' ')
        && !has_control(scope)
}

/// Deduplicated, order-preserving; `None` when a token is illegal or there are too many.
pub(crate) fn dedupe_scopes<'a>(scopes: impl IntoIterator<Item = &'a str>) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for scope in scopes {
        if !is_scope_token(scope) {
            return None;
        }
        if !out.iter().any(|s| s == scope) {
            out.push(scope.to_owned());
            if out.len() > MAX_SCOPES {
                return None;
            }
        }
    }
    Some(out)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct OAuthScopeRepository;

impl OAuthScopeRepository {
    /// Splits a `scope` parameter on spaces. At most 64 distinct tokens of at most 256 bytes,
    /// no control characters (a tab or newline is not a separator); an empty value is no scopes.
    pub fn parse(scope: Option<&str>) -> Result<Vec<String>, OAuthError> {
        let Some(scope) = scope else {
            return Ok(Vec::new());
        };
        // Bound the work before splitting: 64 tokens of 256 bytes plus separators.
        if scope.len() > MAX_SCOPES * (MAX_SCOPE_BYTES + 1) {
            return Err(OAuthError::InvalidScope);
        }
        dedupe_scopes(scope.split(' ').filter(|s| !s.is_empty())).ok_or(OAuthError::InvalidScope)
    }

    /// Every scope must be one the client may use (exact match); returns them deduplicated.
    pub fn validate_for_client(
        client: &OAuthClientRecord,
        scopes: &[String],
    ) -> Result<Vec<String>, OAuthError> {
        let scopes =
            dedupe_scopes(scopes.iter().map(String::as_str)).ok_or(OAuthError::InvalidScope)?;
        if scopes.iter().all(|s| client.allows_scope(s)) {
            Ok(scopes)
        } else {
            Err(OAuthError::InvalidScope)
        }
    }
}
