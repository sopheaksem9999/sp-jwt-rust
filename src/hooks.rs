//! [`HookRegistry`]: extension points around token issue (PHP `Support\HookRegistry`).
//!
//! PHP accepts class names or callables and resolves strings through the container; here a hook
//! is an `Arc` closure or trait object (no stringly container lookup). The order of
//! [`TokenService::issue_token_pair`](crate::TokenService::issue_token_pair) is: validators
//! (the service's own, then the registry's), `before_token_issue` hooks in registration order,
//! the device-history check, sign, insert, `TokenIssued`, `NewDeviceLogin`, then the
//! `after_token_issue` hooks. Refresh rotation runs none of them.

use std::sync::Arc;

use crate::contracts::{JwtSubject, TokenContext, TokenContextValidator};
use crate::error::{BoxFuture, SpJwtResult};
use crate::token::TokenPair;

/// May replace the [`TokenContext`] (scopes, claims, device, audience). The result is re-checked:
/// reserved claims and invalid scopes fail the issue, and the **session id can not change** (a
/// hook must not attach a token to someone else's session): an attempt fails the issue.
pub type BeforeIssueHook = Arc<
    dyn for<'a> Fn(&'a dyn JwtSubject, TokenContext) -> BoxFuture<'a, SpJwtResult<TokenContext>>
        + Send
        + Sync,
>;

/// Runs after the pair is persisted and `TokenIssued` was emitted. An error is reported through
/// the failure log (fixed text, never the error) and swallowed: it never fails an issued pair.
/// A panic is not caught.
pub type AfterIssueHook = Arc<
    dyn for<'a> Fn(&'a dyn JwtSubject, &'a TokenPair) -> BoxFuture<'a, SpJwtResult<()>>
        + Send
        + Sync,
>;

/// Where a swallowed `after_token_issue` failure is reported. Receives one fixed-text line.
pub type HookFailureLog = Arc<dyn Fn(&str) + Send + Sync>;

/// Builds a [`BeforeIssueHook`] from a closure (the helper lets the compiler infer the
/// higher-ranked closure signature).
pub fn before_hook<F>(hook: F) -> BeforeIssueHook
where
    F: for<'a> Fn(&'a dyn JwtSubject, TokenContext) -> BoxFuture<'a, SpJwtResult<TokenContext>>
        + Send
        + Sync
        + 'static,
{
    Arc::new(hook)
}

/// Builds an [`AfterIssueHook`] from a closure.
pub fn after_hook<F>(hook: F) -> AfterIssueHook
where
    F: for<'a> Fn(&'a dyn JwtSubject, &'a TokenPair) -> BoxFuture<'a, SpJwtResult<()>>
        + Send
        + Sync
        + 'static,
{
    Arc::new(hook)
}

#[derive(Clone, Default)]
pub struct HookRegistry {
    before: Vec<BeforeIssueHook>,
    validators: Vec<Arc<dyn TokenContextValidator>>,
    after: Vec<AfterIssueHook>,
    failure_log: Option<HookFailureLog>,
}

impl std::fmt::Debug for HookRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookRegistry")
            .field("before", &self.before.len())
            .field("validators", &self.validators.len())
            .field("after", &self.after.len())
            .finish_non_exhaustive()
    }
}

impl HookRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn before_token_issue(&mut self, hook: BeforeIssueHook) -> &mut Self {
        self.before.push(hook);
        self
    }

    pub fn validate_token_context(
        &mut self,
        validator: Arc<dyn TokenContextValidator>,
    ) -> &mut Self {
        self.validators.push(validator);
        self
    }

    pub fn after_token_issue(&mut self, hook: AfterIssueHook) -> &mut Self {
        self.after.push(hook);
        self
    }

    /// Replaces the default failure log (one fixed-text line on stderr) for swallowed
    /// `after_token_issue` errors.
    pub fn on_after_hook_failure(&mut self, log: HookFailureLog) -> &mut Self {
        self.failure_log = Some(log);
        self
    }

    pub fn validators(&self) -> Vec<Arc<dyn TokenContextValidator>> {
        self.validators.clone()
    }

    pub fn before_hooks(&self) -> &[BeforeIssueHook] {
        &self.before
    }

    pub fn after_hooks(&self) -> &[AfterIssueHook] {
        &self.after
    }

    /// Reports that `after_token_issue` hook number `index` failed. Fixed text: the error, the
    /// subject and the tokens are never part of it.
    pub(crate) fn report_after_failure(&self, index: usize) {
        let line = format!("sp-jwt-rust: after_token_issue hook #{index} failed and was ignored");
        match &self.failure_log {
            Some(log) => log(&line),
            None => eprintln!("{line}"),
        }
    }
}
