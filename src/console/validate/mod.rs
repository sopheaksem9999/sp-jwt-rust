//! `validation_report`: configuration checks shared by `sp-jwt:validate`, `boot()` and later
//! tooling. Messages from `issues()` and the checks here name config keys only; no configured value is ever included (laravel-rust's own int/bool env parse errors can echo a value, so keep secrets out of those variables).
//!
//! Structure: `core.rs` holds the checks of this crate's foundation. A later module adds
//! `<module>.rs` (mfa, first_factor, sessions, account, api_keys, devices, oauth, external)
//! exposing `check(ctx, &mut Vec<ConfigIssue>)`, behind its Cargo feature, plus exactly one
//! aggregation line in [`validation_report`]. It never edits another module's checks.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use crate::config::{AppEnv, SpJwtConfig, StoreKind};
pub use crate::config::{ConfigIssue, Severity};

#[cfg(feature = "account")]
mod account;
#[cfg(feature = "api-keys")]
mod api_keys;
mod core;
#[cfg(feature = "devices")]
mod devices;
mod external;
#[cfg(feature = "first-factor-otp")]
mod first_factor;
mod hash_keys;
mod keys;
#[cfg(feature = "mfa")]
mod mfa;
#[cfg(feature = "oauth-server")]
mod oauth;
#[cfg(feature = "sessions")]
mod sessions;
mod token_endpoints;

/// Capabilities the provider has bound (`"token_store"`, `"otp_sender"`, ...), so checks can
/// say a required collaborator is missing.
#[derive(Debug, Clone, Default)]
pub struct BoundServices(BTreeSet<String>);

impl BoundServices {
    pub fn insert(&mut self, name: impl Into<String>) {
        self.0.insert(name.into());
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains(name)
    }
}

pub struct ValidationContext<'a> {
    pub cfg: &'a SpJwtConfig,
    pub env: &'a AppEnv,
    pub store_kind: StoreKind,
    pub bound: &'a BoundServices,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ValidationReport {
    pub errors: Vec<ConfigIssue>,
    pub warnings: Vec<ConfigIssue>,
}

fn issue_json(issue: &ConfigIssue) -> Value {
    json!({
        "key": issue.key,
        "message": issue.message,
        "severity": match issue.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        },
    })
}

impl ValidationReport {
    pub fn is_ok(&self) -> bool {
        self.errors.is_empty()
    }

    /// `{"status":"ok"|"error","errors":[..],"warnings":[..]}`.
    pub fn to_json(&self) -> Value {
        json!({
            "status": if self.is_ok() { "ok" } else { "error" },
            "errors": self.errors.iter().map(issue_json).collect::<Vec<_>>(),
            "warnings": self.warnings.iter().map(issue_json).collect::<Vec<_>>(),
        })
    }
}

pub fn validation_report(ctx: &ValidationContext) -> ValidationReport {
    let mut issues = Vec::new();
    core::check(ctx, &mut issues);
    keys::check(ctx, &mut issues);
    hash_keys::check(ctx, &mut issues);
    token_endpoints::check(ctx, &mut issues);
    #[cfg(feature = "mfa")]
    mfa::check(ctx, &mut issues);
    #[cfg(feature = "first-factor-otp")]
    first_factor::check(ctx, &mut issues);
    #[cfg(feature = "sessions")]
    sessions::check(ctx, &mut issues);
    #[cfg(feature = "account")]
    account::check(ctx, &mut issues);
    #[cfg(feature = "api-keys")]
    api_keys::check(ctx, &mut issues);
    #[cfg(feature = "devices")]
    devices::check(ctx, &mut issues);
    #[cfg(feature = "oauth-server")]
    oauth::check(ctx, &mut issues);
    external::check(ctx, &mut issues);
    // One aggregation line per feature module is added here by the plan that owns it.
    let mut report = ValidationReport::default();
    for issue in issues {
        match issue.severity {
            Severity::Error => report.errors.push(issue),
            Severity::Warning => report.warnings.push(issue),
        }
    }
    report
}

/// Like [`validation_report`], plus live PostgreSQL column-type checks when `store_kind` is
/// `Database` and the default connection is PostgreSQL.
pub(crate) async fn validation_report_with_db(ctx: &ValidationContext<'_>) -> ValidationReport {
    let mut report = validation_report(ctx);
    for issue in crate::store::sql::pg_schema::check_postgres_schema(ctx.store_kind).await {
        match issue.severity {
            Severity::Error => report.errors.push(issue),
            Severity::Warning => report.warnings.push(issue),
        }
    }
    report
}
