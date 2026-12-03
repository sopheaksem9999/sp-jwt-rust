use std::fmt;

use subtle::ConstantTimeEq;

use crate::config::{AppEnv, SpFirstFactorOtpConfig};
use crate::modules::otp::OtpDestination;
use crate::secret::Secret;

/// The fail-closed `test_mode` policy. A fixed code is honoured only when `test_mode` is on
/// **and** `APP_ENV` is on the explicit allow-list (`local`, `testing`, `dev`, `development`,
/// see `AppEnv::allows_test_mode`): any other name, production or not, yields no code. The
/// policy keeps the environment it was built with and checks it on every call; `validate` and
/// `boot()` refuse `test_mode` outside the allow-list. The code values are [`Secret`]s and
/// never appear in `Debug`.
#[derive(Clone)]
pub struct TestModePolicy {
    test_mode: bool,
    env: AppEnv,
    test_code: Option<Secret>,
    /// `(destination, code)` pairs from `test_codes`, destinations already normalized.
    test_codes: Vec<(String, Secret)>,
}

impl fmt::Debug for TestModePolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestModePolicy")
            .field("active", &self.active())
            .field("test_code", &self.test_code.as_ref().map(|_| "[redacted]"))
            .field("test_codes", &self.test_codes.len())
            .finish()
    }
}

/// The normalized form of a configured destination: an `@` means an email address, anything
/// else a phone number (the two normalizers of [`OtpDestination`]).
fn normalize_configured(raw: &str) -> String {
    if raw.contains('@') {
        OtpDestination::email(raw).normalized
    } else {
        OtpDestination::phone(raw, "sms").normalized
    }
}

/// `dest:code,dest:code`; a pair without a `:` or with an empty side is skipped, whitespace
/// around either side is trimmed (PHP `testCodeFor`, which splits on the first `:`).
fn parse_pairs(raw: &str) -> Vec<(String, Secret)> {
    raw.split(',')
        .filter_map(|pair| {
            let (dest, code) = pair.split_once(':')?;
            let (dest, code) = (dest.trim(), code.trim());
            (!dest.is_empty() && !code.is_empty())
                .then(|| (normalize_configured(dest), Secret::new(code)))
        })
        .collect()
}

impl TestModePolicy {
    pub fn new(cfg: &SpFirstFactorOtpConfig, env: &AppEnv) -> Self {
        Self {
            test_mode: cfg.test_mode,
            env: env.clone(),
            test_code: cfg.test_code.clone().filter(|c| !c.is_empty()),
            test_codes: cfg
                .test_codes
                .as_ref()
                .map(|raw| parse_pairs(raw.expose()))
                .unwrap_or_default(),
        }
    }

    /// `test_mode` in an allow-listed environment.
    pub fn active(&self) -> bool {
        self.test_mode && self.env.allows_test_mode()
    }

    /// The fixed code for `dest`: its `test_codes` entry (constant-time match on the normalized
    /// destination, every entry examined), else `test_code`. `None` unless [`active`](Self::active).
    pub fn code_for(&self, dest: &OtpDestination) -> Option<Secret> {
        if !self.active() {
            return None;
        }
        let mut found: Option<&Secret> = None;
        for (configured, code) in &self.test_codes {
            let equal: bool = configured
                .as_bytes()
                .ct_eq(dest.normalized.as_bytes())
                .into();
            if equal && found.is_none() {
                found = Some(code);
            }
        }
        found.or(self.test_code.as_ref()).cloned()
    }
}
