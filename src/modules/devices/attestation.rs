//! Device attestation: an optional host-supplied check that a registration or credential
//! exchange comes from a genuine app on a genuine device. It fails closed.

use std::time::Duration;

use serde_json::{Map, Value};

use super::{DeviceRecord, DeviceRegistration};
use crate::error::{BoxFuture, SpJwtResult};

/// A verifier that does not answer within this long has failed.
pub const ATTESTATION_TIMEOUT: Duration = Duration::from_secs(5);

/// What is being attested.
#[derive(Debug, Clone, Copy)]
pub enum AttestationSubject<'a> {
    /// A device that is about to be created (nothing is stored yet).
    Registration(&'a DeviceRegistration),
    /// A registered device exchanging its credential.
    Device(&'a DeviceRecord),
}

/// Host-supplied attestation check. `Ok(true)` accepts; `Ok(false)`, an error, or no answer
/// within [`ATTESTATION_TIMEOUT`] is a failed attestation (the error text is dropped). The
/// attestation data is never stored, logged or echoed by this crate.
pub trait AttestationVerifier: Send + Sync {
    fn verify<'a>(
        &'a self,
        subject: AttestationSubject<'a>,
        attestation: &'a Map<String, Value>,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// `true` for the placeholder that stands in when the host bound no verifier: a required
    /// attestation then fails closed.
    fn is_null(&self) -> bool {
        false
    }
}

/// Stands in when no verifier is bound: rejects everything and reports itself as null.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullAttestationVerifier;

impl AttestationVerifier for NullAttestationVerifier {
    fn verify<'a>(
        &'a self,
        _subject: AttestationSubject<'a>,
        _attestation: &'a Map<String, Value>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async { Ok(false) })
    }

    fn is_null(&self) -> bool {
        true
    }
}
