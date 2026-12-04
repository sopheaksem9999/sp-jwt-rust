//! Device registry, device tokens, attestation and upgrade-to-user (PHP `DeviceService`).

mod attestation;
mod memory;
mod middleware;
mod proof;
mod rate_limit;
mod record;
mod resolver;
mod service;
mod sql;
mod store;

pub use attestation::{
    ATTESTATION_TIMEOUT, AttestationSubject, AttestationVerifier, NullAttestationVerifier,
};
pub use memory::MemoryDeviceStore;
pub use middleware::{AuthenticateDevice, AuthenticateUserOrDevice, DevicePrincipal};
pub use proof::DeviceProof;
pub use rate_limit::DeviceRateLimit;
pub use record::DeviceRecord;
pub use resolver::{
    ChainedSubjectResolver, DEVICE_SUBJECT_TYPE, DeviceSubject, DeviceSubjectResolver,
};
pub use service::{
    DeviceError, DeviceFailure, DeviceRegistration, DeviceRegistrationResult, DeviceService,
    MAX_ATTESTATION_BYTES,
};
pub use sql::{DeviceSqlText, SqlDeviceStore};
pub use store::DeviceStore;
