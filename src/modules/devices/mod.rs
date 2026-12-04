//! Device registry, device tokens, attestation and upgrade-to-user (PHP `DeviceService`).

mod memory;
mod rate_limit;
mod record;
mod resolver;
mod sql;
mod store;

pub use memory::MemoryDeviceStore;
pub use rate_limit::DeviceRateLimit;
pub use record::DeviceRecord;
pub use resolver::{
    ChainedSubjectResolver, DEVICE_SUBJECT_TYPE, DeviceSubject, DeviceSubjectResolver,
};
pub use sql::{DeviceSqlText, SqlDeviceStore};
pub use store::DeviceStore;
