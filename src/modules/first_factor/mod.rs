//! First-factor passwordless OTP (`/otp/*`): hashed single-use codes, attempt limits, a
//! multi-bucket rate policy, fail-closed test mode and a host-owned user resolver.

mod broker;
mod default_resolver;
mod memory;
mod policy;
mod records;
mod resolver;
mod sql;
mod store;
mod testmode;

pub use broker::{FirstFactorOtpBroker, FirstFactorParts};
pub use default_resolver::{DefaultFirstFactorUserResolver, RowSubject};
pub use memory::MemoryFirstFactorOtpStore;
pub use policy::FirstFactorOtpRatePolicy;
pub use records::FirstFactorOtpRecord;
pub use resolver::{
    DefaultUserSerializer, FirstFactorUserResolver, FirstFactorUserSerializer,
    FirstFactorVerification,
};
pub use sql::{FirstFactorSql, SqlFirstFactorOtpStore};
pub use store::FirstFactorOtpStore;
pub use testmode::TestModePolicy;
