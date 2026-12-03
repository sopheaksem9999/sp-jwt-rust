//! First-factor passwordless OTP (`/otp/*`): hashed single-use codes, attempt limits, a
//! multi-bucket rate policy, fail-closed test mode and a host-owned user resolver.

mod memory;
mod policy;
mod records;
mod store;
mod testmode;

pub use memory::MemoryFirstFactorOtpStore;
pub use policy::FirstFactorOtpRatePolicy;
pub use records::FirstFactorOtpRecord;
pub use store::FirstFactorOtpStore;
pub use testmode::TestModePolicy;
