//! Email verification and password reset: hashed single-use tokens, reserve-then-compare reset
//! attempts, host-supplied senders. The package ships brokers, not routes (as the PHP package).

mod common;
mod email;
mod memory;
mod records;
mod reset;
mod senders;
mod sql;
mod store;
mod token;

pub use email::{EmailVerificationBroker, EmailVerificationResult};
pub use memory::MemoryAccountTokenStore;
pub use records::{EmailVerificationRecord, PasswordResetRecord};
pub use reset::{PasswordResetBroker, PasswordResetResult};
pub use senders::{
    EmailVerificationDispatch, EmailVerificationSender, PasswordResetDispatch, PasswordResetSender,
};
pub use sql::{AccountSql, SqlAccountTokenStore};
pub use store::AccountTokenStore;
pub use token::{MAX_EMAIL_BYTES, MAX_TOKEN_BYTES, ParsedToken, mask_email};
