// projects/sp-jwt-rust/src/lib.rs
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod clock;
pub mod error;
pub mod secret;

pub use clock::{Clock, FixedClock, SystemClock};
pub use error::{BoxFuture, SpJwtError, SpJwtResult};
pub use secret::Secret;
