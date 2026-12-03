//! Shared one-time-code primitives: destinations, the dispatch handed to a sender, the sender
//! contracts and code generation. Used by the MFA OTP broker (`mfa`) and the first-factor OTP
//! broker (`first-factor-otp`).

mod code;
mod destination;
mod dispatch;
mod message;
mod sender;

pub use code::generate_code;
pub use destination::OtpDestination;
pub use dispatch::{OtpDeliveryResult, OtpDispatch, OtpSent};
pub use message::format_message;
pub use sender::{OtpChannelSender, OtpDeliveryAwareSender, OtpSenders};
