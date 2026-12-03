//! Session management: the signed-in user's own sessions (list, sign out others, sign out one,
//! sign out a device) and the `NewDeviceLogin` history behind the `DeviceHistory` seam.

mod history;
mod service;

pub use history::StoreDeviceHistory;

pub use service::{MAX_LISTED_SESSIONS, SessionService, SessionView};
