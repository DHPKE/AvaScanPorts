//! NTP: a server answering from this computer's clock, a client that finds
//! servers and reads their time, and the packet both exchange.

mod client;
mod server;

pub use client::client;
pub use server::server;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds from the NTP epoch (1900) to the Unix epoch (1970).
const NTP_TO_UNIX: u64 = 2_208_988_800;
const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
/// Length of a message without extensions.
const MESSAGE: usize = 48;

/// The current time as a 64-bit NTP timestamp: seconds and a 32-bit fraction.
fn now() -> u64 {
    let since_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let seconds = since_unix.as_secs() + NTP_TO_UNIX;
    let fraction = (u64::from(since_unix.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// The mode in the first byte of a message.
fn mode(first: u8) -> u8 {
    first & 0x07
}
