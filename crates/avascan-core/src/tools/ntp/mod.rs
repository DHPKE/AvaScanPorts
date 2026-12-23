//! NTP: a server answering from this computer's clock, and a client that finds
//! servers and reads their time.

mod client;
mod server;

pub use client::client;
pub use server::server;
