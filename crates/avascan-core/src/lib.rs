//! AvaScan core: discovery of AV-over-IP, lighting, timing and network
//! infrastructure devices.
//!
//! The [`Engine`] runs a set of background workers on one network interface
//! and collects results in an [`Inventory`], rendered as [`Table`]s.
//! [`Tools`] are test servers and clients (TCP, UDP, MQTT, iPerf3, …).
//! The [`analyzer`] records and decodes the packets of a single device.

pub mod analyzer;
mod dhcp_server;
mod diagnostics;
mod engine;
mod ingest;
mod inventory;
mod limits;
mod memory;
mod names;
mod net;
mod own_traffic;
mod pjlink;
pub mod protocols;
mod records;
mod saved_streams;
mod sockets;
mod tls;
pub mod tools;
mod util;
mod workers;

pub use dhcp_server::DhcpConfig;
pub use engine::{Engine, ScanOptions, Snapshot};
pub use inventory::{Inventory, Table, TableRow};
pub use memory::KnownGoodInfo;
#[cfg(windows)]
pub use net::system_directory;
pub use net::{interfaces, NetInterface};
pub use records::Link;
pub use sockets::{occupied, Transport};
pub use tools::preview::Previews;
pub use tools::Tools;
pub use util::{read_json, write_json};
