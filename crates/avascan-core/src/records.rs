//! Records kept in the inventory, and how each one renders as a table row.

use crate::names::{NameSource, Names};
use crate::protocols::ptp::{GrandmasterInfo, Version};
use crate::protocols::{clx, media::Standard, psn, sdvoe};
use crate::sockets::Transport;
use crate::tools::{stream::Sample, Kind};
use crate::util::{ago, bitrate, count, hex_colon, join, size, timeticks};
use crate::workers::ports::service_name;
use serde::Serialize;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant, SystemTime};

/// A record that can be shown as a row of a table.
pub trait Row {
    const COLUMNS: &'static [&'static str];
    /// Whether such records can have links.
    const OPENS: bool = false;
    fn cells(&self, now: Instant) -> Vec<String>;
    fn highlight(&self) -> bool {
        false
    }
    /// Actions the user can open for this row, such as a web interface.
    fn links(&self) -> Vec<Link> {
        Vec::new()
    }
}

/// Something the user can open: a web interface, an SSH session or a remote screen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Link {
    pub label: &'static str,
    pub url: String,
}

fn opt<T: ToString>(v: &Option<T>) -> String {
    v.as_ref().map(ToString::to_string).unwrap_or_default()
}

/// Packet and byte counters with a per-second rate.
#[derive(Debug, Clone, Default)]
pub struct Meter {
    pub packets: u64,
    pub bytes: u64,
    window_bytes: u64,
    window_packets: u64,
    pub bits_per_sec: f64,
    pub packets_per_sec: f64,
}

impl Meter {
    pub fn add(&mut self, bytes: usize) {
        self.packets += 1;
        self.bytes += bytes as u64;
        self.window_bytes += bytes as u64;
        self.window_packets += 1;
    }

    /// Closes the current measurement window of `secs` seconds.
    pub fn tick(&mut self, secs: f64) {
        self.bits_per_sec = self.window_bytes as f64 * 8.0 / secs;
        self.packets_per_sec = self.window_packets as f64 / secs;
        self.window_bytes = 0;
        self.window_packets = 0;
    }
}

/// An IPv4 host seen on the network.
#[derive(Debug, Clone)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub mac: Option<[u8; 6]>,
    pub names: Names,
    pub sources: BTreeSet<&'static str>,
    pub found: Instant,
    /// Last time the host itself was heard from: a packet, an answer or an
    /// announcement. A listing in the OS neighbour cache does not count.
    pub last_heard: Option<Instant>,
    /// When an earlier scan saw the host, until this one finds its MAC.
    pub remembered: Option<SystemTime>,
    pub dns_checked: bool,
    pub open_ports: BTreeSet<u16>,
    /// Whether all ports were probed since the host came online.
    pub ports_checked: bool,
    pub links: Vec<Link>,
}

impl Host {
    /// Silence after which a host counts as offline: long enough for a few liveness probes.
    pub const OFFLINE_AFTER: Duration = Duration::from_secs(90);

    pub fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            mac: None,
            names: Names::default(),
            sources: BTreeSet::new(),
            found: Instant::now(),
            last_heard: None,
            remembered: None,
            dns_checked: false,
            open_ports: BTreeSet::new(),
            ports_checked: false,
            links: Vec::new(),
        }
    }

    /// A host as an earlier scan saw it at `time`.
    pub fn remembered(ip: Ipv4Addr, mac: Option<[u8; 6]>, names: &Names, time: SystemTime) -> Self {
        Self {
            mac,
            names: names.remembered(),
            sources: [NameSource::EarlierScan.label()].into(),
            remembered: Some(time),
            ..Self::new(ip)
        }
    }

    /// Whether nothing has been heard from the host for `quiet`.
    pub fn is_quiet(&self, quiet: Duration) -> bool {
        self.last_heard.is_none_or(|t| t.elapsed() >= quiet)
    }

    /// Whether only an earlier scan has heard from the host.
    pub fn is_unheard(&self) -> bool {
        self.last_heard.is_none() && self.remembered.is_some()
    }

    /// How long ago the host was last heard from, or found if it never was.
    pub fn silence(&self, now: Instant) -> Duration {
        match self.remembered.filter(|_| self.is_unheard()) {
            // A device without a battery for its clock can start in the past.
            Some(time) => time.elapsed().unwrap_or(Self::OFFLINE_AFTER),
            None => now.saturating_duration_since(self.last_heard.unwrap_or(self.found)),
        }
    }

    /// The time of day the host was last heard from, or found if it never was.
    pub fn seen_at(&self) -> SystemTime {
        match self.remembered.filter(|_| self.is_unheard()) {
            Some(time) => time,
            None => {
                let now = SystemTime::now();
                now.checked_sub(self.silence(Instant::now())).unwrap_or(now)
            }
        }
    }

    /// Whether the host has been heard from lately, or was found only just now.
    pub fn is_online(&self, now: Instant) -> bool {
        self.silence(now) < Self::OFFLINE_AFTER
    }
}

impl Row for Host {
    const OPENS: bool = true;
    const COLUMNS: &'static [&'static str] = &[
        "IP Address",
        "MAC Address",
        "Manufacturer",
        "Name",
        "Status",
        "Services",
        "Found Via",
        "Known As",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let status = if self.is_online(now) {
            "Online"
        } else {
            "Offline"
        };
        vec![
            self.ip.to_string(),
            self.mac.map(|m| hex_colon(&m)).unwrap_or_default(),
            self.manufacturer().to_string(),
            self.display_name(),
            status.to_string(),
            join(
                self.open_ports
                    .iter()
                    .map(|&p| format!("{} {p}", service_name(p))),
            ),
            join(&self.sources),
            self.names.describe(),
            ago(self.silence(now)),
        ]
    }
    fn links(&self) -> Vec<Link> {
        self.links.clone()
    }
}

/// An open port on a host, with what answered on it.
#[derive(Debug, Clone)]
pub struct Service {
    pub ip: Ipv4Addr,
    /// Name of the host the service runs on.
    pub device: String,
    pub port: u16,
    pub name: &'static str,
    pub detail: String,
    /// The streaming protocols it serves.
    pub streams: Vec<&'static str>,
    pub last_seen: Instant,
}

impl Service {
    /// How to open this service from AvaScan, if it can be opened. The link
    /// always names the port, so several services of one device stay apart.
    pub fn link(&self) -> Option<Link> {
        let (label, scheme) = match self.name {
            "HTTP" => ("Open Web Interface", "http"),
            "HTTPS" => ("Open Web Interface", "https"),
            "SSH" => ("Open SSH Terminal", "ssh"),
            "VNC" => ("Open VNC Connection", "vnc"),
            _ => return None,
        };
        Some(Link {
            label,
            url: format!("{scheme}://{}:{}", self.ip, self.port),
        })
    }
}

impl Row for Service {
    const OPENS: bool = true;
    const COLUMNS: &'static [&'static str] = &[
        "IP Address",
        "Name",
        "Port",
        "Service",
        "Details",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.ip.to_string(),
            self.device.clone(),
            self.port.to_string(),
            self.name.to_string(),
            self.detail.clone(),
            ago(now - self.last_seen),
        ]
    }
    fn links(&self) -> Vec<Link> {
        self.link().into_iter().collect()
    }
}

/// A video source announced over mDNS.
#[derive(Debug, Clone)]
pub struct VideoSource {
    /// `NDI` or `OMT`.
    pub protocol: &'static str,
    pub name: String,
    pub machine: String,
    pub ip: Option<Ipv4Addr>,
    pub port: u16,
    pub last_seen: Instant,
}

impl VideoSource {
    /// The machine and the source, by which programs tell sources apart.
    pub fn full_name(&self) -> (String, String) {
        (self.machine.to_lowercase(), self.name.to_lowercase())
    }
}

impl Row for VideoSource {
    const COLUMNS: &'static [&'static str] =
        &["Source", "Machine", "IP Address", "Port", "Last Seen"];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            self.machine.clone(),
            opt(&self.ip),
            self.port.to_string(),
            ago(now - self.last_seen),
        ]
    }
}

/// A stream between two devices, seen in captured traffic.
#[derive(Debug, Clone)]
pub struct LiveStream {
    pub protocol: &'static str,
    pub server: SocketAddrV4,
    /// Port 0 stands for connections from any port.
    pub client: SocketAddrV4,
    pub address: String,
    pub details: String,
    pub meter: Meter,
    pub last_seen: Instant,
}

/// The columns of everything listed among the live streams.
const STREAM_COLUMNS: &[&str] = &[
    "Protocol",
    "Status",
    "Server Address",
    "Client Address",
    "Stream",
    "Details",
    "Rate",
    "Last Seen",
];

impl Row for LiveStream {
    const COLUMNS: &'static [&'static str] = STREAM_COLUMNS;
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.protocol.to_string(),
            "In traffic".into(),
            self.server.to_string(),
            match self.client.port() {
                0 => self.client.ip().to_string(),
                _ => self.client.to_string(),
            },
            self.address.clone(),
            self.details.clone(),
            bitrate(self.meter.bits_per_sec),
            ago(now - self.last_seen),
        ]
    }
}

/// An output that sends a stream, as the sender itself tells. Where it sends
/// to is not known.
#[derive(Debug, Clone)]
pub struct StreamSender {
    pub protocol: &'static str,
    pub ip: Ipv4Addr,
    pub name: String,
    pub details: String,
    pub last_seen: Instant,
}

impl Row for StreamSender {
    const COLUMNS: &'static [&'static str] = STREAM_COLUMNS;
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.protocol.to_string(),
            "Sender".into(),
            self.ip.to_string(),
            String::new(),
            self.name.clone(),
            self.details.clone(),
            String::new(),
            ago(now - self.last_seen),
        ]
    }
}

/// An SRT caller that gets no answer.
#[derive(Debug, Clone)]
pub struct SrtCaller {
    pub ip: Ipv4Addr,
    pub target: SocketAddrV4,
    pub calls: u32,
    pub last_seen: Instant,
}

impl SrtCaller {
    /// Calls after which it insists. Another AvaScan knocks up to four times,
    /// a caller four times a second until it is answered.
    pub const INSISTS: u32 = 8;

    pub fn is_waiting(&self) -> bool {
        self.calls >= Self::INSISTS
    }
}

impl Row for SrtCaller {
    const COLUMNS: &'static [&'static str] = STREAM_COLUMNS;
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            crate::protocols::live::SRT.to_string(),
            "Calling".into(),
            self.target.to_string(),
            self.ip.to_string(),
            String::new(),
            "Nobody answers this caller".into(),
            String::new(),
            ago(now - self.last_seen),
        ]
    }
}

/// A stream found on a streaming server.
#[derive(Debug, Clone)]
pub struct FoundStream {
    pub protocol: &'static str,
    pub server: SocketAddrV4,
    pub address: String,
    pub sample: Sample,
    pub last_seen: Instant,
}

impl Row for FoundStream {
    const COLUMNS: &'static [&'static str] = STREAM_COLUMNS;
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.protocol.to_string(),
            "Found".into(),
            self.server.to_string(),
            String::new(),
            self.address.clone(),
            self.sample.tracks.clone(),
            self.sample.bits_per_sec.map(bitrate).unwrap_or_default(),
            ago(now - self.last_seen),
        ]
    }
}

/// A server that answered in a streaming protocol, but whose streams were not found.
#[derive(Debug, Clone)]
pub struct StreamServer<'a> {
    pub protocol: &'static str,
    pub service: &'a Service,
}

impl Row for StreamServer<'_> {
    const COLUMNS: &'static [&'static str] = STREAM_COLUMNS;
    fn cells(&self, now: Instant) -> Vec<String> {
        let Service { ip, port, .. } = self.service;
        vec![
            self.protocol.to_string(),
            "Server".into(),
            format!("{ip}:{port}"),
            String::new(),
            String::new(),
            self.service.detail.clone(),
            String::new(),
            ago(now - self.service.last_seen),
        ]
    }
}

/// A stream the user saved, with the result of its last check.
#[derive(Debug, Clone)]
pub struct SavedStream {
    pub kind: Kind,
    pub protocol: &'static str,
    pub address: String,
    pub checked: Option<(Instant, Result<Sample, String>)>,
    pub last_online: Option<Instant>,
}

impl Row for SavedStream {
    const COLUMNS: &'static [&'static str] = STREAM_COLUMNS;
    fn cells(&self, now: Instant) -> Vec<String> {
        let (status, details, rate) = match &self.checked {
            None => ("Not checked", String::new(), None),
            Some((_, Ok(sample))) => ("Online", sample.tracks.clone(), sample.bits_per_sec),
            Some((_, Err(reason))) => ("Offline", reason.clone(), None),
        };
        let server = self.address.split_once("://").map_or("", |(_, rest)| rest);
        vec![
            self.protocol.to_string(),
            status.into(),
            server.split(['/', '?']).next().unwrap_or_default().into(),
            String::new(),
            self.address.clone(),
            details,
            rate.map(bitrate).unwrap_or_default(),
            self.last_online.map(|at| ago(now - at)).unwrap_or_default(),
        ]
    }
}

/// A resolved DNS-SD service instance.
#[derive(Debug, Clone)]
pub struct MdnsService {
    pub instance: String,
    pub service_type: String,
    pub host: String,
    pub addresses: Vec<Ipv4Addr>,
    pub port: u16,
    pub txt: String,
    pub last_seen: Instant,
}

impl Row for MdnsService {
    const COLUMNS: &'static [&'static str] =
        &["Instance", "Service", "Host", "Address", "Port", "TXT"];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.instance.clone(),
            self.service_type.clone(),
            self.host.clone(),
            join(&self.addresses),
            self.port.to_string(),
            self.txt.clone(),
        ]
    }
}

/// A Dante device assembled from its `_netaudio-*` services.
#[derive(Debug, Clone)]
pub struct DanteDevice {
    pub name: String,
    pub ip: Option<Ipv4Addr>,
    pub manufacturer: String,
    pub model: String,
    pub services: BTreeSet<String>,
    pub channels: BTreeSet<String>,
    pub last_seen: Instant,
}

impl Row for DanteDevice {
    const COLUMNS: &'static [&'static str] = &[
        "Device",
        "IP Address",
        "Manufacturer",
        "Model",
        "Channels",
        "Services",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            opt(&self.ip),
            self.manufacturer.clone(),
            self.model.clone(),
            self.channels.len().to_string(),
            join(&self.services),
        ]
    }
}

/// An AMWA NMOS node, registry or query API.
#[derive(Debug, Clone)]
pub struct NmosNode {
    pub label: String,
    pub role: &'static str,
    pub address: String,
    pub api_version: String,
    pub node_id: String,
    pub devices: Option<usize>,
    pub senders: Option<usize>,
    pub receivers: Option<usize>,
    pub status: String,
}

impl NmosNode {
    /// The address the API is on, unless it is given by name.
    pub fn ip(&self) -> Option<Ipv4Addr> {
        self.address.split([':', '/']).next()?.parse().ok()
    }
}

impl Row for NmosNode {
    const COLUMNS: &'static [&'static str] = &[
        "Label",
        "Role",
        "Address",
        "API",
        "Node ID",
        "Devices",
        "Senders",
        "Receivers",
        "Status",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.label.clone(),
            self.role.to_string(),
            self.address.clone(),
            self.api_version.clone(),
            self.node_id.clone(),
            opt(&self.devices),
            opt(&self.senders),
            opt(&self.receivers),
            self.status.clone(),
        ]
    }
}

/// An AES67 / ST 2110 stream announced over SAP.
#[derive(Debug, Clone)]
pub struct Stream {
    pub name: String,
    pub source: Ipv4Addr,
    pub group: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub encoding: String,
    pub format: String,
    pub ptime: String,
    pub ptp_reference: String,
    pub last_seen: Instant,
}

impl Row for Stream {
    const COLUMNS: &'static [&'static str] = &[
        "Session",
        "Source",
        "Multicast",
        "Port",
        "Format",
        "Packet Time",
        "PTP Reference",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            self.source.to_string(),
            opt(&self.group),
            opt(&self.port),
            self.format.clone(),
            self.ptime.clone(),
            self.ptp_reference.clone(),
            ago(now - self.last_seen),
        ]
    }
}

/// A stream of ST 2110 or IPMX media.
#[derive(Debug, Clone)]
pub struct MediaStream {
    pub standard: Standard,
    pub name: String,
    pub content: String,
    pub format: String,
    pub source: Option<Ipv4Addr>,
    pub destination: SocketAddrV4,
    /// Where the ST 2022-7 redundant copy goes.
    pub redundant: Option<Ipv4Addr>,
    pub reference_clock: String,
    pub protection: Option<&'static str>,
    /// Whether the sender is switched on, if it said so.
    pub active: Option<bool>,
    pub found_via: BTreeSet<&'static str>,
    pub bits_per_sec: f64,
    pub last_seen: Instant,
}

impl MediaStream {
    pub fn new(standard: Standard, destination: SocketAddrV4) -> Self {
        Self {
            standard,
            name: String::new(),
            content: String::new(),
            format: String::new(),
            source: None,
            destination,
            redundant: None,
            reference_clock: String::new(),
            protection: None,
            active: None,
            found_via: BTreeSet::new(),
            bits_per_sec: 0.0,
            last_seen: Instant::now(),
        }
    }

    fn status(&self) -> &'static str {
        match self.active {
            _ if self.bits_per_sec > 0.0 => "In traffic",
            Some(true) => "Active",
            Some(false) => "Idle",
            None => "Announced",
        }
    }
}

impl Row for MediaStream {
    const COLUMNS: &'static [&'static str] = &[
        "Stream",
        "Status",
        "Content",
        "Format",
        "Source",
        "Destination",
        "Port",
        "Reference Clock",
        "Protection",
        "Rate",
        "Found Via",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let destinations = [Some(*self.destination.ip()), self.redundant];
        vec![
            self.name.clone(),
            self.status().to_string(),
            self.content.clone(),
            self.format.clone(),
            opt(&self.source),
            join(destinations.iter().flatten()),
            self.destination.port().to_string(),
            self.reference_clock.clone(),
            opt(&self.protection),
            match self.bits_per_sec {
                rate if rate > 0.0 => bitrate(rate),
                _ => String::new(),
            },
            join(&self.found_via),
            ago(now - self.last_seen),
        ]
    }
}

/// An SDVoE encoder, decoder or control server.
#[derive(Debug, Clone)]
pub struct SdvoeDevice {
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<[u8; 6]>,
    pub name: String,
    pub role: sdvoe::Role,
    pub chipset: String,
    pub firmware: String,
    /// Whether its control server reaches it, if one said so.
    pub active: Option<bool>,
    pub streams: String,
    pub found_via: BTreeSet<&'static str>,
    pub last_seen: Instant,
}

impl Row for SdvoeDevice {
    const COLUMNS: &'static [&'static str] = &[
        "Device",
        "Role",
        "IP Address",
        "MAC Address",
        "Status",
        "Sends",
        "Chipset",
        "Firmware",
        "Found Via",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let status = match self.active {
            Some(true) => "Active",
            Some(false) => "Inactive",
            None => "",
        };
        vec![
            self.name.clone(),
            self.role.name().to_string(),
            opt(&self.ip),
            self.mac.map(|m| hex_colon(&m)).unwrap_or_default(),
            status.to_string(),
            self.streams.clone(),
            self.chipset.clone(),
            self.firmware.clone(),
            join(&self.found_via),
            ago(now - self.last_seen),
        ]
    }
}

/// A PTP clock and the grandmaster it advertises.
#[derive(Debug, Clone)]
pub struct PtpClock {
    pub version: Version,
    pub domain: u8,
    pub clock_id: String,
    pub ip: Option<Ipv4Addr>,
    pub is_master: bool,
    pub grandmaster: Option<GrandmasterInfo>,
    pub sync_interval: Option<i8>,
    pub best_master: bool,
    pub last_seen: Instant,
}

impl PtpClock {
    /// True when this clock advertises itself as grandmaster.
    pub fn is_grandmaster(&self) -> bool {
        self.is_master
            && self
                .grandmaster
                .as_ref()
                .is_some_and(|gm| gm.identity == self.clock_id)
    }

    fn state(&self) -> &'static str {
        match (self.best_master, self.is_grandmaster(), self.is_master) {
            (true, _, _) => "Grandmaster",
            (false, true, _) => "Master (passive)",
            (false, false, true) => "Boundary Master",
            _ => "Slave",
        }
    }
}

impl Row for PtpClock {
    const COLUMNS: &'static [&'static str] = &[
        "Version",
        "Domain",
        "Clock ID",
        "IP Address",
        "State",
        "Priority 1",
        "Class",
        "Accuracy",
        "Priority 2",
        "Grandmaster",
        "Steps",
        "Time Source",
        "Sync",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let gm = self.grandmaster.as_ref();
        let field = |f: fn(&GrandmasterInfo) -> String| gm.map(f).unwrap_or_default();
        vec![
            self.version.to_string(),
            self.domain.to_string(),
            self.clock_id.clone(),
            opt(&self.ip),
            self.state().to_string(),
            field(|g| g.priority1.to_string()),
            field(|g| g.clock_class.to_string()),
            field(|g| accuracy(g.accuracy)),
            field(|g| g.priority2.to_string()),
            field(|g| g.identity.clone()),
            field(|g| g.steps_removed.to_string()),
            field(|g| {
                g.time_source
                    .map(time_source)
                    .unwrap_or_default()
                    .to_string()
            }),
            self.sync_interval.map(log_interval).unwrap_or_default(),
            ago(now - self.last_seen),
        ]
    }
    fn highlight(&self) -> bool {
        self.best_master
    }
}

fn log_interval(log2: i8) -> String {
    let secs = 2f64.powi(i32::from(log2));
    if secs < 1.0 {
        format!("{:.0} ms", secs * 1000.0)
    } else {
        format!("{secs:.0} s")
    }
}

fn accuracy(code: u8) -> String {
    const TABLE: [&str; 18] = [
        "25 ns", "100 ns", "250 ns", "1 µs", "2.5 µs", "10 µs", "25 µs", "100 µs", "250 µs",
        "1 ms", "2.5 ms", "10 ms", "25 ms", "100 ms", "250 ms", "1 s", "10 s", "> 10 s",
    ];
    match code {
        0x20..=0x31 => TABLE[usize::from(code - 0x20)].to_string(),
        0xfe => "Unknown".to_string(),
        c => format!("0x{c:02x}"),
    }
}

fn time_source(code: u8) -> &'static str {
    match code {
        0x10 => "Atomic",
        0x20 => "GNSS",
        0x30 => "Radio",
        0x39 => "Serial",
        0x40 => "PTP",
        0x50 => "NTP",
        0x60 => "Manual",
        0xa0 => "Oscillator",
        _ => "Other",
    }
}

/// An Art-Net node.
#[derive(Debug, Clone)]
pub struct ArtNetNode {
    pub node: crate::protocols::artnet::Node,
    pub last_seen: Instant,
}

impl Row for ArtNetNode {
    const COLUMNS: &'static [&'static str] = &[
        "Short Name",
        "Long Name",
        "IP Address",
        "MAC Address",
        "Universes",
        "Firmware",
        "ESTA",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let n = &self.node;
        vec![
            n.short_name.clone(),
            n.long_name.clone(),
            n.ip.to_string(),
            n.mac.clone(),
            join(&n.universes),
            format!("{:#06x}", n.firmware),
            format!("{:#06x}", n.esta_code),
            ago(now - self.last_seen),
        ]
    }
}

/// An sACN source identified by its CID.
#[derive(Debug, Clone)]
pub struct SacnSource {
    pub cid: String,
    pub name: String,
    pub ip: Option<Ipv4Addr>,
    pub universes: BTreeSet<u16>,
    pub priority: Option<u8>,
    pub last_seen: Instant,
}

impl Row for SacnSource {
    const COLUMNS: &'static [&'static str] = &[
        "Source",
        "IP Address",
        "CID",
        "Universes",
        "Priority",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            opt(&self.ip),
            self.cid.clone(),
            join(&self.universes),
            opt(&self.priority),
            ago(now - self.last_seen),
        ]
    }
}

/// DMX traffic for one universe from one source.
#[derive(Debug, Clone, Default)]
pub struct Universe {
    pub protocol: &'static str,
    pub universe: u16,
    pub source: Option<Ipv4Addr>,
    pub meter: Meter,
}

impl Row for Universe {
    const COLUMNS: &'static [&'static str] = &["Protocol", "Universe", "Source", "Packets", "Rate"];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.protocol.to_string(),
            self.universe.to_string(),
            opt(&self.source),
            count(self.meter.packets),
            bitrate(self.meter.bits_per_sec),
        ]
    }
}

/// Something a PosiStageNet server tracks.
#[derive(Debug, Clone)]
pub struct Tracker {
    pub system: String,
    pub server: Ipv4Addr,
    pub id: u16,
    pub name: String,
    pub position: Option<psn::Position>,
    pub last_seen: Instant,
}

impl Row for Tracker {
    const COLUMNS: &'static [&'static str] = &[
        "Tracker",
        "Number",
        "IP Address",
        "System",
        "Position",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            self.id.to_string(),
            self.server.to_string(),
            self.system.clone(),
            self.position.map(psn::describe).unwrap_or_default(),
            ago(now - self.last_seen),
        ]
    }
}

/// A projector or display answering PJLink.
#[derive(Debug, Clone, Default)]
pub struct Projector {
    pub name: String,
    pub manufacturer: String,
    pub model: String,
    pub power: String,
    pub input: String,
    pub lamps: String,
    pub faults: String,
    pub class: String,
    pub firmware: String,
    pub status: &'static str,
    pub asked: Option<Instant>,
}

impl Row for (&Ipv4Addr, &Projector) {
    const COLUMNS: &'static [&'static str] = &[
        "Name",
        "IP Address",
        "Manufacturer",
        "Model",
        "Power",
        "Input",
        "Lamp Hours",
        "Faults",
        "Status",
        "PJLink Class",
        "Firmware",
        "Last Asked",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let (ip, p) = self;
        vec![
            p.name.clone(),
            ip.to_string(),
            p.manufacturer.clone(),
            p.model.clone(),
            p.power.clone(),
            p.input.clone(),
            p.lamps.clone(),
            p.faults.clone(),
            p.status.to_string(),
            p.class.clone(),
            p.firmware.clone(),
            p.asked.map(|t| ago(now - t)).unwrap_or_default(),
        ]
    }
}

/// An application taking part in an Ableton Link session.
#[derive(Debug, Clone)]
pub struct LinkPeer {
    pub id: String,
    pub ip: Ipv4Addr,
    pub session: String,
    pub tempo: Option<f64>,
    pub playing: Option<bool>,
    pub last_seen: Instant,
}

impl Row for LinkPeer {
    const COLUMNS: &'static [&'static str] = &[
        "IP Address",
        "Peer ID",
        "Session ID",
        "Tempo",
        "Transport",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let transport = self.playing.map(|p| if p { "Playing" } else { "Stopped" });
        vec![
            self.ip.to_string(),
            self.id.clone(),
            self.session.clone(),
            tempo(self.tempo),
            transport.unwrap_or_default().to_string(),
            ago(now - self.last_seen),
        ]
    }
}

fn tempo(bpm: Option<f64>) -> String {
    bpm.map(|bpm| format!("{bpm:.2} BPM")).unwrap_or_default()
}

/// A DJ deck whose state is sent over CLX.
#[derive(Debug, Clone)]
pub struct ClxDeck {
    pub sender: Ipv4Addr,
    pub deck: clx::Deck,
    pub last_seen: Instant,
}

impl Row for ClxDeck {
    const COLUMNS: &'static [&'static str] = &[
        "Deck",
        "IP Address",
        "Title",
        "Artist",
        "Tempo",
        "Position",
        "Length",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        let d = &self.deck;
        vec![
            d.number.to_string(),
            self.sender.to_string(),
            opt(&d.title),
            opt(&d.artist),
            tempo(d.bpm),
            d.position.map(minutes).unwrap_or_default(),
            d.length.map(minutes).unwrap_or_default(),
            ago(now - self.last_seen),
        ]
    }
}

/// Formats seconds as `3:07`.
fn minutes(secs: f64) -> String {
    let secs = secs.max(0.0) as u64;
    format!("{}:{:02}", secs / 60, secs % 60)
}

/// An OSCQuery server and where it takes OSC messages.
#[derive(Debug, Clone)]
pub struct OscQueryServer {
    pub name: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub osc_port: u16,
    pub transport: String,
    pub extensions: String,
    /// How many OSC addresses it offers.
    pub methods: Option<usize>,
    pub status: &'static str,
    pub last_seen: Instant,
}

impl Row for OscQueryServer {
    const COLUMNS: &'static [&'static str] = &[
        "Name",
        "IP Address",
        "Port",
        "OSC Port",
        "Transport",
        "OSC Methods",
        "Extensions",
        "Status",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            self.ip.to_string(),
            self.port.to_string(),
            self.osc_port.to_string(),
            self.transport.clone(),
            opt(&self.methods),
            self.extensions.clone(),
            self.status.to_string(),
            ago(now - self.last_seen),
        ]
    }
}

/// A switch or device announcing itself over LLDP.
#[derive(Debug, Clone)]
pub struct LldpNeighbor {
    pub neighbor: crate::protocols::lldp::Neighbor,
    pub source_mac: [u8; 6],
    pub last_seen: Instant,
}

impl Row for LldpNeighbor {
    const COLUMNS: &'static [&'static str] = &[
        "System Name",
        "Chassis ID",
        "Port",
        "Port Description",
        "Mgmt Address",
        "Capabilities",
        "Native VLAN",
        "VLANs",
        "Description",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        let n = &self.neighbor;
        vec![
            n.system_name.clone(),
            n.chassis_id.clone(),
            n.port_id.clone(),
            n.port_description.clone(),
            opt(&n.management_ip),
            n.capabilities.join(", "),
            opt(&n.port_vlan),
            join(
                n.vlans
                    .iter()
                    .map(|(id, name)| format!("{id} {name}").trim().to_string()),
            ),
            n.system_description.clone(),
        ]
    }
}

/// An SNMP agent answering the MIB-II system group.
#[derive(Debug, Clone, Default)]
pub struct SnmpAgent {
    pub ip: Option<Ipv4Addr>,
    pub name: String,
    pub description: String,
    pub object_id: String,
    pub uptime: Option<u64>,
    pub contact: String,
    pub location: String,
}

impl Row for SnmpAgent {
    const COLUMNS: &'static [&'static str] = &[
        "IP Address",
        "sysName",
        "sysDescr",
        "sysObjectID",
        "Uptime",
        "Contact",
        "Location",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            opt(&self.ip),
            self.name.clone(),
            self.description.clone(),
            self.object_id.clone(),
            self.uptime.map(timeticks).unwrap_or_default(),
            self.contact.clone(),
            self.location.clone(),
        ]
    }
}

/// A socket of this computer.
#[derive(Debug, Clone)]
pub struct Connection {
    pub protocol: &'static str,
    pub local: String,
    pub remote: String,
    pub state: String,
    pub pids: String,
}

impl Connection {
    /// The two ends, which tell connections apart.
    pub fn ends(&self) -> (&str, &str, &str) {
        (self.protocol, &self.local, &self.remote)
    }
}

impl Row for Connection {
    const COLUMNS: &'static [&'static str] = &["Protocol", "Local", "Remote", "State", "PID"];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.protocol.to_string(),
            self.local.clone(),
            self.remote.clone(),
            self.state.clone(),
            self.pids.clone(),
        ]
    }
}

/// A port of this computer that a program listens or receives on.
#[derive(Debug, Clone)]
pub struct LocalPort {
    pub transport: Transport,
    pub port: u16,
    pub used_by: String,
    /// AvaScan itself has it.
    pub own: bool,
    pub addresses: BTreeSet<IpAddr>,
    pub pids: BTreeSet<u32>,
}

impl LocalPort {
    pub fn new(transport: Transport, port: u16, used_by: String, own: bool) -> Self {
        Self {
            transport,
            port,
            used_by,
            own,
            addresses: BTreeSet::new(),
            pids: BTreeSet::new(),
        }
    }

    /// Where the port can be reached.
    fn reach(&self) -> String {
        if self.addresses.iter().any(IpAddr::is_unspecified) {
            "All addresses".into()
        } else if self.addresses.iter().all(IpAddr::is_loopback) {
            "This computer only".into()
        } else {
            join(&self.addresses)
        }
    }
}

impl Row for LocalPort {
    const COLUMNS: &'static [&'static str] = &[
        "Port",
        "Protocol",
        "Service",
        "Used By",
        "Reachable At",
        "PID",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.port.to_string(),
            self.transport.name().into(),
            self.transport.usual_service(self.port).into(),
            self.used_by.clone(),
            self.reach(),
            join(&self.pids),
        ]
    }
}

/// Traffic and membership of one IPv4 multicast group.
#[derive(Debug, Clone, Default)]
pub struct MulticastGroup {
    pub group: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub protocol: &'static str,
    pub hint: crate::protocols::media::PayloadHint,
    /// What the group carries, worked out once per second.
    pub content: String,
    pub sources: BTreeSet<Ipv4Addr>,
    pub members: BTreeSet<Ipv4Addr>,
    pub payload_bytes: u64,
    pub meter: Meter,
}

impl MulticastGroup {
    pub fn avg_payload(&self) -> f64 {
        self.payload_bytes as f64 / self.meter.packets.max(1) as f64
    }
}

impl Row for MulticastGroup {
    const COLUMNS: &'static [&'static str] = &[
        "Group",
        "Port",
        "Content",
        "Protocol",
        "Sources",
        "IGMP Members",
        "Packets/s",
        "Avg Size",
        "Rate",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            opt(&self.group),
            opt(&self.port),
            self.content.clone(),
            self.protocol.to_string(),
            join(&self.sources),
            join(&self.members),
            format!("{:.0}", self.meter.packets_per_sec),
            format!("{:.0} B", self.avg_payload()),
            bitrate(self.meter.bits_per_sec),
        ]
    }
}

/// Traffic on one VLAN.
#[derive(Debug, Clone, Default)]
pub struct Vlan {
    pub id: u16,
    pub name: String,
    pub priorities: BTreeSet<u8>,
    pub macs: BTreeSet<[u8; 6]>,
    pub inner_vlans: BTreeSet<u16>,
    pub via_lldp: bool,
    pub meter: Meter,
}

impl Row for Vlan {
    const COLUMNS: &'static [&'static str] = &[
        "VLAN",
        "Name",
        "Priorities (PCP)",
        "Stations",
        "QinQ Inner",
        "Packets",
        "Rate",
        "Seen Via",
    ];
    fn cells(&self, _: Instant) -> Vec<String> {
        let via = match (self.meter.packets > 0, self.via_lldp) {
            (true, true) => "Tagged frames, LLDP",
            (true, false) => "Tagged frames",
            _ => "LLDP",
        };
        vec![
            self.id.to_string(),
            self.name.clone(),
            join(&self.priorities),
            self.macs.len().to_string(),
            join(&self.inner_vlans),
            count(self.meter.packets),
            bitrate(self.meter.bits_per_sec),
            via.to_string(),
        ]
    }
}

/// Traffic statistics for one protocol.
#[derive(Debug, Clone, Default)]
pub struct ProtocolStat {
    pub name: &'static str,
    pub meter: Meter,
    pub share: f64,
}

impl Row for ProtocolStat {
    const COLUMNS: &'static [&'static str] = &["Protocol", "Packets", "Bytes", "Share", "Rate"];
    fn cells(&self, _: Instant) -> Vec<String> {
        vec![
            self.name.to_string(),
            count(self.meter.packets),
            size(self.meter.bytes),
            format!("{:.1} %", self.share * 100.0),
            bitrate(self.meter.bits_per_sec),
        ]
    }
}

/// A line of the activity log.
#[derive(Debug, Clone)]
pub struct Event {
    /// Grows with every line.
    pub id: u64,
    pub at: Instant,
    pub level: &'static str,
    pub message: String,
}

impl Row for Event {
    const COLUMNS: &'static [&'static str] = &["Time", "Level", "Message"];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            format!("{} ago", ago(now - self.at)),
            self.level.to_string(),
            self.message.clone(),
        ]
    }
    fn highlight(&self) -> bool {
        self.level == "Warning"
    }
}

/// A device seen talking DHCP, as a client of any server (ours included).
#[derive(Debug, Clone)]
pub struct DhcpClient {
    pub mac: [u8; 6],
    pub hostname: String,
    pub vendor: String,
    pub last_message: &'static str,
    pub address: Option<Ipv4Addr>,
    pub server: Option<Ipv4Addr>,
    pub state: &'static str,
    pub last_seen: Instant,
}

impl Row for DhcpClient {
    const COLUMNS: &'static [&'static str] = &[
        "MAC Address",
        "Hostname",
        "Vendor Class",
        "State",
        "Address",
        "DHCP Server",
        "Last Message",
        "Last Seen",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            hex_colon(&self.mac),
            self.hostname.clone(),
            self.vendor.clone(),
            self.state.to_string(),
            opt(&self.address),
            opt(&self.server),
            self.last_message.to_string(),
            ago(now - self.last_seen),
        ]
    }
    /// Devices nobody answers are the ones to look at.
    fn highlight(&self) -> bool {
        self.state == "Waiting"
    }
}

/// A device on the DHCP server's network: a host the scan found there, a
/// DHCP client asking for an address on it, or both when their MACs match.
#[derive(Debug, Clone)]
pub struct NetworkDevice {
    pub ip: Option<Ipv4Addr>,
    pub mac: Option<[u8; 6]>,
    pub name: String,
    /// The client's DHCP state, empty for a host never seen asking for an address.
    pub dhcp: &'static str,
    pub sources: BTreeSet<&'static str>,
    pub silence: Duration,
    pub links: Vec<Link>,
}

impl NetworkDevice {
    pub fn new(host: Option<&Host>, client: Option<&DhcpClient>) -> Self {
        let mut sources = host.map(|h| h.sources.clone()).unwrap_or_default();
        if client.is_some() {
            sources.insert("DHCP");
        }
        let name = host
            .and_then(|h| h.names.best())
            .or(client.map(|c| c.hostname.as_str()))
            .filter(|name| !name.is_empty())
            .map(str::to_string)
            .or_else(|| host.map(Host::display_name))
            .unwrap_or_default();
        let now = Instant::now();
        let silence = [
            host.map(|h| h.silence(now)),
            client.map(|c| now.saturating_duration_since(c.last_seen)),
        ]
        .into_iter()
        .flatten()
        .min()
        .unwrap_or_default();
        Self {
            ip: host.map(|h| h.ip).or_else(|| client?.address),
            mac: host.and_then(|h| h.mac).or(client.map(|c| c.mac)),
            name,
            dhcp: client.map_or("", |c| c.state),
            sources,
            silence,
            links: host.map(|h| h.links.clone()).unwrap_or_default(),
        }
    }
}

impl Row for NetworkDevice {
    const OPENS: bool = true;
    const COLUMNS: &'static [&'static str] = &[
        "IP Address",
        "MAC Address",
        "Name",
        "DHCP",
        "Found Via",
        "Last Seen",
    ];
    fn cells(&self, _now: Instant) -> Vec<String> {
        vec![
            opt(&self.ip),
            self.mac.map(|m| hex_colon(&m)).unwrap_or_default(),
            self.name.clone(),
            self.dhcp.to_string(),
            join(&self.sources),
            ago(self.silence),
        ]
    }
    fn highlight(&self) -> bool {
        self.dhcp == "Waiting"
    }
    fn links(&self) -> Vec<Link> {
        self.links.clone()
    }
}

/// A device found through a vendor-specific protocol.
#[derive(Debug, Clone)]
pub struct VendorDevice {
    pub protocol: &'static str,
    pub name: String,
    pub kind: String,
    pub ip: Option<Ipv4Addr>,
    pub id: String,
    pub last_seen: Instant,
}

impl Row for VendorDevice {
    const COLUMNS: &'static [&'static str] =
        &["Device", "Identifier", "Type", "IP Address", "Last Seen"];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.name.clone(),
            self.id.clone(),
            self.kind.clone(),
            opt(&self.ip),
            ago(now - self.last_seen),
        ]
    }
}

/// A problem found on the network, such as an address conflict or a loop.
#[derive(Debug, Clone)]
pub struct Issue {
    pub severity: &'static str,
    pub problem: &'static str,
    pub subject: String,
    pub detail: String,
    pub since: Instant,
}

impl Row for Issue {
    const COLUMNS: &'static [&'static str] = &[
        "Severity",
        "Problem",
        "Subject",
        "Details",
        "What to Do",
        "Since",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.severity.to_string(),
            self.problem.to_string(),
            self.subject.clone(),
            self.detail.clone(),
            crate::diagnostics::advice(self.problem).to_string(),
            format!("{} ago", ago(now - self.since)),
        ]
    }
    fn highlight(&self) -> bool {
        self.severity == crate::diagnostics::ERROR
    }
}

/// How a device differs from the known good state of its network.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    New,
    Missing,
    Changed,
}

impl ChangeKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Missing => "Missing",
            Self::Changed => "Changed",
        }
    }
}

/// A device that is not as in the known good state of its network.
#[derive(Debug, Clone)]
pub struct Change {
    pub kind: ChangeKind,
    pub ip: Ipv4Addr,
    pub name: String,
    pub mac: Option<[u8; 6]>,
    pub details: String,
    pub since: Instant,
}

impl Change {
    pub fn new(kind: ChangeKind, host: &Host, details: String) -> Self {
        Self {
            kind,
            ip: host.ip,
            name: host.display_name(),
            mac: host.mac,
            details,
            since: Instant::now(),
        }
    }

    /// The device in a message: its name, if it has one, and address.
    pub fn subject(&self) -> String {
        if self.name.is_empty() {
            self.ip.to_string()
        } else {
            format!("{} ({})", self.name, self.ip)
        }
    }
}

impl Row for Change {
    const COLUMNS: &'static [&'static str] = &[
        "Change",
        "IP Address",
        "Name",
        "MAC Address",
        "Details",
        "Since",
    ];
    fn cells(&self, now: Instant) -> Vec<String> {
        vec![
            self.kind.label().to_string(),
            self.ip.to_string(),
            self.name.clone(),
            self.mac.map(|m| hex_colon(&m)).unwrap_or_default(),
            self.details.clone(),
            format!("{} ago", ago(now - self.since)),
        ]
    }
    fn highlight(&self) -> bool {
        self.kind == ChangeKind::Missing
    }
}
