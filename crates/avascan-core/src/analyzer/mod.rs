//! Packet analyzer: records the traffic of one device while a scan is
//! capturing, decodes it layer by layer and searches headers and payload.
//!
//! Nothing is recorded until a device is chosen, so the analyzer costs
//! nothing while it is closed. Everything it keeps is bounded.

mod application;
mod checks;
mod dissect;
mod search;

pub use dissect::{Field, Layer};
pub use search::{Query, Scope};

use crate::protocols::frame;
use crate::util;
use checks::Tracker;
use search::Matcher;
use serde::Serialize;
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

/// Most packets kept; older ones make room for new ones.
const MAX_PACKETS: usize = 20_000;
/// Most packet bytes kept.
const MAX_BYTES: usize = 32 << 20;
/// Most rows handed to the user interface at once: the newest matches.
const MAX_ROWS: usize = 1_000;
/// Start of a pcap file: magic number, version 2.4, time zone, accuracy,
/// longest packet, and Ethernet as the link type.
const PCAP_HEADER: [u32; 6] = [0xa1b2_c3d4, 0x0004_0002, 0, 0, 65_535, 1];
const ETHERTYPE_ARP: u16 = 0x0806;

/// The device whose traffic is recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Target {
    ip: Ipv4Addr,
    mac: Option<[u8; 6]>,
}

impl Target {
    /// True for frames to or from the device. IPv4 packets are matched by
    /// address, ARP by the addresses it names, anything else by MAC address.
    fn matches(&self, data: &[u8]) -> bool {
        let Some(frame) = frame::parse(data) else {
            return false;
        };
        if let Some(ip) = frame.ipv4() {
            return ip.src == self.ip || ip.dst == self.ip;
        }
        let arp = |offset| {
            frame.ethertype == ETHERTYPE_ARP && util::ipv4(frame.payload, offset) == Some(self.ip)
        };
        let mac = |mac| self.mac == Some(mac);
        arp(14) || arp(24) || mac(frame.src_mac) || mac(frame.dst_mac)
    }
}

/// One line of the packet list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Summary {
    pub source: String,
    pub destination: String,
    pub protocol: &'static str,
    pub info: String,
    /// True when `info` quotes the payload instead of describing headers.
    pub quotes_payload: bool,
}

/// A recorded packet.
struct Packet {
    id: u64,
    /// Capture timestamp.
    at: Duration,
    /// Length on the wire; `data` may be cut short by the capture length.
    wire_len: u32,
    data: Box<[u8]>,
    summary: Summary,
    /// Where the innermost payload starts in `data`.
    payload: usize,
    problems: Vec<String>,
}

#[derive(Default)]
struct Recorder {
    target: Option<Target>,
    paused: bool,
    packets: VecDeque<Arc<Packet>>,
    bytes: usize,
    next_id: u64,
    /// Packets that had to make room for newer ones.
    dropped: u64,
    tracker: Tracker,
}

impl Recorder {
    fn clear(&mut self) {
        self.packets.clear();
        self.bytes = 0;
        self.dropped = 0;
        self.tracker = Tracker::default();
    }

    fn record(&mut self, at: Duration, wire_len: u32, data: &[u8]) {
        let mut dissection = dissect::dissect(data);
        let sequence = dissection.sequence.take();
        dissection
            .problems
            .extend(sequence.and_then(|s| self.tracker.observe(s)));
        self.next_id += 1;
        self.bytes += data.len();
        self.packets.push_back(Arc::new(Packet {
            id: self.next_id,
            at,
            wire_len,
            data: data.into(),
            summary: dissection.summary,
            payload: dissection.payload,
            problems: dissection.problems,
        }));
        while self.packets.len() > MAX_PACKETS || self.bytes > MAX_BYTES {
            let Some(oldest) = self.packets.pop_front() else {
                break;
            };
            self.bytes -= oldest.data.len();
            self.dropped += 1;
        }
    }
}

/// A row of the packet list, as shown in the user interface.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketRow {
    pub id: u64,
    /// Seconds since the oldest packet still kept.
    pub time: f64,
    pub source: String,
    pub destination: String,
    pub protocol: &'static str,
    pub length: u32,
    pub info: String,
    /// What is wrong with the packet; empty when nothing is.
    pub problems: Vec<String>,
}

/// The packets matching a query, and the state of the recording.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketList {
    pub target: Option<Ipv4Addr>,
    pub paused: bool,
    /// Packets kept, matching or not.
    pub recorded: usize,
    /// Packets that had to make room for newer ones.
    pub dropped: u64,
    /// Packets kept that have a problem.
    pub problems: usize,
    /// Packets matching the query; `rows` holds the newest of them.
    pub matched: usize,
    pub rows: Vec<PacketRow>,
}

/// One packet in full.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PacketDetail {
    pub row: PacketRow,
    pub layers: Vec<Layer>,
    /// Where the innermost payload starts in `bytes`.
    pub payload: usize,
    /// The captured bytes as lowercase hex.
    pub bytes: String,
}

/// Records and decodes the traffic of one device.
#[derive(Default)]
pub struct Analyzer {
    /// Mirrors "a target is set and recording is not paused", so the capture
    /// thread only takes the lock when there is something to record.
    recording: AtomicBool,
    recorder: Mutex<Recorder>,
}

impl Analyzer {
    fn lock(&self) -> MutexGuard<'_, Recorder> {
        self.recorder.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sync(&self, recorder: &Recorder) {
        let recording = recorder.target.is_some() && !recorder.paused;
        self.recording.store(recording, Ordering::Relaxed);
    }

    /// Starts recording the device at `ip` (also matched by `mac` when known),
    /// or stops and forgets everything when `ip` is `None`.
    pub fn focus(&self, ip: Option<Ipv4Addr>, mac: Option<[u8; 6]>) {
        let mut recorder = self.lock();
        let target = ip.map(|ip| Target { ip, mac });
        if recorder.target.map(|t| t.ip) != ip {
            recorder.clear();
            recorder.paused = false;
        }
        recorder.target = target;
        self.sync(&recorder);
    }

    /// Pauses or resumes recording, keeping what was recorded.
    pub fn pause(&self, paused: bool) {
        let mut recorder = self.lock();
        recorder.paused = paused;
        self.sync(&recorder);
    }

    /// Forgets the recorded packets.
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// Offers a captured frame; it is kept when it belongs to the device.
    pub fn offer(&self, at: Duration, wire_len: u32, data: &[u8]) {
        if !self.recording.load(Ordering::Relaxed) {
            return;
        }
        let mut recorder = self.lock();
        if !recorder.paused && recorder.target.is_some_and(|t| t.matches(data)) {
            recorder.record(at, wire_len, data);
        }
    }

    /// The newest packets matching `query`.
    pub fn list(&self, query: &Query) -> PacketList {
        // Search a copy of the list, so a slow search never holds up capture.
        let (packets, mut list) = {
            let recorder = self.lock();
            let list = PacketList {
                target: recorder.target.map(|t| t.ip),
                paused: recorder.paused,
                recorded: recorder.packets.len(),
                dropped: recorder.dropped,
                ..Default::default()
            };
            (Vec::from_iter(recorder.packets.iter().cloned()), list)
        };
        let start = packets.first().map_or(Duration::ZERO, |p| p.at);
        let matcher = Matcher::new(query);
        let matching: Vec<_> = packets.iter().filter(|p| matcher.matches(p)).collect();
        list.problems = packets.iter().filter(|p| !p.problems.is_empty()).count();
        list.matched = matching.len();
        let newest = &matching[matching.len().saturating_sub(MAX_ROWS)..];
        list.rows = newest.iter().map(|p| row(p, start)).collect();
        list
    }

    /// Every packet kept, as a pcap file other tools can read.
    pub fn pcap(&self) -> Vec<u8> {
        let packets = Vec::from_iter(self.lock().packets.iter().cloned());
        let mut file = Vec::new();
        for field in PCAP_HEADER {
            file.extend(field.to_le_bytes());
        }
        for packet in packets {
            let fields = [
                packet.at.as_secs() as u32,
                packet.at.subsec_micros(),
                packet.data.len() as u32,
                packet.wire_len,
            ];
            fields.iter().for_each(|f| file.extend(f.to_le_bytes()));
            file.extend_from_slice(&packet.data);
        }
        file
    }

    /// The packet with this id, decoded, unless it has made room for newer ones.
    pub fn detail(&self, id: u64) -> Option<PacketDetail> {
        let (packet, start) = {
            let recorder = self.lock();
            let at = recorder.packets.partition_point(|p| p.id < id);
            let packet = recorder.packets.get(at).filter(|p| p.id == id)?.clone();
            (packet, recorder.packets.front()?.at)
        };
        Some(PacketDetail {
            row: row(&packet, start),
            layers: dissect::dissect(&packet.data).layers,
            payload: packet.payload,
            bytes: crate::util::hex(&packet.data),
        })
    }
}

fn row(packet: &Packet, start: Duration) -> PacketRow {
    PacketRow {
        id: packet.id,
        time: packet.at.saturating_sub(start).as_secs_f64(),
        source: packet.summary.source.clone(),
        destination: packet.summary.destination.clone(),
        protocol: packet.summary.protocol,
        length: packet.wire_len,
        info: packet.summary.info.clone(),
        problems: packet.problems.clone(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const DEVICE: [u8; 4] = [10, 0, 0, 7];
    const DEVICE_MAC: [u8; 6] = [0, 0x1d, 0xc1, 1, 2, 3];

    /// An Ethernet frame carrying UDP from the device to `dst`.
    pub fn udp_frame(dst: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0x01, 0x00, 0x5e, 0, 1, 0x81];
        f.extend_from_slice(&DEVICE_MAC);
        f.extend_from_slice(&[0x08, 0x00]);
        let total = (28 + payload.len()) as u16;
        let mut ip = vec![0x45, 0xb8, 0, 0, 0, 1, 0x40, 0, 64, 17, 0, 0];
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&DEVICE);
        ip.extend_from_slice(&dst);
        let checksum = !checks::internet_sum(&ip);
        ip[10..12].copy_from_slice(&checksum.to_be_bytes());
        f.extend(ip);
        f.extend_from_slice(&src_port.to_be_bytes());
        f.extend_from_slice(&dst_port.to_be_bytes());
        f.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(payload);
        f
    }

    fn analyzer() -> Analyzer {
        let analyzer = Analyzer::default();
        analyzer.focus(Some(DEVICE.into()), Some(DEVICE_MAC));
        analyzer
    }

    #[test]
    fn records_only_the_chosen_device() {
        let analyzer = analyzer();
        let mut other = udp_frame([10, 0, 0, 9], 40_000, 40_000, b"hello");
        analyzer.offer(Duration::from_secs(1), 60, &other);
        other[6..12].copy_from_slice(&[9; 6]);
        other[26..30].copy_from_slice(&[10, 0, 0, 8]);
        analyzer.offer(Duration::from_secs(2), 60, &other);
        let list = analyzer.list(&Query::default());
        assert_eq!((list.recorded, list.rows.len()), (1, 1));
        assert_eq!(list.rows[0].source, "10.0.0.7");
        assert_eq!(list.rows[0].destination, "10.0.0.9");
    }

    #[test]
    fn records_layer_two_frames_by_mac() {
        let analyzer = analyzer();
        let mut lldp = vec![0x01, 0x80, 0xc2, 0, 0, 0x0e];
        lldp.extend_from_slice(&DEVICE_MAC);
        lldp.extend_from_slice(&[0x88, 0xcc, 0, 0]);
        analyzer.offer(Duration::ZERO, 60, &lldp);
        assert_eq!(analyzer.list(&Query::default()).rows[0].protocol, "LLDP");
    }

    #[test]
    fn nothing_is_recorded_without_a_device_or_while_paused() {
        let analyzer = Analyzer::default();
        let frame = udp_frame([10, 0, 0, 9], 40_000, 40_000, b"hello");
        analyzer.offer(Duration::ZERO, 60, &frame);
        analyzer.focus(Some(DEVICE.into()), None);
        analyzer.pause(true);
        analyzer.offer(Duration::ZERO, 60, &frame);
        assert_eq!(analyzer.list(&Query::default()).recorded, 0);
        analyzer.pause(false);
        analyzer.offer(Duration::ZERO, 60, &frame);
        assert_eq!(analyzer.list(&Query::default()).recorded, 1);
        analyzer.focus(None, None);
        assert_eq!(analyzer.list(&Query::default()).recorded, 0);
    }

    #[test]
    fn writes_a_pcap_file() {
        let analyzer = analyzer();
        let frame = udp_frame([10, 0, 0, 9], 40_000, 40_000, b"hello");
        analyzer.offer(Duration::from_micros(3_000_007), 60, &frame);
        let file = analyzer.pcap();
        assert_eq!(file[..8], [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]);
        assert_eq!(file[24..32], [3, 0, 0, 0, 7, 0, 0, 0]);
        assert_eq!(file[40..], frame);
    }

    #[test]
    fn old_packets_make_room_and_details_decode() {
        let analyzer = analyzer();
        let frame = udp_frame([10, 0, 0, 9], 40_000, 40_000, b"hello");
        for i in 0..MAX_PACKETS as u64 + 5 {
            analyzer.offer(Duration::from_millis(i), 60, &frame);
        }
        let list = analyzer.list(&Query::default());
        assert_eq!((list.recorded, list.dropped), (MAX_PACKETS, 5));
        assert_eq!(list.rows.len(), MAX_ROWS);
        assert!(analyzer.detail(1).is_none());
        let detail = analyzer.detail(list.rows[0].id).unwrap();
        assert_eq!(detail.layers.len(), 3);
        assert_eq!(&detail.bytes[detail.payload * 2..], "68656c6c6f");
    }
}
