//! Decodes a captured frame layer by layer, down to the AV, lighting and
//! timing protocols AvaScan knows, and notes what is wrong with it.

use super::application::{
    ableton_link, announcement, art_net, clx_deck, dhcp_message, dns_message, lldp_neighbor, ntp,
    open_sound_control, ptp_message, rtmp_command, rtp, rtsp_message, spanning_tree, srt_packet,
    stage_tracking, streaming_acn, stun_message, text,
};
use super::checks::{self, Sequence};
use super::Summary;
use crate::protocols::frame::{self, Frame, Ipv4};
use crate::protocols::{lldp, ptp, stp};
use crate::util::{be16, be32, bytes, hex_colon, join, truncate};
use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const RTP_NAME: &str = "RTP (AES67/ST 2110)";
/// Longest text taken from a packet into a field or the packet list.
const MAX_TEXT: usize = 200;

/// One decoded value, such as "TTL: 64".
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Field {
    pub name: &'static str,
    pub value: String,
}

/// One protocol header and the bytes it covers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Layer {
    pub title: &'static str,
    pub start: usize,
    pub end: usize,
    pub fields: Vec<Field>,
}

impl Layer {
    pub fn new(title: &'static str, start: usize, len: usize) -> Self {
        Self {
            title,
            start,
            end: start + len,
            fields: Vec::new(),
        }
    }

    pub fn field(&mut self, name: &'static str, value: impl ToString) -> &mut Self {
        let value = truncate(value.to_string(), MAX_TEXT);
        self.fields.push(Field { name, value });
        self
    }

    /// Adds the field when there is a value for it.
    pub fn optional(&mut self, name: &'static str, value: Option<impl ToString>) -> &mut Self {
        if let Some(value) = value {
            self.field(name, value);
        }
        self
    }
}

/// Everything decoded from one frame.
#[derive(Debug, Default)]
pub struct Dissection {
    pub summary: Summary,
    pub layers: Vec<Layer>,
    /// Where the innermost payload starts.
    pub payload: usize,
    pub problems: Vec<String>,
    /// The packet's place in its TCP connection or RTP stream.
    pub sequence: Option<Sequence>,
}

impl Dissection {
    pub fn info(&mut self, info: impl Into<String>) {
        self.summary.info = truncate(info.into(), MAX_TEXT);
    }

    pub fn problem(&mut self, problem: impl Into<String>) {
        self.problems.push(problem.into());
    }

    /// Notes a packet too damaged to decode further.
    pub fn malformed(&mut self, what: &str) {
        self.info(what);
        self.problem(what);
    }

    /// Adds a decoded header and moves the payload past it.
    pub fn push(&mut self, layer: Layer) {
        self.payload = layer.end;
        self.layers.push(layer);
    }
}

/// Decodes an Ethernet frame as captured.
pub fn dissect(data: &[u8]) -> Dissection {
    let mut d = Dissection::default();
    let Some(frame) = frame::parse(data) else {
        d.summary.protocol = "Ethernet";
        d.malformed("Frame too short for an Ethernet header");
        return d;
    };
    let start = data.len() - frame.payload.len();
    d.summary = Summary {
        source: hex_colon(&frame.src_mac),
        destination: hex_colon(&frame.dst_mac),
        protocol: frame::classify(&frame),
        ..Default::default()
    };
    d.push(ethernet(&frame, start));
    match frame.ethertype {
        ETHERTYPE_IPV4 => ipv4(&mut d, &frame, start),
        ETHERTYPE_ARP => arp(&mut d, frame.payload, start),
        ETHERTYPE_IPV6 => ipv6(&mut d, frame.payload, start),
        lldp::ETHERTYPE => lldp_neighbor(&mut d, frame.payload, start),
        ptp::ETHERTYPE => ptp_message(&mut d, frame.payload, start),
        _ if frame.dst_mac == stp::BRIDGE_GROUP => spanning_tree(&mut d, frame.payload, start),
        _ => {}
    }
    if d.summary.info.is_empty() {
        d.info(format!("{} bytes", data.len() - d.payload));
    }
    d
}

fn ethernet(frame: &Frame, len: usize) -> Layer {
    let mut layer = Layer::new("Ethernet", 0, len);
    layer
        .field("Destination", describe_mac(frame.dst_mac))
        .field("Source", hex_colon(&frame.src_mac));
    for (name, tag) in [("VLAN", frame.outer_vlan), ("Inner VLAN", frame.inner_vlan)] {
        layer.optional(
            name,
            tag.map(|t| format!("{} (priority {})", t.id, t.priority)),
        );
    }
    let kind = if frame.ethertype <= 1500 {
        "Length"
    } else {
        "EtherType"
    };
    layer.field(kind, format!("0x{:04x}", frame.ethertype));
    layer
}

fn describe_mac(mac: [u8; 6]) -> String {
    let kind = match mac {
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff] => " (broadcast)",
        [first, ..] if first & 1 == 1 => " (multicast)",
        _ => "",
    };
    hex_colon(&mac) + kind
}

fn arp(d: &mut Dissection, p: &[u8], start: usize) {
    let (Some(operation), Some(sender_mac), Some(sender), Some(target_mac), Some(target)) = (
        be16(p, 6),
        bytes::<6>(p, 8),
        bytes::<4>(p, 14).map(Ipv4Addr::from),
        bytes::<6>(p, 18),
        bytes::<4>(p, 24).map(Ipv4Addr::from),
    ) else {
        return d.malformed("Malformed ARP packet");
    };
    d.info(match operation {
        _ if sender == target => format!("Announcement: {sender} is at {}", hex_colon(&sender_mac)),
        1 if sender.is_unspecified() => format!("Probe: is {target} in use?"),
        1 => format!("Who has {target}? Tell {sender}"),
        2 => format!("{sender} is at {}", hex_colon(&sender_mac)),
        _ => format!("Operation {operation}"),
    });
    let mut layer = Layer::new("ARP", start, 28);
    layer
        .field(
            "Operation",
            if operation == 1 { "Request" } else { "Reply" },
        )
        .field("Sender MAC", hex_colon(&sender_mac))
        .field("Sender IP", sender)
        .field("Target MAC", hex_colon(&target_mac))
        .field("Target IP", target);
    d.push(layer);
}

fn ipv4(d: &mut Dissection, frame: &Frame, start: usize) {
    let p = frame.payload;
    let (Some(ip), Some(flags)) = (frame.ipv4(), be16(p, 6)) else {
        return d.malformed("Malformed IPv4 header");
    };
    // `frame.ipv4()` has checked that the whole header is there.
    let header = &p[..usize::from(p[0] & 0x0f) * 4];
    d.summary.source = ip.src.to_string();
    d.summary.destination = ip.dst.to_string();

    let (more_fragments, fragment_offset) = (flags & 0x2000 != 0, usize::from(flags & 0x1fff) * 8);
    let checksum = be16(header, 10).unwrap_or(0);
    // Senders that leave the checksum to their network card show zero here.
    let checksum_ok = checksum == 0 || checks::internet_sum(header) == 0xffff;
    let total_len = usize::from(be16(header, 2).unwrap_or(0));
    let mut layer = Layer::new("IPv4", start, header.len());
    layer
        .field("Source", ip.src)
        .field("Destination", describe_ip(ip.dst))
        .field(
            "Protocol",
            format!("{} ({})", ip_protocol(ip.protocol), ip.protocol),
        )
        .field("TTL", header[8])
        .field("DSCP", dscp(header[1] >> 2))
        .field("Total length", total_len)
        .field(
            "Identification",
            format!("0x{:04x}", be16(header, 4).unwrap_or(0)),
        )
        .field("Flags", ip_flags(flags))
        .field("Fragment offset", fragment_offset)
        .field(
            "Header checksum",
            format!(
                "0x{checksum:04x} ({})",
                if checksum_ok { "correct" } else { "wrong" }
            ),
        );
    d.push(layer);

    if !checksum_ok {
        d.problem("IPv4 header checksum is wrong");
    }
    if more_fragments || fragment_offset > 0 {
        d.problem("Fragmented IP packet (AV devices should never fragment)");
    }
    if fragment_offset > 0 {
        return d.info(format!("IP fragment at offset {fragment_offset}"));
    }
    let start = d.payload;
    match ip.protocol {
        1 => icmp(d, ip.payload, start),
        2 => igmp(d, &ip, start),
        6 => tcp(d, &ip, start, total_len.saturating_sub(header.len())),
        17 => udp(d, &ip, start),
        _ => {}
    }
}

fn describe_ip(ip: Ipv4Addr) -> String {
    let kind = match ip {
        _ if ip.is_broadcast() => " (broadcast)",
        _ if ip.is_multicast() => " (multicast)",
        _ => "",
    };
    ip.to_string() + kind
}

fn ip_protocol(protocol: u8) -> &'static str {
    match protocol {
        1 => "ICMP",
        2 => "IGMP",
        6 => "TCP",
        17 => "UDP",
        89 => "OSPF",
        112 => "VRRP",
        _ => "Other",
    }
}

fn ip_flags(flags: u16) -> String {
    let names = [(0x4000, "Don't fragment"), (0x2000, "More fragments")];
    let set = join(
        names
            .iter()
            .filter(|(bit, _)| flags & bit != 0)
            .map(|(_, name)| *name),
    );
    if set.is_empty() {
        "None".into()
    } else {
        set
    }
}

/// Names a DiffServ code point the way QoS settings of AV gear do.
fn dscp(value: u8) -> String {
    let name = match value {
        0 => "Best effort",
        46 => "EF",
        48 => "CS6",
        56 => "CS7",
        _ if value.is_multiple_of(8) => return format!("{value} (CS{})", value / 8),
        _ if value.is_multiple_of(2) && (10..=38).contains(&value) => {
            return format!("{value} (AF{}{})", value / 8, value % 8 / 2);
        }
        _ => return value.to_string(),
    };
    format!("{value} ({name})")
}

fn icmp(d: &mut Dissection, p: &[u8], start: usize) {
    let (Some(&kind), Some(&code)) = (p.first(), p.get(1)) else {
        return d.malformed("Truncated ICMP message");
    };
    let name = match (kind, code) {
        (0, _) => "Echo reply",
        (3, 0) => "Destination network unreachable",
        (3, 1) => "Destination host unreachable",
        (3, 3) => "Destination port unreachable",
        (3, 4) => "Fragmentation needed but not allowed",
        (3, _) => "Destination unreachable",
        (5, _) => "Redirect",
        (8, _) => "Echo request",
        (11, _) => "Time to live exceeded",
        (12, _) => "Parameter problem",
        _ => "ICMP message",
    };
    let mut layer = Layer::new("ICMP", start, p.len().min(8));
    layer
        .field("Type", format!("{kind} ({name})"))
        .field("Code", code);
    if matches!(kind, 0 | 8) {
        layer
            .optional("Identifier", be16(p, 4))
            .optional("Sequence", be16(p, 6));
        d.info(format!("{name}, sequence {}", be16(p, 6).unwrap_or(0)));
    } else {
        d.info(name);
    }
    if matches!(kind, 3 | 5 | 11 | 12) {
        d.problem(format!("ICMP error: {name}"));
    }
    d.push(layer);
}

fn igmp(d: &mut Dissection, ip: &Ipv4, start: usize) {
    let Some(&kind) = ip.payload.first() else {
        return d.malformed("Truncated IGMP message");
    };
    let name = match kind {
        0x11 => "Membership query",
        0x12 => "Membership report (v1)",
        0x16 => "Membership report (v2)",
        0x17 => "Leave group",
        0x22 => "Membership report (v3)",
        _ => "IGMP message",
    };
    let groups = ip.igmp_memberships();
    let describe = |joined| {
        join(
            groups
                .iter()
                .filter(|(_, j)| *j == joined)
                .map(|(group, _)| group),
        )
    };
    let (joined, left) = (describe(true), describe(false));
    let mut layer = Layer::new("IGMP", start, ip.payload.len());
    layer.field("Type", format!("0x{kind:02x} ({name})"));
    if kind == 0x11 {
        let group = bytes::<4>(ip.payload, 4)
            .map(Ipv4Addr::from)
            .filter(|g| !g.is_unspecified());
        layer.field(
            "Group",
            group.map_or("All groups".into(), |g| g.to_string()),
        );
    }
    let mut info = name.to_string();
    for (label, groups) in [("Joins", joined), ("Leaves", left)] {
        if !groups.is_empty() {
            info += &format!(", {} {groups}", label.to_lowercase());
            layer.field(label, groups);
        }
    }
    d.info(info);
    d.push(layer);
}

/// `declared` is the size of the segment according to the IP header: capture
/// cuts long segments short, and the sequence numbers must still add up.
fn tcp(d: &mut Dissection, ip: &Ipv4, start: usize, declared: usize) {
    let p = ip.payload;
    let header_len = p.get(12).map_or(0, |b| usize::from(b >> 4) * 4);
    let (Some(src_port), Some(dst_port), Some(number), Some(ack), Some(window), Some(data)) = (
        be16(p, 0),
        be16(p, 2),
        be32(p, 4),
        be32(p, 8),
        be16(p, 14),
        p.get(header_len.max(20)..),
    ) else {
        return d.malformed("Malformed TCP header");
    };
    let data_len = declared
        .saturating_sub(p.len() - data.len())
        .max(data.len());
    let flags = p[13];
    let flag = |bit: u8| flags & bit != 0;
    let (fin, syn, reset) = (flag(0x01), flag(0x02), flag(0x04));
    let names = [
        (0x02, "SYN"),
        (0x01, "FIN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
    ];
    let flag_names = join(
        names
            .iter()
            .filter(|(bit, _)| flag(*bit))
            .map(|(_, name)| *name),
    );

    let mut layer = Layer::new("TCP", start, header_len.max(20));
    layer
        .field("Source port", src_port)
        .field("Destination port", dst_port)
        .field("Sequence number", number)
        .field("Acknowledgement", ack)
        .field("Flags", &flag_names)
        .field("Window", window)
        .field("Data", format!("{data_len} bytes"));
    d.push(layer);
    d.info(format!(
        "{src_port} → {dst_port} [{flag_names}] Seq={number} Ack={ack} Win={window} Len={data_len}"
    ));

    if reset {
        d.problem("TCP connection reset");
    } else if window == 0 && !syn {
        d.problem("TCP zero window (the receiver cannot keep up)");
    }
    d.sequence = Some(Sequence::Tcp {
        flow: (ip.src, src_port, ip.dst, dst_port),
        number,
        len: data_len as u32 + u32::from(syn) + u32::from(fin),
        syn,
    });
    let start = d.payload;
    match d.summary.protocol {
        "RTMP" => rtmp_command(d, data, start),
        "RTSP" => rtsp_message(d, data),
        _ => text(d, data),
    }
}

fn udp(d: &mut Dissection, ip: &Ipv4, start: usize) {
    let (Some(udp), Some(length), Some(checksum)) =
        (ip.udp(), be16(ip.payload, 4), be16(ip.payload, 6))
    else {
        return d.malformed("Truncated UDP header");
    };
    let mut layer = Layer::new("UDP", start, 8);
    layer
        .field("Source port", udp.src_port)
        .field("Destination port", udp.dst_port)
        .field("Length", length)
        .field("Checksum", format!("0x{checksum:04x}"));
    d.push(layer);
    d.info(format!(
        "{} → {}, {} bytes",
        udp.src_port,
        udp.dst_port,
        udp.payload.len()
    ));

    let start = d.payload;
    let port = |port| udp.src_port == port || udp.dst_port == port;
    match d.summary.protocol {
        "PTP" => ptp_message(d, udp.payload, start),
        "Art-Net" => art_net(d, udp.payload, start),
        "sACN" => streaming_acn(d, udp.payload, start),
        "DHCP" => dhcp_message(d, udp.payload, start),
        "mDNS" | "DNS" | "LLMNR" => dns_message(d, udp.payload, start),
        "SAP" => announcement(d, udp.payload, start),
        "NTP" => ntp(d, udp.payload, start),
        "PosiStageNet" => stage_tracking(d, udp.payload, start),
        "Ableton Link" => ableton_link(d, udp.payload, start),
        "CLX" => clx_deck(d, udp.payload, start),
        "OSC" => open_sound_control(d, udp.payload, start),
        "SRT" => srt_packet(d, udp.payload, start),
        "STUN (WebRTC)" => stun_message(d, udp.payload, start),
        RTP_NAME => rtp(d, ip, &udp, start),
        // Protocols that talk in lines of text: SSDP, SIP, syslog and the like.
        _ if !port(0) => text(d, udp.payload),
        _ => {}
    }
}

fn ipv6(d: &mut Dissection, p: &[u8], start: usize) {
    let (Some(src), Some(dst), Some(&next), Some(&hops)) =
        (bytes::<16>(p, 8), bytes::<16>(p, 24), p.get(6), p.get(7))
    else {
        return d.malformed("Truncated IPv6 header");
    };
    let (src, dst) = (Ipv6Addr::from(src), Ipv6Addr::from(dst));
    d.summary.source = src.to_string();
    d.summary.destination = dst.to_string();
    let next_name = match next {
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "Other",
    };
    let mut layer = Layer::new("IPv6", start, 40);
    layer
        .field("Source", src)
        .field("Destination", dst)
        .field("Next header", format!("{next_name} ({next})"))
        .field("Hop limit", hops);
    d.info(format!("{next_name}, {} bytes", p.len() - 40));
    d.push(layer);
}

#[cfg(test)]
mod tests {
    use super::super::tests::udp_frame;
    use super::*;
    use crate::protocols::{ableton_link, clx, osc, psn, stun};

    fn field<'a>(d: &'a Dissection, layer: &str, name: &str) -> &'a str {
        let layer = d
            .layers
            .iter()
            .find(|l| l.title == layer)
            .unwrap_or_else(|| panic!("no {layer} layer"));
        &layer
            .fields
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no {name} field"))
            .value
    }

    #[test]
    fn decodes_udp_down_to_the_payload() {
        let frame = udp_frame(
            [10, 0, 0, 9],
            40_000,
            40_001,
            b"NOTIFY * HTTP/1.1\r\nHOST: x\r\n",
        );
        let d = dissect(&frame);
        assert_eq!(d.summary.source, "10.0.0.7");
        assert_eq!(d.summary.protocol, "UDP");
        assert_eq!(d.summary.info, "NOTIFY * HTTP/1.1");
        assert_eq!(field(&d, "IPv4", "DSCP"), "46 (EF)");
        assert_eq!(
            field(&d, "IPv4", "Header checksum")
                .split_once(' ')
                .unwrap()
                .1,
            "(correct)"
        );
        assert_eq!(field(&d, "UDP", "Destination port"), "40001");
        assert_eq!(d.payload, 42);
        assert!(d.problems.is_empty());
    }

    #[test]
    fn flags_bad_checksums_and_fragments() {
        let mut frame = udp_frame([10, 0, 0, 9], 40_000, 40_001, b"data");
        frame[22] = 63; // Change the TTL without fixing the checksum.
        frame[20] = 0x20; // More fragments.
        let d = dissect(&frame);
        assert_eq!(d.problems.len(), 2, "{:?}", d.problems);
        assert!(d.problems[0].contains("checksum"));
        assert!(d.problems[1].contains("Fragmented"));
    }

    #[test]
    fn decodes_rtp_and_reports_its_sequence() {
        let mut rtp = vec![0x80, 97, 0x12, 0x34, 0, 0, 0, 48, 0xde, 0xad, 0xbe, 0xef];
        rtp.extend_from_slice(&[0; 48]);
        let d = dissect(&udp_frame([239, 69, 1, 1], 5004, 5004, &rtp));
        assert_eq!(d.summary.protocol, RTP_NAME);
        assert_eq!(field(&d, "RTP", "Sequence number"), "4660");
        assert_eq!(field(&d, "RTP", "SSRC"), "0xdeadbeef");
        assert_eq!(d.payload, 54);
        let expected = Sequence::Rtp {
            source: Ipv4Addr::new(10, 0, 0, 7),
            ssrc: 0xdead_beef,
            number: 0x1234,
        };
        assert_eq!(d.sequence, Some(expected));
    }

    #[test]
    fn decodes_streaming_protocols() {
        let check = stun::connectivity_check([1; 12], "a:b", "c");
        let d = dissect(&udp_frame([10, 0, 0, 9], 40_000, 40_001, &check));
        assert_eq!(d.summary.protocol, "STUN (WebRTC)");
        assert_eq!(field(&d, "STUN", "User name"), "a:b");

        // A loss report: control type 3 with one missing sequence number.
        let mut report = vec![0x80, 3];
        report.resize(20, 0);
        let d = dissect(&udp_frame([10, 0, 0, 9], 40_000, 40_001, &report));
        assert_eq!(d.summary.protocol, "SRT");
        assert_eq!(d.problems, ["SRT receiver misses packets"]);
    }

    #[test]
    fn decodes_tcp_and_flags_resets() {
        let mut frame = udp_frame([10, 0, 0, 9], 50_000, 80, &[0; 12]);
        frame[23] = 6; // TCP instead of UDP; the header checksum is no longer right.
        frame[24..26].copy_from_slice(&[0, 0]);
        frame[38..42].copy_from_slice(&[0, 0, 0, 5]); // Acknowledgement.
        frame[46] = 0x50; // Header length.
        frame[47] = 0x14; // RST, ACK.
        let d = dissect(&frame);
        assert_eq!(d.summary.protocol, "HTTP");
        assert_eq!(field(&d, "TCP", "Flags"), "RST, ACK");
        assert!(d.problems.iter().any(|p| p == "TCP connection reset"));
        assert!(
            d.summary.info.starts_with("50000 → 80 [RST, ACK]"),
            "{}",
            d.summary.info
        );
    }

    #[test]
    fn counts_tcp_data_cut_off_by_capture() {
        let mut frame = udp_frame([10, 0, 0, 9], 50_000, 80, &[0; 12]);
        frame[23] = 6;
        frame[16..18].copy_from_slice(&9000u16.to_be_bytes()); // Total length of a long segment.
        frame[46] = 0x50;
        frame[47] = 0x10; // ACK.
        let expected = Sequence::Tcp {
            flow: ([10, 0, 0, 7].into(), 50_000, [10, 0, 0, 9].into(), 80),
            number: 0x0014_0000,
            len: 8960,
            syn: false,
        };
        assert_eq!(dissect(&frame).sequence, Some(expected));
    }

    #[test]
    fn decodes_arp() {
        let mut frame = vec![0xff; 6];
        frame.extend_from_slice(&[0, 0x1d, 0xc1, 1, 2, 3, 0x08, 0x06]);
        frame.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        frame.extend_from_slice(&[0, 0x1d, 0xc1, 1, 2, 3, 10, 0, 0, 7]);
        frame.extend_from_slice(&[0, 0, 0, 0, 0, 0, 10, 0, 0, 1]);
        let d = dissect(&frame);
        assert_eq!(d.summary.info, "Who has 10.0.0.1? Tell 10.0.0.7");
        assert_eq!(
            field(&d, "Ethernet", "Destination"),
            "ff:ff:ff:ff:ff:ff (broadcast)"
        );
    }

    #[test]
    fn names_code_points() {
        assert_eq!(dscp(0), "0 (Best effort)");
        assert_eq!(dscp(34), "34 (AF41)");
        assert_eq!(dscp(56), "56 (CS7)");
        assert_eq!(dscp(8), "8 (CS1)");
        assert_eq!(dscp(1), "1");
    }

    #[test]
    fn decodes_show_control() {
        let info = |port, payload: &[u8]| {
            dissect(&udp_frame([236, 10, 10, 10], port, port, payload))
                .summary
                .info
        };
        let tracking = psn::tests::data_packet();
        assert_eq!(info(psn::PORT, &tracking), "Tracker positions: 1");
        let peer = ableton_link::tests::message(1);
        assert!(info(ableton_link::PORT, &peer).ends_with("125.00 BPM"));
        let deck = clx::tests::deck_packet();
        assert_eq!(info(clx::PORT, &deck), "Deck 2");
        assert_eq!(info(8000, &osc::encode("/go", "1")), "/go 1");
    }

    #[test]
    fn never_panics_on_damaged_frames() {
        let (tracking, deck) = (psn::tests::data_packet(), clx::tests::deck_packet());
        let (peer, message) = (ableton_link::tests::message(1), osc::encode("/go", "1 a"));
        let payloads: [(u16, &[u8]); 10] = [
            (psn::PORT, &tracking),
            (clx::PORT, &deck),
            (ableton_link::PORT, &peer),
            (8000, &message),
            (319, &[0; 40]),
            (6454, b"Art-Net\0"),
            (5568, &[1; 30]),
            (67, &[2; 20]),
            (5353, &[0xc0; 14]),
            (9875, &[0x20; 9]),
        ];
        for (port, payload) in payloads {
            let frame = udp_frame([239, 0, 0, 1], port, port, payload);
            for len in 0..=frame.len() {
                dissect(&frame[..len]);
            }
            for i in 0..frame.len() {
                let mut damaged = frame.clone();
                damaged[i] ^= 0xff;
                dissect(&damaged);
            }
        }
    }
}
