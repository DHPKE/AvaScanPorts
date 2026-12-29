//! Ethernet frame dissection (802.1Q/802.1ad VLAN tags, IPv4, UDP, IGMP)
//! and protocol classification for traffic statistics.

use super::vendor::{self, VendorProtocol};
use super::{ableton_link, clx, mpegts, osc, psn, rtmp, sdvoe, srt, stun};
use crate::pjlink;
use crate::util::{be16, ipv4};
use std::net::Ipv4Addr;

const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88a8;
const ETHERTYPE_IPV4: u16 = 0x0800;
const MIN_IPV4_HEADER: usize = 20;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;
/// IEEE 1722 AVTP, carrying AVB streams and AVDECC control.
pub const AVTP_ETHERTYPE: u16 = 0x22f0;
/// AVTP control subtype of AVDECC Discovery Protocol (ADP) messages.
pub const ADP_SUBTYPE: u8 = 0xfa;

/// An IEEE 802.1Q tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VlanTag {
    pub id: u16,
    pub priority: u8,
}

/// A dissected Ethernet frame.
#[derive(Debug, Clone)]
pub struct Frame<'a> {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub outer_vlan: Option<VlanTag>,
    pub inner_vlan: Option<VlanTag>,
    pub ethertype: u16,
    pub payload: &'a [u8],
    pub len: usize,
}

/// An IPv4 packet.
#[derive(Debug, Clone)]
pub struct Ipv4<'a> {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub protocol: u8,
    pub payload: &'a [u8],
}

/// A UDP datagram.
#[derive(Debug, Clone)]
pub struct Udp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// A TCP segment.
#[derive(Debug, Clone)]
pub struct Tcp<'a> {
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Dissects an Ethernet II frame including up to two VLAN tags.
pub fn parse(buf: &[u8]) -> Option<Frame<'_>> {
    let mut offset = 12;
    let mut ethertype = be16(buf, offset)?;
    let mut tags = Vec::with_capacity(2);
    while matches!(ethertype, ETHERTYPE_VLAN | ETHERTYPE_QINQ) && tags.len() < 2 {
        let tci = be16(buf, offset + 2)?;
        tags.push(VlanTag {
            id: tci & 0x0fff,
            priority: (tci >> 13) as u8,
        });
        offset += 4;
        ethertype = be16(buf, offset)?;
    }
    Some(Frame {
        dst_mac: buf[0..6].try_into().ok()?,
        src_mac: buf[6..12].try_into().ok()?,
        outer_vlan: tags.first().copied(),
        inner_vlan: tags.get(1).copied(),
        ethertype,
        payload: buf.get(offset + 2..)?,
        len: buf.len(),
    })
}

impl<'a> Frame<'a> {
    /// The IPv4 packet carried by this frame, if any.
    pub fn ipv4(&self) -> Option<Ipv4<'a>> {
        if self.ethertype != ETHERTYPE_IPV4 {
            return None;
        }
        let p = self.payload;
        let header_len = usize::from(p.first()? & 0x0f) * 4;
        if header_len < MIN_IPV4_HEADER || header_len > p.len() {
            return None;
        }
        let total_len = usize::from(be16(p, 2)?).clamp(header_len, p.len());
        Some(Ipv4 {
            src: ipv4(p, 12)?,
            dst: ipv4(p, 16)?,
            protocol: *p.get(9)?,
            payload: p.get(header_len..total_len)?,
        })
    }
}

impl<'a> Ipv4<'a> {
    /// The UDP datagram carried by this packet, if any.
    pub fn udp(&self) -> Option<Udp<'a>> {
        (self.protocol == 17).then_some(())?;
        Some(Udp {
            src_port: be16(self.payload, 0)?,
            dst_port: be16(self.payload, 2)?,
            payload: self.payload.get(8..)?,
        })
    }

    /// The TCP segment carried by this packet, if any.
    pub fn tcp(&self) -> Option<Tcp<'a>> {
        (self.protocol == 6).then_some(())?;
        let header_len = usize::from(self.payload.get(12)? >> 4) * 4;
        Some(Tcp {
            src_port: be16(self.payload, 0)?,
            dst_port: be16(self.payload, 2)?,
            payload: self.payload.get(header_len..)?,
        })
    }

    /// True for an IGMP membership query, as sent by the querier of the segment.
    pub fn is_igmp_query(&self) -> bool {
        self.protocol == 2 && self.payload.first() == Some(&0x11)
    }

    /// Multicast groups joined (`true`) or left (`false`) by an IGMP report.
    pub fn igmp_memberships(&self) -> Vec<(Ipv4Addr, bool)> {
        let p = self.payload;
        if self.protocol != 2 {
            return Vec::new();
        }
        match p.first() {
            Some(0x12 | 0x16) => ipv4(p, 4).map(|g| vec![(g, true)]).unwrap_or_default(),
            Some(0x17) => ipv4(p, 4).map(|g| vec![(g, false)]).unwrap_or_default(),
            Some(0x22) => igmpv3_records(p),
            _ => Vec::new(),
        }
    }
}

fn igmpv3_records(p: &[u8]) -> Vec<(Ipv4Addr, bool)> {
    let count = be16(p, 6).unwrap_or(0);
    let mut offset = 8;
    let mut out = Vec::new();
    for _ in 0..count {
        let (Some(&kind), Some(&aux), Some(sources), Some(group)) = (
            p.get(offset),
            p.get(offset + 1),
            be16(p, offset + 2),
            ipv4(p, offset + 4),
        ) else {
            break;
        };
        // CHANGE_TO_INCLUDE with no sources is a leave; everything else keeps the group.
        out.push((group, !(kind == 3 && sources == 0)));
        offset += 8 + usize::from(sources) * 4 + usize::from(aux) * 4;
    }
    out
}

/// Names the protocol a frame belongs to, for traffic statistics.
pub fn classify(frame: &Frame) -> &'static str {
    match frame.ethertype {
        ETHERTYPE_IPV4 => frame.ipv4().map_or("IPv4", |ip| classify_ipv4(&ip)),
        0x0806 => "ARP",
        0x86dd => "IPv6",
        0x88cc => "LLDP",
        0x88f7 => "PTP (L2)",
        0x22ea => "MSRP",
        0x88f5 => "MVRP",
        0x88e3 => "MRP",
        AVTP_ETHERTYPE if frame.payload.first() == Some(&ADP_SUBTYPE) => "AVDECC (AVB/Milan)",
        AVTP_ETHERTYPE => "AVTP (AVB)",
        0x8819 => "CobraNet",
        0x8809 => "LACP",
        0x888e => "802.1X",
        t if t <= 1500 => match frame.dst_mac {
            [0x01, 0x80, 0xc2, 0, 0, 0] => "STP",
            [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc] => "CDP",
            _ => "LLC",
        },
        _ => "Other",
    }
}

fn classify_ipv4(ip: &Ipv4) -> &'static str {
    match ip.protocol {
        1 => "ICMP",
        2 => "IGMP",
        6 => match (be16(ip.payload, 0), be16(ip.payload, 2)) {
            (Some(s), Some(d)) => tcp_service(d)
                .or(tcp_service(s))
                .or_else(|| vendor::tcp(d).or(vendor::tcp(s)).map(|v| v.name))
                .unwrap_or("TCP"),
            _ => "TCP",
        },
        17 => match ip.udp() {
            Some(udp) => udp_service(udp.dst_port)
                .or(udp_service(udp.src_port))
                .or_else(|| ip.vendor_endpoint().map(|(vendor, _)| vendor.name))
                .or_else(|| (udp.dst_port == sdvoe::PORT && ip.is_to_group()).then_some("SDVoE"))
                .or_else(|| is_psn(ip, &udp).then_some("PosiStageNet"))
                .or_else(|| streaming(udp.payload))
                .or_else(|| osc::decode(udp.payload).map(|_| "OSC"))
                .or_else(|| is_rtp(ip, &udp).then_some("RTP (AES67/ST 2110)"))
                .unwrap_or("UDP"),
            None => "UDP",
        },
        89 => "OSPF",
        112 => "VRRP",
        _ => "IPv4",
    }
}

/// Well-known UDP services relevant to AV and IT networks.
pub fn udp_service(port: u16) -> Option<&'static str> {
    Some(match port {
        319 | 320 => "PTP",
        5353 => "mDNS",
        9875 => "SAP",
        6454 => "Art-Net",
        5568 => "sACN",
        4321 | 14336..=14600 => "Dante Audio",
        4440 | 4444 | 4455 | 8700..=8708 | 8800 => "Dante Control",
        5004 | 5005 => "RTP (AES67/ST 2110)",
        161 | 162 => "SNMP",
        67 | 68 => "DHCP",
        53 => "DNS",
        123 => "NTP",
        1900 => "SSDP",
        5355 => "LLMNR",
        137 | 138 => "NetBIOS",
        3702 => "WS-Discovery",
        514 => "Syslog",
        ableton_link::PORT => "Ableton Link",
        clx::PORT => "CLX",
        pjlink::PORT => "PJLink",
        _ => return None,
    })
}

impl Ipv4<'_> {
    /// Whether the packet goes to several devices: by multicast or broadcast.
    pub fn is_to_group(&self) -> bool {
        self.dst.is_multicast() || self.dst.is_broadcast() || self.dst.octets()[3] == 255
    }

    /// The vendor protocol this packet belongs to, and which endpoint is the device.
    ///
    /// For TCP only a handshake answer (SYN+ACK) from the well-known port counts,
    /// so probes to closed ports and clients' ephemeral ports do not invent devices.
    pub fn vendor_endpoint(&self) -> Option<(&'static VendorProtocol, Ipv4Addr)> {
        let (src_port, dst_port) = (be16(self.payload, 0)?, be16(self.payload, 2)?);
        match self.protocol {
            6 => {
                let accepted = self
                    .payload
                    .get(13)
                    .is_some_and(|flags| flags & (TCP_SYN | TCP_ACK) == TCP_SYN | TCP_ACK);
                vendor::tcp(src_port)
                    .filter(|_| accepted)
                    .map(|vendor| (vendor, self.src))
            }
            17 => {
                let to_group = self.is_to_group();
                let lookup = |port| vendor::udp(port).filter(|v| to_group || !v.broadcast_only);
                match (lookup(src_port), lookup(dst_port)) {
                    (Some(v), _) => Some((v, self.src)),
                    (None, Some(v)) if to_group => Some((v, self.src)),
                    (None, Some(v)) => Some((v, self.dst)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

/// Well-known TCP services.
pub fn tcp_service(port: u16) -> Option<&'static str> {
    Some(match port {
        80 | 8080 => "HTTP",
        443 => "HTTPS",
        22 => "SSH",
        23 => "Telnet",
        554 | 8554 => "RTSP",
        445 => "SMB",
        3389 => "RDP",
        1883 => "MQTT",
        rtmp::PORT => "RTMP",
        pjlink::PORT => "PJLink",
        _ => return None,
    })
}

/// The PosiStageNet port is also a common ephemeral port, so the content must fit too.
fn is_psn(ip: &Ipv4, udp: &Udp) -> bool {
    ip.dst.is_multicast() && udp.dst_port == psn::PORT && psn::parse(udp.payload).is_some()
}

/// SRT, MPEG-TS and the protocols that set up WebRTC, which use any port.
fn streaming(payload: &[u8]) -> Option<&'static str> {
    if stun::parse(payload).is_some() {
        Some("STUN (WebRTC)")
    } else if is_dtls(payload) {
        Some("DTLS (WebRTC)")
    } else if mpegts::Datagram::parse(payload).is_some() {
        Some("MPEG-TS")
    } else {
        srt::parse(payload).map(|_| "SRT")
    }
}

/// A DTLS 1.0 or 1.2 record.
fn is_dtls(payload: &[u8]) -> bool {
    matches!(payload, [20..=23, 0xfe, 0xff | 0xfd, ..])
        && be16(payload, 11).is_some_and(|len| payload.len() >= 13 + usize::from(len))
}

/// Heuristic: multicast UDP with an RTP version 2 header.
fn is_rtp(ip: &Ipv4, udp: &Udp) -> bool {
    ip.dst.is_multicast() && udp.payload.len() >= 12 && udp.payload[0] >> 6 == 2
}

#[cfg(test)]
mod tests {
    use super::*;

    fn udp_frame(vlan: Option<u16>, dst: [u8; 4], dport: u16) -> Vec<u8> {
        let mut f = vec![0x01, 0x00, 0x5e, 0, 1, 0x81, 0, 0x1d, 0xc1, 1, 2, 3];
        if let Some(id) = vlan {
            f.extend_from_slice(&ETHERTYPE_VLAN.to_be_bytes());
            f.extend_from_slice(&((5u16 << 13) | id).to_be_bytes());
        }
        f.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        let mut ip = vec![0x45, 0, 0, 40, 0, 0, 0, 0, 1, 17, 0, 0, 10, 0, 0, 2];
        ip.extend_from_slice(&dst);
        ip.extend_from_slice(&[0x01, 0x3f]);
        ip.extend_from_slice(&dport.to_be_bytes());
        ip.extend_from_slice(&[0, 20, 0, 0]);
        ip.extend_from_slice(&[0u8; 12]);
        f.extend(ip);
        f
    }

    #[test]
    fn dissects_tagged_ptp() {
        let raw = udp_frame(Some(100), [224, 0, 1, 129], 319);
        let frame = parse(&raw).unwrap();
        assert_eq!(
            frame.outer_vlan,
            Some(VlanTag {
                id: 100,
                priority: 5
            })
        );
        let ip = frame.ipv4().unwrap();
        assert_eq!(ip.dst, Ipv4Addr::new(224, 0, 1, 129));
        assert_eq!(ip.udp().unwrap().dst_port, 319);
        assert_eq!(classify(&frame), "PTP");
    }

    #[test]
    fn rejects_impossible_ipv4_header_lengths() {
        let mut raw = udp_frame(None, [224, 0, 1, 129], 319);
        // No header at all, and a 60-byte header in a 40-byte packet.
        for version_and_length in [0x40, 0x4f] {
            raw[14] = version_and_length;
            let frame = parse(&raw).unwrap();
            assert!(frame.ipv4().is_none());
            assert_eq!(classify(&frame), "IPv4");
        }
    }

    #[test]
    fn classifies_untagged_sacn() {
        let raw = udp_frame(None, [239, 255, 0, 1], 5568);
        assert_eq!(classify(&parse(&raw).unwrap()), "sACN");
    }

    #[test]
    fn recognises_protocols_without_a_port_of_their_own() {
        let packet = |dst: [u8; 4], port: u16, content: &[u8]| {
            let mut payload = [port.to_be_bytes(), port.to_be_bytes(), [0; 2], [0; 2]].concat();
            payload.extend(content);
            classify_ipv4(&Ipv4 {
                src: Ipv4Addr::new(10, 0, 0, 2),
                dst: dst.into(),
                protocol: 17,
                payload: &payload,
            })
        };
        let osc = osc::encode("/go", "1");
        assert_eq!(packet([10, 0, 0, 3], 53000, &osc), "OSC");
        assert_eq!(packet([10, 0, 0, 3], 53000, b"/not osc"), "UDP");
        let tracking = psn::tests::data_packet();
        assert_eq!(
            packet([236, 10, 10, 10], psn::PORT, &tracking),
            "PosiStageNet"
        );
        assert_eq!(packet([10, 0, 0, 3], psn::PORT, &[0; 20]), "UDP");
    }

    #[test]
    fn reads_igmpv3_join() {
        let payload = [0x22, 0, 0, 0, 0, 0, 0, 1, 4, 0, 0, 0, 239, 69, 1, 1];
        let ip = Ipv4 {
            src: Ipv4Addr::LOCALHOST,
            dst: Ipv4Addr::new(224, 0, 0, 22),
            protocol: 2,
            payload: &payload,
        };
        assert_eq!(
            ip.igmp_memberships(),
            vec![(Ipv4Addr::new(239, 69, 1, 1), true)]
        );
    }

    #[test]
    fn ephemeral_ports_need_a_broadcast_to_be_vendor_traffic() {
        let packet = |dst, sport: u16, dport: u16| {
            let mut payload = [0u8; 8];
            payload[..2].copy_from_slice(&sport.to_be_bytes());
            payload[2..4].copy_from_slice(&dport.to_be_bytes());
            let ip = Ipv4 {
                src: Ipv4Addr::new(10, 0, 0, 2),
                dst,
                protocol: 17,
                payload: &payload,
            };
            ip.vendor_endpoint().map(|(vendor, _)| vendor.name)
        };
        let unicast = Ipv4Addr::new(10, 0, 0, 3);
        assert_eq!(packet(unicast, 50001, 443), None);
        assert_eq!(
            packet(Ipv4Addr::BROADCAST, 50000, 50000),
            Some("Pro DJ Link")
        );
        assert_eq!(packet(unicast, 2467, 2467), Some(vendor::QSYS.name));
    }

    #[test]
    fn only_tcp_handshake_answers_reveal_vendor_devices() {
        let packet = |flags: u8| {
            let mut payload = [0u8; 20];
            payload[..2].copy_from_slice(&1710u16.to_be_bytes());
            payload[2..4].copy_from_slice(&50123u16.to_be_bytes());
            payload[13] = flags;
            let ip = Ipv4 {
                src: Ipv4Addr::new(10, 0, 0, 2),
                dst: Ipv4Addr::new(10, 0, 0, 3),
                protocol: 6,
                payload: &payload,
            };
            ip.vendor_endpoint().is_some()
        };
        assert!(packet(TCP_SYN | TCP_ACK));
        assert!(!packet(TCP_SYN));
        assert!(!packet(TCP_ACK | 0x04));
    }
}
