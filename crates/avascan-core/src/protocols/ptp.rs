//! IEEE 1588 Precision Time Protocol parsing (PTPv1, PTPv2 and PTPv2.1).
//!
//! Only the fields needed to identify clocks and rank masters are decoded.

use crate::util::{be16, hex_colon};
use serde::Serialize;
use std::cmp::Ordering;

/// UDP port for PTP event messages (Sync, Delay_Req).
pub const EVENT_PORT: u16 = 319;
/// UDP port for PTP general messages (Announce, Follow_Up).
pub const GENERAL_PORT: u16 = 320;
/// Ethertype for PTP over IEEE 802.3.
pub const ETHERTYPE: u16 = 0x88f7;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
pub enum Version {
    V1,
    V2,
    V21,
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Version::V1 => "PTPv1",
            Version::V2 => "PTPv2",
            Version::V21 => "PTPv2.1",
        })
    }
}

/// What a message tells us about the role of the clock that sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Master,
    Slave,
    Unknown,
}

/// Grandmaster properties used by the Best Master Clock Algorithm.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GrandmasterInfo {
    pub identity: String,
    pub priority1: u8,
    pub clock_class: u8,
    pub accuracy: u8,
    pub variance: u16,
    pub priority2: u8,
    pub steps_removed: u16,
    pub time_source: Option<u8>,
}

impl GrandmasterInfo {
    /// Orders datasets like the BMCA: lower is better.
    pub fn bmca_cmp(&self, other: &Self) -> Ordering {
        (
            self.priority1,
            self.clock_class,
            self.accuracy,
            self.variance,
            self.priority2,
        )
            .cmp(&(
                other.priority1,
                other.clock_class,
                other.accuracy,
                other.variance,
                other.priority2,
            ))
            .then_with(|| self.identity.cmp(&other.identity))
    }
}

/// A decoded PTP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub version: Version,
    pub domain: u8,
    pub kind: &'static str,
    pub clock_id: String,
    pub port: u16,
    pub role: Role,
    pub log_interval: i8,
    pub grandmaster: Option<GrandmasterInfo>,
}

/// Parses a PTP message of any supported version.
pub fn parse(buf: &[u8]) -> Option<Message> {
    match buf.get(1)? & 0x0f {
        2 => parse_v2(buf),
        _ if be16(buf, 0)? == 1 => parse_v1(buf),
        _ => None,
    }
}

fn parse_v2(buf: &[u8]) -> Option<Message> {
    if buf.len() < 34 {
        return None;
    }
    let msg_type = buf[0] & 0x0f;
    let version = if buf[1] >> 4 >= 1 {
        Version::V21
    } else {
        Version::V2
    };
    let (kind, role) = match msg_type {
        0x0 => ("Sync", Role::Master),
        0x1 => ("Delay_Req", Role::Slave),
        0x2 => ("Pdelay_Req", Role::Unknown),
        0x3 => ("Pdelay_Resp", Role::Unknown),
        0x8 => ("Follow_Up", Role::Master),
        0x9 => ("Delay_Resp", Role::Master),
        0xa => ("Pdelay_Resp_Follow_Up", Role::Unknown),
        0xb => ("Announce", Role::Master),
        0xc => ("Signaling", Role::Unknown),
        0xd => ("Management", Role::Unknown),
        _ => return None,
    };
    let grandmaster = (msg_type == 0xb && buf.len() >= 64).then(|| GrandmasterInfo {
        priority1: buf[47],
        clock_class: buf[48],
        accuracy: buf[49],
        variance: be16(buf, 50).unwrap_or_default(),
        priority2: buf[52],
        identity: hex_colon(&buf[53..61]),
        steps_removed: be16(buf, 61).unwrap_or_default(),
        time_source: Some(buf[63]),
    });
    Some(Message {
        version,
        domain: buf[4],
        kind,
        clock_id: hex_colon(&buf[20..28]),
        port: be16(buf, 28)?,
        role,
        log_interval: buf[33] as i8,
        grandmaster,
    })
}

fn parse_v1(buf: &[u8]) -> Option<Message> {
    if buf.len() < 40 {
        return None;
    }
    let (kind, role) = match buf[32] {
        0 => ("Sync", Role::Master),
        1 => ("Delay_Req", Role::Slave),
        2 => ("Follow_Up", Role::Master),
        3 => ("Delay_Resp", Role::Master),
        4 => ("Management", Role::Unknown),
        _ => return None,
    };
    // PTPv1 carries the grandmaster dataset in every Sync and Delay_Req.
    let grandmaster = (buf[32] <= 1 && buf.len() >= 124).then(|| GrandmasterInfo {
        identity: hex_colon(&buf[54..60]),
        clock_class: buf[67],
        variance: be16(buf, 74).unwrap_or_default(),
        // PTPv1 has no priority fields; a "preferred" master ranks first.
        priority1: if buf[77] != 0 { 0 } else { 128 },
        steps_removed: be16(buf, 90).unwrap_or_default(),
        ..Default::default()
    });
    Some(Message {
        version: Version::V1,
        domain: v1_domain(&buf[4..20]),
        kind,
        clock_id: hex_colon(&buf[22..28]),
        port: be16(buf, 28)?,
        role,
        log_interval: if buf[32] == 0 && buf.len() > 83 {
            buf[83] as i8
        } else {
            0
        },
        grandmaster,
    })
}

/// Maps the PTPv1 subdomain name onto the conventional domain number.
fn v1_domain(subdomain: &[u8]) -> u8 {
    match crate::util::c_string(subdomain, 0, 16).as_str() {
        "_ALT1" => 1,
        "_ALT2" => 2,
        "_ALT3" => 3,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2_announce(domain: u8, minor: u8, priority1: u8) -> Vec<u8> {
        let mut p = vec![0u8; 64];
        p[0] = 0x0b;
        p[1] = (minor << 4) | 2;
        p[4] = domain;
        p[20..28].copy_from_slice(&[0, 0x1d, 0xc1, 0xff, 0xfe, 1, 2, 3]);
        p[29] = 1;
        p[33] = 1;
        p[47] = priority1;
        p[48] = 248;
        p[49] = 0xfe;
        p[52] = 128;
        p[53..61].copy_from_slice(&[0, 0x1d, 0xc1, 0xff, 0xfe, 1, 2, 3]);
        p
    }

    #[test]
    fn parses_v2_announce() {
        let m = parse(&v2_announce(0, 0, 100)).unwrap();
        assert_eq!(m.version, Version::V2);
        assert_eq!(m.kind, "Announce");
        assert_eq!(m.clock_id, "00:1d:c1:ff:fe:01:02:03");
        let gm = m.grandmaster.unwrap();
        assert_eq!(
            (gm.priority1, gm.clock_class, gm.priority2),
            (100, 248, 128)
        );
        assert_eq!(gm.identity, m.clock_id);
    }

    #[test]
    fn detects_v21_minor_version() {
        assert_eq!(
            parse(&v2_announce(127, 1, 128)).unwrap().version,
            Version::V21
        );
    }

    #[test]
    fn parses_v1_sync() {
        let mut p = vec![0u8; 124];
        p[1] = 1;
        p[4..9].copy_from_slice(b"_DFLT");
        p[22..28].copy_from_slice(&[0, 0x1d, 0xc1, 0xaa, 0xbb, 0xcc]);
        p[29] = 1;
        p[32] = 0;
        p[54..60].copy_from_slice(&[0, 0x1d, 0xc1, 0xaa, 0xbb, 0xcc]);
        p[67] = 4;
        p[77] = 1;
        let m = parse(&p).unwrap();
        assert_eq!(m.version, Version::V1);
        assert_eq!(m.role, Role::Master);
        let gm = m.grandmaster.unwrap();
        assert_eq!(gm.identity, "00:1d:c1:aa:bb:cc");
        assert_eq!((gm.clock_class, gm.priority1), (4, 0));
    }

    #[test]
    fn bmca_prefers_lower_priority() {
        let a = parse(&v2_announce(0, 0, 100)).unwrap().grandmaster.unwrap();
        let b = parse(&v2_announce(0, 0, 128)).unwrap().grandmaster.unwrap();
        assert_eq!(a.bmca_cmp(&b), Ordering::Less);
    }
}
