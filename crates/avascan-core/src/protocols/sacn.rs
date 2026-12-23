//! ANSI E1.31 (Streaming ACN / sACN) data and universe discovery packets.

use crate::util::{be16, c_string};
use std::net::Ipv4Addr;

/// sACN UDP port.
pub const PORT: u16 = 5568;
/// Universe used for E1.31 universe discovery.
pub const DISCOVERY_UNIVERSE: u16 = 64214;

const ACN_ID: &[u8; 12] = b"ASC-E1.17\0\0\0";
const VECTOR_ROOT_DATA: u32 = 0x4;
const VECTOR_ROOT_EXTENDED: u32 = 0x8;
const VECTOR_EXTENDED_DISCOVERY: u32 = 0x2;

/// A decoded sACN packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub cid: String,
    pub source_name: String,
    pub kind: Kind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Data { universe: u16, priority: u8 },
    Discovery { universes: Vec<u16> },
}

/// The multicast group carrying a given universe.
pub fn universe_group(universe: u16) -> Ipv4Addr {
    let [hi, lo] = universe.to_be_bytes();
    Ipv4Addr::new(239, 255, hi, lo)
}

/// Parses an E1.31 packet.
pub fn parse(buf: &[u8]) -> Option<Packet> {
    if buf.get(4..16)? != ACN_ID {
        return None;
    }
    let root_vector = u32::from_be_bytes(buf.get(18..22)?.try_into().ok()?);
    let cid = format_cid(buf.get(22..38)?);
    let framing_vector = u32::from_be_bytes(buf.get(40..44)?.try_into().ok()?);
    let source_name = c_string(buf, 44, 64);
    let kind = match (root_vector, framing_vector) {
        (VECTOR_ROOT_DATA, _) => Kind::Data {
            universe: be16(buf, 113)?,
            priority: *buf.get(108)?,
        },
        (VECTOR_ROOT_EXTENDED, VECTOR_EXTENDED_DISCOVERY) => {
            let universes = buf
                .get(120..)?
                .as_chunks()
                .0
                .iter()
                .map(|&pair| u16::from_be_bytes(pair))
                .collect();
            Kind::Discovery { universes }
        }
        _ => return None,
    };
    Some(Packet {
        cid,
        source_name,
        kind,
    })
}

fn format_cid(b: &[u8]) -> String {
    let hex: String = crate::util::hex(b);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(root_vector: u32, framing_vector: u32, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[1] = 0x10;
        p[4..16].copy_from_slice(ACN_ID);
        p[18..22].copy_from_slice(&root_vector.to_be_bytes());
        p[22] = 0xab;
        p[40..44].copy_from_slice(&framing_vector.to_be_bytes());
        p[44..49].copy_from_slice(b"Desk1");
        p
    }

    #[test]
    fn parses_data() {
        let mut p = header(VECTOR_ROOT_DATA, 2, 126);
        p[108] = 100;
        p[113..115].copy_from_slice(&7u16.to_be_bytes());
        let pkt = parse(&p).unwrap();
        assert_eq!(pkt.source_name, "Desk1");
        assert!(pkt.cid.starts_with("ab000000-"));
        assert_eq!(
            pkt.kind,
            Kind::Data {
                universe: 7,
                priority: 100
            }
        );
    }

    #[test]
    fn parses_discovery() {
        let mut p = header(VECTOR_ROOT_EXTENDED, VECTOR_EXTENDED_DISCOVERY, 124);
        p[120..124].copy_from_slice(&[0, 1, 0, 2]);
        assert_eq!(
            parse(&p).unwrap().kind,
            Kind::Discovery {
                universes: vec![1, 2]
            }
        );
    }

    #[test]
    fn maps_universe_to_group() {
        assert_eq!(
            universe_group(DISCOVERY_UNIVERSE),
            Ipv4Addr::new(239, 255, 250, 214)
        );
    }
}
