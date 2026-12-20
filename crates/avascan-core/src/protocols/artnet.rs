//! Art-Net 4 node discovery (ArtPoll / ArtPollReply) and DMX traffic (ArtDmx).

use crate::util::{be16, c_string, hex_colon, ipv4, le16};
use std::net::Ipv4Addr;

/// Art-Net UDP port.
pub const PORT: u16 = 6454;
const ID: &[u8; 8] = b"Art-Net\0";
const OP_POLL: u16 = 0x2000;
const OP_POLL_REPLY: u16 = 0x2100;
const OP_DMX: u16 = 0x5000;

/// A decoded Art-Net packet of interest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    PollReply(Node),
    Dmx { universe: u16, length: u16 },
    Poll,
}

/// An Art-Net node as described by its ArtPollReply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub short_name: String,
    pub long_name: String,
    pub firmware: u16,
    pub esta_code: u16,
    pub oem: u16,
    pub universes: Vec<u16>,
    pub bind_index: u8,
}

/// Builds an ArtPoll request asking nodes to reply on change.
pub fn poll_packet() -> Vec<u8> {
    let mut p = ID.to_vec();
    p.extend_from_slice(&OP_POLL.to_le_bytes());
    p.extend_from_slice(&14u16.to_be_bytes()); // Protocol version
    p.extend_from_slice(&[0x02, 0x00]); // Flags: send ArtPollReply on change; priority
    p
}

/// Parses an Art-Net packet.
pub fn parse(buf: &[u8]) -> Option<Packet> {
    if !buf.starts_with(ID) {
        return None;
    }
    match le16(buf, 8)? {
        OP_POLL => Some(Packet::Poll),
        OP_DMX => Some(Packet::Dmx {
            universe: u16::from(buf.get(15)? & 0x7f) << 8 | u16::from(*buf.get(14)?),
            length: be16(buf, 16)?,
        }),
        OP_POLL_REPLY => parse_poll_reply(buf).map(Packet::PollReply),
        _ => None,
    }
}

fn parse_poll_reply(buf: &[u8]) -> Option<Node> {
    if buf.len() < 207 {
        return None;
    }
    let net = u16::from(buf[18] & 0x7f) << 8;
    let sub = u16::from(buf[19] & 0x0f) << 4;
    let ports = usize::from(be16(buf, 172)?.min(4));
    let universes = (0..ports)
        .filter(|&i| buf[174 + i] & 0x80 != 0 || buf[174 + i] & 0x40 != 0)
        .map(|i| net | sub | u16::from(buf[190 + i] & 0x0f))
        .collect();
    Some(Node {
        ip: ipv4(buf, 10)?,
        mac: hex_colon(&buf[201..207]),
        short_name: c_string(buf, 26, 18),
        long_name: c_string(buf, 44, 64),
        firmware: be16(buf, 16)?,
        oem: be16(buf, 20)?,
        esta_code: le16(buf, 24)?,
        universes,
        bind_index: buf.get(211).copied().unwrap_or(0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_round_trips() {
        assert_eq!(parse(&poll_packet()), Some(Packet::Poll));
    }

    #[test]
    fn parses_dmx() {
        let mut p = ID.to_vec();
        p.extend_from_slice(&OP_DMX.to_le_bytes());
        p.extend_from_slice(&[0, 14, 1, 0, 0x23, 0x01, 0x02, 0x00]);
        assert_eq!(
            parse(&p),
            Some(Packet::Dmx {
                universe: 0x123,
                length: 512
            })
        );
    }

    #[test]
    fn parses_poll_reply() {
        let mut p = vec![0u8; 239];
        p[..8].copy_from_slice(ID);
        p[8..10].copy_from_slice(&OP_POLL_REPLY.to_le_bytes());
        p[10..14].copy_from_slice(&[10, 0, 0, 5]);
        p[18] = 1;
        p[19] = 2;
        p[26..31].copy_from_slice(b"Node1");
        p[173] = 2;
        p[174] = 0x80;
        p[175] = 0x80;
        p[190] = 3;
        p[191] = 4;
        p[201..207].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0, 1, 2]);
        let Some(Packet::PollReply(n)) = parse(&p) else {
            panic!("not a reply")
        };
        assert_eq!(n.ip, Ipv4Addr::new(10, 0, 0, 5));
        assert_eq!(n.short_name, "Node1");
        assert_eq!(n.universes, vec![0x123, 0x124]);
        assert_eq!(n.mac, "aa:bb:cc:00:01:02");
    }
}
