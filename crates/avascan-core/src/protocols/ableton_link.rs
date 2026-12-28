//! Ableton Link: music and show software shares tempo and transport by
//! multicasting its state to everyone on the network.

use crate::util::{be16, be32, bytes, hex_colon, ipv4};
use std::net::{Ipv4Addr, SocketAddrV4};

/// UDP port of the peer discovery.
pub const PORT: u16 = 20808;
/// Multicast group of the peer discovery.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 76, 78, 75);

const MAGIC: &[u8; 8] = b"_asdp_v\x01";
const HEADER: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Alive,
    Response,
    /// The peer leaves.
    ByeBye,
}

/// What a peer says about itself and the session it plays in.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    pub kind: Kind,
    pub peer: String,
    pub session: Option<String>,
    pub tempo: Option<f64>,
    pub playing: Option<bool>,
    /// Where the peer answers clock measurements.
    pub endpoint: Option<SocketAddrV4>,
}

/// Parses a discovery message.
pub fn parse(buf: &[u8]) -> Option<Message> {
    if !buf.starts_with(MAGIC) {
        return None;
    }
    let kind = match buf.get(8)? {
        1 => Kind::Alive,
        2 => Kind::Response,
        3 => Kind::ByeBye,
        _ => return None,
    };
    let mut message = Message {
        kind,
        peer: hex_colon(buf.get(12..HEADER)?),
        session: None,
        tempo: None,
        playing: None,
        endpoint: None,
    };
    // Entries: a four-letter key, the size of the value, and the value.
    let mut offset = HEADER;
    while let (Some(key), Some(size)) = (bytes::<4>(buf, offset), be32(buf, offset + 4)) {
        let start = offset + 8;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        let value = buf.get(start..end)?;
        match &key {
            b"sess" => message.session = Some(hex_colon(value.get(..8)?)),
            b"tmln" => {
                let micros_per_beat = bytes(value, 0).map(i64::from_be_bytes)?;
                message.tempo = (micros_per_beat > 0).then_some(60e6 / micros_per_beat as f64);
            }
            b"stst" => message.playing = Some(*value.first()? != 0),
            b"mep4" => {
                message.endpoint = Some(SocketAddrV4::new(ipv4(value, 0)?, be16(value, 4)?));
            }
            _ => {}
        }
        offset = end;
    }
    Some(message)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn message(kind: u8) -> Vec<u8> {
        let mut packet = MAGIC.to_vec();
        packet.extend([kind, 5, 0, 0]);
        packet.extend(*b"\x01\x02\x03\x04\x05\x06\x07\x08");
        let mut entry = |key: &[u8], value: &[u8]| {
            packet.extend(key);
            packet.extend((value.len() as u32).to_be_bytes());
            packet.extend(value);
        };
        // 480 000 µs per beat is 125 BPM.
        let timeline = [480_000i64, 0, 0].map(i64::to_be_bytes).concat();
        entry(b"tmln", &timeline);
        entry(b"sess", &[9; 8]);
        entry(b"stst", &[[1].as_slice(), &[0; 16]].concat());
        entry(b"mep4", &[10, 0, 0, 5, 0x1f, 0x90]);
        packet
    }

    #[test]
    fn parses_peer_state() {
        let m = parse(&message(1)).unwrap();
        assert_eq!(m.kind, Kind::Alive);
        assert_eq!(m.peer, "01:02:03:04:05:06:07:08");
        assert_eq!(m.session.as_deref(), Some("09:09:09:09:09:09:09:09"));
        assert_eq!((m.tempo, m.playing), (Some(125.0), Some(true)));
        assert_eq!(m.endpoint.unwrap().to_string(), "10.0.0.5:8080");
    }

    #[test]
    fn rejects_malformed_messages() {
        assert_eq!(parse(b"_asdp_v\x02"), None);
        let mut oversized = message(1);
        oversized[24..28].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(parse(&oversized), None);
    }
}
