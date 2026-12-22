//! SRT (Secure Reliable Transport), following draft-sharabayko-srt: the
//! handshake and control packets, and the header of data packets.

use super::media;
use crate::util::{be16, be32};

const HEADER: usize = 16;
/// Header and fixed part of a handshake.
const HANDSHAKE: usize = HEADER + 48;
/// Marks a listener that speaks version 5 in its first answer.
const MAGIC: u16 = 0x4a17;
const LIBRARY_VERSION: u32 = 0x0001_0500;
/// Timed delivery, encryption, late packet drop, periodic NAK and the retransmit flag.
const CAPABILITIES: u32 = 0x3f;
const FLOW_WINDOW: u32 = 8192;
const MTU: u32 = 1500;

const EXTENSION_REQUEST: u16 = 1;
const EXTENSION_RESPONSE: u16 = 2;
const EXTENSION_STREAM_ID: u16 = 5;

const INDUCTION: u32 = 1;
pub const CONCLUSION: u32 = 0xffff_ffff;
const FIRST_REJECTION: u32 = 1000;

/// A decoded packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Handshake(Handshake),
    KeepAlive,
    /// The receiver has everything before this sequence number.
    Ack(u32),
    /// The receiver misses packets.
    LossReport,
    AckAck,
    Shutdown,
    Data(Data),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Handshake {
    pub version: u32,
    /// Key length in units of 8 bytes; 0 is not encrypted.
    pub encryption: u16,
    pub extension: u16,
    pub sequence: u32,
    pub kind: u32,
    pub socket: u32,
    pub cookie: u32,
    /// Receive latency asked for, in milliseconds.
    pub latency: Option<u16>,
    pub stream_id: Option<String>,
    /// Sent by the listener in answer to the caller.
    pub answer: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    pub sequence: u32,
    pub encrypted: bool,
    pub retransmitted: bool,
}

impl Handshake {
    /// The step of the handshake, or why the other side refuses.
    pub fn step(&self) -> &'static str {
        match self.kind {
            INDUCTION => "Induction",
            CONCLUSION => "Conclusion",
            0xffff_fffe => "Agreement",
            0 => "Waveahand",
            FIRST_REJECTION.. => self.rejection().unwrap_or("Unknown"),
            _ => "Unknown",
        }
    }

    /// Why the other side refuses the connection, if it does.
    pub fn rejection(&self) -> Option<&'static str> {
        if !(FIRST_REJECTION..0xffff_fffe).contains(&self.kind) {
            return None;
        }
        Some(match self.kind - FIRST_REJECTION {
            2 => "Rejected by the application",
            3 => "Rejected: out of resources",
            5 => "Rejected: too many callers waiting",
            7 => "Rejected: the listener is closing",
            8 => "Rejected: version too old",
            10 => "Rejected: wrong passphrase",
            11 => "Rejected: a passphrase is required",
            16 => "Rejected: timeout",
            1400 => "Rejected: bad request",
            1401 => "Rejected: not authorized",
            1403 => "Rejected: forbidden",
            1404 => "Rejected: stream not found",
            1409 => "Rejected: stream in use",
            _ => "Rejected",
        })
    }

    pub fn cipher(&self) -> Option<&'static str> {
        match self.encryption {
            2 => Some("AES-128"),
            3 => Some("AES-192"),
            4 => Some("AES-256"),
            _ => None,
        }
    }
}

/// Decodes a packet. Control packets are told from other protocols by their
/// exact layout; data packets only when they carry an MPEG transport stream.
pub fn parse(p: &[u8]) -> Option<Packet> {
    if p.first()? & 0x80 == 0 {
        return media::is_transport_stream(p.get(HEADER..)?).then(|| data(p).map(Packet::Data))?;
    }
    control(p)
}

/// Decodes a packet of a connection known to be SRT.
pub fn parse_known(p: &[u8]) -> Option<Packet> {
    if p.first()? & 0x80 == 0 {
        data(p).map(Packet::Data)
    } else {
        control(p)
    }
}

fn data(p: &[u8]) -> Option<Data> {
    let flags = be32(p, 4)?;
    p.get(HEADER..)?;
    Some(Data {
        sequence: be32(p, 0)?,
        encrypted: flags >> 27 & 3 != 0,
        retransmitted: flags >> 26 & 1 != 0,
    })
}

fn control(p: &[u8]) -> Option<Packet> {
    let content = p.len().checked_sub(HEADER)?;
    if be16(p, 2)? != 0 {
        return None;
    }
    match (be16(p, 0)? & 0x7fff, content) {
        (0, 48..) => handshake(p).map(Packet::Handshake),
        (1, 0 | 4) => Some(Packet::KeepAlive),
        // A light, small or full acknowledgement.
        (2, 4 | 16..=32) => be32(p, HEADER).map(Packet::Ack),
        (3, 4..) if content % 4 == 0 => Some(Packet::LossReport),
        (5, 0 | 4) => Some(Packet::Shutdown),
        (6, 0 | 4) => Some(Packet::AckAck),
        _ => None,
    }
}

fn handshake(p: &[u8]) -> Option<Handshake> {
    let mut handshake = Handshake {
        version: be32(p, 16)?,
        encryption: be16(p, 20)?,
        extension: be16(p, 22)?,
        sequence: be32(p, 24)?,
        kind: be32(p, 36)?,
        socket: be32(p, 40)?,
        cookie: be32(p, 44)?,
        ..Default::default()
    };
    if !matches!(handshake.version, 4 | 5) || handshake.encryption > 4 {
        return None;
    }
    handshake.answer = handshake.extension == MAGIC || handshake.rejection().is_some();
    // Only conclusions carry extensions; an induction answer has the magic there.
    let mut rest = p.get(HANDSHAKE..).filter(|_| handshake.kind == CONCLUSION);
    while let Some((kind, words)) = rest.and_then(|r| Some((be16(r, 0)?, be16(r, 2)?))) {
        let end = 4 + usize::from(words) * 4;
        let Some(value) = rest.and_then(|r| r.get(4..end)) else {
            break;
        };
        match kind {
            EXTENSION_REQUEST | EXTENSION_RESPONSE => {
                handshake.answer = kind == EXTENSION_RESPONSE;
                handshake.latency = be16(value, 8);
            }
            EXTENSION_STREAM_ID => handshake.stream_id = Some(unswap(value)),
            _ => {}
        }
        rest = rest.and_then(|r| r.get(end..));
    }
    Some(handshake)
}

/// Stream IDs travel with the bytes of every 32-bit word reversed.
fn unswap(value: &[u8]) -> String {
    let text: Vec<u8> = value
        .chunks(4)
        .flat_map(|word| word.iter().rev().copied())
        .filter(|&b| b != 0)
        .collect();
    String::from_utf8_lossy(&text).into_owned()
}

/// What a stream ID says about the stream, without the user names and
/// passwords some servers put in it.
pub fn public_stream_id(id: &str) -> String {
    if let Some(fields) = id.strip_prefix("#!::") {
        let public = |field: &&str| {
            ["r=", "m=", "t=", "h="]
                .iter()
                .any(|k| field.starts_with(k))
        };
        let fields: Vec<&str> = fields.split(',').filter(public).collect();
        return format!("#!::{}", fields.join(","));
    }
    // MediaMTX: action:path:user:password
    let mut fields = id.splitn(3, ':');
    match (fields.next(), fields.next()) {
        (Some(action), Some(path)) => format!("{action}:{path}"),
        _ => id.split('?').next().unwrap_or_default().to_string(),
    }
}

/// The caller's side of a connection: builds the packets it sends.
#[derive(Debug, Clone)]
pub struct Caller {
    pub socket: u32,
    pub sequence: u32,
    pub latency: u16,
    pub stream_id: String,
}

impl Caller {
    /// The first packet, answered with a cookie.
    pub fn induction(&self) -> Vec<u8> {
        self.handshake(4, 2, INDUCTION, 0)
    }

    /// The second packet, answered with an agreement or a rejection.
    pub fn conclusion(&self, answer: &Handshake) -> Option<Vec<u8>> {
        if answer.extension != MAGIC {
            return None;
        }
        let with_id = !self.stream_id.is_empty();
        let mut packet = self.handshake(
            5,
            if with_id { 0b101 } else { 0b001 },
            CONCLUSION,
            answer.cookie,
        );
        let mut request = Vec::new();
        request.extend(LIBRARY_VERSION.to_be_bytes());
        request.extend(CAPABILITIES.to_be_bytes());
        request.extend(self.latency.to_be_bytes());
        request.extend(self.latency.to_be_bytes());
        extension(&mut packet, EXTENSION_REQUEST, &request);
        if with_id {
            let mut id = self.stream_id.clone().into_bytes();
            id.resize(id.len().next_multiple_of(4), 0);
            id.chunks_mut(4).for_each(<[u8]>::reverse);
            extension(&mut packet, EXTENSION_STREAM_ID, &id);
        }
        Some(packet)
    }

    fn handshake(&self, version: u32, extension: u16, kind: u32, cookie: u32) -> Vec<u8> {
        let mut packet = header(0, 0);
        packet.extend(version.to_be_bytes());
        packet.extend([0, 0]);
        packet.extend(extension.to_be_bytes());
        for field in [self.sequence, MTU, FLOW_WINDOW, kind, self.socket, cookie] {
            packet.extend(field.to_be_bytes());
        }
        packet.extend([0; 16]);
        packet
    }
}

fn header(kind: u16, peer: u32) -> Vec<u8> {
    let mut packet = (0x8000 | kind).to_be_bytes().to_vec();
    packet.extend([0; 10]);
    packet.extend(peer.to_be_bytes());
    packet
}

fn extension(packet: &mut Vec<u8>, kind: u16, value: &[u8]) {
    packet.extend(kind.to_be_bytes());
    packet.extend((value.len() as u16 / 4).to_be_bytes());
    packet.extend(value);
}

/// Tells `peer` that everything before `next` has arrived.
pub fn ack(peer: u32, next: u32) -> Vec<u8> {
    let mut packet = header(2, peer);
    packet.extend(next.to_be_bytes());
    packet
}

pub fn keep_alive(peer: u32) -> Vec<u8> {
    header(1, peer)
}

pub fn shutdown(peer: u32) -> Vec<u8> {
    let mut packet = header(5, peer);
    packet.extend([0; 4]);
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caller(stream_id: &str) -> Caller {
        Caller {
            socket: 77,
            sequence: 1000,
            latency: 120,
            stream_id: stream_id.into(),
        }
    }

    fn conclusion(stream_id: &str) -> Handshake {
        let answer = Handshake {
            extension: MAGIC,
            cookie: 42,
            ..Default::default()
        };
        let packet = caller(stream_id).conclusion(&answer).unwrap();
        match parse(&packet) {
            Some(Packet::Handshake(handshake)) => handshake,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn reads_handshakes() {
        let Some(Packet::Handshake(first)) = parse(&caller("").induction()) else {
            panic!("not a handshake");
        };
        assert_eq!((first.step(), first.version), ("Induction", 4));
        let second = conclusion("read:cam1");
        assert_eq!((second.cookie, second.latency), (42, Some(120)));
        assert_eq!(second.stream_id.as_deref(), Some("read:cam1"));
        assert_eq!(conclusion("").stream_id, None);
        assert!(caller("").conclusion(&Handshake::default()).is_none());
    }

    #[test]
    fn explains_rejections() {
        let refused = |kind| Handshake {
            kind,
            ..Default::default()
        };
        assert_eq!(
            refused(1011).rejection(),
            Some("Rejected: a passphrase is required")
        );
        assert_eq!(refused(CONCLUSION).rejection(), None);
    }

    #[test]
    fn recognises_control_and_transport_stream_packets() {
        assert_eq!(parse(&ack(1, 5)), Some(Packet::Ack(5)));
        assert_eq!(parse(&shutdown(1)), Some(Packet::Shutdown));
        let mut data = vec![0, 0, 0, 9, 0xe4, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1];
        assert_eq!(parse(&data), None);
        data.extend([0x47; 188]);
        let Some(Packet::Data(data)) = parse(&data) else {
            panic!("not data");
        };
        assert_eq!(
            (data.sequence, data.encrypted, data.retransmitted),
            (9, false, true)
        );
        // RTP starts with the same bit.
        let mut rtp = vec![0x80, 0, 0, 0];
        rtp.resize(172, 1);
        assert_eq!(parse(&rtp), None);
    }

    #[test]
    fn keeps_logins_out_of_stream_ids() {
        assert_eq!(public_stream_id("publish:cam1:me:secret"), "publish:cam1");
        assert_eq!(
            public_stream_id("#!::r=cam1,u=me,s=secret,m=request"),
            "#!::r=cam1,m=request"
        );
        assert_eq!(public_stream_id("cam1"), "cam1");
    }
}
