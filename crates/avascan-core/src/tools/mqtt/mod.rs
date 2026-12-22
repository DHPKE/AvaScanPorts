//! MQTT 3.1.1: a broker and a client, and the packets both exchange.

mod broker;
mod client;

pub use broker::broker;
pub use client::client;

use super::{tcp, Ctx, Runner};
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};

const CONNECT: u8 = 1;
const CONNACK: u8 = 2;
const PUBLISH: u8 = 3;
const PUBREL: u8 = 6;
const SUBSCRIBE: u8 = 8;
const SUBACK: u8 = 9;
const UNSUBSCRIBE: u8 = 10;
const PINGREQ: u8 = 12;
const DISCONNECT: u8 = 14;
/// Largest packet accepted; MQTT itself would allow 256 MB.
const MAX_PACKET: usize = 1 << 20;
/// A connection to a client or a broker.
struct Connection {
    peer: SocketAddr,
    stream: TcpStream,
    buffer: Vec<u8>,
    open: bool,
}

/// A decoded control packet.
struct Packet {
    kind: u8,
    flags: u8,
    body: Vec<u8>,
}

impl Connection {
    /// Wraps a non-blocking stream.
    fn new(stream: TcpStream, peer: SocketAddr) -> Self {
        Self {
            peer,
            stream,
            buffer: Vec::new(),
            open: true,
        }
    }

    /// Reads what arrived and splits off every complete packet.
    fn read_packets(&mut self, ctx: &Ctx) -> Vec<Packet> {
        let mut buf = [0u8; 65536];
        let mut budget = tcp::READ_BUDGET;
        while budget > 0 {
            match self.stream.read(&mut buf) {
                Ok(0) => self.open = false,
                Ok(n) => {
                    self.buffer.extend_from_slice(&buf[..n]);
                    budget = budget.saturating_sub(n);
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    ctx.error_at(&self.peer, e.to_string());
                    self.open = false;
                }
            }
            break;
        }
        let mut packets = Vec::new();
        let mut used = 0;
        loop {
            match split_packet(&self.buffer[used..]) {
                Ok(Some((packet, len))) => {
                    packets.push(packet);
                    used += len;
                }
                Ok(None) => break,
                Err(reason) => {
                    ctx.error_at(&self.peer, reason);
                    self.open = false;
                    break;
                }
            }
        }
        self.buffer.drain(..used);
        packets
    }

    fn write(&mut self, data: &[u8]) {
        if tcp::write_all(&mut self.stream, data).is_err() {
            self.open = false;
        }
    }
}

/// The first complete packet in `buf` and the bytes it used; `None` while
/// more bytes are needed, an error for what no MQTT client would send.
fn split_packet(buf: &[u8]) -> Result<Option<(Packet, usize)>, &'static str> {
    let Some(&header) = buf.first() else {
        return Ok(None);
    };
    let mut length = 0usize;
    let mut offset = 1;
    loop {
        let Some(&byte) = buf.get(offset) else {
            return Ok(None);
        };
        length |= usize::from(byte & 0x7f) << (7 * (offset - 1));
        offset += 1;
        if byte & 0x80 == 0 {
            break;
        }
        if offset > 4 {
            return Err("Malformed packet length");
        }
    }
    if length > MAX_PACKET {
        return Err("Packet larger than 1 MB");
    }
    let Some(body) = buf.get(offset..offset + length) else {
        return Ok(None);
    };
    let packet = Packet {
        kind: header >> 4,
        flags: header & 0x0f,
        body: body.to_vec(),
    };
    Ok(Some((packet, offset + length)))
}

/// An acknowledgement (PUBACK, PUBREC, PUBCOMP, UNSUBACK) of packet `id`.
fn reply(header: u8, id: [u8; 2]) -> [u8; 4] {
    [header, 2, id[0], id[1]]
}

/// The two-byte packet identifier at the start of `buf`.
fn packet_id(buf: &[u8]) -> [u8; 2] {
    [
        buf.first().copied().unwrap_or(0),
        buf.get(1).copied().unwrap_or(0),
    ]
}

/// A length-prefixed UTF-8 string at `offset`, and the offset after it.
fn string(buf: &[u8], offset: usize) -> Option<(String, usize)> {
    let len = usize::from(crate::util::be16(buf, offset)?);
    let text = buf.get(offset + 2..offset + 2 + len)?;
    Some((String::from_utf8_lossy(text).into_owned(), offset + 2 + len))
}

/// A PUBLISH packet, unless the topic is too long for its two-byte length.
fn publish_packet(topic: &str, payload: &[u8]) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    push_string(&mut body, topic)?;
    body.extend_from_slice(payload);
    Some(control_packet(PUBLISH << 4, &body))
}

/// A control packet: its header byte, the length of `body` and the body.
fn control_packet(header: u8, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![header];
    let mut length = body.len();
    loop {
        let byte = (length % 128) as u8;
        length /= 128;
        packet.push(if length > 0 { byte | 0x80 } else { byte });
        if length == 0 {
            break;
        }
    }
    packet.extend_from_slice(body);
    packet
}

/// Appends a string with its two-byte length; `None` if it is too long for that.
fn push_string(body: &mut Vec<u8>, text: &str) -> Option<()> {
    body.extend(u16::try_from(text.len()).ok()?.to_be_bytes());
    body.extend_from_slice(text.as_bytes());
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_publish_packets() {
        let payload = vec![7u8; 300];
        let raw = publish_packet("a/b", &payload).unwrap();
        let (packet, used) = split_packet(&raw).unwrap().unwrap();
        assert_eq!((packet.kind, used), (PUBLISH, raw.len()));
        assert_eq!(string(&packet.body, 0).unwrap().0, "a/b");
        assert!(split_packet(&raw[..raw.len() - 1]).unwrap().is_none());
    }

    #[test]
    fn refuses_oversized_and_malformed_packets() {
        assert!(split_packet(&[0x30, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err());
        assert!(split_packet(&[0x30, 0xff, 0xff, 0xff, 0x7f]).is_err());
        assert!(split_packet(&[0x30, 0xff]).unwrap().is_none());
    }
}
