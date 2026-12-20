//! A small MQTT 3.1.1 broker: clients connect, subscribe and publish, and the
//! user can publish to any topic. Messages are delivered at QoS 0.

use super::{tcp, Ctx, Runner, ToolConfig};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};

const CONNECT: u8 = 1;
const PUBLISH: u8 = 3;
const PUBREL: u8 = 6;
const SUBSCRIBE: u8 = 8;
const UNSUBSCRIBE: u8 = 10;
const PINGREQ: u8 = 12;
const DISCONNECT: u8 = 14;
/// Largest packet a client may send; MQTT itself would allow 256 MB.
const MAX_PACKET: usize = 1 << 20;
/// Most topic filters one client may hold.
const MAX_FILTERS: usize = 256;
/// Most topics with a retained message.
const MAX_RETAINED: usize = 1024;

pub fn broker(config: &ToolConfig) -> io::Result<Runner> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(move |ctx| Broker::default().run(&listener, &ctx)))
}

struct Client {
    peer: SocketAddr,
    stream: TcpStream,
    id: String,
    buffer: Vec<u8>,
    filters: Vec<String>,
    open: bool,
}

/// A decoded control packet.
struct Packet {
    kind: u8,
    flags: u8,
    body: Vec<u8>,
}

#[derive(Default)]
struct Broker {
    clients: Vec<Client>,
    retained: BTreeMap<String, Vec<u8>>,
}

impl Broker {
    fn run(&mut self, listener: &TcpListener, ctx: &Ctx) {
        while ctx.running() {
            while let Some((stream, peer)) = tcp::accept(listener, self.clients.len()) {
                ctx.peer_joined(&peer);
                self.clients.push(Client {
                    peer,
                    stream,
                    id: String::new(),
                    buffer: Vec::new(),
                    filters: Vec::new(),
                    open: true,
                });
            }
            for i in 0..self.clients.len() {
                for packet in self.clients[i].read_packets(ctx) {
                    self.handle(ctx, i, packet);
                }
            }
            while let Some(message) = ctx.next_message() {
                if message.address.is_empty() {
                    ctx.error("Enter a topic to publish to");
                    continue;
                }
                ctx.sent(&message.address, &message.data);
                self.publish(&message.address, &message.data);
            }
            self.clients.retain(|c| {
                if !c.open {
                    ctx.peer_left(&c.peer);
                }
                c.open
            });
            ctx.idle();
        }
    }

    fn handle(&mut self, ctx: &Ctx, index: usize, packet: Packet) {
        let client = &mut self.clients[index];
        let body = packet.body.as_slice();
        match packet.kind {
            CONNECT => {
                // Protocol name, level, flags and keep-alive, then the client id.
                let (_, next) = string(body, 0).unwrap_or_default();
                let level = body.get(next).copied();
                client.id = string(body, next + 4).map(|(id, _)| id).unwrap_or_default();
                if !matches!(level, Some(3 | 4)) {
                    ctx.error_at(&client.peer, "Only MQTT 3.1 and 3.1.1 are supported");
                    client.write(&[0x20, 2, 0, 0x01]);
                    client.open = false;
                    return;
                }
                ctx.info_at(&client.peer, format!("Connected as \"{}\"", client.id));
                client.write(&[0x20, 2, 0, 0]);
            }
            PUBLISH => {
                let qos = (packet.flags >> 1) & 3;
                let Some((topic, mut offset)) = string(body, 0) else {
                    return;
                };
                if qos > 0 {
                    let ack = if qos == 1 { 0x40 } else { 0x50 };
                    client.write(&reply(ack, packet_id(&body[offset..])));
                    offset += 2;
                }
                let payload = body.get(offset..).unwrap_or_default().to_vec();
                ctx.received(&format!("{} {topic}", client.peer), &payload);
                if packet.flags & 1 != 0 {
                    if payload.is_empty() {
                        self.retained.remove(&topic);
                    } else if self.retained.len() < MAX_RETAINED
                        || self.retained.contains_key(&topic)
                    {
                        self.retained.insert(topic.clone(), payload.clone());
                    }
                }
                self.publish(&topic, &payload);
            }
            PUBREL => client.write(&reply(0x70, packet_id(body))),
            SUBSCRIBE => {
                const GRANTED_QOS_0: u8 = 0;
                const REFUSED: u8 = 0x80;
                let mut offset = 2;
                let mut results = packet_id(body).to_vec();
                let mut added = Vec::new();
                while let Some((filter, next)) = string(body, offset) {
                    offset = next + 1; // Skip the requested QoS.
                    if client.filters.len() + added.len() < MAX_FILTERS {
                        results.push(GRANTED_QOS_0);
                        added.push(filter);
                    } else {
                        results.push(REFUSED);
                    }
                }
                ctx.info_at(&client.peer, format!("Subscribed to {}", added.join(", ")));
                client.write(&control_packet(0x90, &results));
                for (topic, payload) in &self.retained {
                    let wanted = added.iter().any(|f| matches(f, topic));
                    if let Some(packet) = publish_packet(topic, payload).filter(|_| wanted) {
                        client.write(&packet);
                    }
                }
                client.filters.extend(added);
            }
            UNSUBSCRIBE => {
                let mut offset = 2;
                while let Some((filter, next)) = string(body, offset) {
                    offset = next;
                    client.filters.retain(|f| *f != filter);
                }
                client.write(&reply(0xb0, packet_id(body)));
            }
            PINGREQ => client.write(&[0xd0, 0]),
            DISCONNECT => client.open = false,
            _ => {}
        }
    }

    /// Delivers a message to every client subscribed to `topic`.
    fn publish(&mut self, topic: &str, payload: &[u8]) {
        let Some(packet) = publish_packet(topic, payload) else {
            return;
        };
        for client in &mut self.clients {
            if client.filters.iter().any(|f| matches(f, topic)) {
                client.write(&packet);
            }
        }
    }
}

impl Client {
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
    let mut body = u16::try_from(topic.len()).ok()?.to_be_bytes().to_vec();
    body.extend_from_slice(topic.as_bytes());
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

/// MQTT topic filter matching with `+` (one level) and `#` (the rest).
fn matches(filter: &str, topic: &str) -> bool {
    let mut levels = topic.split('/');
    for part in filter.split('/') {
        match (part, levels.next()) {
            ("#", _) => return true,
            ("+", Some(_)) => {}
            (part, Some(level)) if part == level => {}
            _ => return false,
        }
    }
    levels.next().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_wildcards() {
        assert!(matches("stage/+/level", "stage/mic1/level"));
        assert!(matches("stage/#", "stage/mic1/level"));
        assert!(matches("#", "anything"));
        assert!(!matches("stage/+", "stage/mic1/level"));
        assert!(!matches("stage/mic1", "stage/mic2"));
    }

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
