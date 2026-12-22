//! A small MQTT 3.1.1 broker: clients connect, subscribe and publish, and the
//! user can publish to any topic. Messages are delivered at QoS 0.

use super::*;
use crate::tools::ToolConfig;
use std::collections::BTreeMap;
use std::net::TcpListener;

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
    connection: Connection,
    id: String,
    filters: Vec<String>,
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
                    connection: Connection::new(stream, peer),
                    id: String::new(),
                    filters: Vec::new(),
                });
            }
            for i in 0..self.clients.len() {
                for packet in self.clients[i].connection.read_packets(ctx) {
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
                if !c.connection.open {
                    ctx.peer_left(&c.connection.peer);
                }
                c.connection.open
            });
            ctx.idle();
        }
    }

    fn handle(&mut self, ctx: &Ctx, index: usize, packet: Packet) {
        let Client {
            connection: client,
            id,
            filters,
        } = &mut self.clients[index];
        let body = packet.body.as_slice();
        match packet.kind {
            CONNECT => {
                // Protocol name, level, flags and keep-alive, then the client id.
                let (_, next) = string(body, 0).unwrap_or_default();
                let level = body.get(next).copied();
                *id = string(body, next + 4).map(|(id, _)| id).unwrap_or_default();
                if !matches!(level, Some(3 | 4)) {
                    ctx.error_at(&client.peer, "Only MQTT 3.1 and 3.1.1 are supported");
                    client.write(&[0x20, 2, 0, 0x01]);
                    client.open = false;
                    return;
                }
                ctx.info_at(&client.peer, format!("Connected as \"{id}\""));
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
                    if filters.len() + added.len() < MAX_FILTERS {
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
                filters.extend(added);
            }
            UNSUBSCRIBE => {
                let mut offset = 2;
                while let Some((filter, next)) = string(body, offset) {
                    offset = next;
                    filters.retain(|f| *f != filter);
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
                client.connection.write(&packet);
            }
        }
    }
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
}
