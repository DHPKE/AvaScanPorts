//! A small MQTT 3.1.1 client: publishes, and logs what arrives on the topics
//! it subscribes to. Messages travel at QoS 0.

use super::*;
use crate::tools::{Message, ToolConfig};
use std::time::{Duration, Instant};

/// Seconds without a packet after which a broker may drop the client.
const KEEP_ALIVE: u16 = 60;
const PING_INTERVAL: Duration = Duration::from_secs(KEEP_ALIVE as u64 / 2);
/// Longest the broker may take to accept the connection.
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Packet id of every (un)subscription; the client does not wait for answers.
const PACKET_ID: [u8; 2] = [0, 1];
/// Header flag of a message the broker keeps for later subscribers.
const RETAIN: u8 = 1;

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let hello = connect_packet(&client_id(), &config.username, &config.password)
        .ok_or_else(|| io::Error::other("The user name or password is too long"))?;
    let mut stream = tcp::connect(&config.host, config.port)?;
    let peer = stream.peer_addr()?;
    tcp::write_all(&mut stream, &hello)?;
    Ok(Box::new(move |ctx| {
        ctx.peer_seen(&peer);
        run(&ctx, Connection::new(stream, peer));
    }))
}

/// Brokers drop a client when another connects with the same id.
fn client_id() -> String {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    format!("avascan-{:x}", now.unwrap_or_default().as_micros())
}

fn run(ctx: &Ctx, mut broker: Connection) {
    let started = Instant::now();
    let mut accepted = false;
    let mut last_ping = Instant::now();
    while ctx.running() && broker.open {
        for packet in broker.read_packets(ctx) {
            accepted |= packet.kind == CONNACK;
            handle(ctx, &mut broker, &packet);
        }
        if !accepted {
            if started.elapsed() > ACCEPT_TIMEOUT {
                ctx.error_at(&broker.peer, "No answer from an MQTT broker");
                break;
            }
            ctx.idle();
            continue;
        }
        while let Some(message) = ctx.next_message() {
            send(ctx, &mut broker, &message);
        }
        if last_ping.elapsed() > PING_INTERVAL {
            broker.write(&[PINGREQ << 4, 0]);
            last_ping = Instant::now();
        }
        ctx.idle();
    }
    if broker.open {
        broker.write(&[DISCONNECT << 4, 0]);
    }
    ctx.peer_left(&broker.peer);
}

fn handle(ctx: &Ctx, broker: &mut Connection, packet: &Packet) {
    let body = packet.body.as_slice();
    match packet.kind {
        CONNACK => match body.get(1) {
            Some(0) => ctx.info_at(&broker.peer, "Connected"),
            code => {
                ctx.error_at(&broker.peer, refusal(code.copied()));
                broker.open = false;
            }
        },
        PUBLISH => {
            let Some((topic, mut offset)) = string(body, 0) else {
                return;
            };
            if packet.flags >> 1 & 3 > 0 {
                offset += 2; // The packet id of a message above QoS 0.
            }
            ctx.received(&topic, body.get(offset..).unwrap_or_default());
        }
        SUBACK if body.get(2).is_some_and(|granted| *granted >= 0x80) => {
            ctx.error_at(&broker.peer, "The broker refused the subscription");
        }
        _ => {}
    }
}

fn refusal(code: Option<u8>) -> &'static str {
    match code {
        Some(1) => "The broker does not support MQTT 3.1.1",
        Some(2) => "The broker refused the client id",
        Some(3) => "The broker is unavailable",
        Some(4) => "Wrong user name or password",
        Some(5) => "Not authorized: the broker may need a user name and password",
        _ => "The broker refused the connection",
    }
}

/// Runs a command on the topic in `address`: `subscribe`, `unsubscribe`,
/// `publish <text>` or `retain <text>`.
fn send(ctx: &Ctx, broker: &mut Connection, message: &Message) {
    let topic = message.address.as_str();
    if topic.is_empty() {
        return ctx.error("Enter a topic");
    }
    let space = message.data.iter().position(|b| *b == b' ');
    let (command, payload) = match space {
        Some(i) => (&message.data[..i], &message.data[i + 1..]),
        None => (message.data.as_slice(), [].as_slice()),
    };
    let packet = match command {
        b"subscribe" => subscription(SUBSCRIBE, topic, &[0]),
        b"unsubscribe" => subscription(UNSUBSCRIBE, topic, &[]),
        b"publish" | b"retain" if topic.contains(['+', '#']) => {
            return ctx.error("Wildcards (+ and #) only work in subscriptions");
        }
        b"publish" => publish_packet(topic, payload),
        b"retain" => publish_packet(topic, payload).map(|mut packet| {
            packet[0] |= RETAIN;
            packet
        }),
        _ => return ctx.error("Use subscribe, unsubscribe, publish or retain"),
    };
    let Some(packet) = packet else {
        return ctx.error("The topic is too long");
    };
    broker.write(&packet);
    match command {
        b"subscribe" => ctx.sent_text(&topic, "Subscribe".into()),
        b"unsubscribe" => ctx.sent_text(&topic, "Unsubscribe".into()),
        _ => ctx.sent(&topic, payload),
    }
}

fn subscription(kind: u8, filter: &str, qos: &[u8]) -> Option<Vec<u8>> {
    let mut body = PACKET_ID.to_vec();
    push_string(&mut body, filter)?;
    body.extend_from_slice(qos);
    // The specification fixes the flags of both packets to 2.
    Some(control_packet(kind << 4 | 2, &body))
}

/// A CONNECT packet for a clean session, with a login if there is one.
fn connect_packet(id: &str, username: &str, password: &str) -> Option<Vec<u8>> {
    const CLEAN_SESSION: u8 = 0x02;
    const PASSWORD: u8 = 0x40;
    const USERNAME: u8 = 0x80;
    let mut flags = CLEAN_SESSION;
    let mut login = Vec::new();
    // MQTT allows a password only together with a user name.
    if !username.is_empty() {
        flags |= USERNAME;
        push_string(&mut login, username)?;
        if !password.is_empty() {
            flags |= PASSWORD;
            push_string(&mut login, password)?;
        }
    }
    let mut body = Vec::new();
    push_string(&mut body, "MQTT")?;
    body.extend([4, flags]); // Protocol level 4 is MQTT 3.1.1.
    body.extend(KEEP_ALIVE.to_be_bytes());
    push_string(&mut body, id)?;
    body.extend(login);
    Some(control_packet(CONNECT << 4, &body))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{free_port, send_to, texts};
    use crate::tools::{Kind, Tools};

    #[test]
    fn logs_in_with_user_name_and_password() {
        let raw = connect_packet("me", "user", "pass").unwrap();
        let (packet, _) = split_packet(&raw).unwrap().unwrap();
        assert_eq!(packet.body[7], 0xc2);
        assert!(packet.body.ends_with(b"\0\x02me\0\x04user\0\x04pass"));
    }

    #[test]
    fn publishes_to_itself_through_the_broker() {
        let port = free_port();
        let tools = Tools::default();
        tools
            .start(ToolConfig::new(Kind::MqttBroker, port))
            .unwrap();
        tools
            .start(ToolConfig {
                host: "127.0.0.1".into(),
                ..ToolConfig::new(Kind::MqttClient, port)
            })
            .unwrap();
        for (address, data) in [("stage/#", "subscribe"), ("stage/mic", "publish on air")] {
            send_to(&tools, Kind::MqttClient, address, data);
        }
        std::thread::sleep(Duration::from_millis(500));
        let received = texts(&tools, Kind::MqttClient, "in");
        assert_eq!(received, ["on air"]);
    }
}
