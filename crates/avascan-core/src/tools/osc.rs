//! Open Sound Control: logs received messages and bundles, and sends
//! messages to any `host:port`.

use super::{udp, Ctx, Message, Runner, ToolConfig};
use crate::protocols::osc::{decode, encode};
use std::io;

pub fn endpoint(config: &ToolConfig) -> io::Result<Runner> {
    let socket = udp::open(config.port)?;
    Ok(Box::new(move |ctx| {
        let mut buf = [0u8; 65536];
        while ctx.running() {
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                ctx.peer_seen(&peer);
                match decode(&buf[..n]) {
                    Some(messages) => {
                        for text in messages {
                            ctx.decoded(&peer, text);
                        }
                    }
                    None => ctx.received(&peer, &buf[..n]),
                }
            }
            while let Some(message) = ctx.next_message() {
                send(&ctx, &socket, &message);
            }
            ctx.idle();
        }
    }))
}

fn send(ctx: &Ctx, socket: &std::net::UdpSocket, message: &Message) {
    let Some(target) = message.target.as_deref() else {
        return ctx.error("Enter a target as host:port");
    };
    let Some(addr) = target
        .rsplit_once(':')
        .and_then(|(host, port)| udp::resolve(host, port.parse().ok()?).ok())
    else {
        return ctx.error(format!("Not a host:port: {target}"));
    };
    if !message.address.starts_with('/') {
        return ctx.error("An OSC address starts with /");
    }
    let text = String::from_utf8_lossy(&message.data);
    let packet = encode(&message.address, &text);
    match socket.send_to(&packet, addr) {
        Ok(_) => ctx.sent_text(&addr, format!("{} {text}", message.address)),
        Err(e) => ctx.error_at(&addr, e.to_string()),
    }
}
