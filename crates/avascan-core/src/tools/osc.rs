//! Open Sound Control: logs received messages and bundles, and sends
//! messages to any `host:port`.

use super::{udp, Ctx, Message, Runner, ToolConfig};
use crate::util::{be32, bytes};
use std::io;

/// Bundles inside bundles are followed this deep.
const MAX_BUNDLE_DEPTH: usize = 8;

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

/// Encodes a message; each argument is typed by its look: integer, float,
/// `true`/`false`, or else a string.
pub fn encode(address: &str, arguments: &str) -> Vec<u8> {
    let mut tags = String::from(",");
    let mut data = Vec::new();
    for arg in arguments.split_whitespace() {
        if let Ok(i) = arg.parse::<i32>() {
            tags.push('i');
            data.extend(i.to_be_bytes());
        } else if let Ok(f) = arg.parse::<f32>() {
            tags.push('f');
            data.extend(f.to_be_bytes());
        } else if arg == "true" || arg == "false" {
            tags.push(if arg == "true" { 'T' } else { 'F' });
        } else {
            tags.push('s');
            data.extend(padded(arg.as_bytes()));
        }
    }
    [padded(address.as_bytes()), padded(tags.as_bytes()), data].concat()
}

/// Decodes a message or bundle into one line per message.
pub fn decode(buf: &[u8]) -> Option<Vec<String>> {
    decode_nested(buf, MAX_BUNDLE_DEPTH)
}

fn decode_nested(buf: &[u8], depth: usize) -> Option<Vec<String>> {
    let Some(mut rest) = buf.strip_prefix(b"#bundle\0") else {
        return decode_message(buf).map(|line| vec![line]);
    };
    let depth = depth.checked_sub(1)?;
    rest = rest.get(8..)?; // Time tag.
    let mut lines = Vec::new();
    while !rest.is_empty() {
        let size = usize::try_from(be32(rest, 0)?).ok()?;
        let end = size.checked_add(4)?;
        lines.extend(decode_nested(rest.get(4..end)?, depth)?);
        rest = &rest[end..];
    }
    Some(lines)
}

fn decode_message(buf: &[u8]) -> Option<String> {
    let (address, mut offset) = read_string(buf, 0)?;
    if !address.starts_with('/') {
        return None;
    }
    let (tags, next) = read_string(buf, offset).unwrap_or((",".into(), offset));
    offset = next;
    let mut args = Vec::new();
    for tag in tags.strip_prefix(',')?.chars() {
        let (text, size) = match tag {
            'i' => (i32::from_be_bytes(bytes(buf, offset)?).to_string(), 4),
            'f' => (f32::from_be_bytes(bytes(buf, offset)?).to_string(), 4),
            'r' | 'm' | 'c' => (format!("0x{:08x}", be32(buf, offset)?), 4),
            'h' => (i64::from_be_bytes(bytes(buf, offset)?).to_string(), 8),
            'd' => (f64::from_be_bytes(bytes(buf, offset)?).to_string(), 8),
            't' => ("timetag".into(), 8),
            's' | 'S' => {
                let (s, next) = read_string(buf, offset)?;
                (format!("\"{s}\""), next - offset)
            }
            'b' => {
                let len = usize::try_from(be32(buf, offset)?).ok()?;
                let padded = len.checked_next_multiple_of(4)?;
                (format!("blob({len} bytes)"), padded.checked_add(4)?)
            }
            'T' => ("true".into(), 0),
            'F' => ("false".into(), 0),
            'N' => ("nil".into(), 0),
            'I' => ("impulse".into(), 0),
            _ => return None,
        };
        args.push(text);
        offset = offset.checked_add(size).filter(|end| *end <= buf.len())?;
    }
    Some(
        format!("{address} {}", args.join(" "))
            .trim_end()
            .to_string(),
    )
}

/// A NUL-terminated string padded to four bytes, and the offset after it.
fn read_string(buf: &[u8], offset: usize) -> Option<(String, usize)> {
    let rest = buf.get(offset..)?;
    let end = rest.iter().position(|&b| b == 0)?;
    let text = String::from_utf8_lossy(&rest[..end]).into_owned();
    Some((text, offset + (end + 1).div_ceil(4) * 4))
}

fn padded(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.resize((bytes.len() + 1).div_ceil(4) * 4, 0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_messages() {
        let packet = encode("/ch/01/mix/fader", "0.75 3 on true");
        assert_eq!(packet.len() % 4, 0);
        assert_eq!(
            decode(&packet).unwrap(),
            ["/ch/01/mix/fader 0.75 3 \"on\" true"]
        );
    }

    #[test]
    fn unpacks_bundles() {
        let inner = encode("/go", "");
        let mut bundle = b"#bundle\0".to_vec();
        bundle.extend([0u8; 8]);
        bundle.extend((inner.len() as i32).to_be_bytes());
        bundle.extend(&inner);
        assert_eq!(decode(&bundle).unwrap(), ["/go"]);
    }

    #[test]
    fn rejects_malformed_packets() {
        // A bundle element and a blob that claim to be larger than the packet.
        let mut bundle = b"#bundle\0".to_vec();
        bundle.extend([0u8; 8]);
        bundle.extend((-1i32).to_be_bytes());
        assert!(decode(&bundle).is_none());
        let mut blob = [padded(b"/b"), padded(b",bi")].concat();
        blob.extend((-4i32).to_be_bytes());
        assert!(decode(&blob).is_none());

        // Bundles nested without end.
        let mut nested = encode("/go", "");
        for _ in 0..=MAX_BUNDLE_DEPTH {
            let mut outer = b"#bundle\0".to_vec();
            outer.extend([0u8; 8]);
            outer.extend((nested.len() as u32).to_be_bytes());
            outer.extend(&nested);
            nested = outer;
        }
        assert!(decode(&nested).is_none());
    }
}
