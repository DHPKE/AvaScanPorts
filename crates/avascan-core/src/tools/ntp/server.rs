//! A simple NTP server answering from this computer's clock, for devices on
//! an isolated network that need the time.

use crate::protocols::ntp::{mode, now, MESSAGE, MODE_CLIENT, MODE_SERVER};
use crate::tools::{udp, Runner, ToolConfig};
use std::io;

/// Not a reference clock itself: this computer's clock, usually NTP-synchronised.
const STRATUM: u8 = 3;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let socket = udp::open(config.port)?;
    Ok(Box::new(move |ctx| {
        let mut buf = [0u8; 512];
        while ctx.running() {
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                let received = now();
                let Some(reply) = answer(&buf[..n], received) else {
                    continue;
                };
                ctx.peer_seen(&peer);
                match socket.send_to(&reply, peer) {
                    Ok(_) => ctx.decoded(&peer, "Time request answered".into()),
                    Err(e) => ctx.error_at(&peer, e.to_string()),
                }
            }
            ctx.idle();
        }
    }))
}

/// The reply to a client request, or nothing for other packets.
fn answer(request: &[u8], received: u64) -> Option<[u8; MESSAGE]> {
    let first = *request.first()?;
    if request.len() < MESSAGE || mode(first) != MODE_CLIENT {
        return None;
    }
    let version = (first >> 3) & 0x07;
    let mut reply = [0u8; MESSAGE];
    reply[0] = (version << 3) | MODE_SERVER;
    reply[1] = STRATUM;
    reply[2] = request[2]; // Poll interval.
    reply[3] = (-20i8) as u8; // Precision: about a microsecond.
    reply[12..16].copy_from_slice(b"LOCL");
    reply[16..24].copy_from_slice(&received.to_be_bytes()); // Reference time.
    reply[24..32].copy_from_slice(&request[40..48]); // Origin: the client's transmit time.
    reply[32..40].copy_from_slice(&received.to_be_bytes());
    reply[40..48].copy_from_slice(&now().to_be_bytes());
    Some(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_client_requests_only() {
        let mut request = [0u8; MESSAGE];
        request[0] = (4 << 3) | MODE_CLIENT;
        request[40..48].copy_from_slice(&[9; 8]);
        let reply = answer(&request, now()).unwrap();
        assert_eq!(reply[0], (4 << 3) | MODE_SERVER);
        assert_eq!(&reply[24..32], &[9; 8]);
        request[0] = (4 << 3) | MODE_SERVER;
        assert!(answer(&request, now()).is_none());
    }
}
