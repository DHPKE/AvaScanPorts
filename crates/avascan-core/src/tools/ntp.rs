//! A simple NTP server answering from this computer's clock, for devices on
//! an isolated network that need the time.

use super::{udp, Runner, ToolConfig};
use std::io;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Seconds from the NTP epoch (1900) to the Unix epoch (1970).
const NTP_TO_UNIX: u64 = 2_208_988_800;
const MODE_CLIENT: u8 = 3;
const MODE_SERVER: u8 = 4;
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
fn answer(request: &[u8], received: u64) -> Option<[u8; 48]> {
    let first = *request.first()?;
    if request.len() < 48 || first & 0x07 != MODE_CLIENT {
        return None;
    }
    let version = (first >> 3) & 0x07;
    let mut reply = [0u8; 48];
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

/// The current time as a 64-bit NTP timestamp.
fn now() -> u64 {
    let since_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let seconds = since_unix.as_secs() + NTP_TO_UNIX;
    let fraction = (u64::from(since_unix.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_client_requests_only() {
        let mut request = [0u8; 48];
        request[0] = (4 << 3) | MODE_CLIENT;
        request[40..48].copy_from_slice(&[9; 8]);
        let reply = answer(&request, now()).unwrap();
        assert_eq!(reply[0], (4 << 3) | MODE_SERVER);
        assert_eq!(&reply[24..32], &[9; 8]);
        request[0] = (4 << 3) | MODE_SERVER;
        assert!(answer(&request, now()).is_none());
    }
}
