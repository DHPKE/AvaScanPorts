//! NTP: the question a client asks a time server and what the reply tells.

use crate::own_traffic;
use serde::Serialize;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const PORT: u16 = 123;
const VERSION: u8 = 4;
/// Seconds from the NTP epoch (1900) to the Unix epoch (1970).
const NTP_TO_UNIX: u64 = 2_208_988_800;
pub const MODE_CLIENT: u8 = 3;
pub const MODE_SERVER: u8 = 4;
/// Length of a message without extensions.
pub const MESSAGE: usize = 48;

/// The current time as a 64-bit NTP timestamp: seconds and a 32-bit fraction.
pub fn now() -> u64 {
    let since_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let seconds = since_unix.as_secs() + NTP_TO_UNIX;
    let fraction = (u64::from(since_unix.subsec_nanos()) << 32) / 1_000_000_000;
    (seconds << 32) | fraction
}

/// An NTP timestamp in milliseconds since the Unix epoch.
pub fn unix_millis(timestamp: u64) -> f64 {
    to_millis(timestamp.wrapping_sub(NTP_TO_UNIX << 32) as i64)
}

/// The mode in the first byte of a message.
pub fn mode(first: u8) -> u8 {
    first & 0x07
}

/// What a server said about its clock.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Answer {
    /// How far the server's clock is ahead of this computer's, in milliseconds.
    pub offset: f64,
    /// Time the question and the answer spent on the network, in milliseconds.
    pub round_trip: f64,
    pub stratum: u8,
    /// What the server takes its time from: a kind of clock, or another server.
    pub reference: String,
    pub synchronized: bool,
}

impl Answer {
    /// Where the server's time comes from, such as `Stratum 1, reference GPS`.
    pub fn source(&self) -> String {
        let mut text = format!("Stratum {}", self.stratum);
        if !self.reference.is_empty() {
            text += &format!(", reference {}", self.reference);
        }
        if !self.synchronized {
            text += ", not synchronized";
        }
        text
    }
}

/// How a server reacts to a question.
#[derive(Debug)]
pub enum Reply {
    Answered(Answer),
    /// The server's code for turning us away, such as `RATE`.
    Refused(String),
}

/// Asks the server at `ip` once and waits up to `timeout` for its reply.
pub fn ask(ip: Ipv4Addr, timeout: Duration) -> io::Result<Reply> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    // Only this server's packets arrive, and a closed port is reported at once.
    socket.connect((ip, PORT))?;
    socket.set_read_timeout(Some(timeout))?;
    own_traffic::note_udp(&socket);
    let sent = now();
    socket.send(&question(sent))?;
    let mut buf = [0u8; 512];
    let n = socket.recv(&mut buf)?;
    read(&buf[..n], sent, now()).ok_or_else(|| io::ErrorKind::InvalidData.into())
}

/// A question carrying the time it is sent, which the answer repeats.
pub fn question(sent: u64) -> [u8; MESSAGE] {
    let mut message = [0u8; MESSAGE];
    message[0] = (VERSION << 3) | MODE_CLIENT;
    message[40..48].copy_from_slice(&sent.to_be_bytes());
    message
}

/// Reads the answer to the question of `sent`; nothing for any other message.
pub fn read(message: &[u8], sent: u64, received: u64) -> Option<Reply> {
    let timestamp = |at: usize| {
        let bytes = message.get(at..at + 8)?;
        Some(u64::from_be_bytes(bytes.try_into().ok()?))
    };
    let (origin, arrived, answered) = (timestamp(24)?, timestamp(32)?, timestamp(40)?);
    if mode(message[0]) != MODE_SERVER || origin != sent {
        return None;
    }
    let stratum = message[1];
    let source = [message[12], message[13], message[14], message[15]];
    let reference = match stratum {
        // Primary servers name their clock (GPS, PPS), the others their server.
        0 | 1 => clock_name(&source),
        _ => Ipv4Addr::from(source).to_string(),
    };
    if stratum == 0 && matches!(reference.as_str(), "RATE" | "DENY" | "RSTR") {
        return Some(Reply::Refused(reference));
    }
    if answered == 0 {
        return None;
    }
    // Differences are signed and wrap, so they hold across the 2036 era change.
    let there = to_millis(arrived.wrapping_sub(sent) as i64);
    let back = to_millis(answered.wrapping_sub(received) as i64);
    Some(Reply::Answered(Answer {
        offset: (there + back) / 2.0,
        round_trip: (there - back).max(0.0),
        stratum,
        reference,
        // Leap indicator 3 is the alarm condition: the clock is not set.
        synchronized: message[0] >> 6 != 3 && (1..16).contains(&stratum),
    }))
}

/// The printable part of a four-letter clock name.
fn clock_name(source: &[u8]) -> String {
    let letters = source.iter().map(|&b| char::from(b));
    letters.filter(char::is_ascii_graphic).collect()
}

/// A difference between NTP timestamps in milliseconds.
fn to_millis(difference: i64) -> f64 {
    difference as f64 * 1000.0 / (1u64 << 32) as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: u64 = 1 << 32;

    /// An answer to the question of `sent` with the given times and source.
    fn answer(stratum: u8, source: &[u8; 4], sent: u64, arrived: u64, answered: u64) -> Vec<u8> {
        let mut message = vec![0u8; MESSAGE];
        message[0] = (VERSION << 3) | MODE_SERVER;
        message[1] = stratum;
        message[12..16].copy_from_slice(source);
        message[24..32].copy_from_slice(&sent.to_be_bytes());
        message[32..40].copy_from_slice(&arrived.to_be_bytes());
        message[40..48].copy_from_slice(&answered.to_be_bytes());
        message
    }

    #[test]
    fn measures_offset_and_round_trip() {
        // One second each way and two at the server, whose clock is 10 s ahead.
        let sent = u64::MAX - SECOND; // The era ends in between.
        let at = |seconds: u64| sent.wrapping_add(seconds * SECOND);
        let message = answer(1, b"GPS\0", sent, at(11), at(13));
        let Some(Reply::Answered(a)) = read(&message, sent, at(4)) else {
            panic!("not an answer");
        };
        assert!((a.offset - 10_000.0).abs() < 0.001, "{a:?}");
        assert!((a.round_trip - 2_000.0).abs() < 0.001, "{a:?}");
        assert_eq!((a.reference.as_str(), a.synchronized), ("GPS", true));
        // An answer to another question is none.
        assert!(read(&message, sent + 1, at(4)).is_none());
        assert!(read(&message[..40], sent, at(4)).is_none());
    }

    #[test]
    fn tells_refusals_from_unset_clocks() {
        let state = |source| read(&answer(0, source, 5, 6, 7), 5, 8);
        assert!(matches!(state(b"RATE"), Some(Reply::Refused(code)) if code == "RATE"));
        assert!(matches!(state(b"INIT"), Some(Reply::Answered(a)) if !a.synchronized));
    }
}
