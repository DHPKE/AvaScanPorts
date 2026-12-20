//! iPerf3-compatible test server and client.
//!
//! The control protocol: the client sends a 37-byte cookie, the server asks
//! for parameters (JSON), tells the client to open its data streams (each
//! sending the cookie again, or a greeting datagram for UDP), starts the test,
//! and after the client ends it both sides exchange JSON results.

mod client;
mod server;

pub use client::client;
pub use server::server;

use super::Ctx;
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

const COOKIE_LEN: usize = 37;
const TEST_START: u8 = 1;
const TEST_RUNNING: u8 = 2;
const TEST_END: u8 = 4;
const PARAM_EXCHANGE: u8 = 9;
const CREATE_STREAMS: u8 = 10;
const EXCHANGE_RESULTS: u8 = 13;
const DISPLAY_RESULTS: u8 = 14;
const IPERF_DONE: u8 = 16;
const ACCESS_DENIED: u8 = 0xff; // -1
const SERVER_ERROR: u8 = 0xfe; // -2
/// Longest the peer may take over one step of the control protocol.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a waiting read looks at the clock and at a stop request.
const POLL: Duration = Duration::from_millis(200);
const DEFAULT_BLOCK: usize = 128 * 1024;
const MAX_BLOCK: usize = 1 << 20;
const MAX_STREAMS: usize = 128;
const MAX_JSON: usize = 1 << 20;
/// Memory all stream buffers of a test may take together.
const MAX_BUFFERS: usize = 32 << 20;

/// What one data stream measured.
#[derive(Debug, Default, Clone, Copy)]
struct Stats {
    bytes: u64,
    /// UDP datagrams sent or received.
    packets: u64,
    /// UDP jitter in seconds, as the receiver saw it.
    jitter: f64,
    /// UDP datagrams the receiver missed.
    lost: u64,
}

/// One side's results, one entry per stream. Stream ids follow iperf3's own
/// numbering: 1, 3, 4, 5, …
fn results(streams: &[Stats], seconds: f64) -> Value {
    let streams: Vec<Value> = streams
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({
                "id": if i == 0 { 1 } else { i + 2 },
                "bytes": s.bytes,
                "retransmits": 0,
                "jitter": s.jitter,
                "errors": s.lost,
                "omitted_errors": 0,
                "packets": s.packets,
                "omitted_packets": 0,
                "start_time": 0,
                "end_time": seconds,
            })
        })
        .collect();
    json!({
        "cpu_util_total": 0,
        "cpu_util_user": 0,
        "cpu_util_system": 0,
        "sender_has_retransmits": -1,
        "streams": streams,
    })
}

/// Sends (`send`) or receives TCP data until the test is over.
fn transfer(mut stream: TcpStream, send: bool, block: usize, done: &AtomicBool, bytes: &AtomicU64) {
    let _ = stream.set_read_timeout(Some(POLL));
    let _ = stream.set_write_timeout(Some(POLL));
    let mut buf = vec![0u8; block];
    while !done.load(Ordering::Relaxed) {
        let result = if send {
            stream.write(&buf)
        } else {
            stream.read(&mut buf)
        };
        match result {
            Ok(0) => break,
            Ok(n) => {
                bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if timed_out(&e) => {}
            Err(_) => break,
        }
    }
}

fn read_json(ctx: &Ctx, stream: &mut TcpStream) -> io::Result<Value> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let mut len = [0u8; 4];
    read_until(ctx, stream, &mut len, deadline)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > MAX_JSON {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "JSON too large"));
    }
    let mut data = vec![0u8; len];
    read_until(ctx, stream, &mut data, deadline)?;
    serde_json::from_slice(&data).map_err(io::Error::other)
}

fn write_json(stream: &mut TcpStream, value: &Value) -> io::Result<()> {
    let data = value.to_string();
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(data.as_bytes())
}

/// Fills `buf` within one protocol step.
fn read_exact(ctx: &Ctx, stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    read_until(ctx, stream, buf, Instant::now() + STEP_TIMEOUT)
}

/// Fills `buf`, giving up at `deadline` or when the tool is stopped: a peer
/// that trickles bytes must not hold the tool up for long. The stream's own
/// read timeout is [`POLL`].
fn read_until(
    ctx: &Ctx,
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        if Instant::now() >= deadline || !ctx.running() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer took too long",
            ));
        }
        match stream.read(&mut buf[filled..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => filled += n,
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// A read or write that gave up waiting, as opposed to one that failed.
fn timed_out(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

/// Megabits per second.
fn rate(bytes: u64, seconds: f64) -> f64 {
    bytes as f64 * 8.0 / seconds.max(0.001) / 1e6
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_streams_like_iperf3() {
        let ids: Vec<u64> = results(&[Stats::default(); 3], 1.0)["streams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [1, 3, 4]);
    }
}
