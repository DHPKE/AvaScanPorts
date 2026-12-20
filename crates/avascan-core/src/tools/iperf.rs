//! An iPerf3-compatible test server for TCP tests, upload (`iperf3 -c`) and
//! download (`iperf3 -c … -R`), with any number of parallel streams.
//!
//! The control protocol: the client sends a 37-byte cookie, the server asks
//! for parameters (JSON), tells the client to open its data streams (each
//! sending the cookie again), starts the test, and after the client ends it
//! both sides exchange JSON results.

use super::{Ctx, Runner, ToolConfig};
use serde_json::{json, Value};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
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
/// Longest the client may take over one step of the control protocol.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// How often a waiting read looks at the clock and at a stop request.
const POLL: Duration = Duration::from_millis(200);
const DEFAULT_BLOCK: usize = 128 * 1024;
const MAX_JSON: usize = 1 << 20;
/// Memory all stream buffers of a test may take together.
const MAX_BUFFERS: usize = 32 << 20;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(move |ctx| {
        while ctx.running() {
            match listener.accept() {
                Ok((control, peer)) => {
                    if let Err(e) = run_test(&ctx, &listener, control, peer) {
                        ctx.error_at(&peer, format!("test failed: {e}"));
                    }
                }
                Err(_) => ctx.idle(),
            }
        }
    }))
}

/// Test parameters sent by the client.
struct Params {
    streams: usize,
    reverse: bool,
    block: usize,
}

fn run_test(
    ctx: &Ctx,
    listener: &TcpListener,
    mut control: TcpStream,
    peer: SocketAddr,
) -> io::Result<()> {
    control.set_nonblocking(false)?;
    control.set_read_timeout(Some(POLL))?;
    control.set_write_timeout(Some(STEP_TIMEOUT))?;
    let mut cookie = [0u8; COOKIE_LEN];
    read_exact(ctx, &mut control, &mut cookie)?;

    control.write_all(&[PARAM_EXCHANGE])?;
    let params = read_json(ctx, &mut control)?;
    let Some(params) = parse_params(&params) else {
        ctx.info_at(&peer, "Only TCP tests are supported (no -u or --bidir)");
        return control.write_all(&[ACCESS_DENIED]);
    };
    ctx.peer_joined(&peer);
    let direction = if params.reverse {
        "download (-R)"
    } else {
        "upload"
    };
    ctx.info_at(
        &peer,
        format!("{direction} test with {} stream(s)", params.streams),
    );

    control.write_all(&[CREATE_STREAMS])?;
    let streams = accept_streams(ctx, listener, &cookie, params.streams)?;

    let done = Arc::new(AtomicBool::new(false));
    let counters: Vec<Arc<AtomicU64>> = streams.iter().map(|_| Arc::default()).collect();
    let started = Instant::now();
    control.write_all(&[TEST_START, TEST_RUNNING])?;
    let workers: Vec<_> = streams
        .into_iter()
        .zip(&counters)
        .map(|(stream, bytes)| {
            let block = params.block.min(MAX_BUFFERS / params.streams);
            let (done, bytes) = (done.clone(), bytes.clone());
            thread::spawn(move || transfer(stream, params.reverse, block, &done, &bytes))
        })
        .collect();

    // The client ends the test; stop early if the user stops the server.
    let mut state = [0u8; 1];
    let ended = loop {
        match control.read(&mut state) {
            Ok(1) if state[0] == TEST_END => break Ok(()),
            Ok(0) => break Ok(()),
            Ok(_) => {}
            Err(e) if timed_out(&e) => {}
            Err(e) => break Err(e),
        }
        if !ctx.running() {
            break Ok(());
        }
    };
    let seconds = started.elapsed().as_secs_f64();
    done.store(true, Ordering::Relaxed);
    for worker in workers {
        let _ = worker.join();
    }
    ended?;
    let total: u64 = counters.iter().map(|c| c.load(Ordering::Relaxed)).sum();
    let rate = total as f64 * 8.0 / seconds.max(0.001) / 1e6;
    ctx.info_at(
        &peer,
        format!("{} in {seconds:.1} s = {rate:.1} Mbit/s", megabytes(total)),
    );

    control.write_all(&[EXCHANGE_RESULTS])?;
    read_json(ctx, &mut control)?; // The client's own results.
    write_json(&mut control, &results(&counters, seconds))?;
    control.write_all(&[DISPLAY_RESULTS])?;
    let _ = read_exact(ctx, &mut control, &mut state); // IPERF_DONE
    if state[0] != IPERF_DONE {
        ctx.info_at(&peer, "Client left without IPERF_DONE");
    }
    ctx.peer_left(&peer);
    Ok(())
}

fn parse_params(params: &Value) -> Option<Params> {
    let flag = |name: &str| params.get(name).and_then(Value::as_bool).unwrap_or(false);
    if flag("udp") || flag("bidirectional") || flag("sctp") {
        return None;
    }
    Some(Params {
        streams: params
            .get("parallel")
            .and_then(Value::as_u64)
            .map_or(1, |n| n.clamp(1, 128) as usize),
        reverse: flag("reverse"),
        block: params
            .get("len")
            .and_then(Value::as_u64)
            .map_or(DEFAULT_BLOCK, |n| n.clamp(1, 1 << 20) as usize),
    })
}

/// Waits for the client's data connections, which repeat the test's cookie.
fn accept_streams(
    ctx: &Ctx,
    listener: &TcpListener,
    cookie: &[u8],
    count: usize,
) -> io::Result<Vec<TcpStream>> {
    let deadline = Instant::now() + STEP_TIMEOUT;
    let mut streams = Vec::with_capacity(count);
    while streams.len() < count {
        if Instant::now() >= deadline || !ctx.running() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "data streams did not connect",
            ));
        }
        let Ok((mut stream, _)) = listener.accept() else {
            thread::sleep(Duration::from_millis(5));
            continue;
        };
        stream.set_nonblocking(false)?;
        stream.set_read_timeout(Some(POLL))?;
        let mut theirs = [0u8; COOKIE_LEN];
        if read_until(ctx, &mut stream, &mut theirs, deadline).is_ok() && theirs == cookie {
            streams.push(stream);
        }
    }
    Ok(streams)
}

/// Receives (upload) or sends (download) until the test is over.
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

/// The server's side of the results, one entry per stream. Stream ids follow
/// iperf3's own numbering: 1, 3, 4, 5, …
fn results(counters: &[Arc<AtomicU64>], seconds: f64) -> Value {
    let streams: Vec<Value> = counters
        .iter()
        .enumerate()
        .map(|(i, bytes)| {
            json!({
                "id": if i == 0 { 1 } else { i + 2 },
                "bytes": bytes.load(Ordering::Relaxed),
                "retransmits": 0,
                "jitter": 0,
                "errors": 0,
                "omitted_errors": 0,
                "packets": 0,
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

/// Fills `buf` within one protocol step.
fn read_exact(ctx: &Ctx, stream: &mut TcpStream, buf: &mut [u8]) -> io::Result<()> {
    read_until(ctx, stream, buf, Instant::now() + STEP_TIMEOUT)
}

/// Fills `buf`, giving up at `deadline` or when the server is stopped: a
/// client that trickles bytes must not hold the server up for long. The
/// stream's own read timeout is [`POLL`].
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
                "the client took too long",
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

fn write_json(stream: &mut TcpStream, value: &Value) -> io::Result<()> {
    let data = value.to_string();
    stream.write_all(&(data.len() as u32).to_be_bytes())?;
    stream.write_all(data.as_bytes())
}

fn megabytes(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / 1e6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_streams_like_iperf3() {
        let counters: Vec<Arc<AtomicU64>> = (0..3).map(|_| Arc::default()).collect();
        let ids: Vec<u64> = results(&counters, 1.0)["streams"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["id"].as_u64().unwrap())
            .collect();
        assert_eq!(ids, [1, 3, 4]);
    }

    #[test]
    fn refuses_udp_tests() {
        assert!(parse_params(&json!({"udp": true})).is_none());
        let p = parse_params(&json!({"tcp": true, "parallel": 4, "reverse": true})).unwrap();
        assert_eq!((p.streams, p.reverse), (4, true));
    }
}
