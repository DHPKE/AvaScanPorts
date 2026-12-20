//! The iPerf3 client: runs TCP or UDP tests against any iperf3 server, in
//! either direction, with parallel streams. Each command is a set of iperf3
//! options (`-R -P 4 -t 30`, `-u -b 100M`); an empty one runs the default test.

use super::{
    megabytes, rate, read_exact, read_json, results, timed_out, transfer, write_json, Stats,
    ACCESS_DENIED, COOKIE_LEN, CREATE_STREAMS, DEFAULT_BLOCK, DISPLAY_RESULTS, EXCHANGE_RESULTS,
    IPERF_DONE, MAX_BLOCK, MAX_BUFFERS, MAX_STREAMS, PARAM_EXCHANGE, POLL, SERVER_ERROR,
    STEP_TIMEOUT, TEST_END, TEST_RUNNING, TEST_START,
};
use crate::tools::{udp, Ctx, Runner, ToolConfig};
use serde_json::{json, Value};
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_SECONDS: u64 = 10;
const MAX_SECONDS: u64 = 3600;
/// iperf3's default UDP rate per stream: 1 Mbit/s.
const DEFAULT_BITRATE: u64 = 1_000_000;
const MAX_BITRATE: u64 = 100_000_000_000;
const DEFAULT_DATAGRAM: usize = 1460;
/// A UDP datagram starts with the send time and a packet counter.
const UDP_HEADER: usize = 12;
const MAX_DATAGRAM: usize = 65507;
/// What a UDP stream sends first, and what the server answers, in host byte
/// order as iperf3 writes them.
const UDP_CONNECT: u32 = 0x3637_3839;
/// How long a UDP sender rests while it is ahead of its rate.
const PACING: Duration = Duration::from_millis(1);

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let server = udp::resolve(&config.host, config.port)?;
    Ok(Box::new(move |ctx| {
        ctx.info_at(&server, "Ready: press Send to run a test");
        while ctx.running() {
            while let Some(message) = ctx.next_message() {
                match Test::parse(&String::from_utf8_lossy(&message.data)) {
                    Ok(test) => {
                        if let Err(e) = run(&ctx, server, &test) {
                            ctx.error_at(&server, format!("Test failed: {e}"));
                        }
                    }
                    Err(e) => ctx.error(e),
                }
            }
            ctx.idle();
        }
    }))
}

/// A test, as chosen with iperf3's options.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Test {
    udp: bool,
    reverse: bool,
    streams: usize,
    seconds: u64,
    /// Bits per second for each UDP stream.
    bitrate: u64,
    /// TCP write size or UDP datagram size.
    length: usize,
}

impl Test {
    fn parse(text: &str) -> Result<Test, String> {
        let mut words = text.split_whitespace();
        let mut test = Test {
            udp: false,
            reverse: false,
            streams: 1,
            seconds: DEFAULT_SECONDS,
            bitrate: DEFAULT_BITRATE,
            length: 0,
        };
        let mut bitrate = None;
        while let Some(option) = words.next() {
            let mut value = || words.next().ok_or(format!("{option} needs a value"));
            match option {
                "-u" | "--udp" => test.udp = true,
                "-R" | "--reverse" => test.reverse = true,
                "-P" | "--parallel" => {
                    test.streams = within(value()?, 1, MAX_STREAMS as u64, option)? as usize
                }
                "-t" | "--time" => test.seconds = within(value()?, 1, MAX_SECONDS, option)?,
                "-b" | "--bitrate" => bitrate = Some(value()?),
                "-l" | "--length" => test.length = size(value()?)?,
                _ => {
                    return Err(format!(
                        "Unknown option {option}: use -u, -R, -P streams, -t seconds, -b rate, -l length"
                    ))
                }
            }
        }
        if let Some(text) = bitrate {
            if !test.udp {
                return Err("-b sets the rate of UDP tests: add -u".into());
            }
            test.bitrate = rate_value(text)?;
        }
        let (default, min, max) = if test.udp {
            (DEFAULT_DATAGRAM, UDP_HEADER, MAX_DATAGRAM)
        } else {
            (DEFAULT_BLOCK, 1, MAX_BLOCK)
        };
        test.length = match test.length {
            0 => default,
            n if (min..=max).contains(&n) => n,
            _ => return Err(format!("-l must be {min}–{max} bytes")),
        };
        Ok(test)
    }

    /// The parameters iperf3's client sends.
    fn params(&self) -> Value {
        let mut params = json!({
            "omit": 0,
            "time": self.seconds,
            "num": 0,
            "blockcount": 0,
            "parallel": self.streams,
            "len": self.length,
            "pacing_timer": 1000,
            "client_version": "3.16",
        });
        if self.udp {
            params["udp"] = json!(true);
            params["bandwidth"] = json!(self.bitrate);
        } else {
            params["tcp"] = json!(true);
        }
        if self.reverse {
            params["reverse"] = json!(true);
        }
        params
    }

    fn describe(&self) -> String {
        let direction = if self.reverse { "download" } else { "upload" };
        let rate = if self.udp {
            format!(" at {} Mbit/s", self.bitrate as f64 / 1e6)
        } else {
            String::new()
        };
        let plural = if self.streams > 1 { "s" } else { "" };
        format!(
            "{} {direction}{rate}, {} stream{plural}, {} s",
            if self.udp { "UDP" } else { "TCP" },
            self.streams,
            self.seconds
        )
    }
}

fn within(text: &str, min: u64, max: u64, option: &str) -> Result<u64, String> {
    text.parse()
        .ok()
        .filter(|n| (min..=max).contains(n))
        .ok_or(format!("{option} must be a number from {min} to {max}"))
}

/// A rate such as `100M` or `1.5G`, in bits per second (powers of 1000, as in iperf3).
fn rate_value(text: &str) -> Result<u64, String> {
    let (number, unit) = split_unit(text);
    let scale = match unit {
        "" => 1.0,
        "k" | "K" => 1e3,
        "m" | "M" => 1e6,
        "g" | "G" => 1e9,
        _ => return Err(format!("Not a rate: {text} (try 100M)")),
    };
    number
        .parse::<f64>()
        .ok()
        .map(|n| (n * scale) as u64)
        .filter(|n| (1..=MAX_BITRATE).contains(n))
        .ok_or(format!("Not a rate: {text} (try 100M)"))
}

/// A size such as `1200` or `64K`, in bytes (powers of 1024, as in iperf3).
fn size(text: &str) -> Result<usize, String> {
    let (number, unit) = split_unit(text);
    let scale = match unit {
        "" => 1,
        "k" | "K" => 1 << 10,
        "m" | "M" => 1 << 20,
        _ => return Err(format!("Not a size: {text}")),
    };
    number
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .ok_or(format!("Not a size: {text}"))
}

fn split_unit(text: &str) -> (&str, &str) {
    let at = text
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    text.split_at(at)
}

/// Runs one test and logs a line per second and the results of both sides.
fn run(ctx: &Ctx, server: SocketAddr, test: &Test) -> io::Result<()> {
    let mut control = TcpStream::connect_timeout(&server, STEP_TIMEOUT)?;
    control.set_read_timeout(Some(POLL))?;
    control.set_write_timeout(Some(STEP_TIMEOUT))?;
    let cookie = cookie();
    control.write_all(&cookie)?;
    ctx.sent_text(&server, test.describe());

    expect(ctx, &mut control, PARAM_EXCHANGE)?;
    write_json(&mut control, &test.params())?;
    expect(ctx, &mut control, CREATE_STREAMS)?;
    let streams = (0..test.streams)
        .map(|_| Stream::open(server, &cookie, test.udp))
        .collect::<io::Result<Vec<_>>>()?;
    expect(ctx, &mut control, TEST_START)?;
    expect(ctx, &mut control, TEST_RUNNING)?;

    let done = Arc::new(AtomicBool::new(false));
    let counters: Vec<Arc<AtomicU64>> = streams.iter().map(|_| Arc::default()).collect();
    let started = Instant::now();
    let workers: Vec<JoinHandle<Stats>> = streams
        .into_iter()
        .zip(&counters)
        .map(|(stream, bytes)| {
            let (done, bytes) = (done.clone(), bytes.clone());
            let (test, block) = (*test, test.length.min(MAX_BUFFERS / test.streams));
            thread::spawn(move || stream.run(&test, block, &done, &bytes))
        })
        .collect();
    let watched = watch(ctx, &mut control, server, test, started, &counters);
    let seconds = started.elapsed().as_secs_f64();
    done.store(true, Ordering::Relaxed);
    let ours: Vec<Stats> = workers
        .into_iter()
        .map(|w| w.join().unwrap_or_default())
        .collect();
    watched?;
    control.write_all(&[TEST_END])?;
    if !ctx.running() {
        ctx.info_at(&server, "Test stopped");
        return Ok(());
    }

    expect(ctx, &mut control, EXCHANGE_RESULTS)?;
    write_json(&mut control, &results(&ours, seconds))?;
    let theirs = read_json(ctx, &mut control)?;
    expect(ctx, &mut control, DISPLAY_RESULTS)?;
    control.write_all(&[IPERF_DONE])?;
    ctx.decoded(
        &server,
        summary(test, &ours, &server_stats(&theirs), seconds),
    );
    Ok(())
}

/// Waits out the test, logging each second's throughput; ends early if the
/// tool is stopped or the server reports a problem.
fn watch(
    ctx: &Ctx,
    control: &mut TcpStream,
    server: SocketAddr,
    test: &Test,
    started: Instant,
    counters: &[Arc<AtomicU64>],
) -> io::Result<()> {
    let total = || {
        counters
            .iter()
            .map(|c| c.load(Ordering::Relaxed))
            .sum::<u64>()
    };
    let end = Duration::from_secs(test.seconds);
    let (mut second, mut reported) = (0, 0);
    let mut state = [0u8; 1];
    while started.elapsed() < end && ctx.running() {
        match control.read(&mut state) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(_) => return Err(refusal(ctx, control, state[0])),
            Err(e) if timed_out(&e) => {}
            Err(e) => return Err(e),
        }
        if started.elapsed().as_secs() > second {
            let bytes = total();
            let interval = bytes - reported;
            ctx.info_at(
                &server,
                format!(
                    "{second}–{} s  {}  {:.1} Mbit/s",
                    second + 1,
                    megabytes(interval),
                    rate(interval, 1.0)
                ),
            );
            (second, reported) = (second + 1, bytes);
        }
    }
    Ok(())
}

/// Reads the control state the server sends next, which must be `wanted`.
fn expect(ctx: &Ctx, control: &mut TcpStream, wanted: u8) -> io::Result<()> {
    let mut state = [0u8; 1];
    read_exact(ctx, control, &mut state)?;
    if state[0] == wanted {
        Ok(())
    } else {
        Err(refusal(ctx, control, state[0]))
    }
}

/// Explains a control state that was not the one expected.
fn refusal(ctx: &Ctx, control: &mut TcpStream, state: u8) -> io::Error {
    let text = match state {
        ACCESS_DENIED => "the server is busy with another test or refused it".into(),
        SERVER_ERROR => {
            let mut codes = [0u8; 8];
            match read_exact(ctx, control, &mut codes) {
                Ok(()) => format!(
                    "the server reported error {}",
                    i32::from_be_bytes([codes[0], codes[1], codes[2], codes[3]])
                ),
                Err(_) => "the server reported an error".into(),
            }
        }
        other => format!("unexpected state {other} from the server"),
    };
    io::Error::other(text)
}

/// A data connection of the test.
enum Stream {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

impl Stream {
    fn open(server: SocketAddr, cookie: &[u8], udp: bool) -> io::Result<Stream> {
        if !udp {
            let mut stream = TcpStream::connect_timeout(&server, STEP_TIMEOUT)?;
            stream.write_all(cookie)?;
            return Ok(Stream::Tcp(stream));
        }
        let socket = UdpSocket::bind(("0.0.0.0", 0))?;
        socket.connect(server)?;
        socket.set_read_timeout(Some(STEP_TIMEOUT))?;
        socket.send(&UDP_CONNECT.to_ne_bytes())?;
        let mut reply = [0u8; 4];
        socket.recv(&mut reply)?;
        socket.set_read_timeout(Some(POLL))?;
        socket.set_write_timeout(Some(POLL))?;
        Ok(Stream::Udp(socket))
    }

    fn run(self, test: &Test, block: usize, done: &AtomicBool, bytes: &AtomicU64) -> Stats {
        match self {
            Stream::Tcp(stream) => {
                transfer(stream, !test.reverse, block, done, bytes);
                Stats {
                    bytes: bytes.load(Ordering::Relaxed),
                    ..Stats::default()
                }
            }
            Stream::Udp(socket) if test.reverse => receive_udp(&socket, done, bytes),
            Stream::Udp(socket) => send_udp(&socket, test.bitrate, block, done, bytes),
        }
    }
}

/// Sends numbered, time-stamped datagrams at `bitrate`.
fn send_udp(
    socket: &UdpSocket,
    bitrate: u64,
    length: usize,
    done: &AtomicBool,
    bytes: &AtomicU64,
) -> Stats {
    let mut buf = vec![0u8; length];
    let mut stats = Stats::default();
    let started = Instant::now();
    while !done.load(Ordering::Relaxed) {
        let allowed = (bitrate as f64 / 8.0 * started.elapsed().as_secs_f64()) as u64;
        if stats.bytes >= allowed {
            thread::sleep(PACING);
            continue;
        }
        let (seconds, micros) = now();
        buf[0..4].copy_from_slice(&seconds.to_be_bytes());
        buf[4..8].copy_from_slice(&micros.to_be_bytes());
        buf[8..12].copy_from_slice(&(stats.packets as u32 + 1).to_be_bytes());
        match socket.send(&buf) {
            Ok(n) => {
                stats.bytes += n as u64;
                stats.packets += 1;
                bytes.fetch_add(n as u64, Ordering::Relaxed);
            }
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => break,
            // A full send buffer (ENOBUFS on macOS): try again shortly.
            Err(_) => thread::sleep(PACING),
        }
    }
    stats
}

/// Receives the server's datagrams, measuring jitter and loss as iperf3 does.
fn receive_udp(socket: &UdpSocket, done: &AtomicBool, bytes: &AtomicU64) -> Stats {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut stats = Stats::default();
    let mut next = 1u64;
    let mut last_transit = None;
    while !done.load(Ordering::Relaxed) {
        let n = match socket.recv(&mut buf) {
            Ok(n) if n >= UDP_HEADER => n,
            Ok(_) => continue,
            Err(e) if timed_out(&e) => continue,
            Err(_) => break,
        };
        stats.bytes += n as u64;
        stats.packets += 1;
        bytes.fetch_add(n as u64, Ordering::Relaxed);
        let word = |at: usize| u32::from_be_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
        let sent = f64::from(word(0)) + f64::from(word(4)) / 1e6;
        let count = u64::from(word(8));
        if count >= next {
            stats.lost += count - next;
            next = count + 1;
        } else {
            // Late, so not lost after all.
            stats.lost = stats.lost.saturating_sub(1);
        }
        let (seconds, micros) = now();
        let transit = f64::from(seconds) + f64::from(micros) / 1e6 - sent;
        if let Some(last) = last_transit.replace(transit) {
            let delta: f64 = transit - last;
            stats.jitter += (delta.abs() - stats.jitter) / 16.0;
        }
    }
    stats
}

/// The wall clock as iperf3 stamps it: whole seconds and microseconds.
fn now() -> (u32, u32) {
    let since = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    (since.as_secs() as u32, since.subsec_micros())
}

/// A test's cookie: 36 random characters from iperf3's alphabet and a NUL.
fn cookie() -> [u8; COOKIE_LEN] {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let random = RandomState::new();
    let mut cookie = [0u8; COOKIE_LEN];
    for (i, c) in cookie[..COOKIE_LEN - 1].iter_mut().enumerate() {
        *c = ALPHABET[(random.hash_one(i) % 32) as usize];
    }
    cookie
}

/// The server's measurements, summed over its streams.
fn server_stats(results: &Value) -> Stats {
    let streams = results["streams"].as_array().map_or(&[][..], Vec::as_slice);
    let sum = |field: &str| {
        streams
            .iter()
            .filter_map(|s| s[field].as_u64())
            .sum::<u64>()
    };
    let jitter = streams.iter().filter_map(|s| s["jitter"].as_f64());
    Stats {
        bytes: sum("bytes"),
        packets: sum("packets"),
        jitter: jitter.clone().sum::<f64>() / jitter.count().max(1) as f64,
        lost: sum("errors"),
    }
}

/// The test's outcome as iperf3 would print it: sender and receiver, and for
/// UDP the receiver's jitter and loss.
fn summary(test: &Test, ours: &[Stats], theirs: &Stats, seconds: f64) -> String {
    let ours = Stats {
        bytes: ours.iter().map(|s| s.bytes).sum(),
        packets: ours.iter().map(|s| s.packets).sum(),
        jitter: ours.iter().map(|s| s.jitter).sum::<f64>() / ours.len().max(1) as f64,
        lost: ours.iter().map(|s| s.lost).sum(),
    };
    let (sender, receiver) = if test.reverse {
        (theirs, &ours)
    } else {
        (&ours, theirs)
    };
    let side = |s: &Stats| {
        format!(
            "{} = {:.1} Mbit/s",
            megabytes(s.bytes),
            rate(s.bytes, seconds)
        )
    };
    let mut text = format!("Sender {} · Receiver {}", side(sender), side(receiver));
    if test.udp {
        let expected = receiver.packets + receiver.lost;
        let loss = receiver.lost as f64 * 100.0 / expected.max(1) as f64;
        text += &format!(
            " · Jitter {:.3} ms · Lost {}/{expected} ({loss:.2}%)",
            receiver.jitter * 1000.0,
            receiver.lost
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_iperf3_options() {
        let test = Test::parse("-u -R -P 4 -t 30 -b 1.5M -l 1200").unwrap();
        assert_eq!(
            test,
            Test {
                udp: true,
                reverse: true,
                streams: 4,
                seconds: 30,
                bitrate: 1_500_000,
                length: 1200,
            }
        );
        assert_eq!(Test::parse("").unwrap().length, DEFAULT_BLOCK);
        assert_eq!(Test::parse("-l 64K").unwrap().length, 65536);
        assert!(Test::parse("-b 10M").is_err());
        assert!(Test::parse("-P 0").is_err());
        assert!(Test::parse("-x").is_err());
    }

    #[test]
    fn cookies_use_iperf3_alphabet() {
        let cookie = cookie();
        assert_eq!(cookie[COOKIE_LEN - 1], 0);
        assert!(cookie[..COOKIE_LEN - 1]
            .iter()
            .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(c)));
    }

    /// Runs a test command with the client against `port` on this computer
    /// and returns the log.
    pub(crate) fn run_client(port: u16, command: &str) -> Vec<String> {
        use crate::tools::{Kind, Outgoing, Tools};
        let tools = Tools::default();
        tools
            .start(ToolConfig {
                kind: Kind::Iperf3Client,
                port,
                host: "127.0.0.1".into(),
                folder: String::new(),
            })
            .unwrap();
        let outgoing = Outgoing {
            target: String::new(),
            address: String::new(),
            data: command.into(),
            hex: false,
        };
        tools.send(Kind::Iperf3Client, outgoing).unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let finished = |t: &str| t.starts_with("Sender") || t.starts_with("Test failed");
        loop {
            let log: Vec<String> = tools.log_since(0).into_iter().map(|e| e.text).collect();
            if log.iter().any(|t| finished(t)) || Instant::now() > deadline {
                return log;
            }
            thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn tests_against_its_own_server() {
        use crate::tools::{Kind, Tools};
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let tools = Tools::default();
        tools
            .start(ToolConfig {
                kind: Kind::Iperf3Server,
                port,
                host: String::new(),
                folder: String::new(),
            })
            .unwrap();
        for command in ["-t 1", "-t 1 -R -P 2"] {
            let log = run_client(port, command);
            let result = log.iter().find(|t| t.starts_with("Sender"));
            assert!(
                result.is_some_and(|t| !t.contains("Receiver 0.0 MB")),
                "{log:?}"
            );
        }
    }
}
