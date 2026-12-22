//! Checks a live stream (RTSP, RTMP, HLS, SRT or WebRTC) by playing it
//! without showing it: which tracks it has, its bit rate, and what gets lost.

mod hls;
mod rtmp;
mod rtsp;
mod srt;
mod webrtc;

use super::{udp, Ctx, Runner, ToolConfig};
use crate::protocols::live;
use crate::util::bitrate;
use percent_encoding::percent_decode_str;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::tls::TlsConfig;
use url::Url;

/// Longest wait for an answer, and for media while a stream plays.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How often a blocked read looks whether the check was stopped.
const POLL: Duration = Duration::from_millis(200);
const REPORT_INTERVAL: Duration = Duration::from_secs(5);
/// Wait before connecting again after a stream failed.
const RETRY: Duration = Duration::from_secs(5);

type Check = fn(&Address, &mut Monitor) -> io::Result<()>;

/// Starts to check the stream whose address is the tool's `host`, and keeps
/// at it until stopped: a stream that fails is tried again.
pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let address = Address::parse(&config.host, &config.username, &config.password)?;
    let check = address.check()?;
    Ok(Box::new(move |ctx| {
        let shown = live::public_url(address.url.as_str());
        let mut said = BTreeSet::new();
        while ctx.running() {
            let mut monitor = Monitor::new(&ctx, &shown, said);
            let Err(error) = check(&address, &mut monitor) else {
                return;
            };
            if !ctx.running() {
                return;
            }
            if monitor.played {
                // It worked before, so the failure is news again.
                monitor.said.borrow_mut().clear();
            }
            monitor.warn(format!("{error}. Trying again every 5 s"));
            said = monitor.said.into_inner();
            let retry = Instant::now() + RETRY;
            while ctx.running() && Instant::now() < retry {
                ctx.idle();
            }
        }
    }))
}

/// Where a stream is and how to log in there.
struct Address {
    url: Url,
    username: String,
    password: String,
}

impl Address {
    /// The login fields win over a login inside the address.
    fn parse(text: &str, username: &str, password: &str) -> io::Result<Self> {
        let mut url = Url::parse(text.trim()).map_err(|_| {
            invalid("Enter the full address of a stream, such as rtsp://192.168.1.50/stream1")
        })?;
        if url.host_str().is_none_or(str::is_empty) {
            return Err(invalid("The address has no host"));
        }
        let decode = |text: &str| percent_decode_str(text).decode_utf8_lossy().into_owned();
        let (username, password) = if username.is_empty() && password.is_empty() {
            (
                decode(url.username()),
                decode(url.password().unwrap_or_default()),
            )
        } else {
            (username.to_string(), password.to_string())
        };
        // Only fails for addresses that cannot have a login in the first place.
        let _ = url.set_username("");
        let _ = url.set_password(None);
        Ok(Self {
            url,
            username,
            password,
        })
    }

    fn check(&self) -> io::Result<Check> {
        let path = self.url.path().trim_end_matches('/');
        Ok(match self.url.scheme() {
            "rtsp" => rtsp::check,
            "rtmp" => rtmp::check,
            "srt" => srt::check,
            "http" | "https" if path.ends_with("/whep") => webrtc::check,
            "http" | "https" if path.ends_with(".m3u8") => hls::check,
            "http" | "https" => {
                return Err(invalid(
                    "Web addresses must end with .m3u8 (HLS) or /whep (WebRTC)",
                ))
            }
            other => {
                return Err(invalid(format!(
                    "Cannot check {other} addresses: use rtsp, rtmp, srt, http or https"
                )))
            }
        })
    }

    fn resolve(&self, default_port: u16) -> io::Result<SocketAddr> {
        let host = self.url.host_str().unwrap_or_default();
        udp::resolve(host, self.url.port().unwrap_or(default_port))
    }

    /// A parameter after the `?` of the address.
    fn parameter(&self, name: &str) -> Option<String> {
        let mut pairs = self.url.query_pairs();
        pairs.find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
    }

    /// The value of a basic `Authorization` header, if there is a login.
    fn basic_login(&self) -> Option<String> {
        (!self.username.is_empty()).then(|| super::basic_login(&self.username, &self.password))
    }
}

fn invalid(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.into())
}

fn failed(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

/// Logs what a stream carries and, every few seconds, how it is doing.
struct Monitor<'a> {
    ctx: &'a Ctx,
    peer: &'a str,
    /// Media has arrived.
    played: bool,
    bytes: usize,
    packets: u64,
    lost: u64,
    /// The transport numbers its packets, so losses show.
    numbered: bool,
    since: Instant,
    /// What was logged since media last arrived, so attempts that keep
    /// failing in the same way are logged once.
    said: RefCell<BTreeSet<String>>,
}

impl<'a> Monitor<'a> {
    fn new(ctx: &'a Ctx, peer: &'a str, said: BTreeSet<String>) -> Self {
        Self {
            ctx,
            peer,
            played: false,
            bytes: 0,
            packets: 0,
            lost: 0,
            numbered: false,
            since: Instant::now(),
            said: RefCell::new(said),
        }
    }

    fn running(&self) -> bool {
        self.ctx.running()
    }

    fn info(&self, text: impl Into<String>) {
        self.once(text.into(), |text| self.ctx.info_at(&self.peer, text));
    }

    fn warn(&self, text: impl Into<String>) {
        self.once(text.into(), |text| self.ctx.error_at(&self.peer, text));
    }

    /// Logs something the check found out about the stream.
    fn found(&self, text: impl Into<String>) {
        self.once(text.into(), |text| self.ctx.decoded(&self.peer, text));
    }

    /// Logs how the stream is doing right now.
    fn progress(&self, text: String) {
        self.ctx.decoded(&self.peer, text);
    }

    fn tracks(&self, tracks: &str) {
        if !tracks.is_empty() {
            self.found(format!("Carries {tracks}"));
        }
    }

    fn once(&self, text: String, log: impl FnOnce(String)) {
        if self.said.borrow_mut().insert(text.clone()) {
            log(text);
        }
    }

    fn media(&mut self, bytes: usize) {
        if !self.played {
            self.played = true;
            self.since = Instant::now();
            self.info("Media is arriving");
        }
        self.bytes += bytes;
        self.packets += 1;
        if self.since.elapsed() >= REPORT_INTERVAL {
            self.report();
        }
    }

    /// Media over a transport that can lose packets.
    fn packet(&mut self, bytes: usize, lost: u64) {
        self.numbered = true;
        self.lost += lost;
        self.media(bytes);
    }

    /// Logs the bit rate and the losses since the last report.
    fn report(&mut self) {
        let rate = bitrate(self.bytes as f64 * 8.0 / self.since.elapsed().as_secs_f64());
        let losses = match (self.numbered, self.lost) {
            (false, _) => String::new(),
            (true, 0) => format!(", {} packets, none lost", self.packets),
            (true, lost) => format!(", {} packets, {lost} lost", self.packets),
        };
        self.progress(format!("{rate}{losses}"));
        (self.bytes, self.packets, self.lost) = (0, 0, 0);
        self.since = Instant::now();
    }
}

/// A TCP connection whose reads end when the check is stopped or the other
/// side stays silent for too long.
struct Connection<'a> {
    stream: TcpStream,
    ctx: &'a Ctx,
}

impl<'a> Connection<'a> {
    fn open(peer: &SocketAddr, ctx: &'a Ctx) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(peer, TIMEOUT)?;
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self { stream, ctx })
    }

    /// The same connection, to write to while the first is read from.
    fn writer(&self) -> io::Result<TcpStream> {
        self.stream.try_clone()
    }
}

impl Read for Connection<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match self.stream.read(buf) {
                Ok(0) if !buf.is_empty() => {
                    return Err(failed("The server closed the connection"));
                }
                Err(e) if is_timeout(&e) => {
                    if !self.ctx.running() {
                        return Err(failed("Stopped"));
                    }
                    if Instant::now() > deadline {
                        return Err(failed("Nothing received for 10 s"));
                    }
                }
                result => return result,
            }
        }
    }
}

impl Write for Connection<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// An HTTP client that also speaks HTTPS, for the protocols built on them.
///
/// Its TLS runs on ring, whose build needs nothing but a C compiler on every
/// target; the replacement rustls suggests adds post-quantum key exchange only.
#[allow(deprecated)]
fn http_agent() -> ureq::Agent {
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::ring::default_provider()));
    ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .proxy(None)
        .http_status_as_error(false)
        .tls_config(tls.build())
        .build()
        .into()
}

/// Counts what is missing between numbered packets.
#[derive(Default)]
struct Sequence {
    next: Option<u32>,
}

impl Sequence {
    /// How many packets are missing before `number`, which is `bits` wide.
    fn lost_before(&mut self, number: u32, bits: u32) -> u64 {
        let mask = u32::MAX >> (32 - bits);
        let gap = self.next.map_or(0, |next| number.wrapping_sub(next) & mask);
        // A step back is a packet out of order, not a huge loss.
        if gap > mask / 2 {
            return 0;
        }
        self.next = Some(number.wrapping_add(1) & mask);
        gap.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::Kind;

    #[test]
    fn picks_the_check_by_address() {
        let check = |url: &str| Address::parse(url, "", "").and_then(|a| a.check().map(|_| ()));
        for url in [
            "rtsp://10.0.0.5/cam1",
            "rtmp://10.0.0.5/live/cam1",
            "srt://10.0.0.5:8890?streamid=read:cam1",
            "https://example.com/cam1/index.m3u8?token=1",
            "http://10.0.0.5:8889/cam1/whep",
        ] {
            assert!(check(url).is_ok(), "{url}");
        }
        for url in [
            "",
            "10.0.0.5",
            "rtsp:///cam1",
            "http://10.0.0.5/",
            "ftp://a/b",
        ] {
            assert!(check(url).is_err(), "{url}");
        }
    }

    #[test]
    fn takes_the_login_out_of_the_address() {
        let address = Address::parse("rtsp://me:p%40ss@10.0.0.5/cam1", "", "").unwrap();
        assert_eq!(address.url.as_str(), "rtsp://10.0.0.5/cam1");
        assert_eq!(
            (address.username.as_str(), address.password.as_str()),
            ("me", "p@ss")
        );
        let address = Address::parse("rtsp://me:a@10.0.0.5/cam1", "you", "b").unwrap();
        assert_eq!(
            (address.username.as_str(), address.password.as_str()),
            ("you", "b")
        );
    }

    #[test]
    fn counts_losses() {
        let mut sequence = Sequence::default();
        let lost: Vec<u64> = [65534, 65535, 1, 0, 2]
            .map(|n| sequence.lost_before(n, 16))
            .into();
        assert_eq!(lost, [0, 0, 1, 0, 0]);
    }

    #[test]
    fn needs_a_stream_address() {
        let mut config = ToolConfig::new(Kind::StreamClient, 0);
        config.host = "10.0.0.5".into();
        assert!(client(&config).is_err());
    }
}
