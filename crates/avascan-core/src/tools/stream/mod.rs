//! Checks a live stream (RTSP, RTMP, HLS, SRT, WebRTC, MPEG-TS or OMT) by playing it
//! without showing it: which tracks it has, its bit rate, and what gets lost.

mod hls;
mod mpegts;
mod omt;
mod rtmp;
mod rtsp;
mod srt;
mod webrtc;

use super::preview::{ndi, Problem, Remuxer, Screen};
use super::{udp, Ctx, Kind, Runner, ToolConfig};
use crate::protocols::{live, srt as srt_protocol};
use crate::util::bitrate;
use percent_encoding::percent_decode_str;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::tls::TlsConfig;
use url::Url;

/// Longest wait for an answer, and for media while a stream plays.
pub(super) const TIMEOUT: Duration = Duration::from_secs(10);
/// How often a blocked read looks whether the check was stopped.
const POLL: Duration = Duration::from_millis(200);
const REPORT_INTERVAL: Duration = Duration::from_secs(5);
/// Wait before connecting again after a stream failed.
const RETRY: Duration = Duration::from_secs(5);
/// How long a stream plays to see how it is doing.
const SAMPLE: Duration = Duration::from_secs(2);

type Check = fn(&Address, &mut Monitor) -> io::Result<()>;

/// How a tool checks streams, the schemes of their addresses, and an example.
fn check_of(kind: Kind) -> (Check, &'static [&'static str], &'static str) {
    const WEB: &[&str] = &["http", "https"];
    match kind {
        Kind::RtmpClient => (rtmp::check, &["rtmp"], "rtmp://192.168.1.50/live/stream1"),
        Kind::HlsClient => (hls::check, WEB, "http://192.168.1.50/stream1/index.m3u8"),
        Kind::SrtClient => (srt::check, &["srt"], "srt://192.168.1.50:8890"),
        Kind::WebrtcClient => (webrtc::check, WEB, "http://192.168.1.50:8889/stream1/whep"),
        Kind::MpegTsClient => (mpegts::check, TRANSPORT_STREAM, "udp://239.1.1.1:5000"),
        Kind::OmtClient => (omt::check, &["omt"], "omt://192.168.1.50:6400"),
        Kind::NdiClient => (no_check, &["ndi"], "ndi://192.168.1.50:5961"),
        _ => (rtsp::check, &["rtsp"], "rtsp://192.168.1.50/stream1"),
    }
}

/// NDI sources can only be previewed.
fn no_check(_: &Address, _: &mut Monitor) -> io::Result<()> {
    Err(invalid("NDI sources cannot be checked"))
}

const TRANSPORT_STREAM: &[&str] = &["udp", "rtp"];

/// Starts to check the stream whose address is the tool's `host`.
pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    play(config, None)
}

/// Starts to show a stream on `screen`. A WebRTC stream needs the browser's `offer`.
pub fn viewer(
    config: &ToolConfig,
    offer: Option<String>,
    screen: Arc<Screen>,
) -> io::Result<Runner> {
    match config.kind {
        Kind::HlsClient | Kind::SrtClient | Kind::MpegTsClient => play(config, Some(screen)),
        Kind::WebrtcClient => {
            let offer = offer.ok_or_else(|| invalid("The browser's offer is missing"))?;
            webrtc::viewer(Address::of(config)?, offer, screen)
        }
        Kind::NdiClient => ndi::viewer(&Address::of(config)?, screen),
        _ => Err(invalid("There is no preview for this protocol")),
    }
}

/// Plays a stream until stopped: one that fails is tried again.
fn play(config: &ToolConfig, screen: Option<Arc<Screen>>) -> io::Result<Runner> {
    let check = check_of(config.kind).0;
    let address = Address::of(config)?;
    Ok(Box::new(move |ctx| {
        let shown = live::public_url(address.url.as_str());
        let mut said = BTreeSet::new();
        while ctx.running() {
            let mut monitor = Monitor::new(&ctx, &shown, said);
            monitor.viewer = screen.clone().map(Viewer::new);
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

/// The checks whose streams can be saved. OMT sources announce themselves, so
/// there is no need to.
const PROTOCOLS: &[(Kind, &str)] = &[
    (Kind::RtspClient, live::RTSP),
    (Kind::RtmpClient, live::RTMP),
    (Kind::HlsClient, live::HLS),
    (Kind::SrtClient, live::SRT),
    (Kind::WebrtcClient, live::WEBRTC),
    (Kind::MpegTsClient, live::MPEG_TS),
];

/// The protocol a tool checks, if its streams can be saved.
pub fn protocol_of(kind: Kind) -> Option<&'static str> {
    let mut protocols = PROTOCOLS.iter();
    protocols.find(|(k, _)| *k == kind).map(|(_, p)| *p)
}

/// The address of the stream a check is set to, refused if it has a secret.
pub fn address_to_save(config: &ToolConfig) -> io::Result<String> {
    let address = Address::of(config)?;
    if !address.username.is_empty() || !address.password.is_empty() {
        return Err(invalid(
            "Streams with a login cannot be saved, as AvaScan does not store passwords",
        ));
    }
    let mut text = config.host.trim().to_string();
    if config.kind == Kind::SrtClient {
        let id = address.stream_id();
        if srt_protocol::public_stream_id(&id) != id {
            return Err(invalid(
                "This stream ID holds more than the stream, such as a login, which AvaScan does not store",
            ));
        }
        if !address.stream_key.is_empty() {
            let separator = if address.url.query().is_some() {
                '&'
            } else {
                '?'
            };
            text += &format!("{separator}streamid={id}");
        }
    } else if !address.stream_key.is_empty() {
        return Err(invalid(
            "Stream keys are not stored: leave the key empty and add the stream to the address, as in rtmp://host/live/stream1",
        ));
    }
    Ok(text)
}

/// How a stream did in a short check.
#[derive(Debug, Clone, Default)]
pub struct Sample {
    pub tracks: String,
    pub bits_per_sec: Option<f64>,
}

/// Plays a stream for a moment, or says why it does not play.
pub fn sample(kind: Kind, address: &str) -> io::Result<Sample> {
    let address = Address::parse(address, "", "")?;
    let ctx = Ctx::detached(kind);
    let mut monitor = Monitor::new(&ctx, "", BTreeSet::new());
    monitor.is_sample = true;
    let result = (check_of(kind).0)(&address, &mut monitor);
    // What ends a stream that played does not matter here.
    if !monitor.played {
        result?;
    }
    Ok(Sample {
        bits_per_sec: monitor.rate.or(monitor.measured_rate()),
        tracks: monitor.tracks.into_inner(),
    })
}

/// Looks whether a server has a stream at an address nobody asked for. Unlike
/// a check, it never follows the server's answers to other hosts.
pub fn look(protocol: &str, address: &str) -> io::Result<Sample> {
    let kind = PROTOCOLS.iter().find(|(_, p)| *p == protocol);
    let kind = kind.ok_or_else(|| invalid("Unknown protocol"))?.0;
    let tracks = match kind {
        Kind::HlsClient => hls::look(&Address::parse(address, "", "")?)?,
        Kind::WebrtcClient => webrtc::look(&Address::parse(address, "", "")?)?,
        _ => return sample(kind, address),
    };
    Ok(Sample {
        tracks,
        bits_per_sec: None,
    })
}

/// The server a stream comes from.
pub fn server(address: &str) -> Option<IpAddr> {
    let address = Address::parse(address, "", "").ok()?;
    Some(address.resolve(0).ok()?.ip())
}

/// Where to send an MPEG transport stream, and whether in RTP.
pub(super) fn transport_stream_address(text: &str) -> io::Result<(SocketAddr, bool)> {
    let address = Address::parse(text, "", "").ok();
    let address = address
        .filter(|a| TRANSPORT_STREAM.contains(&a.url.scheme()) && a.url.port().is_some())
        .ok_or_else(|| {
            invalid(
                "Enter where to send it, such as udp://239.1.1.1:5000 or rtp://192.168.1.50:5000",
            )
        })?;
    Ok((address.resolve(0)?, address.url.scheme() == "rtp"))
}

/// Where a stream is and how to log in there.
pub(super) struct Address {
    url: Url,
    username: String,
    password: String,
    /// The stream key or ID, if it is not part of the address.
    stream_key: String,
}

impl Address {
    /// The address, login and key a check is set to.
    fn of(config: &ToolConfig) -> io::Result<Self> {
        let (_, schemes, example) = check_of(config.kind);
        let address = Self::parse(&config.host, &config.username, &config.password)
            .ok()
            .filter(|address| schemes.contains(&address.url.scheme()))
            .ok_or_else(|| invalid(format!("Enter the full address, such as {example}")))?;
        Ok(Self {
            stream_key: config.stream_key.trim().to_string(),
            ..address
        })
    }

    /// The login fields win over a login inside the address.
    fn parse(text: &str, username: &str, password: &str) -> io::Result<Self> {
        // Players write udp://@group:port, and udp://@:port for this computer.
        let text = text.trim().replacen("://@", "://", 1);
        let text = text.replacen("://:", "://0.0.0.0:", 1);
        let mut url = Url::parse(&text).map_err(|_| {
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
            stream_key: String::new(),
        })
    }

    pub(super) fn resolve(&self, default_port: u16) -> io::Result<SocketAddr> {
        let host = self.url.host_str().unwrap_or_default();
        udp::resolve(host, self.url.port().unwrap_or(default_port))
    }

    /// A parameter after the `?` of the address.
    fn parameter(&self, name: &str) -> Option<String> {
        let mut pairs = self.url.query_pairs();
        pairs.find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
    }

    /// The SRT stream ID, from its own field or the address.
    fn stream_id(&self) -> String {
        match self.stream_key.as_str() {
            "" => self.parameter("streamid").unwrap_or_default(),
            id => id.to_string(),
        }
    }

    /// The value of a basic `Authorization` header, if there is a login.
    fn basic_login(&self) -> Option<String> {
        (!self.username.is_empty()).then(|| super::basic_login(&self.username, &self.password))
    }
}

fn invalid(what: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, what.into())
}

pub(super) fn failed(what: impl Into<String>) -> io::Error {
    io::Error::other(what.into())
}

/// Hands a stream on to the preview window.
struct Viewer {
    screen: Arc<Screen>,
    remuxer: Remuxer,
}

impl Viewer {
    fn new(screen: Arc<Screen>) -> Self {
        Self {
            screen,
            remuxer: Remuxer::default(),
        }
    }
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
    /// The tracks found last.
    tracks: RefCell<String>,
    /// The bit rate when it does not follow from the time media takes to
    /// arrive, as with HLS.
    rate: Option<f64>,
    /// Ends the check once media played for a moment.
    is_sample: bool,
    /// Set when somebody watches the stream.
    viewer: Option<Viewer>,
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
            tracks: RefCell::default(),
            rate: None,
            is_sample: false,
            viewer: None,
        }
    }

    fn running(&self) -> bool {
        let seen_enough = self.is_sample && self.played && self.since.elapsed() >= SAMPLE;
        self.ctx.running() && !seen_enough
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
            self.tracks.replace(tracks.to_string());
            self.found(format!("Carries {tracks}"));
        }
    }

    /// Shows the next part of an MPEG transport stream, if somebody watches.
    fn show(&mut self, packets: &[u8]) {
        let Some(viewer) = &mut self.viewer else {
            return;
        };
        for problem in viewer.remuxer.play(packets, &viewer.screen) {
            match problem {
                Problem::NoPicture(codec) => {
                    self.warn(format!("Browsers cannot show {codec}"));
                }
                Problem::NoSound(codec) => {
                    self.info(format!("Without sound: browsers cannot play {codec}"));
                }
            }
        }
    }

    /// Waits while the preview window has enough to play.
    fn wait_for_viewer(&self) {
        while self.running() && self.viewer.as_ref().is_some_and(|v| v.screen.has_enough()) {
            self.ctx.idle();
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

    /// Bits per second since the last report, once media arrived.
    fn measured_rate(&self) -> Option<f64> {
        (self.bytes > 0).then(|| self.bytes as f64 * 8.0 / self.since.elapsed().as_secs_f64())
    }

    /// Logs the bit rate and the losses since the last report.
    fn report(&mut self) {
        let rate = bitrate(self.measured_rate().unwrap_or_default());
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
pub(super) struct Connection<'a> {
    stream: TcpStream,
    ctx: &'a Ctx,
}

impl<'a> Connection<'a> {
    fn open(peer: &SocketAddr, ctx: &'a Ctx) -> io::Result<Self> {
        Self::new(TcpStream::connect_timeout(peer, TIMEOUT)?, ctx)
    }

    pub(super) fn new(stream: TcpStream, ctx: &'a Ctx) -> io::Result<Self> {
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        Ok(Self { stream, ctx })
    }

    /// The same connection, to write to while the first is read from.
    pub(super) fn writer(&self) -> io::Result<TcpStream> {
        self.stream.try_clone()
    }
}

impl Read for Connection<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            match self.stream.read(buf) {
                Ok(0) if !buf.is_empty() => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "The server closed the connection",
                    ));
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

pub(super) fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

/// An HTTP client that also speaks HTTPS, for the protocols built on them.
fn http_agent() -> ureq::Agent {
    http_agent_following(10)
}

/// The same, following at most so many redirects.
fn http_agent_following(redirects: u32) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(crate::tls::crypto_provider()));
    ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(redirects)
        .max_redirects_will_error(false)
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

    #[test]
    fn takes_only_addresses_of_the_protocol() {
        let accepts = |kind, address: &str| {
            let mut config = ToolConfig::new(kind, 0);
            config.host = address.into();
            client(&config).is_ok()
        };
        for kind in [
            Kind::RtspClient,
            Kind::RtmpClient,
            Kind::HlsClient,
            Kind::SrtClient,
            Kind::WebrtcClient,
            Kind::MpegTsClient,
            Kind::OmtClient,
        ] {
            assert!(accepts(kind, check_of(kind).2), "{kind:?}");
            assert!(!accepts(kind, "ftp://10.0.0.5/a"));
            assert!(!accepts(kind, "10.0.0.5"));
        }
        assert!(!accepts(Kind::SrtClient, "rtsp://10.0.0.5/cam1"));
        assert!(!accepts(Kind::RtspClient, "rtsp:///cam1"));
        assert!(accepts(Kind::MpegTsClient, "rtp://@:5000"));
    }

    #[test]
    fn samples_the_test_images() {
        use crate::tools::{tests::free_port, Tools};
        let tools = Tools::default();
        for (server, client, address) in [
            (
                Kind::RtspServer,
                Kind::RtspClient,
                "rtsp://127.0.0.1:PORT/test",
            ),
            (
                Kind::RtmpServer,
                Kind::RtmpClient,
                "rtmp://127.0.0.1:PORT/live/test",
            ),
            (Kind::SrtServer, Kind::SrtClient, "srt://127.0.0.1:PORT"),
            (
                Kind::HlsServer,
                Kind::HlsClient,
                "http://127.0.0.1:PORT/test.m3u8",
            ),
        ] {
            let port = free_port();
            let address = address.replace("PORT", &port.to_string());
            assert!(sample(client, &address).is_err(), "{address}");
            tools.start(ToolConfig::new(server, port)).unwrap();
            let sample = sample(client, &address).unwrap();
            assert!(sample.tracks.contains("264"), "{address}: {sample:?}");
            assert!(
                sample.bits_per_sec.unwrap() > 1000.0,
                "{address}: {sample:?}"
            );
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
}
