//! Sends a moving test image over the streaming protocols, so that players and
//! receivers can be checked against it.
//!
//! Every protocol has its own image, a loop that is already encoded: H.264 in
//! a profile that all of them, browsers included, can play.

pub mod hls;
mod http;
pub mod mpegts;
pub mod rtmp;
pub mod rtsp;
pub mod srt;
pub mod webrtc;

use super::{Ctx, ToolConfig};
use crate::net;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const FRAMES_PER_SECOND: u64 = 25;
/// Length of a frame in units of 1/90000 s, in which RTP and MPEG-TS count.
const FRAME_TICKS: u64 = 90_000 / FRAMES_PER_SECOND;
const WIDTH: f64 = 1280.0;
const HEIGHT: f64 = 720.0;
/// Most viewers of one image at the same time.
const MAX_VIEWERS: usize = 16;
/// Longest wait when nothing is due, so a stop is noticed.
const POLL: Duration = Duration::from_millis(100);

/// The kinds of H.264 units the image consists of.
const SEQUENCE_PARAMETERS: u8 = 7;
const PICTURE_PARAMETERS: u8 = 8;
const PICTURES: [u8; 2] = [1, 5];

/// The frames of an image, which repeat without end.
struct Image {
    /// The H.264 units of each frame. The first is a key frame with its parameters.
    frames: Vec<Vec<&'static [u8]>>,
}

impl Image {
    /// Takes an H.264 file apart.
    fn new(file: &'static [u8]) -> Self {
        let mut frames = vec![Vec::new()];
        for unit in units(file) {
            frames.last_mut().expect("never empty").push(unit);
            if PICTURES.contains(&kind_of(unit)) {
                frames.push(Vec::new());
            }
        }
        frames.pop();
        Self { frames }
    }

    fn len(&self) -> u64 {
        self.frames.len() as u64
    }

    /// The units of a frame, counted from the start of the stream.
    fn frame(&self, number: u64) -> &[&'static [u8]] {
        &self.frames[(number % self.len()) as usize]
    }

    fn is_key(&self, number: u64) -> bool {
        number.is_multiple_of(self.len())
    }

    fn parameters(&self, kind: u8) -> &'static [u8] {
        let mut units = self.frames[0].iter();
        units
            .find(|unit| kind_of(unit) == kind)
            .expect("in every key frame")
    }
}

fn kind_of(unit: &[u8]) -> u8 {
    unit[0] & 0x1f
}

/// The units of an H.264 file, which start codes separate.
fn units(file: &'static [u8]) -> impl Iterator<Item = &'static [u8]> {
    const START: [u8; 3] = [0, 0, 1];
    let starts: Vec<usize> = (0..file.len())
        .filter(|&i| file[i..].starts_with(&START))
        .map(|i| i + START.len())
        .collect();
    let ends: Vec<usize> = starts
        .iter()
        .skip(1)
        .map(|next| next - START.len())
        .collect();
    let ends = ends.into_iter().chain([file.len()]);
    starts.into_iter().zip(ends).map(|(start, end)| {
        let unit = &file[start..end];
        // Start codes may be longer by a zero, which never ends a unit.
        unit.strip_suffix(&[0]).unwrap_or(unit)
    })
}

/// Tells when frames are due.
struct Clock {
    started: Instant,
    next: u64,
}

impl Clock {
    fn start() -> Self {
        Self {
            started: Instant::now(),
            next: 0,
        }
    }

    /// The number of a frame whose time has come.
    fn due(&mut self) -> Option<u64> {
        let number = self.next;
        (self.wait() == Duration::ZERO).then(|| self.next += 1)?;
        Some(number)
    }

    /// The time until the next frame is due, at most [`POLL`].
    fn wait(&self) -> Duration {
        let due = Duration::from_millis(self.next * 1000 / FRAMES_PER_SECOND);
        due.saturating_sub(self.started.elapsed()).min(POLL)
    }
}

/// Logs the addresses to open in a player, given the one for an IP address.
fn announce(ctx: &Ctx, address: impl Fn(Ipv4Addr) -> String) {
    for iface in net::interfaces() {
        ctx.info(format!("Play {}", address(iface.ipv4)));
    }
}

/// Opens the port of a server that `handler` serves, with a thread for each
/// connection. The handler returns when the viewer leaves or the tool stops.
fn listen(config: &ToolConfig) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

type Handler<'a> = &'a (dyn Fn(TcpStream, SocketAddr) -> io::Result<()> + Sync);

fn serve(ctx: &Ctx, listener: &TcpListener, handler: Handler) {
    let open = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        while ctx.running() {
            let Ok((stream, peer)) = listener.accept() else {
                ctx.idle();
                continue;
            };
            if open.load(Ordering::Relaxed) >= MAX_VIEWERS || stream.set_nonblocking(false).is_err()
            {
                continue;
            }
            open.fetch_add(1, Ordering::Relaxed);
            let open = &open;
            scope.spawn(move || {
                if let Err(e) = handler(stream, peer).or_else(ignore_goodbye) {
                    ctx.error_at(&peer, e.to_string());
                }
                open.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
}

/// Viewers leave without notice, which is no error.
fn ignore_goodbye(error: io::Error) -> io::Result<()> {
    use io::ErrorKind::*;
    match error.kind() {
        UnexpectedEof | ConnectionReset | ConnectionAborted | BrokenPipe => Ok(()),
        _ => Err(error),
    }
}

/// Lists a viewer for as long as `play` lasts.
fn with_viewer(
    ctx: &Ctx,
    peer: &SocketAddr,
    play: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    ctx.peer_joined(peer);
    let result = play();
    ctx.peer_left(peer);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{free_port, texts};
    use crate::tools::{Kind, Tools};

    #[test]
    fn images_are_loops_of_whole_frames() {
        for file in [
            hls::IMAGE,
            mpegts::IMAGE,
            rtmp::IMAGE,
            rtsp::IMAGE,
            srt::IMAGE,
            webrtc::IMAGE,
        ] {
            let image = Image::new(file);
            assert_eq!(image.len(), 50);
            let kinds = |n| {
                image
                    .frame(n)
                    .iter()
                    .map(|u| kind_of(u))
                    .collect::<Vec<_>>()
            };
            assert_eq!(kinds(0), [7, 8, 5]);
            assert!((1..50).all(|n| kinds(n) == [1]));
            assert_eq!(kinds(50), kinds(0));
            assert_eq!(
                image.parameters(SEQUENCE_PARAMETERS)[1..4],
                [0x42, 0xc0, 0x1f]
            );
        }
    }

    /// Starts a test image and checks it with the tool that checks streams.
    fn play(server: Kind, client: Kind, address: &str, expected: &str) {
        let tools = Tools::default();
        let port = free_port();
        let address = address.replace("PORT", &port.to_string());
        let mut config = ToolConfig::new(server, port);
        if server == Kind::MpegTsServer {
            config = ToolConfig::new(server, 0);
            config.host = address.clone();
        }
        let mut check = ToolConfig::new(client, 0);
        check.host = address;
        // Whoever waits for the other goes first.
        let mut order = [config, check];
        if server == Kind::MpegTsServer {
            order.reverse();
        }
        for tool in order {
            tools.start(tool).unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(9);
        let found = || {
            texts(&tools, client, "in")
                .iter()
                .any(|t| t.contains(expected))
        };
        while !found() && Instant::now() < deadline {
            std::thread::sleep(POLL);
        }
        let log: Vec<String> = tools.log_since(0).into_iter().map(|e| e.text).collect();
        assert!(found(), "{log:?}");
    }

    #[test]
    fn sends_rtsp() {
        let address = "rtsp://127.0.0.1:PORT/test";
        play(Kind::RtspServer, Kind::RtspClient, address, "none lost");
    }

    #[test]
    fn sends_rtmp() {
        let address = "rtmp://127.0.0.1:PORT/live/test";
        play(Kind::RtmpServer, Kind::RtmpClient, address, "H.264 video");
    }

    #[test]
    fn sends_hls() {
        let address = "http://127.0.0.1:PORT/test.m3u8";
        play(Kind::HlsServer, Kind::HlsClient, address, "b/s");
    }

    #[test]
    fn sends_srt() {
        let address = "srt://127.0.0.1:PORT";
        play(Kind::SrtServer, Kind::SrtClient, address, "none lost");
    }

    #[test]
    fn sends_webrtc() {
        let address = "http://127.0.0.1:PORT/whep";
        play(Kind::WebrtcServer, Kind::WebrtcClient, address, "is open");
    }

    #[test]
    fn sends_mpeg_ts() {
        let address = "udp://127.0.0.1:PORT";
        play(Kind::MpegTsServer, Kind::MpegTsClient, address, "none lost");
    }
}
