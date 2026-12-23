//! Serves the test image over WebRTC, to WHEP players and to browsers, which
//! get a page that plays it.

use super::http::{self, Answer, Request};
use super::{announce, listen, serve, Clock, Image, MAX_VIEWERS};
use crate::net;
use crate::tools::stream::{failed, is_timeout};
use crate::tools::{Ctx, Runner, ToolConfig};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::Scope;
use std::time::{Duration, Instant};
use str0m::change::SdpOffer;
use str0m::crypto::{from_feature_flags, CryptoProvider};
use str0m::media::{Direction, Frequency, MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};

pub(super) const IMAGE: &[u8] = include_bytes!("../../../assets/test-image/webrtc.h264");
const PAGE: &str = include_str!("webrtc.html");
/// How long a viewer may take to open a path for the media.
const PATIENCE: Duration = Duration::from_secs(20);

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = listen(config)?;
    let port = config.port;
    Ok(Box::new(move |ctx| {
        announce(&ctx, |ip| {
            format!("http://{ip}:{port}/ in a browser, or http://{ip}:{port}/whep in a WHEP player")
        });
        let server = Server {
            ctx: &ctx,
            image: Image::new(IMAGE),
            crypto: Arc::new(from_feature_flags()),
            viewers: AtomicUsize::new(0),
        };
        std::thread::scope(|scope| {
            serve(&ctx, &listener, &|stream, peer| {
                let reached = stream.local_addr()?.ip();
                http::respond(&ctx, stream, |request| {
                    server.answer(scope, request, reached, peer)
                })
            });
        });
    }))
}

struct Server<'a> {
    ctx: &'a Ctx,
    image: Image,
    crypto: Arc<CryptoProvider>,
    viewers: AtomicUsize,
}

impl Server<'_> {
    /// Answers a request that came to the address `reached`.
    fn answer<'scope>(
        &'scope self,
        scope: &'scope Scope<'scope, '_>,
        request: &Request,
        reached: IpAddr,
        peer: SocketAddr,
    ) -> io::Result<Answer> {
        Ok(match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/") => Answer::ok("text/html; charset=utf-8", PAGE),
            ("POST", "/whep") if self.viewers.load(Ordering::Relaxed) >= MAX_VIEWERS => {
                Answer::error("503 Service Unavailable", "Too many viewers")
            }
            ("POST", "/whep") => match self.accept(&request.body, reached) {
                Ok((session, sdp)) => {
                    self.viewers.fetch_add(1, Ordering::Relaxed);
                    scope.spawn(move || {
                        if let Err(e) = session.run(self, &peer) {
                            self.ctx.error_at(&peer, e.to_string());
                        }
                        self.viewers.fetch_sub(1, Ordering::Relaxed);
                    });
                    Answer {
                        status: "201 Created",
                        location: Some("/whep/viewer".into()),
                        ..Answer::ok("application/sdp", sdp)
                    }
                }
                Err(e) => {
                    self.ctx.error_at(&peer, e.to_string());
                    Answer::error("400 Bad Request", &e.to_string())
                }
            },
            // Viewers who leave stop answering, which ends their session.
            ("OPTIONS" | "DELETE", _) => Answer::ok("text/plain", ""),
            _ => Answer::error(
                "404 Not Found",
                "Open / in a browser or /whep in a WHEP player",
            ),
        })
    }

    /// Accepts a viewer's offer. The media leaves from the address the viewer
    /// has reached; browsers do not take it from the loopback address.
    fn accept(&self, offer: &str, reached: IpAddr) -> io::Result<(Session, String)> {
        let other = || net::interfaces().first().map(|i| i.ipv4.into());
        let own = Some(reached).filter(|ip| !ip.is_loopback()).or_else(other);
        let socket = UdpSocket::bind((own.unwrap_or(reached), 0))?;
        let mut rtc = RtcConfig::new()
            .set_crypto_provider(self.crypto.clone())
            .clear_codecs()
            .enable_h264(true)
            .build(Instant::now());
        let candidate = Candidate::host(socket.local_addr()?, "udp").map_err(error)?;
        rtc.add_local_candidate(candidate);
        let offer = SdpOffer::from_sdp_string(offer).map_err(error)?;
        let answer = rtc.sdp_api().accept_offer(offer).map_err(error)?;
        let session = Session {
            rtc,
            socket,
            track: None,
        };
        Ok((session, answer.to_sdp_string()))
    }
}

fn error(e: impl std::fmt::Display) -> io::Error {
    failed(e.to_string())
}

/// The connection to one viewer.
struct Session {
    rtc: Rtc,
    socket: UdpSocket,
    /// The viewer's video track.
    track: Option<Mid>,
}

impl Session {
    fn run(mut self, server: &Server, peer: &SocketAddr) -> io::Result<()> {
        let started = Instant::now();
        // Runs once the media can flow.
        let mut clock = None;
        while server.ctx.running() && self.rtc.is_alive() {
            let wake = match self.rtc.poll_output().map_err(error)? {
                Output::Transmit(packet) => {
                    // Candidates may be out of reach; the check of the path shows it.
                    let _ = self.socket.send_to(&packet.contents, packet.destination);
                    continue;
                }
                Output::Event(event) => {
                    match event {
                        Event::Connected => {
                            server.ctx.peer_joined(peer);
                            clock = Some(Clock::start());
                        }
                        Event::MediaAdded(media) if media.direction == Direction::SendOnly => {
                            self.track = self.track.or(Some(media.mid));
                        }
                        Event::IceConnectionStateChange(IceConnectionState::Disconnected) => break,
                        _ => {}
                    }
                    continue;
                }
                Output::Timeout(wake) => wake,
            };
            if clock.is_none() && started.elapsed() > PATIENCE {
                return Err(failed("The viewer cannot be reached for the media"));
            }
            if let Some(number) = clock.as_mut().and_then(Clock::due) {
                self.send(&server.image, number)?;
                continue;
            }
            let wait = clock.as_ref().map_or(super::POLL, Clock::wait);
            self.receive(wait.min(wake.saturating_duration_since(Instant::now())))?;
        }
        if clock.is_some() {
            server.ctx.peer_left(peer);
        }
        Ok(())
    }

    /// Takes in what arrives within `wait`, or that nothing does.
    fn receive(&mut self, wait: Duration) -> io::Result<()> {
        let mut buf = [0; 2048];
        self.socket
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        let input = match self.socket.recv_from(&mut buf) {
            Ok((len, source)) => match buf[..len].try_into() {
                Ok(contents) => Input::Receive(
                    Instant::now(),
                    Receive {
                        proto: Protocol::Udp,
                        source,
                        destination: self.socket.local_addr()?,
                        contents,
                    },
                ),
                // Not a packet of WebRTC.
                Err(_) => return Ok(()),
            },
            Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::ConnectionReset => {
                Input::Timeout(Instant::now())
            }
            Err(e) => return Err(e),
        };
        self.rtc.handle_input(input).map_err(error)
    }

    fn send(&mut self, image: &Image, number: u64) -> io::Result<()> {
        let writer = self.track.and_then(|track| self.rtc.writer(track));
        let writer = writer.ok_or_else(|| failed("The viewer asks for no video"))?;
        let format = writer.payload_params().next().map(|params| params.pt());
        let format = format.ok_or_else(|| failed("The viewer does not play H.264"))?;
        let units = image.frame(number).iter();
        let frame: Vec<u8> = units
            .flat_map(|unit| [&[0, 0, 0, 1], *unit].concat())
            .collect();
        let time = MediaTime::new(number * super::FRAME_TICKS, Frequency::NINETY_KHZ);
        writer
            .write(format, Instant::now(), time, frame)
            .map_err(error)
    }
}
