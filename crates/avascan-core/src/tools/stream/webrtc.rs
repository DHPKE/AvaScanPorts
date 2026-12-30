//! Checks a WebRTC stream offered over WHEP: the server's answer to an offer,
//! and whether the path its media would take is open. The media itself is
//! encrypted for a browser and is not received: for a preview, the browser's
//! own offer goes to the server, and the media straight to the browser.

use super::{failed, http_agent_following, is_timeout, Address, Monitor, POLL};
use crate::protocols::{sdp, stun};
use crate::tools::preview::Screen;
use crate::tools::Runner;
use crate::util::hex;
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::Agent;
use url::Url;

const MAX_ANSWER: u64 = 1 << 20;
/// Most addresses of the server that are tried.
const MAX_CANDIDATES: usize = 16;
const PATH_TIMEOUT: Duration = Duration::from_secs(3);

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    let offer = Offer::new();
    let (session, sdp) = Session::open(address, &offer.sdp())?;
    monitor.info("The server accepts viewers");
    monitor.tracks(&sdp::describe(&sdp::accepted(&sdp)));
    let result = check_paths(&offer, &sdp, monitor);
    session.close();
    result
}

/// The tracks the server offers at an address, without trying its media paths.
pub fn look(address: &Address) -> io::Result<String> {
    let (session, sdp) = Session::open(address, &Offer::new().sdp())?;
    session.close();
    Ok(sdp::describe(&sdp::accepted(&sdp)))
}

/// Passes the browser's `offer` on, and keeps the session until stopped.
pub fn viewer(address: Address, offer: String, screen: Arc<Screen>) -> io::Result<Runner> {
    Ok(Box::new(move |ctx| {
        let (session, sdp) = match Session::open(&address, &offer) {
            Ok(opened) => opened,
            Err(error) => return ctx.error(error.to_string()),
        };
        let tracks = sdp::describe(&sdp::accepted(&sdp));
        ctx.decoded(&"", format!("Carries {tracks}"));
        screen.answer(&sdp);
        while ctx.running() {
            ctx.idle();
        }
        session.close();
    }))
}

/// A viewer the server knows about.
struct Session {
    agent: Agent,
    login: Option<String>,
    url: Option<Url>,
}

impl Session {
    /// Sends an offer to the server. Gives its answer too.
    fn open(address: &Address, offer: &str) -> io::Result<(Self, String)> {
        // Following a redirect would drop the offer.
        let agent = http_agent_following(0);
        let login = address.basic_login();
        let mut request = agent
            .post(address.url.as_str())
            .header("User-Agent", "AvaScan")
            .header("Content-Type", "application/sdp");
        if let Some(login) = &login {
            request = request.header("Authorization", login);
        }
        let mut answer = request.send(offer).map_err(|e| failed(e.to_string()))?;
        match answer.status().as_u16() {
            200..=299 => {}
            401 | 403 => return Err(failed("The server refuses access: check the login")),
            404 => return Err(failed("There is no stream at this address (404)")),
            status => return Err(failed(format!("The server answers with HTTP {status}"))),
        }
        let url = answer
            .headers()
            .get("Location")
            .and_then(|location| address.url.join(location.to_str().ok()?).ok())
            .filter(|url| url.origin() == address.url.origin());
        let body = answer.body_mut().with_config().limit(MAX_ANSWER);
        let sdp = body.read_to_string().map_err(|e| failed(e.to_string()))?;
        Ok((Self { agent, login, url }, sdp))
    }

    /// Tells the server that nobody watches any more.
    fn close(self) {
        let Some(url) = self.url else { return };
        let mut request = self.agent.delete(url.as_str());
        if let Some(login) = &self.login {
            request = request.header("Authorization", login);
        }
        let _ = request.call();
    }
}

/// What AvaScan offers: to receive picture and sound.
struct Offer {
    user: String,
    password: String,
    fingerprint: String,
}

impl Offer {
    fn new() -> Self {
        let fingerprint = rand::random::<[u8; 32]>().map(|b| format!("{b:02X}"));
        Self {
            user: hex(&rand::random::<[u8; 4]>()),
            password: hex(&rand::random::<[u8; 16]>()),
            fingerprint: fingerprint.join(":"),
        }
    }

    fn sdp(&self) -> String {
        const VIDEO: &[(u8, &str)] = &[
            (96, "H264/90000"),
            (97, "VP8/90000"),
            (98, "VP9/90000"),
            (99, "AV1/90000"),
            (100, "H265/90000"),
        ];
        const AUDIO: &[(u8, &str)] = &[
            (111, "opus/48000/2"),
            (9, "G722/8000"),
            (0, "PCMU/8000"),
            (8, "PCMA/8000"),
        ];
        let mut sdp = String::from(
            "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\na=group:BUNDLE 0 1\r\n",
        );
        for (mid, (media, codecs)) in [("video", VIDEO), ("audio", AUDIO)].iter().enumerate() {
            let types: Vec<String> = codecs.iter().map(|(pt, _)| pt.to_string()).collect();
            sdp += &format!(
                "m={media} 9 UDP/TLS/RTP/SAVPF {}\r\nc=IN IP4 0.0.0.0\r\na=mid:{mid}\r\n\
                 a=recvonly\r\na=rtcp-mux\r\na=ice-ufrag:{}\r\na=ice-pwd:{}\r\n\
                 a=fingerprint:sha-256 {}\r\na=setup:actpass\r\n",
                types.join(" "),
                self.user,
                self.password,
                self.fingerprint
            );
            for (pt, codec) in *codecs {
                sdp += &format!("a=rtpmap:{pt} {codec}\r\n");
            }
            if *media == "video" {
                sdp += "a=fmtp:96 packetization-mode=1;profile-level-id=42e01f;level-asymmetry-allowed=1\r\n";
            }
        }
        sdp
    }
}

/// Asks every address in the server's `answer` whether it can be reached.
fn check_paths(offer: &Offer, answer: &str, monitor: &Monitor) -> io::Result<()> {
    let attribute = |name| {
        sdp::attribute(answer, name).ok_or_else(|| failed(format!("The answer lacks {name}")))
    };
    let user = format!("{}:{}", attribute("ice-ufrag")?, offer.user);
    let password = attribute("ice-pwd")?;
    let candidates = candidates(answer);
    if candidates.is_empty() {
        return Err(failed("The server names no UDP address for its media"));
    }
    let mut open = 0;
    for candidate in &candidates {
        if !monitor.running() {
            return Ok(());
        }
        match round_trip(candidate, &user, password) {
            Ok(time) => {
                open += 1;
                monitor.found(format!(
                    "Media path to {candidate} is open ({:.1} ms)",
                    time.as_secs_f64() * 1000.0
                ));
            }
            Err(e) => monitor.warn(format!("Media path to {candidate} is closed: {e}")),
        }
    }
    if open == 0 {
        return Err(failed(
            "Players can connect, but the media cannot reach them",
        ));
    }
    monitor.info("Check finished. The media itself is encrypted for the player and not checked");
    Ok(())
}

/// The IPv4 addresses in `a=candidate:1 1 udp 2130706431 10.0.0.5 8189 typ host`.
fn candidates(answer: &str) -> Vec<SocketAddr> {
    let mut found = Vec::new();
    for line in answer.lines() {
        let Some(candidate) = line.trim().strip_prefix("a=candidate:") else {
            continue;
        };
        let fields: Vec<&str> = candidate.split_whitespace().collect();
        let [_, "1", transport, _, ip, port, ..] = fields[..] else {
            continue;
        };
        let address = format!("{ip}:{port}").parse::<SocketAddr>();
        if let Ok(address) = address {
            let usable = transport.eq_ignore_ascii_case("udp") && address.is_ipv4();
            if usable && !found.contains(&address) && found.len() < MAX_CANDIDATES {
                found.push(address);
            }
        }
    }
    // A server also names its loopback address, which only leads there from itself.
    if found.iter().any(|address| !address.ip().is_loopback()) {
        found.retain(|address| !address.ip().is_loopback());
    }
    found
}

/// How long the server takes to answer a connectivity check.
fn round_trip(candidate: &SocketAddr, user: &str, password: &str) -> io::Result<Duration> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(candidate)?;
    socket.set_read_timeout(Some(POLL))?;
    let transaction = rand::random();
    let packet = stun::connectivity_check(transaction, user, password);
    let started = Instant::now();
    let mut buf = [0; 2048];
    while started.elapsed() < PATH_TIMEOUT {
        let sent = Instant::now();
        socket.send(&packet)?;
        match socket.recv(&mut buf) {
            Ok(len) => match stun::parse(&buf[..len]) {
                Some(answer) if answer.transaction == transaction => match answer.error {
                    None => return Ok(sent.elapsed()),
                    Some(code) => return Err(failed(format!("error {code}"))),
                },
                _ => {}
            },
            Err(e) if is_timeout(&e) => {}
            Err(e) => return Err(e),
        }
    }
    Err(failed("no answer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_usable_candidates() {
        let answer = "a=candidate:1 1 udp 2130706431 10.0.0.5 8189 typ host\r\n\
            a=candidate:1 2 udp 2130706431 10.0.0.5 8189 typ host\r\n\
            a=candidate:2 1 tcp 2130706431 10.0.0.5 8189 typ host\r\n\
            a=candidate:3 1 udp 2130706431 fe80::1 8189 typ host\r\n\
            a=candidate:4 1 udp 2130706431 abc.local 8189 typ host\r\n";
        assert_eq!(candidates(answer), ["10.0.0.5:8189".parse().unwrap()]);
        let local = "a=candidate:1 1 udp 2130706431 127.0.0.1 8189 typ host\r\n";
        assert_eq!(candidates(local), ["127.0.0.1:8189".parse().unwrap()]);
        assert_eq!(candidates(&format!("{local}{answer}")), candidates(answer));
    }

    #[test]
    fn offers_to_receive_picture_and_sound() {
        let tracks = sdp::tracks(&Offer::new().sdp());
        assert_eq!(tracks.len(), 2);
        assert_eq!(tracks[0].codecs[0], "H264");
        assert_eq!(tracks[1].codecs[0], "opus/48000/2");
    }
}
