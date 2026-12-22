//! Plays an RTSP stream (RFC 2326), with its media inside the same connection.

use super::{failed, Address, Connection, Monitor, Sequence};
use crate::protocols::sdp;
use crate::util::{be16, hex};
use md5::{Digest, Md5};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

const PORT: u16 = 554;
/// Largest answer body read.
const MAX_BODY: usize = 1 << 20;
const MAX_LINE: u64 = 8192;
const KEEP_ALIVE: Duration = Duration::from_secs(20);

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    let mut session = Session::open(address, monitor)?;
    let url = address.url.as_str();
    let description = session.request("DESCRIBE", url, &[("Accept", "application/sdp")])?;
    let tracks = sdp::tracks(&description.body);
    if tracks.is_empty() {
        return Err(failed("The server describes no tracks"));
    }
    monitor.tracks(&sdp::describe(&tracks));

    let base = description.header("Content-Base").unwrap_or(url);
    for (i, track) in tracks.iter().enumerate() {
        let transport = format!("RTP/AVP/TCP;unicast;interleaved={}-{}", 2 * i, 2 * i + 1);
        let track_url = track_url(base, track.control.as_deref().unwrap_or("*"));
        let answer = session.request("SETUP", &track_url, &[("Transport", &transport)])?;
        if let Some(id) = answer.header("Session") {
            session.id = id.split(';').next().unwrap_or_default().to_string();
        }
    }
    let base = base.to_string();
    session.request("PLAY", &base, &[("Range", "npt=0.000-")])?;

    let mut sequences: BTreeMap<u8, Sequence> = BTreeMap::new();
    let mut kept_alive = Instant::now();
    while monitor.running() {
        if let Incoming::Media(channel, packet) = session.receive()? {
            // Odd channels carry reports about the media.
            if channel % 2 == 0 {
                let number = be16(&packet, 2).unwrap_or(0).into();
                let lost = sequences
                    .entry(channel)
                    .or_default()
                    .lost_before(number, 16);
                monitor.packet(packet.len(), lost);
            }
        }
        if kept_alive.elapsed() > KEEP_ALIVE {
            session.send("OPTIONS", &base, &[])?;
            kept_alive = Instant::now();
        }
    }
    session.send("TEARDOWN", &base, &[])
}

/// The address of a track, which may be relative to that of the stream.
fn track_url(base: &str, control: &str) -> String {
    if control == "*" {
        base.to_string()
    } else if control.contains("://") {
        control.to_string()
    } else {
        format!("{}/{control}", base.trim_end_matches('/'))
    }
}

/// What arrives on the connection.
enum Incoming {
    Media(u8, Vec<u8>),
    Answer(Answer),
}

struct Answer {
    status: u16,
    reason: String,
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        let mut headers = self.headers.iter();
        let (_, value) = headers.find(|(key, _)| key.eq_ignore_ascii_case(name))?;
        Some(value)
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.headers
            .iter()
            .filter(move |(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

struct Session<'a> {
    address: &'a Address,
    reader: BufReader<Connection<'a>>,
    writer: TcpStream,
    number: u32,
    id: String,
    /// How the server wants logins, once it asked for one.
    challenge: Option<String>,
}

impl<'a> Session<'a> {
    fn open(address: &'a Address, monitor: &Monitor<'a>) -> io::Result<Self> {
        let connection = Connection::open(&address.resolve(PORT)?, monitor.ctx)?;
        Ok(Self {
            address,
            writer: connection.writer()?,
            reader: BufReader::new(connection),
            number: 0,
            id: String::new(),
            challenge: None,
        })
    }

    /// Sends a request and waits for its answer, logging in when asked to.
    fn request(&mut self, method: &str, url: &str, headers: &[(&str, &str)]) -> io::Result<Answer> {
        self.send(method, url, headers)?;
        let mut answer = self.answer()?;
        if answer.status == 401 && !self.address.username.is_empty() {
            // Digest hides the password, so it goes before basic.
            let digest = |c: &&str| c.starts_with("Digest") && !c.contains("SHA-256");
            let challenges = || answer.all("WWW-Authenticate");
            let challenge = challenges().find(digest).or_else(|| challenges().next());
            self.challenge = challenge.map(str::to_string);
            self.send(method, url, headers)?;
            answer = self.answer()?;
        }
        match answer.status {
            200..=299 => Ok(answer),
            401 if self.address.username.is_empty() => {
                Err(failed("The stream needs a user name and password"))
            }
            401 => Err(failed("Wrong user name or password")),
            404 => Err(failed("There is no stream at this address (404)")),
            status => Err(failed(format!(
                "The server refused {method}: {status} {}",
                answer.reason
            ))),
        }
    }

    fn send(&mut self, method: &str, url: &str, headers: &[(&str, &str)]) -> io::Result<()> {
        self.number += 1;
        let mut request = format!(
            "{method} {url} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: AvaScan\r\n",
            self.number
        );
        let login = self.challenge.as_ref().and_then(|challenge| {
            if challenge.starts_with("Digest") {
                let Address {
                    username, password, ..
                } = self.address;
                digest_login(challenge, username, password, method, url)
            } else {
                self.address.basic_login()
            }
        });
        let session = Some(self.id.as_str()).filter(|id| !id.is_empty());
        let own = [("Authorization", login.as_deref()), ("Session", session)];
        let own = own
            .iter()
            .filter_map(|(name, value)| Some((*name, (*value)?)));
        for (name, value) in own.chain(headers.iter().copied()) {
            request += &format!("{name}: {value}\r\n");
        }
        self.writer.write_all((request + "\r\n").as_bytes())
    }

    /// The next answer, skipping media that arrives before it.
    fn answer(&mut self) -> io::Result<Answer> {
        loop {
            if let Incoming::Answer(answer) = self.receive()? {
                return Ok(answer);
            }
        }
    }

    fn receive(&mut self) -> io::Result<Incoming> {
        let mut first = [0];
        self.reader.read_exact(&mut first)?;
        if first == *b"$" {
            let mut header = [0; 3];
            self.reader.read_exact(&mut header)?;
            let mut packet = vec![0; be16(&header, 1).unwrap_or(0).into()];
            self.reader.read_exact(&mut packet)?;
            return Ok(Incoming::Media(header[0], packet));
        }
        let status_line = String::from_utf8_lossy(&first).into_owned() + &self.line()?;
        let mut fields = status_line.splitn(3, ' ');
        let status = fields.nth(1).and_then(|s| s.parse().ok());
        let reason = fields.next().unwrap_or_default().to_string();
        let mut headers = Vec::new();
        loop {
            let line = self.line()?;
            if line.is_empty() {
                break;
            }
            if headers.len() > 100 {
                return Err(failed("The server sends too many headers"));
            }
            if let Some((name, value)) = line.split_once(':') {
                headers.push((name.to_string(), value.trim().to_string()));
            }
        }
        let mut answer = Answer {
            // Zero stands for a request of the server, which needs no answer to keep playing.
            status: status
                .filter(|_| status_line.starts_with("RTSP/"))
                .unwrap_or(0),
            reason,
            headers,
            body: String::new(),
        };
        let length = answer.header("Content-Length").and_then(|l| l.parse().ok());
        let mut body = vec![0; length.unwrap_or(0).min(MAX_BODY)];
        self.reader.read_exact(&mut body)?;
        answer.body = String::from_utf8_lossy(&body).into_owned();
        Ok(Incoming::Answer(answer))
    }

    fn line(&mut self) -> io::Result<String> {
        let mut line = Vec::new();
        self.reader
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut line)?;
        if !line.ends_with(b"\n") {
            return Err(failed("This does not look like an RTSP server"));
        }
        Ok(String::from_utf8_lossy(&line).trim_end().to_string())
    }
}

/// Answers a digest challenge (RFC 2617) with MD5.
fn digest_login(
    challenge: &str,
    username: &str,
    password: &str,
    method: &str,
    url: &str,
) -> Option<String> {
    let value = |name: &str| {
        let (_, rest) = challenge.split_once(&format!("{name}=\""))?;
        rest.split('"').next()
    };
    let (realm, nonce) = (value("realm")?, value("nonce")?);
    let md5 = |text: String| hex(&Md5::digest(text));
    let user = md5(format!("{username}:{realm}:{password}"));
    let request = md5(format!("{method}:{url}"));
    let head = format!(
        "Digest username=\"{username}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{url}\""
    );
    Some(if value("qop").is_some() {
        let own = hex(&rand::random::<[u8; 8]>());
        let response = md5(format!("{user}:{nonce}:00000001:{own}:auth:{request}"));
        format!("{head}, qop=auth, nc=00000001, cnonce=\"{own}\", response=\"{response}\"")
    } else {
        let response = md5(format!("{user}:{nonce}:{request}"));
        format!("{head}, response=\"{response}\"")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_digest_challenges() {
        let login = digest_login(
            "Digest realm=\"cam\", nonce=\"abc\"",
            "me",
            "pw",
            "DESCRIBE",
            "rtsp://h/s",
        );
        let hash = |text: &str| hex(&Md5::digest(text));
        let expected = hash(&format!(
            "{}:abc:{}",
            hash("me:cam:pw"),
            hash("DESCRIBE:rtsp://h/s")
        ));
        assert!(login
            .unwrap()
            .ends_with(&format!("response=\"{expected}\"")));
        assert_eq!(digest_login("Digest", "a", "b", "c", "d"), None);
    }

    #[test]
    fn finds_track_addresses() {
        assert_eq!(
            track_url("rtsp://h/s/", "trackID=0"),
            "rtsp://h/s/trackID=0"
        );
        assert_eq!(track_url("rtsp://h/s", "*"), "rtsp://h/s");
        assert_eq!(track_url("rtsp://h/s", "rtsp://h/t"), "rtsp://h/t");
    }
}
