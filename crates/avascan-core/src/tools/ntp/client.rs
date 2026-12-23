//! An NTP client: looks for servers on the networks of this computer, asks
//! them and any others the user names, and compares their clocks with this one.

use super::{mode, now, MESSAGE, MODE_CLIENT, MODE_SERVER, NTP_TO_UNIX};
use crate::net::{self, NetInterface};
use crate::tools::{Ctx, Runner, ToolConfig};
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

const VERSION: u8 = 4;
/// Pause between two questions, so that answers are timed as they arrive.
const PACE: Duration = Duration::from_millis(5);
/// How often the networks are searched for servers.
const SEARCH_EVERY: Duration = Duration::from_secs(300);
/// Wait for an answer before a server is asked again.
const RETRY: Duration = Duration::from_secs(2);
/// Unanswered questions in a row after which a server counts as gone.
const TRIES: u32 = 3;
/// How often servers on this computer's networks are asked, and those beyond:
/// NTP's own shortest and usual intervals.
const REFRESH_NEAR: Duration = Duration::from_secs(16);
const REFRESH_FAR: Duration = Duration::from_secs(64);
/// Rest given to a server that asked to be left alone.
const REFUSED_PAUSE: Duration = Duration::from_secs(900);

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let socket = UdpSocket::bind(("0.0.0.0", 0))?;
    socket.set_read_timeout(Some(PACE))?;
    let names = server_names(&config.host);
    let port = config.port;
    Ok(Box::new(move |ctx| {
        let resolved = resolve(names, port);
        let mut client = Client::new(socket, port);
        let mut searched: Option<Instant> = None;
        while ctx.running() {
            if searched.is_none_or(|t| t.elapsed() > SEARCH_EVERY) {
                searched = Some(Instant::now());
                client.search(net::interfaces(), &ctx);
            }
            for (name, addresses) in resolved.try_iter() {
                match addresses {
                    Ok(found) => client.add(&name, &found),
                    Err(e) => ctx.error(format!("Cannot find {name}: {e}")),
                }
            }
            while let Some(message) = ctx.next_message() {
                if let Some(reply) = message.reply {
                    let rows = serde_json::to_value(client.rows());
                    let _ = reply.send(rows.map_err(|e| e.to_string()));
                }
            }
            client.ask_next(&ctx);
            client.receive(&ctx);
        }
    }))
}

/// The servers in a list separated by commas or spaces.
fn server_names(list: &str) -> Vec<String> {
    list.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';'))
        .filter(|name| !name.is_empty())
        .map(str::to_string)
        .collect()
}

type Resolved = (String, io::Result<Vec<Ipv4Addr>>);

/// Looks the names up in the background, as that can take a while offline.
fn resolve(names: Vec<String>, port: u16) -> Receiver<Resolved> {
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for name in names {
            let addresses = addresses(&name, port);
            if sender.send((name, addresses)).is_err() {
                return;
            }
        }
    });
    receiver
}

/// Every IPv4 address behind a name: pools have several.
fn addresses(name: &str, port: u16) -> io::Result<Vec<Ipv4Addr>> {
    let found: Vec<Ipv4Addr> = (name, port)
        .to_socket_addrs()?
        .filter_map(|address| match address.ip() {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(_) => None,
        })
        .collect();
    if found.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, "no IPv4 address"));
    }
    Ok(found)
}

struct Client {
    socket: UdpSocket,
    port: u16,
    networks: Vec<NetInterface>,
    /// Addresses still to be tried in the running search.
    queue: VecDeque<Ipv4Addr>,
    /// When each address not answered yet was asked: the timestamp its answer must repeat.
    asked: BTreeMap<Ipv4Addr, u64>,
    servers: BTreeMap<Ipv4Addr, Server>,
}

/// A server the user named or the search found.
struct Server {
    /// What the user typed; empty for one found by the search.
    name: String,
    state: State,
    /// Questions asked since the last answer.
    unanswered: u32,
    next: Instant,
}

enum State {
    Asking,
    Answered(Answer),
    /// The server's code for turning us away, such as `RATE`.
    Refused(String),
}

impl Server {
    fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            state: State::Asking,
            unanswered: 0,
            next: Instant::now(),
        }
    }

    fn is_silent(&self) -> bool {
        self.unanswered > TRIES
    }

    /// The server at `address`, without the time once it has gone quiet.
    fn row(&self, address: Ipv4Addr, unix_ms: f64) -> Row<'_> {
        let (status, refusal, answer) = match &self.state {
            _ if self.is_silent() => ("silent", None, None),
            State::Asking => ("asking", None, None),
            State::Refused(code) => ("refused", Some(code.as_str()), None),
            State::Answered(a) if a.synchronized => ("ok", None, Some(a)),
            State::Answered(a) => ("unsynchronized", None, Some(a)),
        };
        Row {
            address,
            name: &self.name,
            status,
            refusal,
            time: answer.map(|a| unix_ms + a.offset),
            answer,
        }
    }
}

/// A server as the interface shows it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Row<'a> {
    address: Ipv4Addr,
    name: &'a str,
    status: &'static str,
    /// The code of a server that refuses to answer.
    refusal: Option<&'a str>,
    /// The server's time now, in milliseconds since the Unix epoch.
    time: Option<f64>,
    #[serde(flatten)]
    answer: Option<&'a Answer>,
}

impl Client {
    fn new(socket: UdpSocket, port: u16) -> Self {
        Self {
            socket,
            port,
            networks: Vec::new(),
            queue: VecDeque::new(),
            asked: BTreeMap::new(),
            servers: BTreeMap::new(),
        }
    }

    /// Queues every address of `networks` that is not a known server.
    fn search(&mut self, networks: Vec<NetInterface>, ctx: &Ctx) {
        self.asked.retain(|ip, _| self.servers.contains_key(ip));
        self.queue = networks
            .iter()
            .flat_map(NetInterface::sweep_targets)
            .filter(|ip| !self.servers.contains_key(ip))
            .collect();
        let labels: Vec<&str> = networks.iter().map(|n| n.label.as_str()).collect();
        ctx.info(match labels.as_slice() {
            [] => "No network to search for servers".to_string(),
            labels => format!("Searching for servers on {}", labels.join(", ")),
        });
        self.networks = networks;
    }

    /// Adds the servers behind a name the user typed.
    fn add(&mut self, name: &str, addresses: &[Ipv4Addr]) {
        for &ip in addresses {
            let server = self.servers.entry(ip).or_insert_with(|| Server::new(name));
            server.name = name.to_string();
        }
    }

    /// Asks one server that is due, or else tries the next address of the search.
    fn ask_next(&mut self, ctx: &Ctx) {
        let due = self
            .servers
            .iter()
            .filter(|(_, s)| s.next <= Instant::now())
            .min_by_key(|(_, s)| s.next)
            .map(|(&ip, _)| ip);
        let Some(ip) = due.or_else(|| self.queue.pop_front()) else {
            return;
        };
        let refresh = self.refresh(ip);
        if let Some(server) = self.servers.get_mut(&ip) {
            let was_silent = server.is_silent();
            server.unanswered = server.unanswered.saturating_add(1);
            server.next = Instant::now() + if server.is_silent() { refresh } else { RETRY };
            if server.is_silent() && !was_silent {
                ctx.error_at(&ip, "No answer");
            }
        }
        let sent = now();
        self.asked.insert(ip, sent);
        // An address that cannot be reached is one that does not answer.
        let _ = self.socket.send_to(&question(sent), (ip, self.port));
    }

    /// Waits a moment for one answer and records it.
    fn receive(&mut self, ctx: &Ctx) {
        let mut buf = [0u8; 512];
        // Errors are timeouts, or Windows reporting an address without a server.
        let Ok((n, SocketAddr::V4(peer))) = self.socket.recv_from(&mut buf) else {
            return;
        };
        let received = now();
        let ip = *peer.ip();
        let Some(&sent) = self.asked.get(&ip).filter(|_| peer.port() == self.port) else {
            return;
        };
        let Some(state) = read(&buf[..n], sent, received) else {
            return;
        };
        self.asked.remove(&ip);
        let refresh = self.refresh(ip);
        let is_new = !self.servers.contains_key(&ip);
        let server = self.servers.entry(ip).or_insert_with(|| Server::new(""));
        // The first answer may have waited for address resolution: measure again.
        let first = matches!(server.state, State::Asking);
        server.unanswered = 0;
        server.next = Instant::now()
            + match state {
                State::Refused(_) => REFUSED_PAUSE,
                _ if first => RETRY,
                _ => refresh,
            };
        server.state = state;
        if is_new {
            ctx.info_at(&ip, "NTP server found");
        }
        ctx.peer_seen(&peer.into());
        match &server.state {
            State::Answered(answer) => ctx.decoded(&ip, answer.describe()),
            State::Refused(code) => ctx.error_at(&ip, format!("Refuses to answer ({code})")),
            State::Asking => {}
        }
    }

    fn refresh(&self, ip: Ipv4Addr) -> Duration {
        if self.networks.iter().any(|n| n.contains(ip)) {
            REFRESH_NEAR
        } else {
            REFRESH_FAR
        }
    }

    /// The servers for the interface.
    fn rows(&self) -> Vec<Row<'_>> {
        let unix_ms = to_millis(now().wrapping_sub(NTP_TO_UNIX << 32) as i64);
        self.servers
            .iter()
            .map(|(&ip, server)| server.row(ip, unix_ms))
            .collect()
    }
}

/// What a server said about its clock.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Answer {
    /// How far the server's clock is ahead of this computer's, in milliseconds.
    offset: f64,
    /// Time the question and the answer spent on the network, in milliseconds.
    round_trip: f64,
    stratum: u8,
    /// What the server takes its time from: a kind of clock, or another server.
    reference: String,
    synchronized: bool,
}

impl Answer {
    fn describe(&self) -> String {
        format!(
            "Clock {:+.3} ms from this computer's, round trip {:.3} ms, stratum {}{}{}",
            self.offset,
            self.round_trip,
            self.stratum,
            if self.reference.is_empty() {
                ""
            } else {
                ", reference "
            },
            self.reference,
        ) + if self.synchronized {
            ""
        } else {
            " (not synchronized)"
        }
    }
}

/// A question carrying the time it is sent, which the answer repeats.
fn question(sent: u64) -> [u8; MESSAGE] {
    let mut message = [0u8; MESSAGE];
    message[0] = (VERSION << 3) | MODE_CLIENT;
    message[40..48].copy_from_slice(&sent.to_be_bytes());
    message
}

/// Reads the answer to the question of `sent`; nothing for any other message.
fn read(message: &[u8], sent: u64, received: u64) -> Option<State> {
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
        return Some(State::Refused(reference));
    }
    if answered == 0 {
        return None;
    }
    // Differences are signed and wrap, so they hold across the 2036 era change.
    let there = to_millis(arrived.wrapping_sub(sent) as i64);
    let back = to_millis(answered.wrapping_sub(received) as i64);
    Some(State::Answered(Answer {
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
        let Some(State::Answered(a)) = read(&message, sent, at(4)) else {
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
        assert!(matches!(state(b"RATE"), Some(State::Refused(code)) if code == "RATE"));
        assert!(matches!(state(b"INIT"), Some(State::Answered(a)) if !a.synchronized));
    }

    #[test]
    fn splits_server_lists() {
        assert_eq!(
            server_names("pool.ntp.org, 10.0.0.1;10.0.0.2 "),
            ["pool.ntp.org", "10.0.0.1", "10.0.0.2"]
        );
        assert!(server_names(" ").is_empty());
    }
}
