//! An NTP client: looks for servers on the networks of this computer, asks
//! them and any others the user names, and compares their clocks with this one.

use crate::net::{self, NetInterface};
use crate::protocols::ntp::{now, question, read, unix_millis, Answer, Reply};
use crate::tools::{Ctx, Runner, ToolConfig};
use crate::workers::names;
use serde::Serialize;
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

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
            client.take_names();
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
    /// Names looked up in the background.
    names: (Sender<Name>, Receiver<Name>),
}

type Name = (Ipv4Addr, String);

/// A server the user named or the search found.
struct Server {
    /// What the user typed or, for a bare address, what the server is called.
    name: String,
    /// What the server said last; nothing before its first reply.
    reply: Option<Reply>,
    /// Questions asked since the last answer.
    unanswered: u32,
    next: Instant,
}

impl Server {
    fn new() -> Self {
        Self {
            name: String::new(),
            reply: None,
            unanswered: 0,
            next: Instant::now(),
        }
    }

    fn is_silent(&self) -> bool {
        self.unanswered > TRIES
    }

    /// The server at `address`, without the time once it has gone quiet.
    fn row(&self, address: Ipv4Addr, unix_ms: f64) -> Row<'_> {
        let (status, refusal, answer) = match &self.reply {
            _ if self.is_silent() => ("silent", None, None),
            None => ("asking", None, None),
            Some(Reply::Refused(code)) => ("refused", Some(code.as_str()), None),
            Some(Reply::Answered(a)) if a.synchronized => ("ok", None, Some(a)),
            Some(Reply::Answered(a)) => ("unsynchronized", None, Some(a)),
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
            names: mpsc::channel(),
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

    /// Adds the servers behind a name or address the user typed.
    fn add(&mut self, name: &str, addresses: &[Ipv4Addr]) {
        for &ip in addresses {
            let server = self.servers.entry(ip).or_insert_with(Server::new);
            if name.parse::<Ipv4Addr>().is_err() {
                server.name = name.to_string();
            }
        }
    }

    /// Finds out in the background what the server at `ip` is called.
    fn look_up_name(&self, ip: Ipv4Addr) {
        let networks = self.networks.clone();
        let names = self.names.0.clone();
        // Without a thread to spare the server just stays nameless.
        let _ = std::thread::Builder::new().spawn(move || {
            let _ = names.send((ip, names::look_up(ip, &networks)));
        });
    }

    /// Takes in the names found since; one the user typed stays.
    fn take_names(&mut self) {
        for (ip, name) in self.names.1.try_iter() {
            if let Some(server) = self.servers.get_mut(&ip).filter(|s| s.name.is_empty()) {
                server.name = name;
            }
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
        let Some(reply) = read(&buf[..n], sent, received) else {
            return;
        };
        self.asked.remove(&ip);
        let refresh = self.refresh(ip);
        let is_new = !self.servers.contains_key(&ip);
        let server = self.servers.entry(ip).or_insert_with(Server::new);
        // The first answer may have waited for address resolution: measure again.
        let first = server.reply.is_none();
        server.unanswered = 0;
        server.next = Instant::now()
            + match reply {
                Reply::Refused(_) => REFUSED_PAUSE,
                _ if first => RETRY,
                _ => refresh,
            };
        if is_new {
            ctx.info_at(&ip, "NTP server found");
        }
        ctx.peer_seen(&peer.into());
        match &reply {
            Reply::Answered(answer) => ctx.decoded(&ip, describe(answer)),
            Reply::Refused(code) => ctx.error_at(&ip, format!("Refuses to answer ({code})")),
        }
        server.reply = Some(reply);
        if first && server.name.is_empty() {
            self.look_up_name(ip);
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
        let unix_ms = unix_millis(now());
        self.servers
            .iter()
            .map(|(&ip, server)| server.row(ip, unix_ms))
            .collect()
    }
}

/// The log line of an answer.
fn describe(answer: &Answer) -> String {
    format!(
        "Clock {:+.3} ms from this computer's, round trip {:.3} ms. {}",
        answer.offset,
        answer.round_trip,
        answer.source()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_server_lists() {
        assert_eq!(
            server_names("pool.ntp.org, 10.0.0.1;10.0.0.2 "),
            ["pool.ntp.org", "10.0.0.1", "10.0.0.2"]
        );
        assert!(server_names(" ").is_empty());
    }
}
