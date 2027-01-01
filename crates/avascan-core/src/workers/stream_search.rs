//! Finds the streams of the streaming servers the port scan found, as those
//! do not tell which they have. Tries the names a server publishes, those of
//! its streams already known in any protocol, and otherwise some usual ones.
//! Only addresses that play are listed.

use super::{ports, Ctx};
use crate::limits::{Capped, CappedSet};
use crate::protocols::live;
use crate::records::FoundStream;
use crate::tools::stream::{self, Sample};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use url::Url;

const PARALLEL: usize = 8;
const ROUND_INTERVAL: Duration = Duration::from_secs(3);
/// How long the result of a search counts. Every search plays the streams for
/// a moment, so it is not repeated often.
const SEARCH_AGAIN: Duration = Duration::from_secs(300);
/// How long a silent SRT address is left alone.
const SILENT_AGAIN: Duration = Duration::from_secs(1800);
/// The ports of SRT servers with streams to fetch. On others a receiver is as
/// likely, so those are listed but never called.
const SRT_SERVERS: &[u16] = &[ports::SRT, ports::SRS_SRT];
/// Most streams of one server that are tried.
const MAX_PATHS: usize = 16;
const MAX_PATH: usize = 128;
/// Until packets of the last check have gone through the capture.
const CAPTURE_DELAY: Duration = Duration::from_secs(1);

/// Paths many servers and encoders use. Some have a single stream without a path.
const USUAL_PATHS: &[&str] = &[
    "",
    "live/encoder",
    "live/stream",
    "live/test",
    "live",
    "stream",
    "mystream",
    "test",
    "cam",
];
/// The protocols, those first that quickly tell whether a stream exists.
const SEARCH_ORDER: &[&str] = &[live::HLS, live::RTSP, live::WEBRTC, live::SRT, live::RTMP];

type Server = (&'static str, SocketAddrV4);
/// What is known of the SRT listeners from calling them.
type Silent = Mutex<Listeners>;

#[derive(Default)]
struct Listeners {
    /// Those that sent a stream, so they are no receivers.
    sources: BTreeSet<SocketAddrV4>,
    /// Addresses that took the call but sent nothing, and when. Behind them can
    /// be a receiver that waits for its sender, and takes one caller at a time.
    silent: BTreeMap<(SocketAddrV4, String), Instant>,
}

impl Listeners {
    /// Whether the stream at `path` may be called. A listener that only ever
    /// was silent is left alone, and for good where the path is a `guess`.
    fn may_call(&self, at: SocketAddrV4, path: &str, guess: bool) -> bool {
        let is_source = self.sources.contains(&at);
        !self.silent.iter().any(|((of, silent), since)| {
            let is_recent = since.elapsed() < SILENT_AGAIN;
            *of == at
                && if is_source {
                    silent == path && is_recent
                } else {
                    guess || is_recent
                }
        })
    }

    fn was_silent(&mut self, at: SocketAddrV4, path: &str) {
        let key = (at, path.to_string());
        if self.silent.admits(&key) {
            self.silent.insert(key, Instant::now());
        }
    }
}

/// What is known about the streams of a host.
#[derive(Default)]
struct Clues {
    servers: BTreeSet<Server>,
    paths: BTreeSet<String>,
}

impl Clues {
    /// Whether these were all known to an earlier search.
    fn within(&self, earlier: &Self) -> bool {
        self.servers.is_subset(&earlier.servers) && self.paths.is_subset(&earlier.paths)
    }
}

pub fn run(ctx: Ctx) {
    let mut searched: BTreeMap<Ipv4Addr, (Clues, Instant)> = BTreeMap::new();
    let silent = Silent::default();
    loop {
        let mut due = clues(&ctx);
        due.retain(|ip, clues| {
            let last = searched.get(ip);
            last.is_none_or(|(old, at)| !clues.within(old) || at.elapsed() > SEARCH_AGAIN)
        });
        let due: Vec<_> = due.into_iter().collect();
        for batch in due.chunks(PARALLEL) {
            std::thread::scope(|scope| {
                for (ip, clues) in batch {
                    let (ctx, silent) = (&ctx, &silent);
                    scope.spawn(move || search(ctx, *ip, clues, silent));
                }
            });
        }
        let now = Instant::now();
        searched.extend(due.into_iter().map(|(ip, clues)| (ip, (clues, now))));
        if !ctx.sleep(ROUND_INTERVAL) {
            return;
        }
    }
}

/// The streaming servers, with the paths of their streams that were saved or
/// seen in traffic.
fn clues(ctx: &Ctx) -> BTreeMap<Ipv4Addr, Clues> {
    let saved = ctx.inventory.saved_streams.list();
    let state = ctx.inventory.lock();
    let mut hosts: BTreeMap<Ipv4Addr, Clues> = BTreeMap::new();
    for service in state.services.values() {
        let server = SocketAddrV4::new(service.ip, service.port);
        for protocol in &service.streams {
            if !may_call(protocol, service.port) {
                continue;
            }
            let clues = hosts.entry(service.ip).or_default();
            clues.servers.insert((protocol, server));
        }
    }
    let saved = saved.iter().map(|s| (s.protocol, &s.address));
    let seen = state
        .live_streams
        .values()
        .map(|s| (s.protocol, &s.address));
    for (protocol, address) in saved.chain(seen) {
        let Some((ip, path)) = path_of(protocol, address) else {
            continue;
        };
        if let Some(clues) = hosts.get_mut(&ip) {
            clues.paths.insert(path);
        }
    }
    hosts
}

fn may_call(protocol: &str, port: u16) -> bool {
    protocol != live::SRT || SRT_SERVERS.contains(&port)
}

/// Tries the likely streams of all servers of a host.
fn search(ctx: &Ctx, ip: Ipv4Addr, clues: &Clues, silent: &Silent) {
    let started = Instant::now();
    let mut servers: Vec<Server> = clues.servers.iter().copied().collect();
    servers.sort_by_key(|(protocol, _)| SEARCH_ORDER.iter().position(|p| p == protocol));
    for (protocol, _) in &servers {
        let check = (*protocol, ip, ctx.iface.ipv4);
        ctx.inventory.lock().own_checks.insert_capped(check);
    }

    let mut paths = clues.paths.clone();
    paths.extend(servers.iter().flat_map(|server| published_paths(*server)));
    for stream in ctx.inventory.lock().found_streams.values() {
        let path = path_of(stream.protocol, &stream.address);
        paths.extend(path.filter(|(of, _)| *of == ip).map(|(_, path)| path));
    }
    let mut plays = false;
    for path in paths.iter().take(MAX_PATHS) {
        for server in &servers {
            plays |= try_path(ctx, *server, path, silent);
        }
    }
    if !plays {
        guess(ctx, &servers, silent);
    }
    finish(ctx, ip, &servers, started);
}

/// Tries usual paths with one server after the other until something plays,
/// and that path with the rest.
fn guess(ctx: &Ctx, servers: &[Server], silent: &Silent) {
    // A server with other protocols too tells its streams apart by their names.
    let needs_name = servers.iter().any(|(protocol, _)| *protocol != live::SRT)
        || servers.iter().any(|(_, at)| ports::takes_srt_in(*at.ip()));
    for (tried, server) in servers.iter().enumerate() {
        let is_srt = server.0 == live::SRT;
        let mut paths = USUAL_PATHS.iter();
        let path = paths.find(|path| {
            let may_try = !is_srt
                || !(needs_name && path.is_empty() || !lock(silent).may_call(server.1, path, true));
            may_try && try_path(ctx, *server, path, silent)
        });
        if let Some(path) = path {
            for server in &servers[tried + 1..] {
                if server.0 != live::SRT || !path.is_empty() {
                    try_path(ctx, *server, path, silent);
                }
            }
            return;
        }
    }
}

fn lock(silent: &Silent) -> MutexGuard<'_, Listeners> {
    silent.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lists the stream at `path` if the server has it.
fn try_path(ctx: &Ctx, server: Server, path: &str, silent: &Silent) -> bool {
    let (protocol, at) = server;
    let is_srt = protocol == live::SRT;
    if is_srt && !lock(silent).may_call(at, path, false) {
        return false;
    }
    addresses(server, path).into_iter().any(|address| {
        if !ctx.running() {
            return false;
        }
        let sample = match stream::look(protocol, &address) {
            Ok(sample) => sample,
            Err(e) => {
                if is_srt && e.kind() == ErrorKind::TimedOut {
                    lock(silent).was_silent(at, path);
                }
                return false;
            }
        };
        if is_srt {
            lock(silent).sources.insert_capped(at);
        }
        list(ctx, server, address, sample);
        true
    })
}

fn list(ctx: &Ctx, (protocol, server): Server, address: String, sample: Sample) {
    let mut state = ctx.inventory.lock();
    let key = (protocol, server, address.clone());
    if !state.found_streams.admits(&key) {
        return;
    }
    let stream = FoundStream {
        protocol,
        server,
        address: address.clone(),
        sample,
        last_seen: Instant::now(),
    };
    if state.found_streams.insert(key, stream).is_none() {
        state.log("Info", format!("{protocol} stream {address} found"));
    }
}

/// Drops the streams of a host that no longer play, and lists traffic again
/// between this computer and the servers whose streams were not found.
fn finish(ctx: &Ctx, ip: Ipv4Addr, servers: &[Server], started: Instant) {
    if !ctx.sleep(CAPTURE_DELAY) {
        return;
    }
    let saved = ctx.inventory.saved_streams.list();
    let mut state = ctx.inventory.lock();
    state
        .found_streams
        .retain(|_, s| *s.server.ip() != ip || s.last_seen >= started);
    for (protocol, _) in servers {
        let mut found = state.found_streams.values();
        let is_found = found.any(|s| s.protocol == *protocol && *s.server.ip() == ip);
        let is_checked = saved.iter().any(|s| {
            s.protocol == *protocol && path_of(protocol, &s.address).is_some_and(|(of, _)| of == ip)
        });
        if !is_found && !is_checked {
            state.own_checks.remove(&(*protocol, ip, ctx.iface.ipv4));
        }
    }
}

/// The paths of the channels a Polytron Webstreamer shows on its website.
fn published_paths((protocol, server): Server) -> Vec<String> {
    if ![live::HLS, live::WEBRTC].contains(&protocol) {
        return Vec::new();
    }
    let Some(site) = ports::web_file(server, "/api/site") else {
        return Vec::new();
    };
    channels(&site)
}

fn channels(site: &str) -> Vec<String> {
    let site: Value = serde_json::from_str(site).unwrap_or_default();
    let channels = site["channels"].as_array().into_iter().flatten();
    channels
        .filter_map(|channel| channel["id"].as_str())
        .map(|id| format!("live/{id}"))
        .filter(|path| is_plain(path))
        .take(MAX_PATHS)
        .collect()
}

/// Where a server would have the stream at `path`.
fn addresses((protocol, server): Server, path: &str) -> Vec<String> {
    match (protocol, path) {
        (live::RTSP, _) => vec![format!("rtsp://{server}/{path}")],
        (live::SRT, "") => vec![format!("srt://{server}")],
        (live::SRT, _) => vec![format!("srt://{server}?streamid=read:{path}")],
        (_, "") => Vec::new(),
        (live::RTMP, _) => vec![format!("rtmp://{server}/{path}")],
        (live::HLS, _) => vec![format!("http://{server}/{path}/index.m3u8")],
        (live::WEBRTC, _) => {
            // Some servers have a copy for browsers, with another sound codec.
            let copy = path.strip_prefix("live/").map(|name| format!("rtc/{name}"));
            let paths = [Some(path.to_string()), copy].into_iter().flatten();
            paths
                .map(|path| format!("http://{server}/{path}/whep"))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// The host and path of a stream, by which its server may have it in other
/// protocols too.
fn path_of(protocol: &str, address: &str) -> Option<(Ipv4Addr, String)> {
    let url = Url::parse(address).ok()?;
    let ip = url.host_str()?.parse().ok()?;
    let path = url.path().trim_matches('/');
    let path = match protocol {
        live::RTSP | live::RTMP => path.to_string(),
        live::HLS => path.rsplit_once('/')?.0.to_string(),
        live::WEBRTC => {
            let path = path.split_once("/whep")?.0;
            match path.strip_prefix("rtc/") {
                Some(name) => format!("live/{name}"),
                None => path.to_string(),
            }
        }
        live::SRT => {
            let mut parameters = url.query_pairs();
            let (_, id) = parameters.find(|(name, _)| name == "streamid")?;
            id.strip_prefix("read:")?.to_string()
        }
        _ => return None,
    };
    (!path.is_empty() && is_plain(&path)).then_some((ip, path))
}

/// Whether a path means the same in every address, and stays inside the server's.
fn is_plain(path: &str) -> bool {
    path.len() <= MAX_PATH
        && !path.contains("..")
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_./".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

    #[test]
    fn knows_a_stream_in_every_protocol() {
        for (protocol, port, address) in [
            (live::RTSP, 8554, "rtsp://10.0.0.5:8554/live/encoder"),
            (live::RTMP, 1935, "rtmp://10.0.0.5:1935/live/encoder"),
            (
                live::SRT,
                8890,
                "srt://10.0.0.5:8890?streamid=read:live/encoder",
            ),
            (
                live::HLS,
                8080,
                "http://10.0.0.5:8080/live/encoder/index.m3u8",
            ),
            (live::WEBRTC, 8080, "http://10.0.0.5:8080/rtc/encoder/whep"),
        ] {
            let path = path_of(protocol, address);
            assert_eq!(path, Some((IP, "live/encoder".into())), "{address}");
            let server = (protocol, SocketAddrV4::new(IP, port));
            let addresses = addresses(server, "live/encoder");
            assert!(addresses.contains(&address.into()), "{addresses:?}");
        }
    }

    #[test]
    fn leaves_srt_receivers_alone() {
        assert!(may_call(live::SRT, 8890) && may_call(live::RTSP, 9000));
        for (port, name) in ports::PORTS {
            let is_server = [8890, 10080].contains(port);
            assert_eq!(may_call(name, *port), *name != live::SRT || is_server);
        }
        let mut known = Listeners::default();
        let at = SocketAddrV4::new(IP, 8890);
        assert!(known.may_call(at, "live/b", true));
        known.was_silent(at, "live/b");
        assert!(!known.may_call(at, "live/a", true), "maybe a receiver");
        assert!(!known.may_call(at, "live/a", false));
        assert!(known.may_call(SocketAddrV4::new(IP, 10080), "live/b", true));
        // One that sent a stream before keeps its others, and gets another chance.
        known.sources.insert(at);
        assert!(known.may_call(at, "live/a", true));
        assert!(!known.may_call(at, "live/b", true));
        if let Some(long_ago) = Instant::now().checked_sub(SILENT_AGAIN) {
            known.silent.insert((at, "live/b".into()), long_ago);
            assert!(known.may_call(at, "live/b", true));
            known.sources.clear();
            assert!(!known.may_call(at, "", true), "a receiver is called once");
        }
    }

    #[test]
    fn takes_only_plain_paths() {
        assert_eq!(path_of(live::RTSP, "rtsp://10.0.0.5/a%20b"), None);
        assert_eq!(path_of(live::RTSP, "rtsp://10.0.0.5/"), None);
        assert_eq!(path_of(live::SRT, "srt://10.0.0.5:8890"), None);
        assert_eq!(path_of(live::RTSP, "rtsp://camera.example/cam1"), None);
        let site = r#"{"channels":[{"id":"news"},{"id":"../admin"},{"id":"a?b"},{"name":"x"}]}"#;
        assert_eq!(channels(site), ["live/news"]);
        assert!(channels("404 page not found").is_empty());
    }
}
