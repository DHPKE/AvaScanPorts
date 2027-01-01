//! Lists the sources known to OMT discovery servers. Networks without
//! multicast have those: sources announce themselves there instead of over mDNS.

use super::Ctx;
use crate::limits::{self, Capped};
use crate::own_traffic;
use crate::protocols::omt::{self, Announcement, Kind, HEADER};
use crate::records::VideoSource;
use socket2::{SockRef, TcpKeepalive};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const ROUND_INTERVAL: Duration = Duration::from_secs(3);
/// Until the servers of an earlier scan have to have told their sources again.
const FIRST_ANSWERS: Duration = Duration::from_secs(30);
/// How often a silent server has to show that it is still there.
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const PREFIX: &str = "omt-server/";
const CONNECT_TIMEOUT: Duration = Duration::from_millis(900);
/// How often a waiting connection looks whether the scan still runs.
const POLL: Duration = Duration::from_millis(500);
/// Most servers listened to at once.
const MAX_SERVERS: usize = 8;
/// Longest text a server may send.
const MAX_TEXT: usize = 1 << 16;

/// What the servers told, by [`key`]. They tell it once per connection, so it
/// is kept here, whatever happens to the inventory.
type Told = Mutex<BTreeMap<String, VideoSource>>;

pub fn run(ctx: Ctx) {
    let started = Instant::now();
    let connected: Mutex<BTreeSet<Ipv4Addr>> = Mutex::default();
    let told = Told::default();
    std::thread::scope(|scope| loop {
        let servers: Vec<Ipv4Addr> = {
            let state = ctx.inventory.lock();
            let servers = state.services.keys();
            let servers = servers.filter(|(_, port)| *port == omt::DISCOVERY_PORT);
            servers.map(|(ip, _)| *ip).collect()
        };
        for ip in servers {
            let mut listening = lock(&connected);
            if listening.len() < MAX_SERVERS && listening.insert(ip) {
                let (ctx, connected, told) = (&ctx, &connected, &told);
                scope.spawn(move || {
                    let _ = follow(ctx, told, ip, omt::DISCOVERY_PORT);
                    let prefix = key(ip, "");
                    lock(told).retain(|key, _| !key.starts_with(&prefix));
                    lock(connected).remove(&ip);
                });
            }
        }
        list(&ctx, &told, started.elapsed() > FIRST_ANSWERS);
        if !ctx.sleep(ROUND_INTERVAL) {
            return;
        }
    });
}

fn lock<T>(shared: &Mutex<T>) -> MutexGuard<'_, T> {
    shared.lock().unwrap_or_else(|e| e.into_inner())
}

/// Lists what the servers told, and with `only` nothing else of any server.
/// What a stopped scan found stays.
fn list(ctx: &Ctx, told: &Told, only: bool) {
    let mut state = ctx.inventory.lock();
    let told = lock(told);
    if !ctx.running() {
        return;
    }
    for (key, source) in told.iter() {
        if state.video.admits(key) {
            let last_seen = Instant::now();
            let source = source.clone();
            state.list_video(
                key.clone(),
                VideoSource {
                    last_seen,
                    ..source
                },
            );
        }
    }
    if only {
        let is_told = |key: &String| !key.starts_with(PREFIX) || told.contains_key(key);
        state.video.retain(|key, _| is_told(key));
    }
}

/// Listens to a server until it closes the connection or the scan ends.
fn follow(ctx: &Ctx, told: &Told, server: Ipv4Addr, port: u16) -> io::Result<()> {
    let mut stream = own_traffic::connect(server, port, CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(POLL))?;
    // Otherwise a server that lost its power would seem silent forever.
    let keep_alive = TcpKeepalive::new().with_time(KEEP_ALIVE);
    SockRef::from(&stream).set_tcp_keepalive(&keep_alive.with_interval(KEEP_ALIVE / 5))?;
    stream.write_all(&omt::ask_discovery())?;
    while ctx.running() {
        let mut header = [0; HEADER];
        if !fill(ctx, &mut stream, &mut header)? {
            break;
        }
        let (kind, length) = omt::header(&header)
            .filter(|(_, length)| *length <= MAX_TEXT)
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut text = vec![0; length];
        if !fill(ctx, &mut stream, &mut text)? {
            break;
        }
        let text = String::from_utf8_lossy(&text);
        if let Some(news) = omt::announcement(&text).filter(|_| kind == Kind::Metadata) {
            heard(&mut lock(told), server, news);
        }
    }
    Ok(())
}

/// Reads until `buffer` is full, however long that takes; `false` when the scan ended.
fn fill(ctx: &Ctx, stream: &mut TcpStream, buffer: &mut [u8]) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buffer.len() {
        if !ctx.running() {
            return Ok(false);
        }
        match stream.read(&mut buffer[filled..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => filled += count,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn key(server: Ipv4Addr, name: &str) -> String {
    format!("{PREFIX}{server}/{}", name.to_lowercase())
}

/// Takes in what a server says about a source.
fn heard(told: &mut BTreeMap<String, VideoSource>, server: Ipv4Addr, news: Announcement) {
    let key = key(server, &limits::text(news.name.as_str()));
    if news.is_removed {
        // It may have moved to another port already.
        if told.get(&key).is_some_and(|s| s.port == news.port) {
            told.remove(&key);
        }
        return;
    }
    if !told.admits(&key) {
        return;
    }
    let (machine, name) = super::mdns::parse_video_name(&limits::text(news.name));
    told.insert(
        key,
        VideoSource {
            protocol: "OMT",
            name,
            machine,
            ip: news.ip,
            port: news.port,
            last_seen: Instant::now(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::Inventory;
    use crate::net::NetInterface;
    use crate::ScanOptions;
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn lists_what_a_server_knows() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let inventory = Arc::new(Inventory::default());
        let iface = NetInterface {
            name: String::new(),
            label: String::new(),
            ipv4: Ipv4Addr::LOCALHOST,
            prefix: 8,
            mac: None,
            index: 1,
        };
        let ctx = Ctx::new(inventory.clone(), iface, ScanOptions::default());
        let server = std::thread::spawn(move || {
            let (mut client, _) = listener.accept().unwrap();
            let mut asked = vec![0; omt::ask_discovery().len()];
            client.read_exact(&mut asked).unwrap();
            assert_eq!(asked, omt::ask_discovery());
            // Frames of other kinds are skipped.
            client.write_all(&omt::tests::audio_frame(10)).unwrap();
            for (name, port, removed) in [
                ("PC (Cam &amp; Co)", 6400, ""),
                ("PC (Old)", 6401, ""),
                ("PC (Old)", 6401, "<Removed>True</Removed>"),
            ] {
                let xml = format!("<OMTAddress><Name>{name}</Name><Port>{port}</Port>{removed}<Addresses><IPAddress>fe80::1</IPAddress><IPAddress>::ffff:10.0.0.7</IPAddress></Addresses></OMTAddress>");
                client.write_all(&omt::text(&xml)).unwrap();
            }
        });
        let told = Told::default();
        let end = follow(&ctx, &told, Ipv4Addr::LOCALHOST, port);
        assert!(end.is_err(), "closed");
        server.join().unwrap();
        list(&ctx, &told, false);
        // Clearing the results leaves the connection as it is.
        inventory.lock().video.clear();
        list(&ctx, &told, false);
        let found: Vec<_> = inventory.lock().video.values().cloned().collect();
        assert_eq!(found.len(), 1);
        assert_eq!(
            (found[0].machine.as_str(), found[0].name.as_str()),
            ("PC", "Cam & Co")
        );
        assert_eq!(found[0].ip, Some(Ipv4Addr::new(10, 0, 0, 7)));
        assert_eq!(found[0].port, 6400);

        lock(&told).clear();
        list(&ctx, &told, false);
        assert_eq!(inventory.lock().video.len(), 1, "servers may still answer");
        ctx.stop();
        list(&ctx, &told, true);
        assert_eq!(inventory.lock().video.len(), 1, "results stay after a scan");
        ctx.running
            .store(true, std::sync::atomic::Ordering::Relaxed);
        list(&ctx, &told, true);
        assert!(inventory.lock().video.is_empty(), "the server is gone");
    }
}
