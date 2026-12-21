//! TCP service discovery on known hosts: which management and control ports
//! are open, and what answers on them (HTTP page titles, SSH banners).

use super::Ctx;
use crate::limits::{self, Capped};
use crate::records::Service;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// Ports probed on every host, with the service conventionally found there.
pub const PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (80, "HTTP"),
    (443, "HTTPS"),
    (554, "RTSP"),
    (1319, "AMX ICSP"),
    (1710, "Q-SYS QRC"),
    (1883, "MQTT"),
    (1935, "RTMP"),
    (2202, "Shure Control"),
    (3389, "RDP"),
    (3804, "HiQnet"),
    (4352, "PJLink"),
    (5900, "VNC"),
    (5960, "NDI"),
    (8000, "HTTP"),
    (8080, "HTTP"),
    (8443, "HTTPS"),
    (9090, "HTTP"),
    (10055, "Bose ControlSpace"),
    (41794, "Crestron CIP"),
    (49280, "Yamaha RCP"),
    (51325, "A&H dLive"),
];

const CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const READ_TIMEOUT: Duration = Duration::from_millis(1500);
/// Longest a service may take to identify itself, however slowly it trickles bytes.
const BANNER_DEADLINE: Duration = Duration::from_secs(4);
const MAX_BANNER: usize = 16 * 1024;
const PARALLEL: usize = 32;
const ROUND_INTERVAL: Duration = Duration::from_secs(20);
const RESCAN_AFTER: Duration = Duration::from_secs(300);

pub fn run(ctx: Ctx) {
    let mut scanned: HashMap<Ipv4Addr, Instant> = HashMap::new();
    loop {
        let due: Vec<Ipv4Addr> = ctx
            .inventory
            .lock()
            .hosts
            .keys()
            .filter(|ip| ctx.iface.is_neighbor(**ip))
            .filter(|ip| scanned.get(ip).is_none_or(|t| t.elapsed() > RESCAN_AFTER))
            .copied()
            .collect();
        let jobs: Vec<(Ipv4Addr, u16, &'static str)> = due
            .iter()
            .flat_map(|ip| PORTS.iter().map(move |&(port, name)| (*ip, port, name)))
            .collect();
        scan(&ctx, &jobs);
        scanned.extend(due.into_iter().map(|ip| (ip, Instant::now())));
        if !ctx.sleep(ROUND_INTERVAL) {
            return;
        }
    }
}

/// Probes `jobs` on a fixed number of threads.
fn scan(ctx: &Ctx, jobs: &[(Ipv4Addr, u16, &'static str)]) {
    let chunk = jobs.len().div_ceil(PARALLEL).max(1);
    std::thread::scope(|scope| {
        for batch in jobs.chunks(chunk) {
            scope.spawn(move || {
                for &(ip, port, name) in batch {
                    if !ctx.running() {
                        return;
                    }
                    match probe(ip, port, name) {
                        Some(detail) => record(ctx, ip, port, name, detail),
                        None => forget(ctx, ip, port),
                    }
                }
            });
        }
    });
}

/// Connects to the port and, for text protocols, reads what identifies the service.
fn probe(ip: Ipv4Addr, port: u16, name: &str) -> Option<String> {
    let mut stream =
        TcpStream::connect_timeout(&SocketAddr::from((ip, port)), CONNECT_TIMEOUT).ok()?;
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));
    let detail = match name {
        "HTTP" => {
            let request = format!("GET / HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: AvaScan\r\n\r\n");
            stream
                .write_all(request.as_bytes())
                .ok()
                .map(|_| http_summary(&read_some(&mut stream)))
        }
        "SSH" | "FTP" | "Telnet" => Some(first_line(&read_some(&mut stream))),
        _ => None,
    };
    Some(detail.unwrap_or_default())
}

fn record(ctx: &Ctx, ip: Ipv4Addr, port: u16, name: &'static str, detail: String) {
    let mut state = ctx.inventory.lock();
    if !state.services.admits(&(ip, port)) {
        return;
    }
    let hostname = state
        .hosts
        .get(&ip)
        .and_then(|h| h.hostname.clone())
        .unwrap_or_default();
    let service = Service {
        ip,
        hostname,
        port,
        name,
        detail,
        last_seen: Instant::now(),
    };
    if !state.services.contains_key(&(ip, port)) {
        state.log("Info", format!("{name} open on {ip}:{port}"));
    }
    let link = service.link();
    let hostname = service.hostname.clone();
    state.services.insert((ip, port), service);
    if let Some(vendor) = crate::protocols::vendor::tcp(port) {
        crate::ingest::vendor_device(
            &mut state,
            vendor.name,
            Some(ip),
            ip.to_string(),
            &hostname,
            "",
        );
    }
    let Some(host) = state.host(ip, "Port scan") else {
        return;
    };
    host.open_ports.insert(port);
    if let Some(link) = link.filter(|l| !host.links.contains(l)) {
        host.links.push(link);
    }
}

/// Drops a service that no longer answers, with its open port and link.
fn forget(ctx: &Ctx, ip: Ipv4Addr, port: u16) {
    let mut state = ctx.inventory.lock();
    let Some(service) = state.services.remove(&(ip, port)) else {
        return;
    };
    state.log("Info", format!("{} closed on {ip}:{port}", service.name));
    if let Some(host) = state.hosts.get_mut(&ip) {
        host.open_ports.remove(&port);
        if let Some(link) = service.link() {
            host.links.retain(|l| *l != link);
        }
    }
}

/// Reads what the service sends until it closes, goes quiet or runs out of time.
fn read_some(stream: &mut TcpStream) -> String {
    let deadline = Instant::now() + BANNER_DEADLINE;
    let mut received = Vec::new();
    let mut chunk = [0u8; 2048];
    while received.len() < MAX_BANNER && Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => received.extend_from_slice(&chunk[..n]),
        }
    }
    received.truncate(MAX_BANNER);
    String::from_utf8_lossy(&received).into_owned()
}

fn first_line(text: &str) -> String {
    text.lines()
        .next()
        .unwrap_or_default()
        .trim()
        .chars()
        .take(120)
        .collect()
}

/// Summarises an HTTP response as "page title — server".
fn http_summary(response: &str) -> String {
    let (head, body) = response.split_once("\r\n\r\n").unwrap_or((response, ""));
    let server = head
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("server"))
        })
        .map(|(_, v)| v.trim().to_string());
    let title = html_title(body);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or_default();
    let summary = [
        title,
        server,
        (!status.is_empty()).then(|| format!("HTTP {status}")),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join(" — ");
    limits::text(summary)
}

fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title>")?;
    let title = body[open_end..close]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!title.is_empty()).then_some(title)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summarises_http_response() {
        let response = "HTTP/1.1 200 OK\r\nServer: lighttpd/1.4\r\n\r\n<html><head><TITLE>\n  Stagebox A \n</TITLE>";
        assert_eq!(
            http_summary(response),
            "Stagebox A — lighttpd/1.4 — HTTP 200"
        );
    }

    #[test]
    fn probes_a_live_http_server() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 256];
            let _ = stream.read(&mut request);
            let _ = stream.write_all(b"HTTP/1.0 200 OK\r\n\r\n<title>Amp 1</title>");
        });
        assert_eq!(
            probe(Ipv4Addr::LOCALHOST, port, "HTTP").as_deref(),
            Some("Amp 1 — HTTP 200")
        );
    }

    #[test]
    fn reads_ssh_banner() {
        assert_eq!(first_line("SSH-2.0-OpenSSH_9.6\r\n"), "SSH-2.0-OpenSSH_9.6");
    }

    #[test]
    fn builds_links() {
        let service = |port, name| Service {
            ip: Ipv4Addr::new(10, 0, 0, 5),
            hostname: String::new(),
            port,
            name,
            detail: String::new(),
            last_seen: Instant::now(),
        };
        assert_eq!(
            service(80, "HTTP").link().unwrap().url,
            "http://10.0.0.5:80"
        );
        assert_eq!(
            service(8080, "HTTP").link().unwrap().url,
            "http://10.0.0.5:8080"
        );
        assert_eq!(service(22, "SSH").link().unwrap().url, "ssh://10.0.0.5:22");
        assert_eq!(
            service(5900, "VNC").link().unwrap().url,
            "vnc://10.0.0.5:5900"
        );
        assert!(service(23, "Telnet").link().is_none());
    }
}
