//! Service discovery on known hosts: which management and control ports are
//! open, and what answers on them (HTTP page titles, SSH banners, NTP servers).

use super::{sdvoe, Ctx};
use crate::limits::{self, Capped};
use crate::names::NameSource;
use crate::protocols::{live, ntp, rtmp, srt};
use crate::records::Service;
use crate::util::unescape;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};
use url::{Position, Url};

/// Ports probed on every host, TCP except for NTP and SRT, with the service conventionally found there.
pub const PORTS: &[(u16, &str)] = &[
    (21, "FTP"),
    (22, "SSH"),
    (23, "Telnet"),
    (80, "HTTP"),
    (ntp::PORT, "NTP"),
    (443, "HTTPS"),
    (554, "RTSP"),
    (1319, "AMX ICSP"),
    (1710, "Q-SYS QRC"),
    (1883, "MQTT"),
    (rtmp::PORT, "RTMP"),
    (2202, "Shure Control"),
    (3040, "WATCHOUT"),
    (3389, "RDP"),
    (3804, "HiQnet"),
    (crate::pjlink::PORT, "PJLink"),
    (5343, "Stream Deck Dock"),
    (5900, "VNC"),
    (5960, "NDI"),
    (6970, sdvoe::API),
    (6980, sdvoe::API),
    (8000, "HTTP"),
    (8080, "HTTP"),
    (8443, "HTTPS"),
    (8554, "RTSP"),
    (MEDIAMTX_HLS, "HTTP"),
    (MEDIAMTX_WEBRTC, "HTTP"),
    (8890, "SRT"),
    (9090, "HTTP"),
    (10080, "SRT"),
    (10055, "Bose ControlSpace"),
    (41794, "Crestron CIP"),
    (49280, "Yamaha RCP"),
    (51325, "A&H dLive"),
    (53000, "QLab"),
];

/// Where the MediaMTX server offers streams to players and browsers.
const MEDIAMTX_HLS: u16 = 8888;
const MEDIAMTX_WEBRTC: u16 = 8889;

const CONNECT_TIMEOUT: Duration = Duration::from_millis(400);
const READ_TIMEOUT: Duration = Duration::from_millis(1500);
/// Longest a service may take to identify itself, however slowly it trickles bytes.
const BANNER_DEADLINE: Duration = Duration::from_secs(4);
const MAX_BANNER: usize = 16 * 1024;
/// Most scripts of a web page that are read, and most of each.
const MAX_SCRIPTS: usize = 8;
const MAX_SCRIPT: usize = 512 * 1024;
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
                        Some(answer) => record(ctx, ip, port, name, answer),
                        None => forget(ctx, ip, port),
                    }
                }
            });
        }
    });
}

/// What a service said about itself.
#[derive(Debug, Default, PartialEq, Eq)]
struct Answer {
    detail: String,
    /// The title of its web page, when that names the device.
    page_name: Option<String>,
    /// The streaming protocols it speaks.
    streams: Vec<&'static str>,
}

/// The service conventionally found on a probed port.
pub fn service_name(port: u16) -> &'static str {
    let known = PORTS.iter().find(|(number, _)| *number == port);
    known.map_or("", |(_, name)| name)
}

/// Asks for the time, twice as a datagram can get lost.
fn probe_ntp(ip: Ipv4Addr) -> Option<Answer> {
    let reply = (0..2).find_map(|_| ntp::ask(ip, CONNECT_TIMEOUT).ok())?;
    let detail = match reply {
        ntp::Reply::Answered(answer) => answer.source(),
        ntp::Reply::Refused(code) => format!("Refuses to answer ({code})"),
    };
    Some(Answer {
        detail,
        ..Default::default()
    })
}

/// Asks for a connection like an SRT caller, without completing it.
fn probe_srt(ip: Ipv4Addr, port: u16) -> Option<Answer> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((ip, port)).ok()?;
    socket.set_read_timeout(Some(CONNECT_TIMEOUT)).ok()?;
    let caller = srt::Caller {
        socket: rand::random::<u32>() >> 2 | 1,
        sequence: 0,
        latency: 0,
        stream_id: String::new(),
    };
    let mut buf = [0; 2048];
    // Twice, as a datagram can get lost.
    (0..2).find_map(|_| {
        socket.send(&caller.induction()).ok()?;
        let len = socket.recv(&mut buf).ok()?;
        let answer = srt::parse(&buf[..len]);
        matches!(answer, Some(srt::Packet::Handshake(h)) if h.answer).then(|| Answer {
            streams: vec![live::SRT],
            ..Default::default()
        })
    })
}

/// Shakes hands like an RTMP client, which a server answers in kind.
fn rtmp_answer(stream: &mut TcpStream) -> io::Result<Answer> {
    let mut hello = vec![3];
    hello.resize(1 + rtmp::HANDSHAKE, 0);
    stream.write_all(&hello)?;
    let mut answer = vec![0; 1 + rtmp::HANDSHAKE];
    stream.read_exact(&mut answer)?;
    Ok(Answer {
        streams: if answer[0] == 3 {
            vec![live::RTMP]
        } else {
            Vec::new()
        },
        ..Default::default()
    })
}

pub fn connect(ip: Ipv4Addr, port: u16) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), CONNECT_TIMEOUT)?;
    stream.set_read_timeout(Some(READ_TIMEOUT))?;
    stream.set_write_timeout(Some(READ_TIMEOUT))?;
    Ok(stream)
}

/// The response to a request for `path`, at most `limit` bytes of it.
fn http_get(stream: &mut TcpStream, ip: Ipv4Addr, path: &str, limit: usize) -> io::Result<String> {
    let request = format!("GET {path} HTTP/1.0\r\nHost: {ip}\r\nUser-Agent: AvaScan\r\n\r\n");
    stream.write_all(request.as_bytes())?;
    Ok(read_some(stream, limit))
}

/// Connects to the port and, for text protocols, reads what identifies the service.
fn probe(ip: Ipv4Addr, port: u16, name: &str) -> Option<Answer> {
    if port == ntp::PORT {
        return probe_ntp(ip);
    }
    if name == live::SRT {
        return probe_srt(ip, port);
    }
    if name == sdvoe::API {
        return sdvoe::Session::open(ip, port).map(|_| Answer::default());
    }
    let mut stream = connect(ip, port).ok()?;
    let answer = match name {
        "HTTP" => http_get(&mut stream, ip, "/", MAX_BANNER)
            .ok()
            .map(|response| Answer {
                streams: page_streams(ip, port, &response),
                ..http_answer(&response)
            }),
        "RTSP" => {
            let request = "OPTIONS * RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: AvaScan\r\n\r\n";
            stream
                .write_all(request.as_bytes())
                .ok()
                .map(|_| rtsp_answer(&read_some(&mut stream, MAX_BANNER)))
        }
        live::RTMP => rtmp_answer(&mut stream).ok(),
        "SSH" | "FTP" | "Telnet" => Some(Answer {
            detail: first_line(&read_some(&mut stream, MAX_BANNER)),
            ..Default::default()
        }),
        _ => None,
    };
    Some(answer.unwrap_or_default())
}

fn record(ctx: &Ctx, ip: Ipv4Addr, port: u16, name: &'static str, answer: Answer) {
    if name == sdvoe::API {
        sdvoe::list_devices_in_background(ctx, ip, port);
    }
    let mut state = ctx.inventory.lock();
    if !state.services.admits(&(ip, port)) {
        return;
    }
    if let Some(page_name) = &answer.page_name {
        state.learn_name(ip, NameSource::WebPage, page_name);
    }
    let (device, given_name) = match state.hosts.get(&ip) {
        Some(host) => (
            host.display_name(),
            host.names.best().unwrap_or_default().to_string(),
        ),
        None => Default::default(),
    };
    let service = Service {
        ip,
        device,
        port,
        name,
        detail: answer.detail,
        streams: answer.streams,
        last_seen: Instant::now(),
    };
    if !state.services.contains_key(&(ip, port)) {
        state.log("Info", format!("{name} open on {ip}:{port}"));
    }
    let link = service.link();
    state.services.insert((ip, port), service);
    if let Some(vendor) = crate::protocols::vendor::tcp(port) {
        crate::ingest::vendor_device(
            &mut state,
            vendor.name,
            Some(ip),
            ip.to_string(),
            &given_name,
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
fn read_some(stream: &mut TcpStream, limit: usize) -> String {
    let deadline = Instant::now() + BANNER_DEADLINE;
    let mut received = Vec::new();
    let mut chunk = [0u8; 2048];
    while received.len() < limit && Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => received.extend_from_slice(&chunk[..n]),
        }
    }
    received.truncate(limit);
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

/// The value of a header in an HTTP or RTSP response.
fn header(head: &str, name: &str) -> Option<String> {
    head.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_string())
}

/// The server software, when an RTSP server names it.
fn rtsp_answer(response: &str) -> Answer {
    Answer {
        detail: limits::text(header(response, "Server").unwrap_or_default()),
        page_name: None,
        streams: if response.starts_with("RTSP/") {
            vec![live::RTSP]
        } else {
            Vec::new()
        },
    }
}

/// The head and body of an HTTP response.
fn split_response(response: &str) -> (&str, &str) {
    response.split_once("\r\n\r\n").unwrap_or((response, ""))
}

/// Summarises an HTTP response as "page title — server — status".
fn http_answer(response: &str) -> Answer {
    let (head, body) = split_response(response);
    let server = header(head, "Server");
    let title = html_title(body);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or_default();
    // The title of an error page names the error, not the device.
    let page_name = title
        .clone()
        .filter(|title| status == "200" && !is_generic_title(title));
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
    Answer {
        detail: limits::text(summary),
        page_name,
        ..Default::default()
    }
}

/// The streaming protocols of a web server, by its start page and the scripts
/// that page loads, as players often keep their addresses there.
fn page_streams(ip: Ipv4Addr, port: u16, response: &str) -> Vec<&'static str> {
    let (head, page) = split_response(response);
    let mut streams = web_streams(port, header(head, "Server").as_deref(), page);
    let Ok(start) = Url::parse(&format!("http://{ip}:{port}/")) else {
        return streams;
    };
    let mut scripts = Vec::new();
    add_scripts(&mut scripts, &start, page);
    let mut next = 0;
    while let Some(script) = scripts.get(next).cloned() {
        next += 1;
        let path = &script[Position::BeforePath..Position::AfterQuery];
        let response =
            connect(ip, port).and_then(|mut stream| http_get(&mut stream, ip, path, MAX_SCRIPT));
        let Ok(response) = response else { break };
        let (_, code) = split_response(&response);
        for protocol in web_streams(port, None, code) {
            if !streams.contains(&protocol) {
                streams.push(protocol);
            }
        }
        add_scripts(&mut scripts, &script, code);
    }
    streams
}

/// Adds the scripts of the same server that a page or script at `base` names.
fn add_scripts(scripts: &mut Vec<Url>, base: &Url, text: &str) {
    for name in text.split(['"', '\'']) {
        if scripts.len() == MAX_SCRIPTS {
            return;
        }
        let path = name.split('?').next().unwrap_or_default();
        if !path.ends_with(".js") {
            continue;
        }
        if let Ok(script) = base.join(name) {
            if script.origin() == base.origin() && !scripts.contains(&script) {
                scripts.push(script);
            }
        }
    }
}

/// The streaming protocols a web server gives away: by a page or script that
/// plays them, or by being MediaMTX. Others only show with a stream's address.
fn web_streams(port: u16, server: Option<&str>, body: &str) -> Vec<&'static str> {
    let is_mediamtx = server == Some("mediamtx");
    [
        (live::HLS, ".m3u8", MEDIAMTX_HLS),
        (live::WEBRTC, "whep", MEDIAMTX_WEBRTC),
    ]
    .into_iter()
    .filter(|(_, sign, usual)| body.contains(sign) || is_mediamtx && port == *usual)
    .map(|(protocol, ..)| protocol)
    .collect()
}

/// Whether a page title could belong to any device.
fn is_generic_title(title: &str) -> bool {
    const TITLES: &[&str] = &[
        "login",
        "log in",
        "sign in",
        "home",
        "index",
        "main",
        "status",
        "welcome",
        "document",
        "untitled",
        "untitled document",
        "web server",
        "webserver",
        "web interface",
        "iis windows",
        "iis windows server",
    ];
    const BEGINNINGS: &[&str] = &[
        "index of",
        "directory listing",
        "error",
        "loading",
        "redirect",
        "please wait",
        "welcome to nginx",
        "test page",
        "apache2",
    ];
    let title = title.to_lowercase();
    TITLES.contains(&title.as_str()) || BEGINNINGS.iter().any(|b| title.starts_with(b))
}

fn html_title(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title>")?;
    let title = unescape(&body[open_end..close])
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
            http_answer(response),
            Answer {
                detail: "Stagebox A — lighttpd/1.4 — HTTP 200".into(),
                page_name: Some("Stagebox A".into()),
                ..Default::default()
            }
        );
    }

    #[test]
    fn takes_names_only_from_pages_that_give_one() {
        let name = |status, title| {
            http_answer(&format!(
                "HTTP/1.1 {status} X\r\n\r\n<title>{title}</title>"
            ))
            .page_name
        };
        assert_eq!(name(200, "Q&amp;A Mixer").as_deref(), Some("Q&A Mixer"));
        assert_eq!(name(404, "Not Found"), None);
        assert_eq!(name(200, "Login"), None);
        assert_eq!(name(200, "Welcome to nginx!"), None);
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
            probe(Ipv4Addr::LOCALHOST, port, "HTTP").map(|a| a.detail),
            Some("Amp 1 — HTTP 200".into())
        );
    }

    #[test]
    fn reads_ssh_banner() {
        assert_eq!(first_line("SSH-2.0-OpenSSH_9.6\r\n"), "SSH-2.0-OpenSSH_9.6");
    }

    #[test]
    fn finds_web_servers_with_streams() {
        let page = "<video src=\"live/index.m3u8\"></video>";
        assert_eq!(web_streams(8080, None, page), [live::HLS]);
        let mediamtx = |port| web_streams(port, Some("mediamtx"), "404 page not found");
        assert_eq!(mediamtx(8889), [live::WEBRTC]);
        assert!(mediamtx(8080).is_empty());
        assert!(web_streams(8888, Some("nginx"), "Welcome").is_empty());
    }

    #[test]
    fn finds_streams_in_the_scripts_of_a_page() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut request = [0; 512];
                let len = stream.read(&mut request).unwrap();
                let request = String::from_utf8_lossy(&request[..len]);
                let body = match request.split(' ').nth(1).unwrap() {
                    "/" => "<script type=\"module\" src=\"/js/site.js?v=2\"></script>",
                    "/js/site.js?v=2" => {
                        "import {play} from './player.js'; import '//other.example/x.js'"
                    }
                    "/js/player.js" => "fetch(`/rtc/${id}/whep`)",
                    path => panic!("asked for {path}"),
                };
                let _ = write!(stream, "HTTP/1.0 200 OK\r\n\r\n{body}");
            }
        });
        let answer = probe(Ipv4Addr::LOCALHOST, port, "HTTP").unwrap();
        assert_eq!(answer.streams, [live::WEBRTC]);
    }

    #[test]
    fn recognises_streaming_servers_by_their_answer() {
        use crate::tools::{Kind, ToolConfig, Tools};
        let tools = Tools::default();
        let host = Ipv4Addr::LOCALHOST;
        for (kind, name) in [
            (Kind::RtspServer, "RTSP"),
            (Kind::RtmpServer, "RTMP"),
            (Kind::SrtServer, "SRT"),
        ] {
            let port = crate::tools::tests::free_port();
            assert!(probe(host, port, name).is_none());
            tools.start(ToolConfig::new(kind, port)).unwrap();
            assert_eq!(probe(host, port, name).unwrap().streams, [name]);
        }
    }

    #[test]
    fn builds_links() {
        let service = |port, name| Service {
            ip: Ipv4Addr::new(10, 0, 0, 5),
            device: String::new(),
            port,
            name,
            detail: String::new(),
            streams: Vec::new(),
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
