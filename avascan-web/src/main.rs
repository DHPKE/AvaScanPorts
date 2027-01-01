//! AvaScan web edition: the AvaScan interface and engine for devices without a
//! desktop. It serves the same `ui/` folder as the desktop app and answers the
//! same commands, as `POST /api/<command>` with the arguments as a JSON object.
//!
//! It has no login of its own, so it listens on 127.0.0.1 by default: put it
//! behind a reverse proxy that does authentication and TLS.

mod resume;

use avascan_core::analyzer::Query;
use avascan_core::tools::{Kind, Outgoing, ToolConfig};
use avascan_core::{occupied, DhcpConfig, Engine, Previews, Tools, Transport};
use resume::Resume;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::error::Error;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Arc;
use tiny_http::{Method, Request, Server, StatusCode};

const DEFAULT_LISTEN: &str = "127.0.0.1:8090";
/// Command arguments are small; anything bigger is refused.
const MAX_BODY: u64 = 64 * 1024;
/// Requests handled at the same time; more wait in the queue.
const WORKERS: usize = 4;

/// The interface files, built into the program.
const FILES: [(&str, &[u8], &str); 19] = [
    (
        "index.html",
        include_bytes!("../../ui/index.html"),
        "text/html; charset=utf-8",
    ),
    (
        "app.js",
        include_bytes!("../../ui/app.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "analyzer.js",
        include_bytes!("../../ui/analyzer.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "sections.js",
        include_bytes!("../../ui/sections.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "tools.js",
        include_bytes!("../../ui/tools.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "apps.js",
        include_bytes!("../../ui/apps.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "clients.js",
        include_bytes!("../../ui/clients.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "opcua.js",
        include_bytes!("../../ui/opcua.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "player.js",
        include_bytes!("../../ui/player.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "ntp.js",
        include_bytes!("../../ui/ntp.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "table.js",
        include_bytes!("../../ui/table.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "overview.js",
        include_bytes!("../../ui/overview.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "inspector.js",
        include_bytes!("../../ui/inspector.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "dhcp.js",
        include_bytes!("../../ui/dhcp.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "dom.js",
        include_bytes!("../../ui/dom.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "update.js",
        include_bytes!("../../ui/update.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "web.js",
        include_bytes!("../../ui/web.js"),
        "text/javascript; charset=utf-8",
    ),
    (
        "styles.css",
        include_bytes!("../../ui/styles.css"),
        "text/css; charset=utf-8",
    ),
    ("icon.png", include_bytes!("../../ui/icon.png"), "image/png"),
];

struct App {
    engine: Engine,
    resume: Resume,
    tools: Tools,
    previews: Previews,
}

fn main() {
    let listen = match parse_args(std::env::args().skip(1)) {
        Ok(listen) => listen,
        Err(message) => {
            eprintln!("{message}");
            std::process::exit(2);
        }
    };
    let server = match Server::http(&listen) {
        Ok(server) => Arc::new(server),
        Err(err) => {
            eprintln!("Cannot listen on {listen}: {}", describe(&*err, &listen));
            std::process::exit(1);
        }
    };
    eprintln!("AvaScan web edition on http://{listen}/");
    // systemd names the service's folder; by hand it is the current one.
    let folder = PathBuf::from(std::env::var_os("STATE_DIRECTORY").unwrap_or_default());
    let app = Arc::new(App {
        engine: Engine::new(),
        resume: Resume::new(folder.join("scan.json")),
        tools: Tools::default(),
        previews: Previews::default(),
    });
    app.engine.load(&folder);
    let resuming = app.clone();
    std::thread::spawn(move || resuming.resume.run(&resuming.engine));
    let workers: Vec<_> = (0..WORKERS)
        .map(|_| {
            let (server, app) = (server.clone(), app.clone());
            std::thread::spawn(move || {
                for request in server.incoming_requests() {
                    handle(&app, request);
                }
            })
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
    }
}

/// Why the server cannot listen: a taken port with its owner, or the system's reason.
fn describe(error: &(dyn Error + 'static), listen: &str) -> String {
    let taken = error
        .downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::AddrInUse);
    let port = listen.rsplit(':').next().and_then(|port| port.parse().ok());
    match port {
        Some(port) if taken => occupied(Transport::Tcp, port, "AvaScan"),
        _ => error.to_string(),
    }
}

fn parse_args(mut args: impl Iterator<Item = String>) -> Result<String, String> {
    let mut listen = DEFAULT_LISTEN.to_string();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => listen = args.next().ok_or("--listen needs an address:port")?,
            "--help" | "-h" => {
                return Err(format!(
                    "Usage: avascan-web [--listen ADDRESS:PORT]   (default {DEFAULT_LISTEN})"
                ))
            }
            _ => return Err(format!("Unknown argument {arg}; see --help")),
        }
    }
    Ok(listen)
}

fn handle(app: &App, mut request: Request) {
    let path = request.url().split('?').next().unwrap_or("").to_string();
    let reply = match (request.method(), path.strip_prefix("/api/")) {
        (Method::Post, Some("analyzer_pcap")) => match read_args(&mut request) {
            Ok(_) => file_response(app.engine.packets_pcap()),
            Err(message) => json_response(400, &Value::String(message)),
        },
        (Method::Post, Some("preview_read")) => {
            match read_args(&mut request).and_then(|args| read_preview(app, &args)) {
                Ok(media) => media_response(media),
                Err(message) => json_response(400, &Value::String(message)),
            }
        }
        (Method::Post, Some(command)) => {
            let command = command.to_string();
            match read_args(&mut request) {
                Ok(args) => match run(app, &command, &args) {
                    Ok(value) => json_response(200, &value),
                    Err(message) => json_response(400, &Value::String(message)),
                },
                Err(message) => json_response(400, &Value::String(message)),
            }
        }
        (_, Some(_)) => json_response(405, &json!("Use POST")),
        (Method::Get | Method::Head, None) => static_file(&path),
        _ => json_response(405, &json!("Method not allowed")),
    };
    let _ = reply.send(request);
}

/// The JSON object in the body. Only `application/json` is accepted, so a web
/// page elsewhere cannot send commands with a plain form post.
fn read_args(request: &mut Request) -> Result<Map<String, Value>, String> {
    let is_json = request
        .headers()
        .iter()
        .any(|h| h.field.equiv("Content-Type") && h.value.as_str().starts_with("application/json"));
    if !is_json {
        return Err("Send the arguments as application/json".into());
    }
    let mut body = Vec::new();
    request
        .as_reader()
        .take(MAX_BODY + 1)
        .read_to_end(&mut body)
        .map_err(|e| e.to_string())?;
    if body.len() as u64 > MAX_BODY {
        return Err("Request too large".into());
    }
    if body.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_slice(&body) {
        Ok(Value::Object(args)) => Ok(args),
        Ok(_) => Err("The arguments must be a JSON object".into()),
        Err(err) => Err(format!("Invalid JSON: {err}")),
    }
}

/// The media that arrived for a preview.
fn read_preview(app: &App, args: &Map<String, Value>) -> Result<Vec<u8>, String> {
    app.previews.read(arg(args, "id")?, arg(args, "room")?)
}

/// Runs one of the desktop app's commands; the names and arguments are the same.
fn run(app: &App, command: &str, args: &Map<String, Value>) -> Result<Value, String> {
    let (engine, tools) = (&app.engine, &app.tools);
    match command {
        "interfaces" => to_json(engine.interfaces()),
        "start_scan" => {
            let name: String = arg(args, "interface")?;
            app.resume.start(engine, name, arg(args, "options")?)?;
            Ok(Value::Null)
        }
        "stop_scan" => {
            app.resume.stop(engine);
            Ok(Value::Null)
        }
        "clear_results" => {
            engine.clear();
            Ok(Value::Null)
        }
        "restore_results" => {
            engine.restore();
            Ok(Value::Null)
        }
        "save_known_good" => {
            engine.save_known_good()?;
            Ok(Value::Null)
        }
        "forget_known_good" => {
            engine.forget_known_good()?;
            Ok(Value::Null)
        }
        "restore_known_good" => {
            engine.restore_known_good()?;
            Ok(Value::Null)
        }
        "save_stream" => {
            engine.save_stream(&arg::<ToolConfig>(args, "check")?)?;
            Ok(Value::Null)
        }
        "remove_stream" => {
            let (protocol, address): (String, String) =
                (arg(args, "protocol")?, arg(args, "address")?);
            engine.remove_stream(&protocol, &address)?;
            Ok(Value::Null)
        }
        "start_dhcp" => {
            engine.start_dhcp(arg::<DhcpConfig>(args, "config")?)?;
            Ok(Value::Null)
        }
        "stop_dhcp" => {
            engine.stop_dhcp();
            Ok(Value::Null)
        }
        "snapshot" => {
            let mut snapshot = engine.snapshot();
            snapshot.tables.push(tools.local_ports());
            to_json(snapshot)
        }
        "analyzer_focus" => {
            engine.analyze(arg::<Option<Ipv4Addr>>(args, "ip")?);
            Ok(Value::Null)
        }
        "analyzer_pause" => {
            engine.pause_analysis(arg(args, "paused")?);
            Ok(Value::Null)
        }
        "analyzer_clear" => {
            engine.clear_packets();
            Ok(Value::Null)
        }
        "analyzer_packets" => to_json(engine.packets(&arg::<Query>(args, "query")?)),
        "analyzer_packet" => to_json(engine.packet(arg(args, "id")?)),
        "tool_start" => {
            tools.start(arg::<ToolConfig>(args, "config")?)?;
            Ok(Value::Null)
        }
        "tool_stop" => {
            tools.stop(arg::<Kind>(args, "kind")?);
            Ok(Value::Null)
        }
        "tool_send" => {
            tools.send(
                arg::<Kind>(args, "kind")?,
                arg::<Outgoing>(args, "message")?,
            )?;
            Ok(Value::Null)
        }
        "tool_request" => tools.request(arg::<Kind>(args, "kind")?, arg(args, "request")?),
        "tool_clear_log" => {
            tools.clear_log(arg(args, "kind")?);
            Ok(Value::Null)
        }
        "preview_open" => {
            let config = arg::<ToolConfig>(args, "config")?;
            to_json(app.previews.open(config, arg(args, "offer")?)?)
        }
        "preview_close" => {
            app.previews.close(arg(args, "id")?);
            Ok(Value::Null)
        }
        "tools" => Ok(json!({
            "running": tools.status(),
            "log": tools.log_since(arg(args, "since")?),
        })),
        _ => Err(format!("Unknown command {command}")),
    }
}

/// One argument; a missing one reads as `null`, which suits optional values.
fn arg<T: DeserializeOwned>(args: &Map<String, Value>, name: &str) -> Result<T, String> {
    let value = args.get(name).cloned().unwrap_or(Value::Null);
    serde_json::from_value(value).map_err(|e| format!("Argument {name}: {e}"))
}

fn to_json(value: impl Serialize) -> Result<Value, String> {
    serde_json::to_value(value).map_err(|e| e.to_string())
}

/// An answer, written here rather than by tiny_http to close the connection
/// after it. tiny_http can leave a new connection waiting while the ones it
/// serves stay open, and a browser that loads the interface opens several.
struct Reply {
    status: u16,
    headers: Vec<(&'static str, &'static str)>,
    body: Vec<u8>,
}

impl Reply {
    fn send(self, request: Request) -> io::Result<()> {
        let head_only = *request.method() == Method::Head;
        let mut writer = request.into_writer();
        writer.write_all(self.head().as_bytes())?;
        if !head_only {
            writer.write_all(&self.body)?;
        }
        writer.flush()
    }

    fn head(&self) -> String {
        let reason = StatusCode(self.status).default_reason_phrase();
        let length = self.body.len();
        let mut head = format!(
            "HTTP/1.1 {} {reason}\r\nConnection: close\r\nContent-Length: {length}\r\n",
            self.status
        );
        for (name, value) in &self.headers {
            head += &format!("{name}: {value}\r\n");
        }
        head + "\r\n"
    }
}

fn json_response(status: u16, value: &Value) -> Reply {
    Reply {
        status,
        headers: vec![
            ("Content-Type", "application/json"),
            ("Cache-Control", "no-store"),
        ],
        body: value.to_string().into_bytes(),
    }
}

/// A file to download, here the recorded packets.
fn file_response(contents: Vec<u8>) -> Reply {
    Reply {
        status: 200,
        headers: vec![
            ("Content-Type", "application/vnd.tcpdump.pcap"),
            ("Cache-Control", "no-store"),
        ],
        body: contents,
    }
}

/// Media for the preview window (see `Previews::read`).
fn media_response(media: Vec<u8>) -> Reply {
    Reply {
        status: 200,
        headers: vec![
            ("Content-Type", "application/octet-stream"),
            ("Cache-Control", "no-store"),
        ],
        body: media,
    }
}

fn static_file(path: &str) -> Reply {
    let name = match path.trim_start_matches('/') {
        "" => "index.html",
        name => name,
    };
    match FILES.iter().find(|(file, _, _)| *file == name) {
        Some((file, bytes, mime)) => Reply {
            status: 200,
            headers: vec![
                ("Content-Type", mime),
                ("Cache-Control", "no-cache"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
            ],
            body: if *file == "index.html" {
                mark_web(bytes)
            } else {
                bytes.to_vec()
            },
        },
        None => Reply {
            status: 404,
            headers: vec![("Content-Type", "text/plain")],
            body: b"Not found".to_vec(),
        },
    }
}

/// Tells the interface to talk to this server (see `ui/web.js`).
fn mark_web(index: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(index)
        .replacen(
            "<head>",
            "<head>\n  <meta name=\"avascan-backend\" content=\"web\">",
            1,
        )
        .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => unreachable!(),
        }
    }

    #[test]
    fn reads_arguments() {
        let a = args(json!({ "since": 7, "ip": "10.0.0.5" }));
        assert_eq!(arg::<u64>(&a, "since").unwrap(), 7);
        assert_eq!(
            arg::<Option<Ipv4Addr>>(&a, "ip").unwrap(),
            Some(Ipv4Addr::new(10, 0, 0, 5))
        );
        assert_eq!(arg::<Option<Ipv4Addr>>(&a, "missing").unwrap(), None);
        assert!(arg::<u64>(&a, "missing").is_err());
        assert!(arg::<u64>(&a, "ip").is_err());
    }

    #[test]
    fn runs_commands() {
        let file = std::env::temp_dir().join(format!("avascan-web-{}.json", std::process::id()));
        let app = App {
            engine: Engine::new(),
            resume: Resume::new(file),
            tools: Tools::default(),
            previews: Previews::default(),
        };
        assert!(run(&app, "interfaces", &Map::new()).unwrap().is_array());
        assert!(run(&app, "snapshot", &Map::new()).unwrap().is_object());
        let update = run(&app, "tools", &args(json!({ "since": 0 }))).unwrap();
        assert!(update["running"].is_array() && update["log"].is_array());
        assert!(run(&app, "restore_results", &Map::new()).is_ok());
        assert!(run(&app, "save_known_good", &Map::new()).is_err());
        assert!(run(&app, "restore_known_good", &Map::new()).is_ok());
        let address = "rtsp://10.0.0.5/cam1";
        let check = args(json!({ "check": { "kind": "rtsp-client", "port": 0, "host": address } }));
        assert!(run(&app, "save_stream", &check).is_ok());
        let saved = args(json!({ "protocol": "RTSP", "address": address }));
        assert!(run(&app, "remove_stream", &saved).is_ok());
        let kind = args(json!({ "kind": "mqtt-broker" }));
        assert!(run(&app, "tool_clear_log", &kind).is_ok());
        assert!(run(&app, "tool_clear_log", &Map::new()).is_err());
        assert!(run(&app, "start_scan", &args(json!({ "interface": "nope0" }))).is_err());
        let request = args(json!({ "kind": "opcua-client", "request": { "op": "browse" } }));
        assert!(run(&app, "tool_request", &request).is_err());
        assert!(run(&app, "open_link", &Map::new()).is_err());
        assert!(run(&app, "rm -rf", &Map::new()).is_err());
    }

    #[test]
    fn serves_only_the_interface_files() {
        assert_eq!(static_file("/").status, 200);
        assert!(String::from_utf8(mark_web(FILES[0].1))
            .unwrap()
            .contains("avascan-backend"));
        assert_eq!(static_file("/app.js").status, 200);
        assert_eq!(static_file("/apps.js").status, 200);
        assert_eq!(static_file("/opcua.js").status, 200);
        // Every module the interface imports is there.
        for (_, bytes, _) in FILES.iter().filter(|(name, ..)| name.ends_with(".js")) {
            for import in String::from_utf8_lossy(bytes).split("from \"./").skip(1) {
                let name = import.split('"').next().unwrap();
                assert_eq!(static_file(name).status, 200, "{name}");
            }
        }
        assert_eq!(static_file("/preview.js").status, 404);
        assert_eq!(static_file("/../Cargo.toml").status, 404);
    }

    #[test]
    fn closes_the_connection_after_an_answer() {
        let head = json_response(400, &json!("no")).head();
        assert!(head.starts_with("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n"));
        assert!(head.contains("Content-Length: 4\r\n") && head.ends_with("\r\n\r\n"));
    }

    #[test]
    fn parses_arguments() {
        let parse = |a: &[&str]| parse_args(a.iter().map(|s| s.to_string()));
        assert_eq!(parse(&[]).unwrap(), DEFAULT_LISTEN);
        assert_eq!(parse(&["--listen", "0.0.0.0:80"]).unwrap(), "0.0.0.0:80");
        assert!(parse(&["--listen"]).is_err());
        assert!(parse(&["--bogus"]).is_err());
    }
}
