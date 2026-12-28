//! Network test tools: servers that log what they receive and clients that
//! connect anywhere, all sending what the user types.
//!
//! Every tool runs on its own thread and polls non-blocking sockets, so it
//! notices a stop request or a message to send within a few milliseconds.

mod files;
mod http_client;
mod http_server;
mod iperf;
mod log;
mod modbus;
mod mqtt;
mod ntp;
mod opcua;
mod osc;
mod pjlink;
pub mod preview;
mod snmp_traps;
pub(crate) mod stream;
mod syslog;
mod tcp;
mod test_image;
mod tftp;
mod udp;
mod websocket;

pub use log::LogEntry;

use crate::inventory::Table;
use crate::records::LocalPort;
use crate::sockets::{self, Transport};
use base64::prelude::{Engine, BASE64_STANDARD};
use log::Log;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Display;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long a tool's loop waits when there is nothing to do.
const IDLE: Duration = Duration::from_millis(20);
/// How long the interface waits for a tool to answer a request.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the list of local ports is shown before it is read again.
const PORTS_REFRESH: Duration = Duration::from_secs(3);
/// Most peers a tool lists; datagram senders can forge any number of addresses.
const MAX_PEERS: usize = 256;

/// The available tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    TcpServer,
    UdpServer,
    WebsocketServer,
    MqttBroker,
    HttpServer,
    Iperf3Server,
    Iperf3Client,
    Osc,
    Syslog,
    TftpServer,
    SnmpTraps,
    NtpServer,
    NtpClient,
    TcpClient,
    UdpClient,
    WebsocketClient,
    MqttClient,
    HttpClient,
    PjlinkClient,
    RtspClient,
    RtmpClient,
    HlsClient,
    SrtClient,
    WebrtcClient,
    MpegTsClient,
    OmtClient,
    NdiClient,
    RtspServer,
    RtmpServer,
    HlsServer,
    SrtServer,
    WebrtcServer,
    MpegTsServer,
    ModbusServer,
    ModbusClient,
    OpcuaServer,
    OpcuaClient,
}

impl Kind {
    /// Whether the tool answers requests (see [`Tools::request`]).
    fn answers_requests(self) -> bool {
        matches!(self, Self::OpcuaClient | Self::NtpClient)
    }

    /// The name of a server and what it opens its port for. Clients use any free port.
    fn server(self) -> Option<(&'static str, Transport)> {
        use Transport::{Tcp, Udp};
        Some(match self {
            Self::TcpServer => ("TCP Server", Tcp),
            Self::UdpServer => ("UDP Server", Udp),
            Self::WebsocketServer => ("WebSocket Server", Tcp),
            Self::MqttBroker => ("MQTT Broker", Tcp),
            Self::HttpServer => ("HTTP Server", Tcp),
            Self::Iperf3Server => ("iPerf3 Server", Tcp),
            Self::Osc => ("OSC", Udp),
            Self::Syslog => ("Syslog", Udp),
            Self::TftpServer => ("TFTP Server", Udp),
            Self::SnmpTraps => ("SNMP Traps", Udp),
            Self::NtpServer => ("NTP Server", Udp),
            Self::RtspServer => ("RTSP Test Image", Tcp),
            Self::RtmpServer => ("RTMP Test Image", Tcp),
            Self::HlsServer => ("HLS Test Image", Tcp),
            Self::SrtServer => ("SRT Test Image", Udp),
            Self::WebrtcServer => ("WebRTC Test Image", Tcp),
            Self::ModbusServer => ("Modbus TCP Server", Tcp),
            Self::OpcuaServer => ("OPC UA Server", Tcp),
            _ => return None,
        })
    }
}

/// Settings of a tool, chosen in the interface.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolConfig {
    pub kind: Kind,
    pub port: u16,
    /// Remote host for clients (a WebSocket client may add a path: `host/path`);
    /// the full address for the stream clients and the MPEG-TS test image, which
    /// leave `port` at 0; any number of servers, or none, for the NTP client.
    #[serde(default)]
    pub host: String,
    /// Folder served by the HTTP and TFTP servers.
    #[serde(default)]
    pub folder: String,
    /// User name for the MQTT, HTTP and stream clients.
    #[serde(default)]
    pub username: String,
    /// Password for the MQTT, HTTP, PJLink and stream clients; never sent back to the interface.
    #[serde(default, skip_serializing)]
    pub password: String,
    /// Stream key for the RTMP client and stream ID for the SRT client; never sent back either.
    #[serde(default, skip_serializing)]
    pub stream_key: String,
}

#[cfg(test)]
impl ToolConfig {
    pub(crate) fn new(kind: Kind, port: u16) -> Self {
        Self {
            kind,
            port,
            host: String::new(),
            folder: String::new(),
            username: String::new(),
            password: String::new(),
            stream_key: String::new(),
        }
    }
}

/// Something the user wants to send.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Outgoing {
    /// Peer to send to; empty sends to every connected peer. For OSC, `host:port`.
    #[serde(default)]
    pub target: String,
    /// MQTT topic, OSC address or HTTP path.
    #[serde(default)]
    pub address: String,
    pub data: String,
    /// `data` is hexadecimal bytes rather than text.
    #[serde(default)]
    pub hex: bool,
}

/// Where a tool sends its answer to a request.
pub type Reply = Sender<Result<Value, String>>;

/// A message on its way to a tool's thread.
#[derive(Debug, Clone)]
pub struct Message {
    pub target: Option<String>,
    pub address: String,
    pub data: Vec<u8>,
    /// Set for a request: `data` holds its JSON, and the answer goes here.
    pub reply: Option<Reply>,
}

impl Message {
    /// Whether the message is meant for `peer`.
    fn is_for(&self, peer: &impl Display) -> bool {
        self.target.as_ref().is_none_or(|t| *t == peer.to_string())
    }
}

/// A running tool, as shown in the interface.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolStatus {
    #[serde(flatten)]
    pub config: ToolConfig,
    pub peers: Vec<String>,
}

/// Running tools and their shared log.
#[derive(Default)]
pub struct Tools {
    running: Mutex<BTreeMap<Kind, Handle>>,
    log: Arc<Log>,
    /// The local ports read last, and when.
    ports: Mutex<Option<(Instant, Vec<LocalPort>)>>,
}

struct Handle {
    config: ToolConfig,
    shared: Arc<Shared>,
    outbox: Sender<Message>,
    thread: JoinHandle<()>,
}

/// State shared between a tool's thread and the controller.
struct Shared {
    kind: Kind,
    stop: AtomicBool,
    finished: AtomicBool,
    peers: Mutex<BTreeSet<String>>,
    log: Arc<Log>,
}

/// Starts a tool's loop once its socket is open.
type Runner = Box<dyn FnOnce(Ctx) + Send>;

impl Tools {
    /// Starts a tool on its own thread, once that thread has opened its socket.
    ///
    /// Opening there keeps tools built on an async runtime (OPC UA) clear of the
    /// caller's: Tauri runs commands on its own runtime, which cannot be blocked on.
    pub fn start(&self, config: ToolConfig) -> Result<(), String> {
        let mut running = self.lock();
        prune(&mut running);
        if running.contains_key(&config.kind) {
            return Err("Already running".into());
        }
        let shared = Arc::new(Shared {
            kind: config.kind,
            stop: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            peers: Mutex::default(),
            log: self.log.clone(),
        });
        let (outbox, inbox) = mpsc::channel();
        let ctx = Ctx {
            shared: shared.clone(),
            inbox: Mutex::new(inbox),
        };
        let (opened, open_result) = mpsc::channel();
        let tool = config.clone();
        let thread = std::thread::Builder::new()
            .name(format!("avascan-{:?}", config.kind))
            .spawn(move || {
                let shared = ctx.shared.clone();
                match open(&tool) {
                    Ok(runner) => {
                        ctx.info(match tool.port {
                            0 => "Started".to_string(),
                            port => format!("Started on port {port}"),
                        });
                        let _ = opened.send(Ok(()));
                        runner(ctx);
                    }
                    Err(e) => {
                        let _ = opened.send(Err(e));
                    }
                }
                shared.finished.store(true, Ordering::Relaxed);
            })
            .map_err(|e| e.to_string())?;
        let result = open_result
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("The tool failed while starting")));
        if let Err(e) = result {
            let _ = thread.join();
            return Err(describe_error(&e, &config, &running));
        }
        running.insert(
            config.kind,
            Handle {
                config,
                shared,
                outbox,
                thread,
            },
        );
        Ok(())
    }

    /// Stops a tool and waits for it to close its sockets.
    pub fn stop(&self, kind: Kind) {
        let handle = self.lock().remove(&kind);
        if let Some(handle) = handle {
            handle.shared.stop.store(true, Ordering::Relaxed);
            let _ = handle.thread.join();
            self.log.add(kind, log::INFO, "", "Stopped".into(), &[]);
        }
    }

    /// Hands a message to a running tool.
    pub fn send(&self, kind: Kind, outgoing: Outgoing) -> Result<(), String> {
        let data = if outgoing.hex {
            parse_hex(&outgoing.data)?
        } else {
            outgoing.data.into_bytes()
        };
        let message = Message {
            target: Some(outgoing.target).filter(|t| !t.is_empty()),
            address: outgoing.address,
            data,
            reply: None,
        };
        self.deliver(kind, message)
    }

    /// Asks a running tool for data the interface shows outside the log, such as
    /// the children of an OPC UA node or the NTP servers found, and waits for the answer.
    pub fn request(&self, kind: Kind, request: Value) -> Result<Value, String> {
        if !kind.answers_requests() {
            return Err("This tool takes no requests".into());
        }
        let (reply, answer) = mpsc::channel();
        let message = Message {
            target: None,
            address: String::new(),
            data: request.to_string().into_bytes(),
            reply: Some(reply),
        };
        self.deliver(kind, message)?;
        answer
            .recv_timeout(REQUEST_TIMEOUT)
            .unwrap_or_else(|_| Err("The tool did not answer".into()))
    }

    fn deliver(&self, kind: Kind, message: Message) -> Result<(), String> {
        let running = self.lock();
        let handle = running.get(&kind).ok_or("Not running")?;
        handle
            .outbox
            .send(message)
            .map_err(|_| "Not running".into())
    }

    /// Running tools with their connected peers.
    pub fn status(&self) -> Vec<ToolStatus> {
        let mut running = self.lock();
        prune(&mut running);
        running
            .values()
            .map(|h| ToolStatus {
                config: h.config.clone(),
                peers: lock(&h.shared.peers).iter().cloned().collect(),
            })
            .collect()
    }

    /// The ports of this computer in use, by AvaScan's servers and everything else.
    pub fn local_ports(&self) -> Table {
        let running = self.lock();
        let mut read = lock(&self.ports);
        if read
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() > PORTS_REFRESH)
        {
            *read = Some((Instant::now(), sockets::local_ports().unwrap_or_default()));
        }
        let ports = read.iter_mut().flat_map(|(_, ports)| ports);
        let rows = ports.map(|p| {
            if let Some(name) = server_on(&running, p.transport, p.port).filter(|_| p.own) {
                p.used_by = format!("AvaScan: {name}");
            }
            ((p.port, p.transport, p.used_by.clone()), &*p)
        });
        Table::new("local-ports", "Local Ports", rows, Instant::now())
    }

    /// Log entries after `seq`.
    pub fn log_since(&self, seq: u64) -> Vec<LogEntry> {
        self.log.since(seq)
    }

    pub fn clear_log(&self, kind: Kind) {
        self.log.clear(kind);
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<Kind, Handle>> {
        lock(&self.running)
    }
}

impl Drop for Tools {
    fn drop(&mut self) {
        let kinds: Vec<Kind> = self.lock().keys().copied().collect();
        for kind in kinds {
            self.stop(kind);
        }
    }
}

/// Forgets tools whose loop ended by itself, such as a client whose peer hung up.
fn prune(running: &mut BTreeMap<Kind, Handle>) {
    running.retain(|_, h| !h.shared.finished.load(Ordering::Relaxed));
}

fn open(config: &ToolConfig) -> io::Result<Runner> {
    match config.kind {
        Kind::TcpServer => tcp::server(config),
        Kind::TcpClient => tcp::client(config),
        Kind::UdpServer => udp::server(config),
        Kind::UdpClient => udp::client(config),
        Kind::WebsocketServer => websocket::server(config),
        Kind::WebsocketClient => websocket::client(config),
        Kind::MqttBroker => mqtt::broker(config),
        Kind::MqttClient => mqtt::client(config),
        Kind::HttpServer => http_server::server(config),
        Kind::HttpClient => http_client::client(config),
        Kind::PjlinkClient => pjlink::client(config),
        Kind::RtspClient
        | Kind::RtmpClient
        | Kind::HlsClient
        | Kind::SrtClient
        | Kind::WebrtcClient
        | Kind::MpegTsClient
        | Kind::OmtClient
        | Kind::NdiClient => stream::client(config),
        Kind::RtspServer => test_image::rtsp::server(config),
        Kind::RtmpServer => test_image::rtmp::server(config),
        Kind::HlsServer => test_image::hls::server(config),
        Kind::SrtServer => test_image::srt::server(config),
        Kind::WebrtcServer => test_image::webrtc::server(config),
        Kind::MpegTsServer => test_image::mpegts::sender(config),
        Kind::Iperf3Server => iperf::server(config),
        Kind::Iperf3Client => iperf::client(config),
        Kind::Osc => osc::endpoint(config),
        Kind::Syslog => syslog::receiver(config),
        Kind::TftpServer => tftp::server(config),
        Kind::SnmpTraps => snmp_traps::receiver(config),
        Kind::NtpServer => ntp::server(config),
        Kind::NtpClient => ntp::client(config),
        Kind::ModbusServer => modbus::server(config),
        Kind::ModbusClient => modbus::client(config),
        Kind::OpcuaServer => opcua::server(config),
        Kind::OpcuaClient => opcua::client(config),
    }
}

/// The running server that has a port, if it is one of AvaScan's.
fn server_on(
    running: &BTreeMap<Kind, Handle>,
    transport: Transport,
    port: u16,
) -> Option<&'static str> {
    running
        .values()
        .filter(|h| h.config.port == port)
        .filter_map(|h| h.config.kind.server())
        .find_map(|(name, opens)| (opens == transport).then_some(name))
}

fn describe_error(
    error: &io::Error,
    config: &ToolConfig,
    running: &BTreeMap<Kind, Handle>,
) -> String {
    let port = config.port;
    match (error.kind(), config.kind.server()) {
        (io::ErrorKind::AddrInUse, Some((_, transport))) => {
            let ours = server_on(running, transport, port)
                .map_or(sockets::OWN.into(), |name| format!("AvaScan's {name}"));
            let problem = sockets::occupied(transport, port, &ours);
            format!("{problem}. Stop it, or choose another port.")
        }
        (io::ErrorKind::PermissionDenied, Some(_)) => {
            format!("Port {port} needs administrator rights, or choose a port above 1023")
        }
        _ => error.to_string(),
    }
}

/// The value of an HTTP or RTSP `Authorization` header for basic authentication.
fn basic_login(username: &str, password: &str) -> String {
    let login = format!("{username}:{password}");
    format!("Basic {}", BASE64_STANDARD.encode(login))
}

fn parse_hex(text: &str) -> Result<Vec<u8>, String> {
    let digits: String = text
        .chars()
        .filter(|c| !c.is_whitespace() && !matches!(c, ':' | '-' | ','))
        .collect();
    let digits = digits.strip_prefix("0x").unwrap_or(&digits);
    if !digits.len().is_multiple_of(2) {
        return Err("Hex data needs two digits per byte".into());
    }
    (0..digits.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&digits[i..i + 2], 16)
                .map_err(|_| format!("Not hex: {}", &digits[i..i + 2]))
        })
        .collect()
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// What a tool's thread uses to talk to the rest of the program.
pub struct Ctx {
    shared: Arc<Shared>,
    inbox: Mutex<Receiver<Message>>,
}

impl Ctx {
    /// For work outside the tools: its log is not shown.
    fn detached(kind: Kind) -> Self {
        Self {
            shared: Arc::new(Shared {
                kind,
                stop: AtomicBool::new(false),
                finished: AtomicBool::new(false),
                peers: Mutex::default(),
                log: Arc::default(),
            }),
            inbox: Mutex::new(mpsc::channel().1),
        }
    }

    fn running(&self) -> bool {
        !self.shared.stop.load(Ordering::Relaxed)
    }

    /// The next message the user asked to send, if any.
    fn next_message(&self) -> Option<Message> {
        lock(&self.inbox).try_recv().ok()
    }

    fn received(&self, peer: &impl Display, data: &[u8]) {
        self.add(log::IN, peer, log::render(data), data);
    }

    fn sent(&self, peer: &impl Display, data: &[u8]) {
        self.add(log::OUT, peer, log::render(data), data);
    }

    /// Logs a message that was sent, described as text rather than raw bytes.
    fn sent_text(&self, peer: &impl Display, text: String) {
        self.add(log::OUT, peer, text, &[]);
    }

    /// Logs a decoded message (a syslog line, an OSC message) instead of raw bytes.
    fn decoded(&self, peer: &impl Display, text: String) {
        self.add(log::IN, peer, text, &[]);
    }

    fn info(&self, text: impl Into<String>) {
        self.add(log::INFO, &"", text.into(), &[]);
    }

    fn error(&self, text: impl Into<String>) {
        self.add(log::ERROR, &"", text.into(), &[]);
    }

    fn info_at(&self, peer: &impl Display, text: impl Into<String>) {
        self.add(log::INFO, peer, text.into(), &[]);
    }

    fn error_at(&self, peer: &impl Display, text: impl Into<String>) {
        self.add(log::ERROR, peer, text.into(), &[]);
    }

    fn add(&self, direction: &'static str, peer: &impl Display, text: String, data: &[u8]) {
        self.shared
            .log
            .add(self.shared.kind, direction, &peer.to_string(), text, data);
    }

    fn peer_joined(&self, peer: &SocketAddr) {
        self.peer_seen(peer);
        self.add(log::INFO, peer, "Connected".into(), &[]);
    }

    fn peer_left(&self, peer: &SocketAddr) {
        lock(&self.shared.peers).remove(&peer.to_string());
        self.add(log::INFO, peer, "Disconnected".into(), &[]);
    }

    /// Remembers a datagram peer, which never "connects". False once the
    /// list is full and `peer` is not on it.
    fn peer_seen(&self, peer: &SocketAddr) -> bool {
        let mut peers = lock(&self.shared.peers);
        let name = peer.to_string();
        let known = peers.contains(&name);
        if !known && peers.len() < MAX_PEERS {
            peers.insert(name);
            return true;
        }
        known
    }

    fn idle(&self) {
        std::thread::sleep(IDLE);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port()
    }

    pub fn send_to(tools: &Tools, kind: Kind, address: &str, data: &str) {
        let outgoing = Outgoing {
            target: String::new(),
            address: address.into(),
            data: data.into(),
            hex: false,
        };
        tools.send(kind, outgoing).unwrap();
    }

    /// What `kind` logged in one direction.
    pub fn texts(tools: &Tools, kind: Kind, direction: &str) -> Vec<String> {
        let log = tools.log_since(0).into_iter();
        log.filter(|e| e.tool == kind && e.direction == direction)
            .map(|e| e.text)
            .collect()
    }

    #[test]
    fn parses_hex_in_common_notations() {
        assert_eq!(parse_hex("0x01 ff:10-0a").unwrap(), [1, 0xff, 0x10, 0x0a]);
        assert!(parse_hex("abc").is_err());
    }

    #[test]
    fn tcp_server_echoes_into_the_log() {
        use std::io::Write;
        let tools = Tools::default();
        let port = free_port();
        tools.start(ToolConfig::new(Kind::TcpServer, port)).unwrap();
        let mut client = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        client.write_all(b"hello\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(200));
        tools
            .send(
                Kind::TcpServer,
                Outgoing {
                    target: String::new(),
                    address: String::new(),
                    data: "6f6b".into(),
                    hex: true,
                },
            )
            .unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let mut reply = [0u8; 2];
        io::Read::read_exact(&mut client, &mut reply).unwrap();
        assert_eq!(&reply, b"ok");
        let texts: Vec<String> = tools.log_since(0).into_iter().map(|e| e.text).collect();
        assert!(texts.contains(&"hello\\r\\n".to_string()), "{texts:?}");
        tools.stop(Kind::TcpServer);
    }

    #[test]
    fn names_what_occupies_a_port() {
        let tools = Tools::default();
        let start = |kind, port| tools.start(ToolConfig::new(kind, port));
        let port = free_port();
        start(Kind::TcpServer, port).unwrap();

        let expected = format!(
            "Port {port} (TCP) is already in use by AvaScan's TCP Server. Stop it, or choose another port."
        );
        for kind in [Kind::MqttBroker, Kind::HttpServer, Kind::OpcuaServer] {
            assert_eq!(start(kind, port).unwrap_err(), expected);
        }
        // The same number is free for UDP.
        start(Kind::UdpServer, port).unwrap();

        let rows = tools.local_ports().rows;
        for (protocol, name) in [("TCP", "TCP Server"), ("UDP", "UDP Server")] {
            let used_by = format!("AvaScan: {name}");
            assert!(rows.iter().any(|r| r.cells[0] == port.to_string()
                && r.cells[1] == protocol
                && r.cells[3] == used_by));
        }
    }
}
