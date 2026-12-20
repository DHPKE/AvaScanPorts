//! WebSocket server and client.

use super::{tcp, Ctx, Message, Runner, ToolConfig};
use std::io;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};
use tungstenite::handshake::server::{NoCallback, ServerHandshake};
use tungstenite::handshake::MidHandshake;
use tungstenite::protocol::WebSocketConfig;
use tungstenite::{HandshakeError, Message as Frame, WebSocket};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
/// Largest message a peer may send; the library's own limit is 64 MB.
const MAX_MESSAGE: usize = 1 << 20;

type Connection = (SocketAddr, WebSocket<TcpStream>);
type Handshake = ServerHandshake<TcpStream, NoCallback>;

/// A client that connected but has not finished the opening handshake.
struct Pending {
    peer: SocketAddr,
    handshake: MidHandshake<Handshake>,
    deadline: Instant,
}

fn limits() -> Option<WebSocketConfig> {
    Some(
        WebSocketConfig::default()
            .max_message_size(Some(MAX_MESSAGE))
            .max_frame_size(Some(MAX_MESSAGE)),
    )
}

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(move |ctx| {
        let mut connections = Vec::new();
        // Handshakes are polled like everything else, so a client that
        // connects and then says nothing holds up nobody.
        let mut pending: Vec<Pending> = Vec::new();
        while ctx.running() {
            let open = connections.len() + pending.len();
            while let Some((stream, peer)) = tcp::accept(&listener, open) {
                let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
                let started = tungstenite::accept_with_config(stream, limits());
                pending.extend(settle(&ctx, peer, deadline, started, &mut connections));
            }
            for waiting in std::mem::take(&mut pending) {
                let Pending { peer, deadline, .. } = waiting;
                if Instant::now() > deadline {
                    ctx.error_at(&peer, "handshake failed: timed out");
                    continue;
                }
                let resumed = waiting.handshake.handshake();
                pending.extend(settle(&ctx, peer, deadline, resumed, &mut connections));
            }
            exchange(&ctx, &mut connections);
        }
    }))
}

/// Files a handshake attempt: connected, still waiting (returned), or failed.
fn settle(
    ctx: &Ctx,
    peer: SocketAddr,
    deadline: Instant,
    attempt: Result<WebSocket<TcpStream>, HandshakeError<Handshake>>,
    connections: &mut Vec<Connection>,
) -> Option<Pending> {
    match attempt {
        Ok(ws) => {
            ctx.peer_joined(&peer);
            connections.push((peer, ws));
            None
        }
        Err(HandshakeError::Interrupted(handshake)) => Some(Pending {
            peer,
            handshake,
            deadline,
        }),
        Err(HandshakeError::Failure(e)) => {
            ctx.error_at(&peer, format!("handshake failed: {e}"));
            None
        }
    }
}

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    // "host/path" connects to ws://host:port/path.
    let (host, path) = config.host.split_once('/').unwrap_or((&config.host, ""));
    let url = format!("ws://{host}:{}/{path}", config.port);
    let stream = tcp::connect(host, config.port)?;
    let peer = stream.peer_addr()?;
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    let (ws, _) = tungstenite::client::client_with_config(url.as_str(), stream, limits())
        .map_err(io::Error::other)?;
    ws.get_ref().set_nonblocking(true)?;
    Ok(Box::new(move |ctx| {
        ctx.info(format!("Connected to {url}"));
        ctx.peer_joined(&peer);
        let mut connections = vec![(peer, ws)];
        while ctx.running() && !connections.is_empty() {
            exchange(&ctx, &mut connections);
        }
    }))
}

fn exchange(ctx: &Ctx, connections: &mut Vec<Connection>) {
    connections.retain_mut(|(peer, ws)| receive(ctx, peer, ws));
    while let Some(message) = ctx.next_message() {
        send(ctx, connections, &message);
    }
    ctx.idle();
}

/// Logs every frame waiting on the connection; false once it closed.
fn receive(ctx: &Ctx, peer: &SocketAddr, ws: &mut WebSocket<TcpStream>) -> bool {
    loop {
        match ws.read() {
            Ok(Frame::Text(text)) => ctx.received(peer, text.as_bytes()),
            Ok(Frame::Binary(data)) => ctx.received(peer, &data),
            Ok(Frame::Close(_)) => {
                ctx.peer_left(peer);
                return false;
            }
            Ok(_) => {} // Pings are answered by the library.
            Err(tungstenite::Error::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => return true,
            Err(tungstenite::Error::ConnectionClosed | tungstenite::Error::AlreadyClosed) => {
                ctx.peer_left(peer);
                return false;
            }
            Err(e) => {
                ctx.error_at(&peer, e.to_string());
                ctx.peer_left(peer);
                return false;
            }
        }
    }
}

/// Sends text frames for UTF-8 data and binary frames otherwise.
fn send(ctx: &Ctx, connections: &mut [Connection], message: &Message) {
    let frame = match String::from_utf8(message.data.clone()) {
        Ok(text) => Frame::text(text),
        Err(e) => Frame::binary(e.into_bytes()),
    };
    let mut targets = connections
        .iter_mut()
        .filter(|(p, _)| message.is_for(p))
        .peekable();
    if targets.peek().is_none() {
        ctx.error("No connection to send to");
    }
    for (peer, ws) in targets {
        let result = ws
            .get_ref()
            .set_nonblocking(false)
            .map_err(tungstenite::Error::Io)
            .and_then(|()| ws.send(frame.clone()))
            .and_then(|()| {
                ws.get_ref()
                    .set_nonblocking(true)
                    .map_err(tungstenite::Error::Io)
            });
        match result {
            Ok(()) => ctx.sent(peer, &message.data),
            Err(e) => {
                // Half a frame leaves the stream out of step: close it.
                let _ = ws.get_ref().shutdown(Shutdown::Both);
                ctx.error_at(&peer, e.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::tools::{Kind, ToolConfig, Tools};
    use std::net::TcpStream;
    use std::time::Duration;

    #[test]
    fn a_silent_client_does_not_hold_up_the_others() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let tools = Tools::default();
        tools
            .start(ToolConfig {
                kind: Kind::WebsocketServer,
                port,
                host: String::new(),
                folder: String::new(),
            })
            .unwrap();
        let _silent = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (mut client, _) = tungstenite::connect(format!("ws://127.0.0.1:{port}/")).unwrap();
        client.send("hello".into()).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        let texts: Vec<String> = tools.log_since(0).into_iter().map(|e| e.text).collect();
        assert!(texts.contains(&"hello".to_string()), "{texts:?}");
        tools.stop(Kind::WebsocketServer);
    }
}
