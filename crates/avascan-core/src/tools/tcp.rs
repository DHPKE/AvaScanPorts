//! Plain TCP server and client.

use super::{Ctx, Runner, ToolConfig};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest a peer may take to accept data before its connection is dropped,
/// so one stalled peer cannot hold up the tool or keep it from stopping.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Most connections a server keeps open at once.
pub(super) const MAX_CONNECTIONS: usize = 64;
/// Most bytes read from one connection per round, so the others get their turn.
pub(super) const READ_BUDGET: usize = 1 << 20;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(move |ctx| serve(&listener, &ctx)))
}

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let stream = connect(&config.host, config.port)?;
    let peer = stream.peer_addr()?;
    Ok(Box::new(move |ctx| {
        ctx.peer_joined(&peer);
        let mut connections = vec![(peer, stream)];
        while ctx.running() && !connections.is_empty() {
            exchange(&ctx, &mut connections);
        }
    }))
}

/// Connects to `host:port`, trying every address the name resolves to.
pub fn connect(host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, format!("Cannot resolve {host}"));
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, CONNECT_TIMEOUT) {
            Ok(stream) => {
                prepare(&stream)?;
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// The next waiting connection, ready for polling. Connections beyond
/// [`MAX_CONNECTIONS`] (with `open` already counted) are closed straight away.
pub(super) fn accept(listener: &TcpListener, open: usize) -> Option<(TcpStream, SocketAddr)> {
    loop {
        let (stream, peer) = listener.accept().ok()?;
        if open < MAX_CONNECTIONS && prepare(&stream).is_ok() {
            return Some((stream, peer));
        }
    }
}

fn prepare(stream: &TcpStream) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))
}

fn serve(listener: &TcpListener, ctx: &Ctx) {
    let mut connections = Vec::new();
    while ctx.running() {
        while let Some((stream, peer)) = accept(listener, connections.len()) {
            ctx.peer_joined(&peer);
            connections.push((peer, stream));
        }
        exchange(ctx, &mut connections);
    }
}

/// Reads what arrived, sends what the user typed, and drops closed connections.
fn exchange(ctx: &Ctx, connections: &mut Vec<(SocketAddr, TcpStream)>) {
    let mut buf = [0u8; 65536];
    connections.retain_mut(|(peer, stream)| match stream.read(&mut buf) {
        Ok(0) => {
            ctx.peer_left(peer);
            false
        }
        Ok(n) => {
            ctx.received(peer, &buf[..n]);
            true
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => true,
        Err(e) => {
            ctx.error_at(&peer, e.to_string());
            ctx.peer_left(peer);
            false
        }
    });
    while let Some(message) = ctx.next_message() {
        let mut targets = connections
            .iter_mut()
            .filter(|(p, _)| message.is_for(p))
            .peekable();
        if targets.peek().is_none() {
            ctx.error("No connection to send to");
        }
        for (peer, stream) in targets {
            match write_all(stream, &message.data) {
                Ok(()) => ctx.sent(peer, &message.data),
                Err(e) => ctx.error_at(&peer, e.to_string()),
            }
        }
    }
    ctx.idle();
}

/// Writes everything, briefly blocking so large messages are not cut short.
/// A peer that does not take the data in time is disconnected: half a message
/// would leave the stream out of step.
pub(super) fn write_all(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    let result = stream.write_all(data);
    if result.is_err() {
        let _ = stream.shutdown(Shutdown::Both);
    }
    stream.set_nonblocking(true)?;
    result
}
