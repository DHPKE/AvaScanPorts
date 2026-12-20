//! Plain UDP server and client.

use super::{Ctx, Runner, ToolConfig};
use std::collections::BTreeSet;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let socket = open(config.port)?;
    Ok(Box::new(move |ctx| run(&socket, &ctx, BTreeSet::new())))
}

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let remote = resolve(&config.host, config.port)?;
    let socket = open(0)?;
    Ok(Box::new(move |ctx| {
        ctx.peer_seen(&remote);
        run(&socket, &ctx, BTreeSet::from([remote]));
    }))
}

/// A non-blocking UDP socket on `port` of every interface, allowed to broadcast.
pub fn open(port: u16) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(("0.0.0.0", port))?;
    socket.set_nonblocking(true)?;
    socket.set_broadcast(true)?;
    Ok(socket)
}

pub fn resolve(host: &str, port: u16) -> io::Result<SocketAddr> {
    (host, port)
        .to_socket_addrs()?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("Cannot resolve {host}")))
}

/// Logs datagrams and sends typed messages to a chosen peer, or to every peer seen.
fn run(socket: &UdpSocket, ctx: &Ctx, mut peers: BTreeSet<SocketAddr>) {
    let mut buf = [0u8; 65536];
    while ctx.running() {
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            if ctx.peer_seen(&peer) {
                peers.insert(peer);
            }
            ctx.received(&peer, &buf[..n]);
        }
        while let Some(message) = ctx.next_message() {
            let targets: Vec<SocketAddr> = match &message.target {
                Some(target) => match target.parse() {
                    Ok(addr) => vec![addr],
                    Err(_) => {
                        ctx.error(format!("Not an address: {target} (use ip:port)"));
                        continue;
                    }
                },
                None => peers.iter().copied().collect(),
            };
            if targets.is_empty() {
                ctx.error("No peer yet: enter a target as ip:port");
            }
            for target in targets {
                match socket.send_to(&message.data, target) {
                    Ok(_) => ctx.sent(&target, &message.data),
                    Err(e) => ctx.error_at(&target, e.to_string()),
                }
            }
        }
        ctx.idle();
    }
}
