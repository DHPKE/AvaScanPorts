//! The ports of this computer that are taken: which program or service listens
//! on each, and what to tell a server or client that wants one of them.

#[cfg(target_os = "linux")]
mod linux;

use crate::protocols::frame::{tcp_service, udp_service};
use crate::protocols::vendor;
use crate::records::LocalPort;
use crate::workers::ports::service_name;
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, SocketInfo, TcpState};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// What AvaScan's own sockets are listed under.
pub const OWN: &str = "AvaScan";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }

    /// What usually runs on `port`, or nothing.
    pub fn usual_service(self, port: u16) -> &'static str {
        let (known, vendor) = match self {
            Self::Tcp => (tcp_service(port), vendor::tcp(port)),
            Self::Udp => (udp_service(port), vendor::udp(port)),
        };
        known
            .or(vendor.map(|v| v.name))
            .unwrap_or_else(|| match self {
                Self::Tcp => service_name(port),
                Self::Udp => "",
            })
    }
}

/// Every port a program listens on (TCP) or receives on (UDP), one entry per
/// owner. Established TCP connections do not keep a server from starting.
pub fn local_ports() -> Result<Vec<LocalPort>, String> {
    let sockets = netstat2::get_sockets_info(
        AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
        ProtocolFlags::TCP | ProtocolFlags::UDP,
    )
    .map_err(|e| e.to_string())?;
    let owners = Owners::new();
    let mut ports = BTreeMap::new();
    for socket in &sockets {
        let Some((transport, address, port)) = bound(socket) else {
            continue;
        };
        let own = socket.associated_pids.contains(&std::process::id());
        let used_by = if own {
            OWN.to_string()
        } else {
            owners.name(socket)
        };
        let entry = ports
            .entry((port, transport, used_by.clone()))
            .or_insert_with(|| LocalPort::new(transport, port, used_by, own));
        entry.addresses.insert(address);
        entry.pids.extend(&socket.associated_pids);
    }
    Ok(ports.into_values().collect())
}

/// Says that a port is taken, and by whom as far as that can be seen. `ours`
/// names the part of AvaScan that has it, should it be AvaScan itself.
pub fn occupied(transport: Transport, port: u16, ours: &str) -> String {
    let taken = local_ports().unwrap_or_default().into_iter();
    let owners: Vec<String> = taken
        .filter(|p| p.transport == transport && p.port == port)
        .map(|p| if p.own { ours.into() } else { p.used_by })
        .filter(|name| !name.is_empty())
        .collect();
    let owners = if owners.is_empty() {
        "another program".into()
    } else {
        owners.join(" and ")
    };
    let transport = transport.name();
    format!("Port {port} ({transport}) is already in use by {owners}")
}

/// The port a socket keeps others from using, if it does.
fn bound(socket: &SocketInfo) -> Option<(Transport, IpAddr, u16)> {
    let (transport, address, port) = match &socket.protocol_socket_info {
        ProtocolSocketInfo::Tcp(t) if t.state == TcpState::Listen => {
            (Transport::Tcp, t.local_addr, t.local_port)
        }
        ProtocolSocketInfo::Tcp(_) => return None,
        ProtocolSocketInfo::Udp(u) => (Transport::Udp, u.local_addr, u.local_port),
    };
    (port != 0).then_some((transport, address, port))
}

#[cfg(target_os = "linux")]
use linux::Owners;

/// Names the programs behind sockets; elsewhere than on Linux only their
/// process IDs are known.
#[cfg(not(target_os = "linux"))]
struct Owners;

#[cfg(not(target_os = "linux"))]
impl Owners {
    fn new() -> Self {
        Self
    }

    fn name(&self, socket: &SocketInfo) -> String {
        let pid = socket.associated_pids.first();
        pid.map(|pid| format!("process {pid}")).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn find(transport: Transport, port: u16) -> Option<LocalPort> {
        let ports = local_ports().unwrap().into_iter();
        ports
            .filter(|p| p.own)
            .find(|p| p.transport == transport && p.port == port)
    }

    #[test]
    fn lists_what_listens_and_not_what_is_connected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();

        let listed = find(Transport::Tcp, server.port()).unwrap();
        assert_eq!(listed.used_by, OWN);
        assert!(listed.pids.contains(&std::process::id()));
        assert!(listed.addresses.contains(&server.ip()));
        assert!(find(Transport::Udp, udp.local_addr().unwrap().port()).is_some());
        assert!(find(Transport::Tcp, client.local_addr().unwrap().port()).is_none());
    }

    #[test]
    fn says_who_has_a_port() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert_eq!(
            occupied(Transport::Tcp, port, "AvaScan's TCP Server"),
            format!("Port {port} (TCP) is already in use by AvaScan's TCP Server")
        );
        drop(listener);
        assert!(occupied(Transport::Tcp, port, OWN).ends_with("by another program"));
    }

    #[test]
    fn knows_usual_services() {
        assert_eq!(Transport::Tcp.usual_service(22), "SSH");
        assert_eq!(Transport::Tcp.usual_service(9090), "HTTP");
        assert_eq!(Transport::Udp.usual_service(5353), "mDNS");
        assert_eq!(Transport::Udp.usual_service(22), "");
    }
}
