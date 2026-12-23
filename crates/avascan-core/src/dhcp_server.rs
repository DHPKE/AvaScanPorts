//! A small DHCP server for bringing up devices on an isolated network:
//! equipment that would otherwise sit on a link-local address.

use crate::ingest;
use crate::inventory::Inventory;
use crate::net::NetInterface;
use crate::protocols::dhcp::{self, Lease, Message, MessageType};
use crate::sockets::{self, Transport};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How long an offered address is held for the client that was offered it.
const OFFER_HOLD: Duration = Duration::from_secs(60);
const MAX_POOL_SIZE: u32 = 65_536;

/// Server settings chosen in the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DhcpConfig {
    /// Network interface to serve on.
    pub interface: String,
    /// Address the server answers from; must be assigned to the interface.
    pub server_ip: Ipv4Addr,
    /// Subnet size as a prefix length, e.g. 24 for 255.255.255.0.
    pub prefix: u8,
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub lease_minutes: u32,
}

impl DhcpConfig {
    fn mask(&self) -> u32 {
        crate::util::netmask(self.prefix)
    }

    fn in_subnet(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.server_ip) & self.mask()
    }

    /// Pool addresses a client may get: never the server, the network or the broadcast address.
    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        let host = u32::from(ip) & !self.mask();
        (self.pool_start..=self.pool_end).contains(&ip)
            && ip != self.server_ip
            && host != 0
            && host != !self.mask()
    }

    /// Checks the settings against the interface they will run on.
    pub fn validate(&self, iface: &NetInterface) -> Result<(), String> {
        if !(8..=30).contains(&self.prefix) {
            return Err("Subnet size must be between /8 and /30".into());
        }
        if self.server_ip != iface.ipv4 {
            return Err(format!(
                "The server answers from the adapter's own address. Give {} the address {}/{} first, or use {}.",
                iface.name, self.server_ip, self.prefix, iface.ipv4
            ));
        }
        if self.prefix < iface.prefix {
            return Err(format!(
                "{} is a /{} network, so the subnet can be /{} or smaller",
                iface.name, iface.prefix, iface.prefix
            ));
        }
        if !self.in_subnet(self.pool_start) || !self.in_subnet(self.pool_end) {
            return Err(format!(
                "The pool must be inside {}/{}",
                self.server_ip, self.prefix
            ));
        }
        let size = u32::from(self.pool_end).checked_sub(u32::from(self.pool_start));
        match size {
            None => Err("The pool must start before it ends".into()),
            Some(n) if n >= MAX_POOL_SIZE => Err("The pool is larger than 65,536 addresses".into()),
            Some(_) if self.lease_minutes == 0 => {
                Err("The lease time must be at least one minute".into())
            }
            Some(_) => Ok(()),
        }
    }

    fn lease(&self) -> Lease {
        Lease {
            server: self.server_ip,
            prefix: self.prefix,
            router: self.router,
            dns: self.dns,
            lease_secs: self.lease_minutes.saturating_mul(60),
        }
    }
}

/// A running DHCP server.
pub struct DhcpServer {
    pub config: DhcpConfig,
    running: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl DhcpServer {
    /// Opens the server socket and starts answering clients.
    pub fn start(
        inventory: Arc<Inventory>,
        iface: &NetInterface,
        config: DhcpConfig,
    ) -> Result<Self, String> {
        config.validate(iface)?;
        let socket = open_socket(iface, config.server_ip).map_err(|e| {
            let port = dhcp::SERVER_PORT;
            match e.kind() {
                io::ErrorKind::AddrInUse => {
                    let problem = sockets::occupied(Transport::Udp, port, sockets::OWN);
                    format!(
                        "{problem}. Stop it first: only one DHCP server can run on this computer."
                    )
                }
                io::ErrorKind::PermissionDenied => {
                    format!("DHCP port {port} needs administrator rights")
                }
                _ => format!("Cannot open DHCP port {port}: {e}"),
            }
        })?;
        inventory.log(
            "Info",
            format!(
                "DHCP server on {} handing out {} – {}",
                iface.label, config.pool_start, config.pool_end
            ),
        );
        let running = Arc::new(AtomicBool::new(true));
        let handle = {
            let (running, config) = (running.clone(), config.clone());
            std::thread::Builder::new()
                .name("avascan-dhcp".into())
                .spawn(move || serve(&socket, &inventory, &config, &running))
                .map_err(|e| e.to_string())?
        };
        Ok(Self {
            config,
            running,
            handle,
        })
    }

    /// Stops the server and waits for it to release the port.
    pub fn stop(self) {
        self.running.store(false, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

fn open_socket(iface: &NetInterface, server_ip: Ipv4Addr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_broadcast(true)?;
    // Clients without an address broadcast; tie the socket to the chosen interface.
    // Windows delivers broadcasts to a socket bound to the adapter's own address.
    #[cfg(windows)]
    let bind_ip = {
        let _ = iface;
        server_ip
    };
    #[cfg(not(windows))]
    let bind_ip = {
        let _ = server_ip;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        socket.bind_device_by_index_v4(std::num::NonZeroU32::new(iface.index))?;
        Ipv4Addr::UNSPECIFIED
    };
    socket.bind(&SocketAddrV4::new(bind_ip, dhcp::SERVER_PORT).into())?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(socket.into())
}

fn serve(socket: &UdpSocket, inventory: &Inventory, config: &DhcpConfig, running: &AtomicBool) {
    let mut pool = Pool::new(config.clone());
    let lease = config.lease();
    let broadcast = SocketAddrV4::new(Ipv4Addr::BROADCAST, dhcp::CLIENT_PORT);
    let mut buf = [0u8; 1500];
    while running.load(Ordering::Relaxed) {
        let Ok((len, _)) = socket.recv_from(&mut buf) else {
            continue;
        };
        let Some(request) = dhcp::parse(&buf[..len]) else {
            continue;
        };
        let taken: HashSet<Ipv4Addr> = {
            let mut state = inventory.lock();
            ingest::dhcp_message(&mut state, &request);
            // Any other device seen on an address keeps it, even when its MAC is unknown.
            state
                .hosts
                .values()
                .filter(|h| h.mac != Some(request.mac))
                .map(|h| h.ip)
                .collect()
        };
        let Some((kind, address)) = pool.answer(&request, |ip| taken.contains(&ip)) else {
            continue;
        };
        let reply = dhcp::reply(&request, kind, address, &lease);
        if socket.send_to(&reply, broadcast).is_ok() {
            if let Some(sent) = dhcp::parse(&reply) {
                ingest::dhcp_message(&mut inventory.lock(), &sent);
            }
        }
    }
}

/// Address allocation and leases.
struct Pool {
    config: DhcpConfig,
    /// Address → (client MAC, expiry).
    leases: HashMap<Ipv4Addr, ([u8; 6], Instant)>,
    /// Client MAC → its address.
    clients: HashMap<[u8; 6], Ipv4Addr>,
    declined: HashSet<Ipv4Addr>,
}

impl Pool {
    fn new(config: DhcpConfig) -> Self {
        Self {
            config,
            leases: HashMap::new(),
            clients: HashMap::new(),
            declined: HashSet::new(),
        }
    }

    /// Decides the reply to a client message, if any.
    fn answer(
        &mut self,
        msg: &Message,
        in_use: impl Fn(Ipv4Addr) -> bool,
    ) -> Option<(MessageType, Ipv4Addr)> {
        match msg.kind {
            MessageType::Discover => {
                let ip = self.allocate(msg.mac, msg.requested_ip, in_use)?;
                // Hold the offer, without cutting short a lease the client already has.
                let until = self
                    .leases
                    .get(&ip)
                    .filter(|(mac, _)| *mac == msg.mac)
                    .map_or(Instant::now(), |(_, until)| *until)
                    .max(Instant::now() + OFFER_HOLD);
                self.grant(msg.mac, ip, until);
                Some((MessageType::Offer, ip))
            }
            MessageType::Request => {
                if msg.server_id.is_some_and(|s| s != self.config.server_ip) {
                    self.release(msg.mac); // The client chose another server.
                    return None;
                }
                let wanted = msg.requested_ip.unwrap_or(msg.ciaddr);
                if self.usable(wanted, msg.mac, &in_use) {
                    let lease = Duration::from_secs(u64::from(self.config.lease_minutes) * 60);
                    self.grant(msg.mac, wanted, Instant::now() + lease);
                    Some((MessageType::Ack, wanted))
                } else {
                    Some((MessageType::Nak, Ipv4Addr::UNSPECIFIED))
                }
            }
            MessageType::Decline => {
                if let Some(ip) = self.release(msg.mac) {
                    self.declined.insert(ip);
                }
                None
            }
            MessageType::Release => {
                self.release(msg.mac);
                None
            }
            _ => None,
        }
    }

    fn grant(&mut self, mac: [u8; 6], ip: Ipv4Addr, until: Instant) {
        self.release(mac);
        if let Some((previous, _)) = self.leases.insert(ip, (mac, until)) {
            self.clients.remove(&previous); // An expired lease of another client.
        }
        self.clients.insert(mac, ip);
    }

    fn release(&mut self, mac: [u8; 6]) -> Option<Ipv4Addr> {
        let ip = self.clients.remove(&mac)?;
        self.leases.remove(&ip);
        Some(ip)
    }

    /// Whether `mac` may have `ip`: a pool address that nobody else holds.
    /// A client keeps its own active lease; any other address must also be unused on the network.
    fn usable(&self, ip: Ipv4Addr, mac: [u8; 6], in_use: impl Fn(Ipv4Addr) -> bool) -> bool {
        if !self.config.in_pool(ip) || self.declined.contains(&ip) {
            return false;
        }
        match self.leases.get(&ip) {
            Some((owner, until)) if *until > Instant::now() => *owner == mac,
            _ => !in_use(ip),
        }
    }

    /// The client's current address, the one it asks for, or the first free one.
    fn allocate(
        &self,
        mac: [u8; 6],
        requested: Option<Ipv4Addr>,
        in_use: impl Fn(Ipv4Addr) -> bool,
    ) -> Option<Ipv4Addr> {
        let usable = |ip: Ipv4Addr| self.usable(ip, mac, &in_use);
        self.clients
            .get(&mac)
            .copied()
            .into_iter()
            .chain(requested)
            .find(|ip| usable(*ip))
            .or_else(|| {
                (u32::from(self.config.pool_start)..=u32::from(self.config.pool_end))
                    .map(Ipv4Addr::from)
                    .find(|ip| usable(*ip))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> DhcpConfig {
        DhcpConfig {
            interface: "eth0".into(),
            server_ip: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 24,
            pool_start: Ipv4Addr::new(10, 0, 0, 100),
            pool_end: Ipv4Addr::new(10, 0, 0, 101),
            router: None,
            dns: None,
            lease_minutes: 60,
        }
    }

    fn message(kind: MessageType, mac: u8, requested: Option<Ipv4Addr>) -> Message {
        Message {
            kind,
            xid: 1,
            flags: 0,
            ciaddr: Ipv4Addr::UNSPECIFIED,
            yiaddr: Ipv4Addr::UNSPECIFIED,
            mac: [0, 0, 0, 0, 0, mac],
            requested_ip: requested,
            server_id: None,
            hostname: None,
            vendor_class: None,
        }
    }

    #[test]
    fn offers_then_acknowledges() {
        let mut pool = Pool::new(config());
        let (kind, ip) = pool
            .answer(&message(MessageType::Discover, 1, None), |_| false)
            .unwrap();
        assert_eq!(
            (kind, ip),
            (MessageType::Offer, Ipv4Addr::new(10, 0, 0, 100))
        );
        let ack = pool.answer(&message(MessageType::Request, 1, Some(ip)), |_| false);
        assert_eq!(ack, Some((MessageType::Ack, ip)));
    }

    #[test]
    fn skips_addresses_in_use_and_runs_out() {
        let mut pool = Pool::new(config());
        let taken = Ipv4Addr::new(10, 0, 0, 100);
        let offer = pool.answer(&message(MessageType::Discover, 1, None), |ip| ip == taken);
        assert_eq!(
            offer,
            Some((MessageType::Offer, Ipv4Addr::new(10, 0, 0, 101)))
        );
        assert_eq!(
            pool.answer(&message(MessageType::Discover, 2, None), |ip| ip == taken),
            None
        );
    }

    #[test]
    fn refuses_foreign_requests() {
        let mut pool = Pool::new(config());
        let nak = pool.answer(
            &message(MessageType::Request, 1, Some(Ipv4Addr::new(192, 168, 1, 5))),
            |_| false,
        );
        assert_eq!(nak.map(|r| r.0), Some(MessageType::Nak));
    }

    #[test]
    fn keeps_a_lease_through_a_new_discover() {
        let mut pool = Pool::new(config());
        let ip = Ipv4Addr::new(10, 0, 0, 100);
        pool.answer(&message(MessageType::Request, 1, Some(ip)), |_| false);
        pool.answer(&message(MessageType::Discover, 1, None), |_| false);
        let (_, until) = pool.leases[&ip];
        assert!(until > Instant::now() + OFFER_HOLD);
    }

    #[test]
    fn never_hands_out_network_or_broadcast() {
        let wide = DhcpConfig {
            pool_start: Ipv4Addr::new(10, 0, 0, 0),
            pool_end: Ipv4Addr::new(10, 0, 0, 255),
            ..config()
        };
        assert!(!wide.in_pool(Ipv4Addr::new(10, 0, 0, 0)));
        assert!(!wide.in_pool(Ipv4Addr::new(10, 0, 0, 255)));
        assert!(!wide.in_pool(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(wide.in_pool(Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn validates_settings() {
        let iface = NetInterface {
            name: "eth0".into(),
            label: String::new(),
            ipv4: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 24,
            mac: None,
            index: 1,
        };
        assert!(config().validate(&iface).is_ok());
        let outside = DhcpConfig {
            pool_end: Ipv4Addr::new(10, 0, 1, 5),
            ..config()
        };
        assert!(outside.validate(&iface).is_err());
        let other_ip = DhcpConfig {
            server_ip: Ipv4Addr::new(10, 0, 0, 2),
            ..config()
        };
        assert!(other_ip.validate(&iface).is_err());
        let wider = DhcpConfig {
            prefix: 16,
            ..config()
        };
        assert!(wider.validate(&iface).is_err());
    }
}
