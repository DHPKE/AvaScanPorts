//! Network interfaces and socket helpers.

use serde::Serialize;
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

/// Largest number of addresses an active sweep will probe (a /22).
const MAX_SWEEP_HOSTS: u32 = 1024;

/// An IPv4-capable network interface the scanner can run on.
#[derive(Debug, Clone, Serialize)]
pub struct NetInterface {
    /// OS identifier (e.g. `en0`, `eth0`, or an adapter GUID on Windows).
    pub name: String,
    /// Human readable name for the UI.
    pub label: String,
    pub ipv4: Ipv4Addr,
    pub prefix: u8,
    pub mac: Option<String>,
    /// OS interface index.
    pub index: u32,
}

impl NetInterface {
    fn mask(&self) -> u32 {
        crate::util::netmask(self.prefix)
    }

    /// The subnet of this interface, such as `10.0.0.0/24`.
    pub fn network(&self) -> String {
        let network = Ipv4Addr::from(u32::from(self.ipv4) & self.mask());
        format!("{network}/{}", self.prefix)
    }

    /// True when `ip` is inside this interface's subnet.
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & self.mask() == u32::from(self.ipv4) & self.mask()
    }

    /// Another device on this link: in the subnet or link-local, and not this computer.
    pub fn is_neighbor(&self, ip: Ipv4Addr) -> bool {
        (self.contains(ip) || ip.is_link_local()) && ip != self.ipv4
    }

    /// The directed broadcast address of the subnet.
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.ipv4) | !self.mask())
    }

    /// Host addresses of the subnet (excluding ourselves), capped for large networks.
    pub fn sweep_targets(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        let network = u32::from(self.ipv4) & self.mask();
        let size = (!self.mask()).min(MAX_SWEEP_HOSTS);
        (1..size)
            .map(move |i| Ipv4Addr::from(network + i))
            .filter(move |ip| *ip != self.ipv4)
    }
}

/// Lists interfaces that are up and have an IPv4 address.
pub fn interfaces() -> Vec<NetInterface> {
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| i.is_up() && !i.is_loopback())
        .filter_map(|i| {
            let net = i.ipv4.first()?;
            let label = i.friendly_name.clone().unwrap_or_else(|| i.name.clone());
            Some(NetInterface {
                label: format!("{label} — {}/{}", net.addr(), net.prefix_len()),
                name: i.name.clone(),
                ipv4: net.addr(),
                prefix: net.prefix_len(),
                mac: i.mac_addr.map(|m| m.to_string()),
                index: i.index,
            })
        })
        .collect()
}

/// The Windows system directory, where the operating system's own tools and
/// the Npcap libraries live. Programs are started from here by full path, so
/// a look-alike elsewhere on the search path is never run.
#[cfg(windows)]
pub fn system_directory() -> std::path::PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
    std::path::Path::new(&root).join("System32")
}

/// Opens a UDP socket on `port`, joined to `groups` on the given interface.
///
/// The socket shares its port with other applications (e.g. Dante Controller
/// or a PTP daemon) and times out reads so workers can notice a stop request.
pub fn udp_socket(port: u16, groups: &[Ipv4Addr], iface: Ipv4Addr) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.set_broadcast(true)?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port).into())?;
    for group in groups {
        socket.join_multicast_v4(group, &iface)?;
    }
    if !groups.is_empty() {
        socket.set_multicast_if_v4(&iface)?;
    }
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    Ok(socket.into())
}

/// Opens a UDP socket that receives what is sent to a multicast `group`, on
/// whichever interface it arrives.
pub fn multicast_receiver(group: Ipv4Addr, port: u16) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    // Bound to the group, a socket does not get other groups' datagrams on the
    // same port. Windows only binds to addresses of its own.
    let address = if cfg!(windows) {
        Ipv4Addr::UNSPECIFIED
    } else {
        group
    };
    #[cfg(unix)]
    socket.set_reuse_port(true)?;
    socket.bind(&SocketAddrV4::new(address, port).into())?;
    let mut joined = Err(io::Error::other("No network connection"));
    for iface in interfaces() {
        joined = socket.join_multicast_v4(&group, &iface.ipv4).or(joined);
    }
    joined.map(|()| socket.into())
}

/// Opens a UDP socket on any free port that sends, multicast included,
/// through the given interface and times out reads after `timeout`.
pub fn query_socket(iface: Ipv4Addr, timeout: Duration) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&SocketAddrV4::new(iface, 0).into())?;
    socket.set_multicast_if_v4(&iface)?;
    socket.set_read_timeout(Some(timeout))?;
    Ok(socket.into())
}

/// Largest document read from a device.
const MAX_BODY: u64 = 1 << 20;

/// An HTTP client for addresses that devices announce: it asks the device
/// itself, not a proxy, never follows it anywhere else, and never reads more
/// than a sensible answer.
pub struct DeviceHttp(ureq::Agent);

impl DeviceHttp {
    pub fn new() -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(3)))
            .proxy(None)
            .max_redirects(0);
        Self(config.build().into())
    }

    /// The body at `url`, if it answers with success.
    pub fn get(&self, url: &str) -> Option<String> {
        let mut response = self.0.get(url).call().ok()?;
        let body = response.body_mut().with_config().limit(MAX_BODY);
        body.lossy_utf8(true).read_to_string().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_subnet() {
        let i = NetInterface {
            name: "eth0".into(),
            label: String::new(),
            ipv4: Ipv4Addr::new(192, 168, 1, 10),
            prefix: 24,
            mac: None,
            index: 0,
        };
        assert_eq!(i.broadcast(), Ipv4Addr::new(192, 168, 1, 255));
        assert!(i.contains(Ipv4Addr::new(192, 168, 1, 200)));
        assert!(!i.contains(Ipv4Addr::new(192, 168, 2, 1)));
        assert!(i.is_neighbor(Ipv4Addr::new(169, 254, 3, 4)));
        assert!(!i.is_neighbor(i.ipv4) && !i.is_neighbor(Ipv4Addr::LOCALHOST));
        assert_eq!(i.sweep_targets().count(), 253);
    }
}
