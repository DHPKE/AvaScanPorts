//! Host discovery: an optional UDP sweep to populate the OS neighbor (ARP)
//! cache, then reading that cache and resolving hostnames.

use super::Ctx;
use crate::limits;
use crate::net::NetInterface;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

const REFRESH: Duration = Duration::from_secs(10);
const SWEEP_EVERY: u32 = 6;
/// UDP discard port: harmless to probe, and any datagram forces ARP resolution.
const PROBE_PORT: u16 = 9;

pub fn run(ctx: Ctx) {
    for round in 0u32.. {
        if ctx.options.active_probing && round % SWEEP_EVERY == 0 {
            sweep(&ctx);
        }
        for (ip, mac) in neighbor_table(&ctx.iface) {
            ctx.inventory.lock().host_mac(ip, mac, "ARP");
        }
        resolve_hostnames(&ctx);
        if !ctx.sleep(REFRESH) {
            break;
        }
    }
}

fn sweep(ctx: &Ctx) {
    let Ok(socket) = UdpSocket::bind((ctx.iface.ipv4, 0)) else {
        return;
    };
    for ip in ctx.iface.sweep_targets() {
        if !ctx.running() {
            return;
        }
        let _ = socket.send_to(&[0], SocketAddr::new(IpAddr::V4(ip), PROBE_PORT));
        std::thread::sleep(Duration::from_millis(2));
    }
    // Give the neighbor cache a moment to fill before it is read.
    ctx.sleep(Duration::from_secs(2));
}

fn resolve_hostnames(ctx: &Ctx) {
    let pending: Vec<Ipv4Addr> = {
        let mut state = ctx.inventory.lock();
        state
            .hosts
            .values_mut()
            .filter(|h| !h.dns_checked)
            .map(|h| {
                h.dns_checked = true;
                h.ip
            })
            .collect()
    };
    for ip in pending {
        if !ctx.running() {
            return;
        }
        let Ok(name) = dns_lookup::lookup_addr(&IpAddr::V4(ip)) else {
            continue;
        };
        if name != ip.to_string() {
            if let Some(host) = ctx.inventory.lock().hosts.get_mut(&ip) {
                host.hostname = Some(limits::text(name));
            }
        }
    }
}

/// Reads the operating system's IPv4 neighbor cache.
fn neighbor_table(iface: &NetInterface) -> Vec<(Ipv4Addr, [u8; 6])> {
    #[cfg(target_os = "linux")]
    let text = std::fs::read_to_string("/proc/net/arp").unwrap_or_default();
    #[cfg(not(target_os = "linux"))]
    let text = arp_command_output();
    parse_neighbor_table(&text, iface)
}

#[cfg(not(target_os = "linux"))]
fn arp_command_output() -> String {
    // The tool is named by its full path so nothing else called "arp" can run instead.
    #[cfg(windows)]
    let mut cmd = {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = std::process::Command::new(crate::net::system_directory().join("arp.exe"));
        cmd.arg("-a").creation_flags(CREATE_NO_WINDOW);
        cmd
    };
    #[cfg(not(windows))]
    let mut cmd = {
        let mut cmd = std::process::Command::new("/usr/sbin/arp");
        cmd.arg("-an");
        cmd
    };
    cmd.output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Extracts the `(ip, mac)` neighbors of `iface` from `/proc/net/arp`,
/// `arp -an` (macOS) or `arp -a` (Windows) output: lines holding an IPv4
/// address and a MAC. Addresses in the interface's subnet always count;
/// link-local ones only when the table puts them on this interface (by device
/// name on Linux and macOS, by the `Interface: <ip> --- 0x..` section on Windows).
fn parse_neighbor_table(text: &str, iface: &NetInterface) -> Vec<(Ipv4Addr, [u8; 6])> {
    let mut section = None;
    text.lines()
        .filter_map(|line| {
            let tokens: Vec<&str> = line
                .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
                .filter(|t| !t.is_empty())
                .collect();
            let ip = tokens.iter().find_map(|t| t.parse::<Ipv4Addr>().ok());
            if line.contains("---") {
                section = ip;
                return None;
            }
            let mac = tokens.iter().find_map(|t| parse_mac(t))?;
            let on_iface = section.map_or_else(
                || tokens.contains(&iface.name.as_str()),
                |adapter| adapter == iface.ipv4,
            );
            Some((ip?, mac))
                .filter(|(ip, _)| iface.contains(*ip) || (ip.is_link_local() && on_iface))
        })
        .filter(|(_, mac)| *mac != [0; 6] && *mac != [0xff; 6])
        .collect()
}

fn parse_mac(token: &str) -> Option<[u8; 6]> {
    let parts: Vec<_> = token.split([':', '-']).collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (byte, part) in mac.iter_mut().zip(parts) {
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str) -> NetInterface {
        NetInterface {
            name: name.into(),
            label: String::new(),
            ipv4: Ipv4Addr::new(192, 168, 1, 10),
            prefix: 24,
            mac: None,
            index: 1,
        }
    }

    #[test]
    fn parses_all_platform_formats() {
        let linux = "IP address HW type Flags HW address Mask Device\n\
                     192.168.1.1 0x1 0x2 a4:91:b1:00:00:01 * eth0\n\
                     192.168.1.9 0x1 0x0 00:00:00:00:00:00 * eth0\n\
                     169.254.3.4 0x1 0x2 00:1d:c1:00:00:09 * eth1";
        assert_eq!(
            parse_neighbor_table(linux, &iface("eth0")),
            vec![(Ipv4Addr::new(192, 168, 1, 1), [0xa4, 0x91, 0xb1, 0, 0, 1])]
        );
        let macos = "? (169.254.1.2) at 0:1d:c1:2:3:4 on en0 ifscope [ethernet]";
        assert_eq!(
            parse_neighbor_table(macos, &iface("en0")),
            vec![(Ipv4Addr::new(169, 254, 1, 2), [0, 0x1d, 0xc1, 2, 3, 4])]
        );
        let windows = "Interface: 192.168.1.10 --- 0x5\n\
                       \x20 192.168.1.3           00-1d-c1-0a-0b-0c     dynamic\n\
                       Interface: 10.0.0.5 --- 0x9\n\
                       \x20 169.254.7.7           00-1d-c1-0a-0b-0d     dynamic";
        assert_eq!(
            parse_neighbor_table(windows, &iface("{GUID}")),
            vec![(
                Ipv4Addr::new(192, 168, 1, 3),
                [0, 0x1d, 0xc1, 0x0a, 0x0b, 0x0c]
            )]
        );
    }
}
