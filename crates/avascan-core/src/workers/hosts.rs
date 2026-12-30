//! Host discovery: an optional UDP sweep to populate the OS neighbor (ARP)
//! cache, then reading that cache and checking that quiet hosts are still there.

use super::Ctx;
use crate::inventory::State;
use crate::names::NameSource;
use crate::net::NetInterface;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

const REFRESH: Duration = Duration::from_secs(10);
const SWEEP_EVERY: u32 = 6;
/// UDP discard port: harmless to probe, and any datagram forces ARP resolution.
const PROBE_PORT: u16 = 9;
/// Silence after which a host is asked whether it is still there.
const CHECK_AFTER: Duration = Duration::from_secs(30);
/// A host answers a TCP connection on this port either by accepting it or by refusing it.
const CHECK_PORT: u16 = 80;
const CHECK_TIMEOUT: Duration = Duration::from_millis(500);
const PARALLEL_CHECKS: usize = 32;

pub fn run(ctx: Ctx) {
    let own_name = dns_lookup::get_hostname().unwrap_or_default();
    for round in 0u32.. {
        if ctx.options.active_probing && round % SWEEP_EVERY == 0 {
            sweep(&ctx);
        }
        let neighbors = neighbor_table(&ctx.iface);
        {
            let mut state = ctx.inventory.lock();
            state.neighbor_cache(&neighbors, "ARP");
            list_this_computer(&mut state, &ctx.iface, &own_name);
        }
        if ctx.options.active_probing {
            check_quiet_hosts(&ctx);
        }
        if !ctx.sleep(REFRESH) {
            break;
        }
    }
}

/// The scan asks only other devices, so this computer is listed by what it knows of itself.
fn list_this_computer(state: &mut State, iface: &NetInterface, name: &str) {
    let source = NameSource::ThisComputer;
    if let Some(mac) = iface.mac.as_deref().and_then(parse_mac) {
        state.host_mac(iface.ipv4, mac, source.label());
    }
    state.name_host(iface.ipv4, source, name);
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

/// Knocks on hosts nothing has been heard from lately, so a device that is
/// still there stays online even when it never speaks up by itself.
fn check_quiet_hosts(ctx: &Ctx) {
    let quiet: Vec<Ipv4Addr> = ctx
        .inventory
        .lock()
        .hosts
        .values()
        .filter(|h| h.is_quiet(CHECK_AFTER) && ctx.iface.is_neighbor(h.ip))
        .map(|h| h.ip)
        .collect();
    let chunk = quiet.len().div_ceil(PARALLEL_CHECKS).max(1);
    std::thread::scope(|scope| {
        for batch in quiet.chunks(chunk) {
            scope.spawn(move || {
                for &ip in batch {
                    if !ctx.running() {
                        return;
                    }
                    if answers(ip) {
                        ctx.inventory.lock().heard(ip);
                    }
                }
            });
        }
    });
}

/// Whether the host accepts or refuses a TCP connection: either way it is there.
fn answers(ip: Ipv4Addr) -> bool {
    let address = SocketAddr::new(IpAddr::V4(ip), CHECK_PORT);
    match TcpStream::connect_timeout(&address, CHECK_TIMEOUT) {
        Ok(_) => true,
        Err(e) => e.kind() == ErrorKind::ConnectionRefused,
    }
}

/// Reads the operating system's IPv4 neighbor cache.
pub fn neighbor_table(iface: &NetInterface) -> Vec<(Ipv4Addr, [u8; 6])> {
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
    fn lists_this_computer_by_name() {
        let mut state = State::default();
        let iface = NetInterface {
            mac: Some("00:1d:c1:00:00:09".into()),
            ..iface("en0")
        };
        list_this_computer(&mut state, &iface, "MacStudio.local");
        let host = &state.hosts[&iface.ipv4];
        assert_eq!(host.display_name(), "MacStudio");
        assert_eq!(host.mac, Some([0, 0x1d, 0xc1, 0, 0, 9]));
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
