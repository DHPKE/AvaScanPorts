//! Finds out what devices are called: from the DNS server, and by asking the
//! devices themselves over NetBIOS, mDNS, LLMNR, UPnP and ONVIF.

use super::{hosts, Ctx};
use crate::names::NameSource;
use crate::net::{self, DeviceHttp, NetInterface};
use crate::own_traffic;
use crate::protocols::{dns, netbios, onvif, ssdp};
use crate::records::Host;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(10);
const PARALLEL_LOOKUPS: usize = 16;
/// How often a device is asked again: soon while it has no name, rarely after that.
const ASK_NAMELESS_AFTER: Duration = Duration::from_secs(60);
const ASK_AFTER: Duration = Duration::from_secs(300);
const SEARCH_INTERVAL: Duration = Duration::from_secs(120);
const RESPONSE_WINDOW: Duration = Duration::from_secs(3);
/// Wait for the answers when a single device is asked.
const LOOKUP_WINDOW: Duration = Duration::from_secs(1);
const READ_TIMEOUT: Duration = Duration::from_millis(200);
/// Identifies our questions, so stray answers are not taken for ours.
const QUERY_ID: u16 = 0x4156;

/// Looks up every new host in DNS.
pub fn resolve(ctx: Ctx) {
    loop {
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
        let chunk = pending.len().div_ceil(PARALLEL_LOOKUPS).max(1);
        std::thread::scope(|scope| {
            for batch in pending.chunks(chunk) {
                scope.spawn(|| {
                    for &ip in batch.iter().take_while(|_| ctx.running()) {
                        if let Ok(name) = dns_lookup::lookup_addr(&IpAddr::V4(ip)) {
                            let mut state = ctx.inventory.lock();
                            state.learn_name(ip, NameSource::Dns, &name);
                        }
                    }
                });
            }
        });
        if !ctx.sleep(REFRESH) {
            return;
        }
    }
}

/// Asks each device on the link for its own name.
pub fn ask(ctx: Ctx) {
    let Some(socket) = open_socket(&ctx, "Name lookup") else {
        return;
    };
    let mut asked: HashMap<Ipv4Addr, Instant> = HashMap::new();
    loop {
        let due: HashSet<Ipv4Addr> = ctx
            .inventory
            .lock()
            .hosts
            .values()
            .filter(|h| ctx.iface.is_neighbor(h.ip))
            .filter(|h| {
                let wait = match h.names.best() {
                    Some(_) => ASK_AFTER,
                    None => ASK_NAMELESS_AFTER,
                };
                asked.get(&h.ip).is_none_or(|t| t.elapsed() > wait)
            })
            .map(|h| h.ip)
            .collect();
        for &ip in due.iter().take_while(|_| ctx.running()) {
            send_questions(&socket, ip);
            asked.insert(ip, Instant::now());
            std::thread::sleep(Duration::from_millis(2));
        }
        if !due.is_empty() {
            receive(&ctx, &socket, |from, packet| {
                let ip = *from.ip();
                let answer = due.contains(&ip).then(|| name_in(packet, from.port(), ip));
                if let Some((source, name)) = answer.flatten() {
                    ctx.inventory.lock().name_host(ip, source, &name);
                }
            });
        }
        if !ctx.sleep(REFRESH) {
            return;
        }
    }
}

/// What the device at `ip` is called, outside a scan: asks DNS, then the device
/// itself if it is on one of `networks`, or else tells who made it. May be empty.
pub fn look_up(ip: Ipv4Addr, networks: &[NetInterface]) -> String {
    let mut host = Host::new(ip);
    if let Ok(name) = dns_lookup::lookup_addr(&IpAddr::V4(ip)) {
        host.names.learn(ip, NameSource::Dns, &name);
    }
    let network = networks.iter().find(|n| n.is_neighbor(ip));
    if let Some(iface) = network.filter(|_| host.names.best().is_none()) {
        ask_one(&mut host, iface);
        host.mac = hosts::neighbor_table(iface)
            .into_iter()
            .find_map(|(neighbor, mac)| (neighbor == ip).then_some(mac));
    }
    host.display_name()
}

/// Asks one device for its names.
fn ask_one(host: &mut Host, iface: &NetInterface) {
    let Ok(socket) = net::query_socket(iface.ipv4, READ_TIMEOUT) else {
        return;
    };
    send_questions(&socket, host.ip);
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + LOOKUP_WINDOW;
    while Instant::now() < deadline {
        let Ok((len, SocketAddr::V4(from))) = socket.recv_from(&mut buf) else {
            continue;
        };
        if *from.ip() != host.ip {
            continue;
        }
        if let Some((source, name)) = name_in(&buf[..len], from.port(), host.ip) {
            host.names.learn(host.ip, source, &name);
        }
    }
}

fn send_questions(socket: &UdpSocket, ip: Ipv4Addr) {
    own_traffic::note_udp(socket);
    let reverse = dns::reverse_query(QUERY_ID, ip);
    let _ = socket.send_to(&netbios::status_request(QUERY_ID), (ip, netbios::PORT));
    let _ = socket.send_to(&reverse, (ip, dns::MDNS_PORT));
    let _ = socket.send_to(&reverse, (dns::LLMNR_GROUP, dns::LLMNR_PORT));
}

/// The name in an answer from `port` of the device at `ip`.
fn name_in(packet: &[u8], port: u16, ip: Ipv4Addr) -> Option<(NameSource, String)> {
    let reverse = || dns::reverse_answer(packet, QUERY_ID, ip);
    match port {
        netbios::PORT => Some((
            NameSource::NetBios,
            netbios::computer_name(packet, QUERY_ID)?,
        )),
        dns::MDNS_PORT => Some((NameSource::Mdns, reverse()?)),
        dns::LLMNR_PORT => Some((NameSource::Llmnr, reverse()?)),
        _ => None,
    }
}

/// Searches for UPnP devices and reads their names from their descriptions.
pub fn search_upnp(ctx: Ctx) {
    let Some(socket) = open_socket(&ctx, "UPnP search") else {
        return;
    };
    let http = DeviceHttp::new();
    loop {
        own_traffic::note_udp(&socket);
        let _ = socket.send_to(ssdp::SEARCH.as_bytes(), (ssdp::GROUP, ssdp::PORT));
        let mut descriptions: HashMap<Ipv4Addr, String> = HashMap::new();
        receive(&ctx, &socket, |from, packet| {
            let ip = *from.ip();
            if let Some(url) =
                ssdp::description_url(packet, ip).filter(|_| ctx.iface.is_neighbor(ip))
            {
                descriptions.entry(ip).or_insert(url);
            }
        });
        for (ip, url) in descriptions {
            if !ctx.running() {
                return;
            }
            let description = http.get(&url).unwrap_or_default();
            let mut state = ctx.inventory.lock();
            // The last name that is any use stays.
            for name in ssdp::names(&description) {
                state.name_host(ip, NameSource::Upnp, &name);
            }
        }
        if !ctx.sleep(SEARCH_INTERVAL) {
            return;
        }
    }
}

/// Searches for ONVIF cameras and reads their names from their answers.
pub fn search_onvif(ctx: Ctx) {
    let Some(socket) = open_socket(&ctx, "ONVIF search") else {
        return;
    };
    loop {
        let search = onvif::search(rand::random());
        own_traffic::note_udp(&socket);
        let _ = socket.send_to(search.as_bytes(), (onvif::GROUP, onvif::PORT));
        receive(&ctx, &socket, |from, packet| {
            let ip = *from.ip();
            if !ctx.iface.is_neighbor(ip) {
                return;
            }
            let answer = String::from_utf8_lossy(packet);
            let mut state = ctx.inventory.lock();
            // The last name that is any use stays.
            for name in onvif::names(&answer) {
                state.name_host(ip, NameSource::Onvif, &name);
            }
        });
        if !ctx.sleep(SEARCH_INTERVAL) {
            return;
        }
    }
}

fn open_socket(ctx: &Ctx, purpose: &str) -> Option<UdpSocket> {
    net::query_socket(ctx.iface.ipv4, READ_TIMEOUT)
        .inspect_err(|e| {
            ctx.inventory
                .log("Warning", format!("{purpose} unavailable: {e}"));
        })
        .ok()
}

/// Hands every datagram that arrives within the response window to `handle`.
fn receive(ctx: &Ctx, socket: &UdpSocket, mut handle: impl FnMut(std::net::SocketAddrV4, &[u8])) {
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + RESPONSE_WINDOW;
    while ctx.running() && Instant::now() < deadline {
        if let Ok((len, SocketAddr::V4(from))) = socket.recv_from(&mut buf) {
            handle(from, &buf[..len]);
        }
    }
}
