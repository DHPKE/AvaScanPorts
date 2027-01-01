//! Passive packet capture (libpcap / Npcap): protocol statistics, VLAN tags,
//! multicast groups, IGMP membership, LLDP, layer-2 PTP and host discovery.
//!
//! When capture is running it is the single source of UDP protocol data; the
//! UDP listeners then only keep their multicast groups joined.

use super::Ctx;
use crate::ingest;
use crate::inventory::State;
use crate::limits::{Capped, CappedSet};
use crate::net::NetInterface;
use crate::own_traffic;
use crate::protocols::{frame, lldp, media, ptp, sdvoe, stp};
use crate::records::{MulticastGroup, ProtocolStat, Vlan};
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const ETHERTYPE_ARP: u16 = 0x0806;

pub fn run(ctx: Ctx) {
    let set_status = |status: String| ctx.inventory.lock().capture_status = status;
    if !library_available() {
        return set_status(
            "Unavailable: install Npcap (npcap.com) to enable packet capture".into(),
        );
    }
    let device = match find_device(&ctx.iface) {
        Some(d) => d,
        None => return set_status("Unavailable: no capture device for this interface".into()),
    };
    let capture = pcap::Capture::from_device(device).and_then(|c| {
        c.promisc(true)
            .snaplen(1600)
            .timeout(500)
            .immediate_mode(true)
            .open()
    });
    let mut capture = match capture {
        Ok(c) => c,
        Err(e) => return set_status(format!("Unavailable: {e} (run with elevated privileges)")),
    };

    set_status("Capturing".into());
    {
        let mut state = ctx.inventory.lock();
        state.capture_active = true;
        state.watch.capture_since = Some(Instant::now());
    }
    while ctx.running() {
        match capture.next_packet() {
            Ok(packet) => {
                let header = packet.header;
                ctx.inventory
                    .analyzer
                    .offer(timestamp(header), header.len, packet.data);
                dissect(
                    &mut ctx.inventory.lock(),
                    &ctx.iface,
                    header.len as usize,
                    packet.data,
                );
            }
            Err(pcap::Error::TimeoutExpired) => {}
            Err(e) => {
                set_status(format!("Stopped: {e}"));
                break;
            }
        }
    }
    let mut state = ctx.inventory.lock();
    state.capture_active = false;
    state.watch.capture_since = None;
}

/// When the packet was captured, as time since the Unix epoch.
fn timestamp(header: &pcap::PacketHeader) -> Duration {
    // The fields of a `timeval` differ in width between platforms.
    let micros = (header.ts.tv_usec as u32).min(999_999);
    Duration::new(header.ts.tv_sec as u64, micros * 1_000)
}

/// Picks the pcap device that carries the interface's IPv4 address.
fn find_device(iface: &NetInterface) -> Option<pcap::Device> {
    pcap::Device::list()
        .ok()?
        .into_iter()
        .find(|d| d.addresses.iter().any(|a| a.addr == IpAddr::V4(iface.ipv4)))
}

/// Updates the inventory from one captured Ethernet frame. Capture cuts long
/// frames short, so traffic is measured by their `len` on the wire.
pub fn dissect(state: &mut State, iface: &NetInterface, len: usize, data: &[u8]) {
    let Some(frame) = frame::parse(data) else {
        return;
    };
    let frame = frame::Frame { len, ..frame };
    let protocol = frame::classify(&frame);
    let ip = frame.ipv4();
    let is_probe = ip
        .as_ref()
        .is_some_and(|ip| own_traffic::is_probe(ip, iface.ipv4));
    if !is_probe {
        count(state, protocol, frame.len);
    }

    if let Some(tag) = frame.outer_vlan {
        let vlan = state.vlans.entry(tag.id).or_insert_with(|| Vlan {
            id: tag.id,
            ..Default::default()
        });
        vlan.meter.add(frame.len);
        vlan.priorities.insert(tag.priority);
        vlan.macs.insert_capped(frame.src_mac);
        vlan.inner_vlans.extend(frame.inner_vlan.map(|t| t.id));
    }

    if frame.dst_mac == [0xff; 6] {
        state.watch.broadcast.add(frame.len);
    }
    if frame.dst_mac == stp::BRIDGE_GROUP {
        if let Some(bpdu) = stp::parse(frame.payload) {
            if let Some(root) = bpdu.root {
                state.watch.stp_root(root);
            }
            if bpdu.topology_change {
                state.watch.topology_change();
            }
        }
    }

    match frame.ethertype {
        lldp::ETHERTYPE => ingest::lldp_frame(state, frame.src_mac, frame.payload),
        ptp::ETHERTYPE => ingest::ptp_message(state, None, frame.payload),
        frame::AVTP_ETHERTYPE => ingest::avdecc_frame(state, frame.payload),
        ETHERTYPE_ARP => {
            state.watch.arp_frame(data);
            if let Some(ip) = crate::util::ipv4(frame.payload, 14).filter(|ip| iface.contains(*ip))
            {
                state.host_mac(ip, frame.src_mac, "ARP");
            }
        }
        _ => {}
    }

    let Some(ip) = ip else { return };
    // Only same-subnet senders reveal their own MAC; routed traffic shows the gateway's.
    record_local_host(state, iface, ip.src, frame.src_mac, "Traffic");
    let group = (!is_probe).then(|| multicast_group(state, ip.dst, protocol));
    if let Some(group) = group.flatten() {
        group.meter.add(frame.len);
        group.sources.insert_capped(ip.src);
        if let Some(udp) = ip.udp() {
            group.payload_bytes += udp.payload.len() as u64;
            // Keep the media port: RTCP on the next port must not replace it.
            if *group.port.get_or_insert(udp.dst_port) == udp.dst_port {
                group.hint = media::inspect(udp.payload);
            }
        }
    }
    if ip.is_igmp_query() {
        state.watch.igmp_querier = Some((ip.src, Instant::now()));
    }
    for (group_ip, joined) in ip.igmp_memberships() {
        if let Some(role) = sdvoe::Role::of_member(group_ip).filter(|_| joined) {
            sdvoe_member(state, ip.src, role);
        }
        let Some(group) = multicast_group(state, group_ip, "IGMP") else {
            continue;
        };
        if joined {
            group.members.insert_capped(ip.src);
        } else {
            group.members.remove(&ip.src);
        }
    }
    if let Some((vendor, device)) = ip.vendor_endpoint().filter(|(_, d)| iface.is_neighbor(*d)) {
        ingest::vendor_device(state, vendor.name, Some(device), device.to_string(), "", "");
    }
    if let Some(udp) = ip.udp() {
        // To a single device the SDVoE port can carry anything, such as BitTorrent.
        if udp.dst_port != sdvoe::PORT || ip.is_to_group() {
            ingest::udp(state, ip.src, udp.dst_port, udp.payload);
        }
        let destination = SocketAddrV4::new(ip.dst, udp.dst_port);
        ingest::ipmx_report(state, ip.src, destination, udp.payload);
        if !is_probe {
            let source = SocketAddrV4::new(ip.src, udp.src_port);
            ingest::srt_caller(state, source, destination, udp.payload);
        }
    }
    ingest::live_stream(state, &ip, frame.len);
}

/// Adds a frame to the traffic of its protocol.
fn count(state: &mut State, protocol: &'static str, len: usize) {
    state
        .protocols
        .entry(protocol)
        .or_insert_with(|| ProtocolStat {
            name: protocol,
            ..Default::default()
        })
        .meter
        .add(len);
}

/// Records a device that listens to the group of all SDVoE encoders or decoders.
fn sdvoe_member(state: &mut State, ip: Ipv4Addr, role: sdvoe::Role) {
    if let Some(device) = ingest::sdvoe_device(state, Some(ip), None, "IGMP") {
        if device.role == sdvoe::Role::Unknown {
            device.role = role;
        }
    }
}

/// Records a sender on the local link. Routed traffic is skipped because it
/// carries the gateway's MAC; link-local senders are flagged as such since they
/// usually are devices that never got an address from DHCP.
fn record_local_host(
    state: &mut State,
    iface: &NetInterface,
    ip: Ipv4Addr,
    mac: [u8; 6],
    source: &'static str,
) {
    let source = if ip.is_link_local() {
        "Link-local"
    } else {
        source
    };
    if iface.is_neighbor(ip) {
        state.host_mac(ip, mac, source);
    }
}

/// The record of a multicast group, unless the table is full or `ip` is not multicast.
fn multicast_group<'a>(
    state: &'a mut State,
    ip: Ipv4Addr,
    protocol: &'static str,
) -> Option<&'a mut MulticastGroup> {
    if !ip.is_multicast() || !state.multicast.admits(&ip) {
        return None;
    }
    let group = state.multicast.entry(ip).or_insert_with(|| MulticastGroup {
        group: Some(ip),
        protocol,
        ..Default::default()
    });
    // Prefer the traffic's protocol over the IGMP placeholder.
    if group.protocol == "IGMP" && protocol != "IGMP" {
        group.protocol = protocol;
    }
    Some(group)
}

/// On Windows the Npcap DLLs live outside the default search path and may be
/// missing entirely; `wpcap.dll` is delay-loaded so the app still starts.
///
/// The library is loaded by its full path in the system directory, so a
/// `wpcap.dll` planted next to the program or in the working folder is never used.
#[cfg(windows)]
fn library_available() -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::LibraryLoader::{
        LoadLibraryExW, LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    let path: Vec<u16> = crate::net::system_directory()
        .join(r"Npcap\wpcap.dll")
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `path` is a valid, NUL-terminated UTF-16 string that outlives the call.
    // The altered search path resolves Packet.dll from the same Npcap folder.
    let module = unsafe {
        LoadLibraryExW(
            path.as_ptr(),
            std::ptr::null_mut(),
            LOAD_WITH_ALTERED_SEARCH_PATH,
        )
    };
    !module.is_null()
}

#[cfg(not(windows))]
fn library_available() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tells_sdvoe_devices_by_their_groups() {
        let mut state = State::default();
        let ip = Ipv4Addr::new(10, 0, 0, 7);
        sdvoe_member(&mut state, ip, sdvoe::Role::Decoder);
        sdvoe_member(&mut state, ip, sdvoe::Role::Encoder);
        assert_eq!(state.sdvoe["10.0.0.7"].role, sdvoe::Role::Decoder);
    }

    #[test]
    fn records_vlan_multicast_and_host() {
        let iface = NetInterface {
            name: "eth0".into(),
            label: String::new(),
            ipv4: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 24,
            mac: None,
            index: 0,
        };
        let mut f = vec![0x01, 0x00, 0x5e, 0x7f, 0xff, 0xff, 0, 0x1d, 0xc1, 1, 2, 3];
        f.extend_from_slice(&[0x81, 0x00, 0x00, 0x14, 0x08, 0x00]);
        f.extend_from_slice(&[
            0x45, 0, 0, 28, 0, 0, 0, 0, 1, 17, 0, 0, 10, 0, 0, 7, 239, 255, 255, 255,
        ]);
        f.extend_from_slice(&[0x26, 0x93, 0x26, 0x93, 0, 8, 0, 0]);
        let mut state = State::default();
        dissect(&mut state, &iface, f.len(), &f);
        assert_eq!(state.vlans[&20].meter.packets, 1);
        assert_eq!(
            state.multicast[&Ipv4Addr::new(239, 255, 255, 255)].protocol,
            "SAP"
        );
        assert_eq!(
            state.hosts[&Ipv4Addr::new(10, 0, 0, 7)].mac,
            Some([0, 0x1d, 0xc1, 1, 2, 3])
        );
    }
}
