//! Turns decoded packets into inventory updates. Shared by the UDP listeners
//! and the packet capture so either path yields the same results.

use crate::inventory::State;
use crate::limits::{self, Capped, CappedSet};
use crate::names::NameSource;
use crate::protocols::frame::Ipv4;
use crate::protocols::{
    ableton_link, artnet, avdecc, clx, dhcp, live, lldp, psn, ptp, qsys, sacn, sap, vendor,
};
use crate::records::*;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Instant;

/// Dispatches a UDP payload to the parser for its port.
pub fn udp(state: &mut State, src: Ipv4Addr, dst_port: u16, payload: &[u8]) {
    match dst_port {
        ptp::EVENT_PORT | ptp::GENERAL_PORT => ptp_message(state, Some(src), payload),
        sap::PORT => sap_announcement(state, payload),
        artnet::PORT => artnet_packet(state, src, payload),
        sacn::PORT => sacn_packet(state, src, payload),
        psn::PORT => psn_packet(state, src, payload),
        ableton_link::PORT => link_message(state, src, payload),
        clx::PORT => clx_packet(state, src, payload),
        qsys::PORT => {
            if let Some(a) = qsys::parse(payload) {
                let ip = a.lan_a.unwrap_or(src);
                vendor_device(
                    state,
                    vendor::QSYS.name,
                    Some(ip),
                    ip.to_string(),
                    &a.name,
                    &a.kind,
                );
                state.learn_name(ip, NameSource::Qsys, &a.name);
            }
        }
        dhcp::SERVER_PORT | dhcp::CLIENT_PORT => {
            if let Some(msg) = dhcp::parse(payload) {
                dhcp_message(state, &msg);
            }
        }
        _ => {}
    }
}

/// Records a PTP message; `src` is `None` for layer-2 PTP.
pub fn ptp_message(state: &mut State, src: Option<Ipv4Addr>, payload: &[u8]) {
    let Some(msg) = ptp::parse(payload) else {
        return;
    };
    let key = (msg.version, msg.domain, msg.clock_id.clone());
    if !state.ptp.admits(&key) {
        return;
    }
    let is_new = !state.ptp.contains_key(&key);
    let clock = state.ptp.entry(key).or_insert_with(|| PtpClock {
        version: msg.version,
        domain: msg.domain,
        clock_id: msg.clock_id.clone(),
        ip: src,
        is_master: false,
        grandmaster: None,
        sync_interval: None,
        best_master: false,
        last_seen: Instant::now(),
    });
    clock.last_seen = Instant::now();
    clock.ip = src.or(clock.ip);
    match msg.role {
        ptp::Role::Master => clock.is_master = true,
        ptp::Role::Slave if msg.version != ptp::Version::V1 => clock.is_master = false,
        _ => {}
    }
    if msg.kind == "Sync" {
        clock.sync_interval = Some(msg.log_interval);
    }
    // PTPv1 slaves echo their master's dataset in Delay_Req; only masters own it.
    if msg.role == ptp::Role::Master {
        if let Some(gm) = msg.grandmaster {
            clock.grandmaster = Some(gm);
        }
    }
    if is_new {
        state.log(
            "Info",
            format!(
                "{} clock {} on domain {}",
                msg.version, msg.clock_id, msg.domain
            ),
        );
    }
    if let Some(ip) = src {
        state.host(ip, "PTP");
    }
}

/// Records or removes an AES67 stream announced over SAP.
pub fn sap_announcement(state: &mut State, payload: &[u8]) {
    let Some(a) = sap::parse(payload) else { return };
    let key = (a.origin, a.msg_id_hash);
    if a.deletion {
        state.streams.remove(&key);
        return;
    }
    if !state.streams.admits(&key) {
        return;
    }
    let sdp = a.sdp;
    let format = match (sdp.sample_rate, sdp.channels) {
        (Some(rate), Some(ch)) => format!("{} {} Hz × {ch}", sdp.encoding, rate),
        _ => sdp.encoding.clone(),
    };
    if !state.streams.contains_key(&key) {
        state.log(
            "Info",
            format!("SAP stream \"{}\" from {}", sdp.session_name, a.origin),
        );
    }
    state.streams.insert(
        key,
        Stream {
            name: limits::text(sdp.session_name),
            source: a.origin,
            group: sdp.connection,
            port: sdp.port,
            encoding: limits::text(sdp.encoding),
            format: limits::text(format),
            ptime: limits::text(sdp.ptime.unwrap_or_default()),
            ptp_reference: limits::text(sdp.ptp_reference.unwrap_or_default()),
            last_seen: Instant::now(),
        },
    );
    state.host(a.origin, "SAP");
}

/// Records Art-Net nodes and DMX traffic.
pub fn artnet_packet(state: &mut State, src: Ipv4Addr, payload: &[u8]) {
    match artnet::parse(payload) {
        Some(artnet::Packet::PollReply(node)) => {
            let key = (node.ip, node.bind_index);
            if !state.artnet.admits(&key) {
                return;
            }
            if !state.artnet.contains_key(&key) {
                state.log(
                    "Info",
                    format!("Art-Net node \"{}\" at {}", node.short_name, node.ip),
                );
            }
            state.name_host(node.ip, NameSource::ArtNet, &node.short_name);
            state.artnet.insert(
                key,
                ArtNetNode {
                    node,
                    last_seen: Instant::now(),
                },
            );
        }
        Some(artnet::Packet::Dmx { universe, .. }) => {
            dmx_universe(state, "Art-Net", universe, src, payload.len());
        }
        _ => {}
    }
}

/// Records sACN sources, their universes and DMX traffic.
pub fn sacn_packet(state: &mut State, src: Ipv4Addr, payload: &[u8]) {
    let Some(pkt) = sacn::parse(payload) else {
        return;
    };
    if !state.sacn.admits(&pkt.cid) {
        return;
    }
    if !state.sacn.contains_key(&pkt.cid) {
        state.log(
            "Info",
            format!("sACN source \"{}\" at {src}", pkt.source_name),
        );
    }
    let source = state
        .sacn
        .entry(pkt.cid.clone())
        .or_insert_with(|| SacnSource {
            cid: pkt.cid,
            name: pkt.source_name.clone(),
            ip: Some(src),
            universes: Default::default(),
            priority: None,
            last_seen: Instant::now(),
        });
    source.last_seen = Instant::now();
    source.ip = Some(src);
    match pkt.kind {
        sacn::Kind::Data { universe, priority } => {
            source.universes.insert_capped(universe);
            source.priority = Some(priority);
            dmx_universe(state, "sACN", universe, src, payload.len());
        }
        sacn::Kind::Discovery { universes } => universes
            .into_iter()
            .for_each(|universe| source.universes.insert_capped(universe)),
    }
    state.name_host(src, NameSource::Sacn, &pkt.source_name);
}

fn dmx_universe(
    state: &mut State,
    protocol: &'static str,
    universe: u16,
    src: Ipv4Addr,
    len: usize,
) {
    let key = (protocol, universe, src);
    if !state.universes.admits(&key) {
        return;
    }
    state
        .universes
        .entry(key)
        .or_insert_with(|| Universe {
            protocol,
            universe,
            source: Some(src),
            ..Default::default()
        })
        .meter
        .add(len);
}

/// Records what a PosiStageNet server tracks.
pub fn psn_packet(state: &mut State, src: Ipv4Addr, payload: &[u8]) {
    let Some(packet) = psn::parse(payload) else {
        return;
    };
    if state.host(src, "PosiStageNet").is_none() {
        return;
    }
    match packet {
        psn::Packet::Info { system, trackers } => {
            for (id, name) in trackers {
                if let Some(tracker) = tracker(state, src, id) {
                    tracker.system = system.clone();
                    tracker.name = name;
                }
            }
        }
        psn::Packet::Data { trackers } => {
            for (id, position) in trackers {
                if let Some(tracker) = tracker(state, src, id) {
                    tracker.position = position.or(tracker.position);
                }
            }
        }
    }
}

/// The record of a tracker, just heard about, unless the table is full.
fn tracker(state: &mut State, server: Ipv4Addr, id: u16) -> Option<&mut Tracker> {
    let key = (server, id);
    if !state.trackers.admits(&key) {
        return None;
    }
    if !state.trackers.contains_key(&key) {
        state.log("Info", format!("PosiStageNet tracker {id} from {server}"));
    }
    let tracker = state.trackers.entry(key).or_insert_with(|| Tracker {
        system: String::new(),
        server,
        id,
        name: String::new(),
        position: None,
        last_seen: Instant::now(),
    });
    tracker.last_seen = Instant::now();
    Some(tracker)
}

/// Records an Ableton Link peer, or removes one that says goodbye.
pub fn link_message(state: &mut State, src: Ipv4Addr, payload: &[u8]) {
    let Some(message) = ableton_link::parse(payload) else {
        return;
    };
    if message.kind == ableton_link::Kind::ByeBye {
        state.link_peers.remove(&message.peer);
        return;
    }
    if !state.link_peers.admits(&message.peer) {
        return;
    }
    if !state.link_peers.contains_key(&message.peer) {
        state.log("Info", format!("Ableton Link peer at {src}"));
    }
    state.link_peers.insert(
        message.peer.clone(),
        LinkPeer {
            id: message.peer,
            ip: src,
            session: message.session.unwrap_or_default(),
            tempo: message.tempo,
            playing: message.playing,
            last_seen: Instant::now(),
        },
    );
    state.host(src, "Ableton Link");
}

/// Records a DJ deck. Playback state and track data arrive in separate packets.
pub fn clx_packet(state: &mut State, src: Ipv4Addr, payload: &[u8]) {
    let Some(news) = clx::parse(payload) else {
        return;
    };
    let key = (src, news.number);
    if !state.clx_decks.admits(&key) {
        return;
    }
    if !state.clx_decks.contains_key(&key) {
        state.log("Info", format!("CLX deck {} from {src}", news.number));
    }
    let record = state.clx_decks.entry(key).or_insert_with(|| ClxDeck {
        sender: src,
        deck: clx::Deck::default(),
        last_seen: Instant::now(),
    });
    record.last_seen = Instant::now();
    record.deck.update(news);
    state.host(src, "CLX");
}

/// Recognises live streams and measures them.
pub fn live_stream(state: &mut State, ip: &Ipv4, len: usize) {
    if ip.dst.is_broadcast() {
        return;
    }
    let ends = |src_port, dst_port| {
        (
            SocketAddrV4::new(ip.src, src_port),
            SocketAddrV4::new(ip.dst, dst_port),
        )
    };
    let ((src, dst), sighting) = if let Some(tcp) = ip.tcp() {
        let (src, dst) = ends(tcp.src_port, tcp.dst_port);
        ((src, dst), live::in_tcp(src, dst, tcp.payload))
    } else if let Some(udp) = ip.udp() {
        let (src, dst) = ends(udp.src_port, udp.dst_port);
        // Media whose setup was seen counts for the stream that was set up.
        let known = [(src, dst), (dst, src)];
        let sighting = if known.iter().any(|m| state.live_media.contains_key(m)) {
            None
        } else if ip.dst.is_multicast() {
            live::transport_stream(dst, udp.payload)
        } else {
            live::in_udp(src, dst, udp.payload)
        };
        ((src, dst), sighting)
    } else {
        return;
    };
    let any_port = |client: SocketAddrV4| SocketAddrV4::new(*client.ip(), 0);
    if let Some(sighting) = sighting {
        // When the packet does not tell, the side that spoke first is the client.
        let from_server = sighting
            .from_server
            .unwrap_or_else(|| state.live_streams.contains_key(&(src, dst)));
        let (server, client) = if from_server { (src, dst) } else { (dst, src) };
        let client = match sighting.protocol {
            live::HLS => any_port(client),
            _ => client,
        };
        record_live_stream(state, (server, client), sighting);
    }
    for (server, client) in [(src, dst), (dst, src)] {
        for ends in [(server, client), (server, any_port(client))] {
            let ends = state.live_media.get(&ends).copied().unwrap_or(ends);
            if let Some(stream) = state.live_streams.get_mut(&ends) {
                stream.meter.add(len);
                stream.last_seen = Instant::now();
                return;
            }
        }
    }
}

fn record_live_stream(state: &mut State, ends: live::Ends, sighting: live::Sighting) {
    let known = state.live_streams.contains_key(&ends);
    if !known && !sighting.reveals_stream() || !state.live_streams.admits(&ends) {
        return;
    }
    let (server, client) = ends;
    // WebRTC peers do not tell which one is the server.
    let is_own_check = [(server, client), (client, server)].iter().any(|(a, b)| {
        let check = (sighting.protocol, *a.ip(), *b.ip());
        state.own_checks.contains(&check)
    });
    if is_own_check {
        return;
    }
    if let Some((server_port, client_port)) = sighting.media_ports {
        let media = (
            SocketAddrV4::new(*server.ip(), server_port),
            SocketAddrV4::new(*client.ip(), client_port),
        );
        if state.live_media.admits(&media) {
            state.live_media.insert(media, ends);
        }
    }
    if !known {
        state.log(
            "Info",
            format!(
                "{} stream between {server} and {}",
                sighting.protocol,
                client.ip()
            ),
        );
    }
    let stream = state
        .live_streams
        .entry(ends)
        .or_insert_with(|| LiveStream {
            protocol: sighting.protocol,
            server,
            client,
            address: String::new(),
            details: String::new(),
            meter: Meter::default(),
            last_seen: Instant::now(),
        });
    // Players go on to ask for variants of the address they started with.
    if stream.address.is_empty() {
        stream.address = limits::text(sighting.address.unwrap_or_default());
    }
    if let Some(details) = sighting.details {
        stream.details = limits::text(details);
    }
}

/// Tracks DHCP clients and which server, if any, answers them.
pub fn dhcp_message(state: &mut State, msg: &dhcp::Message) {
    use dhcp::MessageType::*;
    if !state.dhcp.admits(&msg.mac) {
        return;
    }
    let is_new = !state.dhcp.contains_key(&msg.mac);
    let client = state.dhcp.entry(msg.mac).or_insert_with(|| DhcpClient {
        mac: msg.mac,
        hostname: String::new(),
        vendor: String::new(),
        last_message: "",
        address: None,
        server: None,
        state: "Waiting",
        last_seen: Instant::now(),
    });
    client.last_seen = Instant::now();
    client.last_message = msg.kind.name();
    if let Some(name) = &msg.hostname {
        client.hostname = name.clone();
    }
    if let Some(vendor) = &msg.vendor_class {
        client.vendor = vendor.clone();
    }
    match msg.kind {
        Discover => {
            client.state = "Waiting";
            client.address = None;
            client.server = None;
        }
        Request => {
            client.state = "Requested";
            client.address = msg.requested_ip.or(client.address);
            client.server = msg.server_id.or(client.server);
        }
        Offer => {
            client.state = "Offered";
            client.address = Some(msg.yiaddr);
            client.server = msg.server_id;
        }
        Ack => {
            client.state = "Leased";
            client.address = Some(msg.yiaddr)
                .filter(|ip| !ip.is_unspecified())
                .or(client.address);
            client.server = msg.server_id;
        }
        Nak => client.state = "Refused",
        Release => client.state = "Released",
        Decline => {
            client.state = "Declined";
            client.address = msg.requested_ip.or(client.address);
        }
        _ => {}
    }
    if let (Offer | Ack, Some(server)) = (msg.kind, msg.server_id) {
        state.watch.dhcp_server(server);
    }
    if is_new {
        let name = if client.hostname.is_empty() {
            crate::util::hex_colon(&msg.mac)
        } else {
            client.hostname.clone()
        };
        state.log("Info", format!("DHCP {} from {name}", msg.kind.name()));
    }
}

/// Records (or refreshes) a device seen through a vendor protocol.
pub fn vendor_device(
    state: &mut State,
    protocol: &'static str,
    ip: Option<Ipv4Addr>,
    id: String,
    name: &str,
    kind: &str,
) {
    let key = (protocol, id.clone());
    if !state.vendors.admits(&key) {
        return;
    }
    if !state.vendors.contains_key(&key) {
        state.log(
            "Info",
            format!(
                "{protocol} device {}",
                if name.is_empty() { &id } else { name }
            ),
        );
    }
    let device = state.vendors.entry(key).or_insert_with(|| VendorDevice {
        protocol,
        name: String::new(),
        kind: String::new(),
        ip,
        id,
        last_seen: Instant::now(),
    });
    device.last_seen = Instant::now();
    device.ip = ip.or(device.ip);
    if !name.is_empty() {
        device.name = name.to_string();
    }
    if !kind.is_empty() {
        device.kind = kind.to_string();
    }
    if let Some(ip) = ip {
        state.host(ip, protocol);
    }
}

/// Records an AVB / Milan entity from an AVDECC ADP message.
pub fn avdecc_frame(state: &mut State, payload: &[u8]) {
    let Some(adv) = avdecc::parse(payload) else {
        return;
    };
    const PROTOCOL: &str = vendor::AVDECC.name;
    if adv.departing {
        state.vendors.remove(&(PROTOCOL, adv.entity_id));
    } else {
        let model = format!("Model {}", adv.entity_model_id);
        vendor_device(state, PROTOCOL, None, adv.entity_id, "", &model);
    }
}

/// Records an LLDP neighbor and the VLANs it advertises.
pub fn lldp_frame(state: &mut State, source_mac: [u8; 6], payload: &[u8]) {
    let Some(neighbor) = lldp::parse(payload) else {
        return;
    };
    let key = (neighbor.chassis_id.clone(), neighbor.port_id.clone());
    if !state.lldp.admits(&key) {
        return;
    }
    for (id, name) in neighbor
        .vlans
        .iter()
        .chain(neighbor.port_vlan.map(|id| (id, String::new())).iter())
    {
        // At most 4096 VLANs exist: the id is masked to twelve bits.
        let vlan = state.vlans.entry(*id).or_insert_with(|| Vlan {
            id: *id,
            ..Default::default()
        });
        vlan.via_lldp = true;
        if !name.is_empty() {
            vlan.name = name.clone();
        }
    }
    if let Some(ip) = neighbor.management_ip {
        state.name_host(ip, NameSource::Lldp, &neighbor.system_name);
    }
    if !state.lldp.contains_key(&key) {
        state.log(
            "Info",
            format!(
                "LLDP neighbor {} port {}",
                neighbor.system_name, neighbor.port_id
            ),
        );
    }
    state.lldp.insert(
        key,
        LldpNeighbor {
            neighbor,
            source_mac,
            last_seen: Instant::now(),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::mpegts;

    const SRC: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

    #[test]
    fn joins_tracker_names_and_positions() {
        let mut state = State::default();
        udp(&mut state, SRC, psn::PORT, &psn::tests::info_packet());
        udp(&mut state, SRC, psn::PORT, &psn::tests::data_packet());
        let tracker = &state.trackers[&(SRC, 7)];
        assert_eq!(
            (tracker.name.as_str(), tracker.system.as_str()),
            ("Singer", "Stage left")
        );
        assert_eq!(tracker.position, Some([1.5, 0.0, -2.0]));
        assert!(state.hosts.contains_key(&SRC));
    }

    #[test]
    fn follows_link_peers_until_they_leave() {
        let mut state = State::default();
        let message = ableton_link::tests::message;
        udp(&mut state, SRC, ableton_link::PORT, &message(1));
        assert_eq!(state.link_peers.values().next().unwrap().tempo, Some(125.0));
        udp(&mut state, SRC, ableton_link::PORT, &message(3));
        assert!(state.link_peers.is_empty());
    }

    #[test]
    fn records_clx_decks() {
        let mut state = State::default();
        udp(&mut state, SRC, clx::PORT, &clx::tests::deck_packet());
        assert_eq!(state.clx_decks[&(SRC, 2)].deck.bpm, Some(128.0));
    }

    #[test]
    fn measures_live_streams_with_media_on_other_ports() {
        const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
        let mut state = State::default();
        let mut packet = |src, dst, protocol, ports: [u16; 2], content: &str| {
            let mut payload = ports.map(u16::to_be_bytes).concat();
            payload.resize(if protocol == 6 { 20 } else { 8 }, 0);
            if protocol == 6 {
                payload[12] = 0x50; // Header length.
            }
            payload.extend(content.as_bytes());
            let ip = Ipv4 {
                src,
                dst,
                protocol,
                payload: &payload,
            };
            live_stream(&mut state, &ip, 1000);
            let mut streams = state.live_streams.values();
            streams.next().map(|s| (s.address.clone(), s.meter.packets))
        };
        // An answer alone, such as to a port scan, is no stream.
        let answer = "RTSP/1.0 200 OK\r\n\r\n";
        assert_eq!(packet(SERVER, SRC, 6, [554, 5000], answer), None);
        let request = "DESCRIBE rtsp://10.0.0.9/cam RTSP/1.0\r\n\r\n";
        packet(SRC, SERVER, 6, [5000, 554], request);
        let transport = "RTSP/1.0 200 OK\r\nTransport: RTP/AVP;client_port=6000-6001;server_port=8000-8001\r\n\r\n";
        packet(SERVER, SRC, 6, [554, 5000], transport);
        packet(SERVER, SRC, 17, [8000, 7000], "somebody else's");
        let stream = packet(SERVER, SRC, 17, [8000, 6000], "media");
        assert_eq!(stream, Some(("rtsp://10.0.0.9/cam".to_string(), 3)));
    }

    #[test]
    fn finds_multicast_mpeg_ts() {
        const GROUP: Ipv4Addr = Ipv4Addr::new(239, 1, 1, 1);
        let mut state = State::default();
        let mut payload = [5000u16, 1234, 0, 0].map(u16::to_be_bytes).concat();
        payload.extend(mpegts::tests::packet(256, 0));
        payload.extend(mpegts::tests::program_map_packet());
        let ip = Ipv4 {
            src: SRC,
            dst: GROUP,
            protocol: 17,
            payload: &payload,
        };
        live_stream(&mut state, &ip, payload.len());
        live_stream(&mut state, &ip, payload.len());
        let stream = state.live_streams.values().next().unwrap();
        assert_eq!(stream.address, "udp://239.1.1.1:1234");
        assert_eq!(stream.details, "H264 video, AAC audio, Opus audio");
        assert_eq!(stream.meter.packets, 2);
    }

    #[test]
    fn art_poll_reply_creates_node_and_host() {
        let mut p = vec![0u8; 239];
        p[..8].copy_from_slice(b"Art-Net\0");
        p[8..10].copy_from_slice(&0x2100u16.to_le_bytes());
        p[10..14].copy_from_slice(&[10, 0, 0, 9]);
        p[26..29].copy_from_slice(b"Dim");
        let mut state = State::default();
        let ip = Ipv4Addr::new(10, 0, 0, 9);
        artnet_packet(&mut state, ip, &p);
        assert_eq!(state.artnet.len(), 1);
        assert_eq!(state.hosts[&ip].names.best(), Some("Dim"));
    }
}
