//! Decoders for the protocols carried inside Ethernet, UDP and TCP: timing,
//! audio and video streams, lighting control, discovery and addressing.

use super::checks::Sequence;
use super::dissect::{Dissection, Layer};
use crate::protocols::frame::{Ipv4, Udp};
use crate::protocols::{
    ableton_link, artnet, clx, dhcp, dns, live, lldp, media, osc, psn, ptp, rtmp, sacn, sap, srt,
    stp, stun,
};
use crate::util::{be16, be32, hex_colon, join, le16};
use std::net::Ipv4Addr;

const RTP_HEADER: usize = 12;

pub fn ptp_message(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(message) = ptp::parse(p) else {
        return d.malformed("Malformed PTP message");
    };
    // PTPv2 numbers its messages; PTPv1 keeps the number elsewhere.
    let number = (message.version != ptp::Version::V1)
        .then(|| be16(p, 30))
        .flatten();
    let mut layer = Layer::new("PTP", start, p.len());
    layer
        .field("Version", message.version)
        .field("Message", message.kind)
        .field("Domain", message.domain)
        .field("Clock identity", &message.clock_id)
        .field("Port", message.port)
        .optional("Sequence", number)
        .field("Log message interval", message.log_interval);
    if let Some(gm) = &message.grandmaster {
        layer
            .field("Grandmaster", &gm.identity)
            .field("Priority 1", gm.priority1)
            .field("Clock class", gm.clock_class)
            .field("Clock accuracy", format!("0x{:02x}", gm.accuracy))
            .field("Priority 2", gm.priority2)
            .field("Steps removed", gm.steps_removed);
    }
    d.info(format!(
        "{} {}, domain {}, clock {}",
        message.version, message.kind, message.domain, message.clock_id
    ));
    d.push(layer);
}

pub fn rtp(d: &mut Dissection, ip: &Ipv4, udp: &Udp, start: usize) {
    let p = udp.payload;
    let (Some(number), Some(timestamp), Some(ssrc)) = (be16(p, 2), be32(p, 4), be32(p, 8)) else {
        return;
    };
    if p[0] >> 6 != 2 {
        return;
    }
    let (sources, payload_type, marker) = (usize::from(p[0] & 0x0f), p[1] & 0x7f, p[1] & 0x80 != 0);
    // Types 72 to 76 with the marker bit are RTCP reports sharing the port.
    if marker && (72..=76).contains(&payload_type) {
        d.info("RTCP report");
        return d.push(Layer::new("RTCP", start, p.len()));
    }
    let mut layer = Layer::new("RTP", start, (RTP_HEADER + sources * 4).min(p.len()));
    layer
        .field("Payload type", payload_type)
        .field("Sequence number", number)
        .field("Timestamp", timestamp)
        .field("SSRC", format!("0x{ssrc:08x}"))
        .field("Marker", if marker { "Set" } else { "Not set" });
    if media::inspect(p).mpeg_ts {
        layer.field("Carries", "MPEG transport stream");
    }
    d.info(format!(
        "Payload type {payload_type}, sequence {number}, timestamp {timestamp}, SSRC 0x{ssrc:08x}"
    ));
    d.push(layer);
    d.sequence = Some(Sequence::Rtp {
        source: ip.src,
        ssrc,
        number,
    });
}

pub fn art_net(d: &mut Dissection, p: &[u8], start: usize) {
    let mut layer = Layer::new("Art-Net", start, p.len());
    match artnet::parse(p) {
        Some(artnet::Packet::Poll) => {
            layer.field("OpCode", "ArtPoll");
            d.info("ArtPoll: looking for nodes");
        }
        Some(artnet::Packet::Dmx { universe, length }) => {
            layer
                .field("OpCode", "ArtDmx")
                .field("Universe", universe)
                .field("Channels", length);
            d.info(format!("ArtDmx universe {universe}, {length} channels"));
            // The DMX levels follow the 18-byte header.
            layer.end = (start + 18).min(layer.end);
        }
        Some(artnet::Packet::PollReply(node)) => {
            layer
                .field("OpCode", "ArtPollReply")
                .field("Short name", &node.short_name)
                .field("Long name", &node.long_name)
                .field("Address", node.ip)
                .field("Universes", join(&node.universes));
            d.info(format!("ArtPollReply from {}", node.short_name));
        }
        None => match le16(p, 8).filter(|_| p.starts_with(b"Art-Net\0")) {
            Some(opcode) => {
                layer.field("OpCode", format!("0x{opcode:04x}"));
                d.info(format!("Art-Net OpCode 0x{opcode:04x}"));
            }
            None => return d.malformed("Malformed Art-Net packet"),
        },
    }
    d.push(layer);
}

pub fn streaming_acn(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(packet) = sacn::parse(p) else {
        return d.malformed("Malformed sACN packet");
    };
    let mut layer = Layer::new("sACN (E1.31)", start, p.len());
    layer
        .field("Source name", &packet.source_name)
        .field("CID", &packet.cid);
    match &packet.kind {
        sacn::Kind::Data { universe, priority } => {
            layer
                .field("Universe", universe)
                .field("Priority", priority);
            d.info(format!(
                "Universe {universe}, priority {priority}, from {}",
                packet.source_name
            ));
        }
        sacn::Kind::Discovery { universes } => {
            layer.field("Universes", join(universes));
            d.info(format!(
                "Universe discovery from {}: {} universes",
                packet.source_name,
                universes.len()
            ));
        }
    }
    d.push(layer);
}

pub fn dhcp_message(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(message) = dhcp::parse(p) else {
        return d.malformed("Malformed DHCP message");
    };
    let address = |ip: Ipv4Addr| (!ip.is_unspecified()).then_some(ip);
    let mut layer = Layer::new("DHCP", start, p.len());
    layer
        .field("Message", message.kind.name())
        .field("Transaction", format!("0x{:08x}", message.xid))
        .field("Client MAC", hex_colon(&message.mac))
        .optional("Client address", address(message.ciaddr))
        .optional("Offered address", address(message.yiaddr))
        .optional("Requested address", message.requested_ip)
        .optional("Server", message.server_id)
        .optional("Hostname", message.hostname.as_ref())
        .optional("Vendor class", message.vendor_class.as_ref());
    d.info(format!(
        "{} for {}{}",
        message.kind.name(),
        hex_colon(&message.mac),
        message
            .hostname
            .as_ref()
            .map(|name| format!(" ({name})"))
            .unwrap_or_default()
    ));
    match message.kind {
        dhcp::MessageType::Nak => d.problem("DHCP server refused the request (NAK)"),
        dhcp::MessageType::Decline => {
            d.problem("Device declined its address: it is already in use (DHCP Decline)")
        }
        _ => {}
    }
    d.push(layer);
}

pub fn dns_message(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(message) = dns::parse(p) else {
        return d.malformed("Malformed DNS message");
    };
    let kind = if message.response {
        "Response"
    } else {
        "Query"
    };
    let first = message
        .first
        .map(|(name, record)| format!("{name} ({record})"));
    let mut layer = Layer::new(d.summary.protocol, start, p.len());
    layer
        .field("Message", kind)
        .field("Questions", message.questions)
        .field("Answers", message.answers)
        .optional("First name", first.as_ref());
    let count = if message.response {
        message.answers
    } else {
        message.questions
    };
    d.info(format!(
        "{kind}: {}{}",
        first.unwrap_or_default(),
        if count > 1 {
            format!(" and {} more", count - 1)
        } else {
            String::new()
        }
    ));
    d.push(layer);
}

pub fn announcement(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(sap) = sap::parse(p) else {
        return d.malformed("Malformed SAP announcement");
    };
    let sdp = &sap.sdp;
    let format = [
        Some(sdp.encoding.clone()),
        sdp.sample_rate.map(|r| r.to_string()),
        sdp.channels.map(|c| c.to_string()),
    ];
    let format = format
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    let mut layer = Layer::new("SAP / SDP", start, p.len());
    layer
        .field(
            "Message",
            if sap.deletion {
                "Deletion"
            } else {
                "Announcement"
            },
        )
        .field("Origin", sap.origin)
        .field("Session", &sdp.session_name)
        .optional("Stream address", sdp.connection)
        .optional("Stream port", sdp.port)
        .field("Format", &format)
        .optional("Packet time", sdp.ptime.as_ref())
        .optional("PTP reference", sdp.ptp_reference.as_ref());
    d.info(format!(
        "{} of {} {format}",
        if sap.deletion {
            "Deletion"
        } else {
            "Announcement"
        },
        sdp.session_name
    ));
    d.push(layer);
}

pub fn ntp(d: &mut Dissection, p: &[u8], start: usize) {
    let (Some(&first), Some(&stratum)) = (p.first(), p.get(1)) else {
        return d.malformed("Truncated NTP message");
    };
    let (leap, version, mode) = (first >> 6, first >> 3 & 7, first & 7);
    let mode_name = match mode {
        1 => "Symmetric active",
        2 => "Symmetric passive",
        3 => "Client",
        4 => "Server",
        5 => "Broadcast",
        _ => "Other",
    };
    let mut layer = Layer::new("NTP", start, p.len());
    layer
        .field("Mode", mode_name)
        .field("Version", version)
        .field("Stratum", stratum);
    d.info(format!("{mode_name}, version {version}, stratum {stratum}"));
    // Leap indicator 3 is the alarm condition: the clock is not set.
    if leap == 3 && matches!(mode, 4 | 5) {
        d.problem("NTP server is not synchronized");
    }
    d.push(layer);
}

pub fn stage_tracking(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(packet) = psn::parse(p) else {
        return d.malformed("Malformed PosiStageNet packet");
    };
    let mut layer = Layer::new("PosiStageNet", start, p.len());
    match packet {
        psn::Packet::Info { system, trackers } => {
            layer.field("Message", "Info").field("System", &system);
            for (id, name) in &trackers {
                layer.field("Tracker", format!("{id}: {name}"));
            }
            d.info(format!("Tracker names of {system}: {}", trackers.len()));
        }
        psn::Packet::Data { trackers } => {
            layer.field("Message", "Data");
            for (id, position) in &trackers {
                let position = position.map_or("no position".into(), psn::describe);
                layer.field("Tracker", format!("{id}: {position}"));
            }
            d.info(format!("Tracker positions: {}", trackers.len()));
        }
    }
    d.push(layer);
}

pub fn ableton_link(d: &mut Dissection, p: &[u8], start: usize) {
    // The same port also carries clock measurements, which are not decoded.
    let Some(message) = ableton_link::parse(p) else {
        return;
    };
    let kind = match message.kind {
        ableton_link::Kind::Alive => "Alive",
        ableton_link::Kind::Response => "Response",
        ableton_link::Kind::ByeBye => "Bye-bye",
    };
    let tempo = message.tempo.map(|bpm| format!("{bpm:.2} BPM"));
    let mut layer = Layer::new("Ableton Link", start, p.len());
    layer
        .field("Message", kind)
        .field("Peer", &message.peer)
        .optional("Session", message.session.as_ref())
        .optional("Tempo", tempo.as_ref())
        .optional("Playing", message.playing)
        .optional("Measurement endpoint", message.endpoint);
    d.info(match tempo {
        Some(tempo) => format!("{kind} from peer {}, {tempo}", message.peer),
        None => format!("{kind} from peer {}", message.peer),
    });
    d.push(layer);
}

pub fn clx_deck(d: &mut Dissection, p: &[u8], start: usize) {
    let mut layer = Layer::new("CLX", start, p.len());
    match clx::parse(p) {
        Some(deck) => {
            layer
                .field("Deck", deck.number)
                .optional("Title", deck.title.as_ref())
                .optional("Artist", deck.artist.as_ref())
                .optional("BPM", deck.bpm)
                .optional("Position", deck.position)
                .optional("Length", deck.length);
            d.info(match &deck.title {
                Some(title) => format!("Deck {}: {title}", deck.number),
                None => format!("Deck {}", deck.number),
            });
        }
        None => {
            layer.optional("Packet type", p.first());
            d.info("CLX message");
        }
    }
    d.push(layer);
}

pub fn open_sound_control(d: &mut Dissection, p: &[u8], start: usize) {
    let messages = osc::decode(p).unwrap_or_default();
    let mut layer = Layer::new("OSC", start, p.len());
    for message in &messages {
        layer.field("Message", message);
    }
    let more = match messages.len() {
        0 | 1 => String::new(),
        n => format!(" and {} more", n - 1),
    };
    d.info(messages.into_iter().next().unwrap_or_default() + &more);
    d.push(layer);
}

pub fn srt_packet(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(packet) = srt::parse(p) else {
        return d.malformed("Malformed SRT packet");
    };
    let mut layer = Layer::new("SRT", start, p.len());
    match packet {
        srt::Packet::Handshake(handshake) => {
            layer
                .field("Packet", "Handshake")
                .field("Step", handshake.step())
                .field("Version", handshake.version)
                .field("Encryption", handshake.cipher().unwrap_or("Not announced"))
                .optional("Latency", handshake.latency.map(|ms| format!("{ms} ms")))
                .optional("Stream ID", handshake.stream_id.as_ref());
            d.info(format!("Handshake: {}", handshake.step()));
            if let Some(reason) = handshake.rejection() {
                d.problem(format!("SRT connection refused: {reason}"));
            }
        }
        srt::Packet::Data(data) => {
            layer = Layer::new("SRT", start, 16);
            layer
                .field("Packet", "Data")
                .field("Sequence number", data.sequence)
                .field("Encrypted", if data.encrypted { "Yes" } else { "No" })
                .field(
                    "Retransmitted",
                    if data.retransmitted { "Yes" } else { "No" },
                );
            d.info(format!("MPEG transport stream, sequence {}", data.sequence));
            if data.retransmitted {
                d.problem("SRT packet sent again after a loss");
            }
        }
        srt::Packet::Ack(next) => {
            layer
                .field("Packet", "Acknowledgement")
                .field("Next sequence number", next);
            d.info(format!("Everything before {next} has arrived"));
        }
        srt::Packet::LossReport(_) => {
            layer.field("Packet", "Loss report");
            d.info("Loss report");
            d.problem("SRT receiver misses packets");
        }
        other => {
            let name = match other {
                srt::Packet::KeepAlive => "Keep-alive",
                srt::Packet::Shutdown => "Shutdown",
                _ => "Acknowledgement received",
            };
            layer.field("Packet", name);
            d.info(name);
        }
    }
    d.push(layer);
}

pub fn stun_message(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(message) = stun::parse(p) else {
        return;
    };
    let mut layer = Layer::new("STUN", start, p.len());
    layer
        .field("Message", message.name())
        .field("ICE check", if message.ice { "Yes" } else { "No" })
        .optional("User name", message.username.as_ref())
        .optional("Address seen", message.mapped)
        .optional("Software", message.software.as_ref())
        .optional("Error", message.error);
    d.info(match message.mapped {
        Some(address) => format!("{}, your address is {address}", message.name()),
        None => message.name().to_string(),
    });
    // 401 only starts the login, and 487 settles which side leads.
    if let Some(code) = message.error.filter(|code| !matches!(code, 401 | 487)) {
        d.problem(format!("STUN error {code}"));
    }
    d.push(layer);
}

pub fn rtsp_message(d: &mut Dissection, p: &[u8]) {
    text(d, p);
    // 401 only starts the login.
    let failure = d.summary.info.strip_prefix("RTSP/1.0 ");
    let failure = failure.filter(|s| s.starts_with(['4', '5']) && !s.starts_with("401"));
    if let Some(status) = failure.map(str::to_string) {
        d.problem(format!("RTSP error: {status}"));
    }
}

pub fn rtmp_command(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(values) = rtmp::captured_command(p) else {
        return;
    };
    let name = values
        .first()
        .and_then(rtmp::Value::text)
        .unwrap_or_default();
    let field = |i: usize, name| values.get(i)?.get(name)?.text();
    let address = field(2, "tcUrl").map(live::public_url);
    let status = field(3, "code");
    let mut layer = Layer::new("RTMP", start, p.len());
    layer
        .field("Command", name)
        .optional("Address", address.as_ref())
        .optional("Status", status)
        .optional("Description", field(3, "description"));
    d.info(match address.as_deref().or(status) {
        Some(detail) => format!("{name}: {detail}"),
        None => name.to_string(),
    });
    if name == "_error" || field(3, "level") == Some("error") {
        d.problem(format!("RTMP error: {}", status.unwrap_or("refused")));
    }
    d.push(layer);
}

pub fn lldp_neighbor(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(neighbor) = lldp::parse(p) else {
        return d.malformed("Malformed LLDP frame");
    };
    let mut layer = Layer::new("LLDP", start, p.len());
    layer
        .field("System name", &neighbor.system_name)
        .field("Chassis ID", &neighbor.chassis_id)
        .field("Port ID", &neighbor.port_id)
        .field("Port description", &neighbor.port_description)
        .field("System description", &neighbor.system_description)
        .field("Capabilities", join(&neighbor.capabilities))
        .optional("Management address", neighbor.management_ip)
        .optional("Port VLAN", neighbor.port_vlan)
        .field("Time to live", format!("{} s", neighbor.ttl));
    d.info(format!(
        "{} port {}",
        neighbor.system_name, neighbor.port_id
    ));
    d.push(layer);
}

pub fn spanning_tree(d: &mut Dissection, p: &[u8], start: usize) {
    let Some(bpdu) = stp::parse(p) else {
        return;
    };
    let mut layer = Layer::new("Spanning tree", start, p.len());
    layer.optional("Root bridge", bpdu.root.as_ref()).field(
        "Topology change",
        if bpdu.topology_change { "Yes" } else { "No" },
    );
    d.info(match &bpdu.root {
        Some(root) => format!("Root bridge {root}"),
        None => "Topology change notification".into(),
    });
    if bpdu.topology_change {
        d.problem("Spanning tree topology change");
    }
    d.push(layer);
}

/// Quotes the first line of a payload that is readable text, such as an
/// HTTP, RTSP or SIP request, in the packet list.
pub fn text(d: &mut Dissection, p: &[u8]) {
    let line = p
        .split(|&b| b == b'\r' || b == b'\n')
        .next()
        .unwrap_or_default();
    if line.len() >= 4 && line.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        d.info(String::from_utf8_lossy(line));
        d.summary.quotes_payload = true;
    }
}
