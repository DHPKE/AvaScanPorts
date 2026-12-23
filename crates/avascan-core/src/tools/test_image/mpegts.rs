//! Sends the test image as an MPEG transport stream, in plain UDP datagrams or
//! in RTP, to a multicast group or one receiver.

use super::{Clock, Image, FRAME_TICKS};
use crate::net;
use crate::protocols::mpegts::{Muxer, DATAGRAM};
use crate::tools::stream::{failed, transport_stream_address};
use crate::tools::{Ctx, Runner, ToolConfig};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};

pub(super) const IMAGE: &[u8] = include_bytes!("../../../assets/test-image/mpeg-ts.h264");
/// RTP payload type of MPEG-TS.
const PAYLOAD_TYPE: u8 = 33;

pub fn sender(config: &ToolConfig) -> io::Result<Runner> {
    let (to, rtp) = transport_stream_address(&config.host)?;
    let sockets = open(&to)?;
    Ok(Box::new(move |ctx| {
        ctx.info(format!("Sending to {to}"));
        send(&ctx, &sockets, to, rtp);
    }))
}

/// A socket on each interface for a multicast group, otherwise just one.
fn open(to: &SocketAddr) -> io::Result<Vec<UdpSocket>> {
    let sockets: Vec<UdpSocket> = match to.ip() {
        IpAddr::V4(group) if group.is_multicast() => net::interfaces()
            .iter()
            .filter_map(|iface| net::query_socket(iface.ipv4, super::POLL).ok())
            .collect(),
        _ => vec![UdpSocket::bind("0.0.0.0:0")?],
    };
    if sockets.is_empty() {
        return Err(failed("No network connection"));
    }
    Ok(sockets)
}

fn send(ctx: &Ctx, sockets: &[UdpSocket], to: SocketAddr, rtp: bool) {
    let image = Image::new(IMAGE);
    let mut muxer = Muxer::default();
    let mut clock = Clock::start();
    let mut sequence = 0u16;
    let source: [u8; 4] = rand::random();
    let mut failing = false;
    while ctx.running() {
        let Some(number) = clock.due() else {
            std::thread::sleep(clock.wait());
            continue;
        };
        let time = number * FRAME_TICKS;
        let packets = muxer.frame(time, image.is_key(number), image.frame(number));
        let mut failure = None;
        for content in packets.chunks(DATAGRAM) {
            let mut datagram = Vec::with_capacity(12 + DATAGRAM);
            if rtp {
                datagram.extend([0x80, PAYLOAD_TYPE]);
                datagram.extend(sequence.to_be_bytes());
                datagram.extend((time as u32).to_be_bytes());
                datagram.extend(source);
                sequence = sequence.wrapping_add(1);
            }
            datagram.extend(content);
            for socket in sockets {
                // A receiver on this computer that is not there yet answers with an error.
                failure = socket
                    .send_to(&datagram, to)
                    .err()
                    .filter(|e| e.kind() != io::ErrorKind::ConnectionRefused)
                    .or(failure);
            }
        }
        if let Some(error) = failure.as_ref().filter(|_| !failing) {
            ctx.error_at(&to, error.to_string());
        }
        failing = failure.is_some();
    }
}
