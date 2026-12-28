//! Receives an MPEG transport stream sent as plain UDP datagrams or in RTP,
//! from a multicast group or to this computer.

use super::{failed, invalid, is_timeout, Address, Monitor, Sequence, POLL, TIMEOUT};
use crate::net;
use crate::protocols::mpegts::{self, Continuity, Datagram};
use crate::sockets::{self, Transport};
use std::io;
use std::net::{IpAddr, UdpSocket};
use std::time::Instant;

/// RTP sequence numbers are 16 bits wide.
const SEQUENCE_BITS: u32 = 16;

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    if address.url.port().is_none() {
        return Err(invalid(
            "MPEG-TS addresses need a port, as in udp://239.1.1.1:5000",
        ));
    }
    let socket = open(address)?;
    monitor.info("Waiting for the stream");
    let mut buf = [0; 65536];
    let mut source = None;
    let mut losses = Losses::default();
    let mut last_media = Instant::now();
    while monitor.running() {
        if last_media.elapsed() > TIMEOUT {
            return Err(failed(match source {
                Some(_) => "The stream stopped: no media for 10 s",
                None => "Nothing arrives there",
            }));
        }
        let (len, peer) = match socket.recv_from(&mut buf) {
            Err(e) if is_timeout(&e) => continue,
            result => result?,
        };
        let Some(datagram) = Datagram::parse(&buf[..len]) else {
            monitor.warn(format!(
                "{peer} sends something other than an MPEG transport stream"
            ));
            continue;
        };
        if *source.get_or_insert(peer) != peer {
            monitor.warn(format!("{peer} sends to this address too; not counted"));
            continue;
        }
        last_media = Instant::now();
        monitor.found(match datagram.sequence {
            Some(_) => format!("MPEG-TS over RTP from {peer}"),
            None => format!("MPEG-TS over UDP from {peer}"),
        });
        if let Some(tracks) = mpegts::tracks(datagram.packets) {
            monitor.tracks(&tracks);
        }
        monitor.packet(len, losses.before(&datagram));
        monitor.show(datagram.packets);
    }
    Ok(())
}

/// A socket that receives what is sent to the address.
fn open(address: &Address) -> io::Result<UdpSocket> {
    let to = address.resolve(0)?;
    let socket = match to.ip() {
        IpAddr::V4(group) if group.is_multicast() => net::multicast_receiver(group, to.port())?,
        _ => UdpSocket::bind(to).map_err(|e| match e.kind() {
            io::ErrorKind::AddrNotAvailable => {
                invalid("This stream goes to another computer: only multicast streams, and those sent to this computer, can be checked here")
            }
            io::ErrorKind::AddrInUse => {
                failed(sockets::occupied(Transport::Udp, to.port(), sockets::OWN))
            },
            _ => e,
        })?,
    };
    socket.set_read_timeout(Some(POLL))?;
    Ok(socket)
}

/// Counts lost datagrams. RTP numbers them; without it the count is worked out
/// from the transport stream packets that are missing.
#[derive(Default)]
struct Losses {
    sequence: Sequence,
    continuity: Continuity,
}

impl Losses {
    fn before(&mut self, datagram: &Datagram) -> u64 {
        match datagram.sequence {
            Some(number) => self.sequence.lost_before(number.into(), SEQUENCE_BITS),
            None => {
                let missing = self.continuity.missing(datagram.packets);
                missing.div_ceil(datagram.count()) as u64
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::mpegts::tests::packet;

    #[test]
    fn counts_lost_datagrams() {
        let mut losses = Losses::default();
        let mut before = |first: u8| {
            let packets = [packet(256, first), packet(256, first + 1)].concat();
            losses.before(&Datagram::parse(&packets).unwrap())
        };
        assert_eq!([before(0), before(2), before(6), before(8)], [0, 0, 1, 0]);
    }

    #[test]
    fn refuses_streams_to_other_computers() {
        let open = |url: &str| open(&Address::parse(url, "", "").unwrap()).map(|_| ());
        assert!(open("udp://192.0.2.1:5000").is_err());
        assert!(open("udp://@:0").is_ok());
    }
}
