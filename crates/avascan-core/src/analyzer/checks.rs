//! Error checks that need more than one packet: lost and repeated data in
//! TCP connections and RTP streams.

use std::collections::HashMap;
use std::net::Ipv4Addr;

/// Most flows followed at once; past that, tracking starts over.
const MAX_FLOWS: usize = 4_096;

/// Where a packet sits in its flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sequence {
    Tcp {
        /// Source address and port, destination address and port.
        flow: (Ipv4Addr, u16, Ipv4Addr, u16),
        number: u32,
        /// Sequence numbers the segment uses up: its data, plus SYN and FIN.
        len: u32,
        /// Opens a connection, so numbering starts afresh.
        syn: bool,
    },
    Rtp {
        source: Ipv4Addr,
        ssrc: u32,
        number: u16,
    },
}

/// Follows sequence numbers per flow.
#[derive(Default)]
pub struct Tracker {
    /// The next sequence number expected in each TCP direction.
    tcp: HashMap<(Ipv4Addr, u16, Ipv4Addr, u16), u32>,
    /// The newest sequence number of each RTP stream.
    rtp: HashMap<(Ipv4Addr, u32), u16>,
}

impl Tracker {
    /// Notes a packet and says what is wrong with its place in the flow.
    pub fn observe(&mut self, sequence: Sequence) -> Option<String> {
        if self.tcp.len() + self.rtp.len() >= MAX_FLOWS {
            *self = Self::default();
        }
        match sequence {
            Sequence::Tcp {
                flow,
                number,
                len,
                syn,
            } => self.tcp_segment(flow, number, len, syn),
            Sequence::Rtp {
                source,
                ssrc,
                number,
            } => self.rtp_packet((source, ssrc), number),
        }
    }

    fn tcp_segment(
        &mut self,
        flow: (Ipv4Addr, u16, Ipv4Addr, u16),
        number: u32,
        len: u32,
        syn: bool,
    ) -> Option<String> {
        if len == 0 {
            return None;
        }
        let end = number.wrapping_add(len);
        let Some(expected) = self.tcp.get_mut(&flow).filter(|_| !syn) else {
            self.tcp.insert(flow, end);
            return None;
        };
        // Sequence numbers wrap around, so compare them by signed distance.
        let ahead = number.wrapping_sub(*expected) as i32;
        let new_data = end.wrapping_sub(*expected) as i32;
        if new_data > 0 {
            *expected = end;
        }
        match (ahead, new_data) {
            (1.., _) => Some("Earlier TCP data is missing (lost or not captured)".into()),
            // A single old byte is a keep-alive, not a retransmission.
            (_, ..=0) if len > 1 => Some("TCP retransmission".into()),
            _ => None,
        }
    }

    fn rtp_packet(&mut self, stream: (Ipv4Addr, u32), number: u16) -> Option<String> {
        let Some(newest) = self.rtp.get_mut(&stream) else {
            self.rtp.insert(stream, number);
            return None;
        };
        match number.wrapping_sub(*newest) as i16 {
            0 => Some("Duplicate RTP packet".into()),
            ..0 => Some("RTP packet out of order".into()),
            step => {
                *newest = number;
                (step > 1).then(|| format!("RTP sequence gap: {} packets lost", step - 1))
            }
        }
    }
}

/// The one's complement sum used by IPv4 header checksums. A header whose
/// checksum field is right sums to `0xffff`.
pub fn internet_sum(bytes: &[u8]) -> u16 {
    let mut sum = bytes
        .chunks(2)
        .map(|pair| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0)))
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn tcp(number: u32, len: u32) -> Sequence {
        Sequence::Tcp {
            flow: (A, 1000, B, 80),
            number,
            len,
            syn: false,
        }
    }

    #[test]
    fn spots_tcp_retransmissions_and_holes() {
        let mut tracker = Tracker::default();
        assert_eq!(tracker.observe(tcp(u32::MAX - 99, 100)), None);
        assert_eq!(tracker.observe(tcp(0, 100)), None, "wraps around");
        assert_eq!(tracker.observe(tcp(0, 100)).unwrap(), "TCP retransmission");
        assert_eq!(tracker.observe(tcp(99, 1)), None, "keep-alive");
        assert_eq!(tracker.observe(tcp(100, 0)), None, "bare acknowledgement");
        assert!(tracker.observe(tcp(300, 100)).unwrap().contains("missing"));
        assert_eq!(tracker.observe(tcp(400, 100)), None);
    }

    #[test]
    fn spots_rtp_loss_and_reordering() {
        let mut tracker = Tracker::default();
        let mut rtp = |number| {
            tracker.observe(Sequence::Rtp {
                source: A,
                ssrc: 7,
                number,
            })
        };
        assert_eq!(rtp(65_534), None);
        assert_eq!(rtp(65_535), None);
        assert_eq!(rtp(0), None, "wraps around");
        assert_eq!(rtp(4).unwrap(), "RTP sequence gap: 3 packets lost");
        assert_eq!(rtp(2).unwrap(), "RTP packet out of order");
        assert_eq!(rtp(4).unwrap(), "Duplicate RTP packet");
        assert_eq!(rtp(5), None);
    }

    #[test]
    fn checksums_a_header() {
        let header = [
            0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8,
            0, 0xc7,
        ];
        assert_eq!(internet_sum(&header), 0xffff);
        assert_eq!(internet_sum(&[0x01]), 0x0100);
    }
}
