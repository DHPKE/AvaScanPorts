//! PosiStageNet (PSN) 2: stage tracking systems multicast the positions of
//! what they follow, and the names of their trackers about once per second.

use crate::limits;
use crate::util::{bytes, le16};
use std::net::Ipv4Addr;

/// Default UDP port.
pub const PORT: u16 = 56565;
/// Default multicast group.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(236, 10, 10, 10);

const DATA_PACKET: u16 = 0x6755;
const INFO_PACKET: u16 = 0x6756;
/// Chunk ids inside an info packet.
const SYSTEM_NAME: u16 = 1;
const INFO_TRACKERS: u16 = 2;
/// Chunk ids inside a data packet.
const DATA_TRACKERS: u16 = 1;
/// Chunk id of a name (info) or a position (data) inside a tracker.
const TRACKER_NAME: u16 = 0;
const TRACKER_POSITION: u16 = 0;

/// A PSN packet. Large frames are split, so it may list only some trackers.
#[derive(Debug, Clone, PartialEq)]
pub enum Packet {
    Info {
        system: String,
        /// Tracker ids with their names.
        trackers: Vec<(u16, String)>,
    },
    Data {
        /// Tracker ids with their positions in metres.
        trackers: Vec<(u16, Option<Position>)>,
    },
}

/// A position in metres: x (right), y (up) and z (depth).
pub type Position = [f32; 3];

/// Shows a position as `x, y, z`.
pub fn describe(position: Position) -> String {
    let [x, y, z] = position;
    format!("{x:.2}, {y:.2}, {z:.2} m")
}

/// Parses a PSN packet.
pub fn parse(buf: &[u8]) -> Option<Packet> {
    let (id, content) = Chunks(buf).next()?;
    match id {
        INFO_PACKET => Some(Packet::Info {
            system: child(content, SYSTEM_NAME).map(text).unwrap_or_default(),
            trackers: Chunks(child(content, INFO_TRACKERS).unwrap_or_default())
                .filter_map(|(id, tracker)| Some((id, text(child(tracker, TRACKER_NAME)?))))
                .collect(),
        }),
        DATA_PACKET => Some(Packet::Data {
            trackers: Chunks(child(content, DATA_TRACKERS).unwrap_or_default())
                .map(|(id, tracker)| (id, child(tracker, TRACKER_POSITION).and_then(position)))
                .collect(),
        }),
        _ => None,
    }
}

/// The chunks in a buffer: an id, a 15-bit length with a "has children" bit
/// on top, and the content. Ends at the first chunk that does not fit.
struct Chunks<'a>(&'a [u8]);

impl<'a> Iterator for Chunks<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let id = le16(self.0, 0)?;
        let end = 4 + usize::from(le16(self.0, 2)? & 0x7fff);
        let content = self.0.get(4..end)?;
        self.0 = &self.0[end..];
        Some((id, content))
    }
}

fn child(content: &[u8], id: u16) -> Option<&[u8]> {
    Chunks(content).find(|(i, _)| *i == id).map(|(_, c)| c)
}

fn text(content: &[u8]) -> String {
    limits::text(String::from_utf8_lossy(content).trim_end_matches('\0'))
}

fn position(content: &[u8]) -> Option<Position> {
    let axis = |i: usize| bytes(content, i * 4).map(f32::from_le_bytes);
    Some([axis(0)?, axis(1)?, axis(2)?])
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn chunk(id: u16, content: &[u8]) -> Vec<u8> {
        let mut chunk = id.to_le_bytes().to_vec();
        chunk.extend((content.len() as u16).to_le_bytes());
        chunk.extend(content);
        chunk
    }

    pub fn info_packet() -> Vec<u8> {
        let tracker = chunk(7, &chunk(TRACKER_NAME, b"Singer"));
        let content = [
            chunk(0, &[0; 12]),
            chunk(SYSTEM_NAME, b"Stage left"),
            chunk(INFO_TRACKERS, &tracker),
        ];
        chunk(INFO_PACKET, &content.concat())
    }

    pub fn data_packet() -> Vec<u8> {
        let position: Vec<u8> = [1.5f32, 0.0, -2.0]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let tracker = chunk(7, &chunk(TRACKER_POSITION, &position));
        let content = [chunk(0, &[0; 12]), chunk(DATA_TRACKERS, &tracker)];
        chunk(DATA_PACKET, &content.concat())
    }

    #[test]
    fn parses_info_and_data() {
        assert_eq!(
            parse(&info_packet()),
            Some(Packet::Info {
                system: "Stage left".into(),
                trackers: vec![(7, "Singer".into())],
            })
        );
        assert_eq!(
            parse(&data_packet()),
            Some(Packet::Data {
                trackers: vec![(7, Some([1.5, 0.0, -2.0]))],
            })
        );
    }

    #[test]
    fn rejects_other_and_truncated_packets() {
        assert_eq!(parse(b"hello world"), None);
        let packet = data_packet();
        for len in 0..packet.len() {
            assert_eq!(parse(&packet[..len]), None);
        }
    }
}
