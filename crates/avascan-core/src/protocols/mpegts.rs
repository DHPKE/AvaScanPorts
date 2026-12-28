//! MPEG transport streams (ISO/IEC 13818-1): 188-byte packets sent as plain
//! UDP datagrams, in RTP, by SRT, or as the files of HLS.

use crate::util::{be16, join};
use std::collections::HashMap;

const SYNC: u8 = 0x47;
const PACKET: usize = 188;
const RTP_HEADER: usize = 12;
/// Bytes of packets that fit an Ethernet frame.
pub const DATAGRAM: usize = 7 * PACKET;
/// Ids of the tables that list the programs, and the tracks of a program.
const PROGRAM_LIST: u8 = 0;
const PROGRAM_MAP: u8 = 2;
const H264: u8 = 0x1b;
/// Packets with this id are padding.
const NULL_PID: u16 = 0x1fff;

/// A UDP datagram that carries transport stream packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// The RTP sequence number, when the packets travel in RTP.
    pub sequence: Option<u16>,
    pub packets: &'a [u8],
}

impl<'a> Datagram<'a> {
    pub fn parse(p: &'a [u8]) -> Option<Self> {
        if is_transport_stream(p) {
            return Some(Self {
                sequence: None,
                packets: p,
            });
        }
        let packets = p.get(RTP_HEADER..).filter(|_| p[0] >> 6 == 2)?;
        is_transport_stream(packets).then_some(Self {
            sequence: be16(p, 2),
            packets,
        })
    }

    pub fn count(&self) -> usize {
        self.packets.len() / PACKET
    }
}

/// Whether `p` consists of whole transport stream packets.
pub fn is_transport_stream(p: &[u8]) -> bool {
    !p.is_empty() && p.len().is_multiple_of(PACKET) && p.iter().step_by(PACKET).all(|&b| b == SYNC)
}

/// One packet of a transport stream.
#[derive(Debug, Clone, Copy)]
pub struct Packet<'a>(&'a [u8; PACKET]);

impl<'a> Packet<'a> {
    pub fn all(packets: &'a [u8]) -> impl Iterator<Item = Self> {
        packets.as_chunks::<PACKET>().0.iter().map(Self)
    }

    /// The track or table the packet belongs to.
    pub fn pid(&self) -> u16 {
        u16::from_be_bytes([self.0[1], self.0[2]]) & NULL_PID
    }

    /// Whether a frame, a piece of sound or a table starts here.
    pub fn starts_unit(&self) -> bool {
        self.0[1] & 0x40 != 0
    }

    /// What follows the header, unless it is scrambled.
    pub fn content(&self) -> Option<&'a [u8]> {
        let packet = self.0;
        if packet[3] & 0xc0 != 0 || !self.has_content() {
            return None;
        }
        let adaptation = match packet[3] & 0x20 {
            0 => 0,
            _ => 1 + usize::from(packet[4]),
        };
        packet.get(4 + adaptation..)
    }

    fn has_content(&self) -> bool {
        self.0[3] & 0x10 != 0
    }

    /// Reads a program map that fits one packet, as nearly all do.
    pub fn program_map(&self) -> Option<Vec<Track>> {
        let content = self.content().filter(|_| self.starts_unit())?;
        let section = content.get(1 + usize::from(*content.first()?)..)?;
        if *section.first()? != PROGRAM_MAP {
            return None;
        }
        let section = section.get(..3 + length(section, 1)?)?;
        if checksum(section) != 0 {
            return None;
        }
        let mut entries = section.get(12 + length(section, 10)?..section.len() - 4)?;
        let mut tracks = Vec::new();
        while let Some(size) = length(entries, 3) {
            tracks.push(Track {
                pid: be16(entries, 1)? & NULL_PID,
                stream_type: entries[0],
                descriptors: entries.get(5..5 + size)?.to_vec(),
            });
            entries = &entries[5 + size..];
        }
        (!tracks.is_empty()).then_some(tracks)
    }
}

/// A track as the program map lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    pub pid: u16,
    pub stream_type: u8,
    pub descriptors: Vec<u8>,
}

/// The tracks in words, such as `H264 video, AAC audio`, when `packets` hold a
/// program map. Senders repeat it several times a second.
pub fn tracks(packets: &[u8]) -> Option<String> {
    let tracks = Packet::all(packets).find_map(|packet| packet.program_map())?;
    Some(join(tracks.iter().map(Track::name)))
}

/// A 12-bit length.
fn length(p: &[u8], offset: usize) -> Option<usize> {
    be16(p, offset).map(|value| usize::from(value & 0x0fff))
}

impl Track {
    pub fn name(&self) -> &'static str {
        match self.stream_type {
            0x01 => "MPEG-1 video",
            0x02 => "MPEG-2 video",
            0x10 => "MPEG-4 video",
            H264 => "H264 video",
            0x21 => "JPEG 2000 video",
            0x24 => "H265 video",
            0x03 | 0x04 => "MPEG audio",
            0x0f | 0x11 => "AAC audio",
            0x81 => "AC-3 audio",
            0x87 => "E-AC-3 audio",
            0x86 => "SCTE-35 cues",
            // Private data, which only its descriptors explain.
            0x06 => private_track(&self.descriptors).unwrap_or("private data"),
            _ => "other data",
        }
    }
}

fn private_track(mut descriptors: &[u8]) -> Option<&'static str> {
    while let [tag, len, rest @ ..] = descriptors {
        let value = rest.get(..usize::from(*len))?;
        match (tag, value) {
            (0x05, b"Opus") => return Some("Opus audio"),
            (0x05, b"BSSD") => return Some("SMPTE 302M audio"),
            (0x56, _) => return Some("teletext"),
            (0x59, _) => return Some("subtitles"),
            (0x6a, _) => return Some("AC-3 audio"),
            (0x7a, _) => return Some("E-AC-3 audio"),
            _ => descriptors = &rest[value.len()..],
        }
    }
    None
}

/// CRC-32/MPEG-2, which is 0 over a section that ends with its own checksum.
fn checksum(section: &[u8]) -> u32 {
    section.iter().fold(u32::MAX, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte) << 24, |crc, _| {
            crc << 1 ^ if crc >> 31 == 1 { 0x04c1_1db7 } else { 0 }
        })
    })
}

/// Counts missing packets by the 4-bit counter every track numbers its own with.
#[derive(Debug, Default)]
pub struct Continuity {
    last: HashMap<u16, u8>,
}

impl Continuity {
    /// How many packets are missing before and between `packets`.
    pub fn missing(&mut self, packets: &[u8]) -> usize {
        Packet::all(packets)
            .map(|packet| usize::from(self.missing_before(&packet)))
            .sum()
    }

    pub fn missing_before(&mut self, packet: &Packet) -> u8 {
        let pid = packet.pid();
        if pid == NULL_PID || !packet.has_content() {
            return 0;
        }
        let packet = packet.0;
        let number = packet[3] & 0x0f;
        let restarts = packet[3] & 0x20 != 0 && packet[4] > 0 && packet[5] & 0x80 != 0;
        match self.last.insert(pid, number) {
            // A packet may be sent twice in a row.
            Some(last) if last != number && !restarts => number.wrapping_sub(last + 1) & 0x0f,
            _ => 0,
        }
    }
}

/// Packs H.264 video into a transport stream with a single program.
#[derive(Debug, Clone, Default)]
pub struct Muxer {
    /// The continuity counters of program list, program map and video.
    counters: [u8; 3],
}

impl Muxer {
    const PIDS: [u16; 3] = [0, 0x1000, 0x100];
    const VIDEO: usize = 2;
    /// How long after its arrival a frame is shown, in units of 1/90000 s.
    const DELAY: u64 = 18_000;

    /// A muxer that carries on after `rounds` of what this one has packed.
    pub fn after(&self, rounds: u64) -> Self {
        let counters = self.counters.map(|c| (u64::from(c) * rounds % 16) as u8);
        Self { counters }
    }

    /// The packets of one frame, due `time` / 90000 s after the start, with
    /// the tables a receiver needs to join in.
    pub fn frame(&mut self, time: u64, key: bool, nals: &[&[u8]]) -> Vec<u8> {
        let [high, low] = Self::PIDS[1].to_be_bytes();
        let list = section(PROGRAM_LIST, &[0, 1, 0xe0 | high, low]);
        let [high, low] = Self::PIDS[Self::VIDEO].to_be_bytes();
        let high = 0xe0 | high;
        let map = [high, low, 0xf0, 0, H264, high, low, 0xf0, 0];
        let map = section(PROGRAM_MAP, &map);

        let mut out = Vec::new();
        for (table, section) in [list, map].iter().enumerate() {
            let mut packet = self.header(table, true, 0x10).to_vec();
            packet.push(0); // The section starts right away.
            packet.extend(section);
            packet.resize(PACKET, 0xff);
            out.extend(packet);
        }

        // A key frame is a place to start from; every frame carries the clock.
        let clock = (time << 15).to_be_bytes();
        let mut adaptation = vec![0, if key { 0x50 } else { 0x10 }];
        adaptation.extend(&clock[2..6]);
        adaptation.extend([clock[6] | 0x7e, 0]);
        let mut content = vec![0, 0, 1, 0xe0, 0, 0, 0x80, 0x80, 5];
        content.extend(timestamp(time + Self::DELAY));
        // Each frame starts with a delimiter.
        for nal in [&[9, 0xf0][..]].iter().chain(nals) {
            content.extend([0, 0, 0, 1]);
            content.extend(*nal);
        }
        self.video(&mut out, adaptation, &content);
        out
    }

    /// Cuts `content` into packets, the first of which has an adaptation field.
    fn video(&mut self, out: &mut Vec<u8>, first: Vec<u8>, mut content: &[u8]) {
        let mut adaptation = first;
        let mut starts = true;
        while !content.is_empty() {
            // The adaptation field, its length first, fills up the last packet.
            while 4 + adaptation.len() + content.len() < PACKET {
                adaptation.push(if adaptation.len() < 2 { 0 } else { 0xff });
            }
            let mut flags = 0x10;
            if let Some(length) = adaptation.len().checked_sub(1) {
                adaptation[0] = length as u8;
                flags = 0x30;
            }
            out.extend(self.header(Self::VIDEO, starts, flags));
            out.extend(&adaptation);
            let (now, later) = content.split_at(PACKET - 4 - adaptation.len());
            out.extend(now);
            content = later;
            adaptation.clear();
            starts = false;
        }
    }

    fn header(&mut self, track: usize, starts: bool, flags: u8) -> [u8; 4] {
        let [high, low] = Self::PIDS[track].to_be_bytes();
        let counter = &mut self.counters[track];
        let header = [SYNC, u8::from(starts) << 6 | high, low, flags | *counter];
        *counter = (*counter + 1) & 0x0f;
        header
    }
}

/// A table about program 1 or, for the program list, stream 1.
fn section(table: u8, body: &[u8]) -> Vec<u8> {
    let length = 5 + body.len() as u16 + 4;
    let mut section = vec![table];
    section.extend((0xb000 | length).to_be_bytes());
    section.extend([0, 1, 0xc1, 0, 0]);
    section.extend(body);
    section.extend(checksum(&section).to_be_bytes());
    section
}

/// A 33-bit time in the five bytes of a presentation timestamp.
fn timestamp(time: u64) -> [u8; 5] {
    let bits = |shift: u32| (time >> shift) as u8;
    [
        0x21 | bits(29) & 0x0e,
        bits(22),
        1 | bits(14) & 0xfe,
        bits(7),
        1 | (time << 1) as u8,
    ]
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A packet of track `pid` with nothing in it.
    pub fn packet(pid: u16, number: u8) -> Vec<u8> {
        let [high, low] = pid.to_be_bytes();
        let mut packet = vec![SYNC, high, low, 0x10 | number];
        packet.resize(PACKET, 0xff);
        packet
    }

    /// A program map with H264 video, AAC audio and Opus audio.
    pub fn program_map_packet() -> Vec<u8> {
        let mut body = vec![0xe1, 0, 0xf0, 0];
        body.extend([H264, 0xe1, 0, 0xf0, 0]);
        body.extend([0x0f, 0xe1, 1, 0xf0, 3, 0x0a, 1, 0]);
        body.extend([0x06, 0xe1, 2, 0xf0, 6, 5, 4]);
        body.extend(b"Opus");
        let section = section(PROGRAM_MAP, &body);
        let mut packet = packet(0x1000, 0);
        packet[1] |= 0x40;
        packet[4] = 0;
        packet[5..5 + section.len()].copy_from_slice(&section);
        packet
    }

    #[test]
    fn names_tracks() {
        let packets = [packet(256, 0), program_map_packet()].concat();
        let expected = "H264 video, AAC audio, Opus audio";
        assert_eq!(tracks(&packets).as_deref(), Some(expected));
        assert_eq!(tracks(&packet(256, 0)), None);
        // A damaged map, and one whose lengths lead outside the packet.
        for (at, value) in [(20, 0), (6, 0xbf), (4, 0xff)] {
            let mut damaged = program_map_packet();
            damaged[at] = value;
            assert_eq!(tracks(&damaged), None);
        }
    }

    #[test]
    fn finds_packets_in_datagrams() {
        let packets = [packet(256, 0), packet(256, 1)].concat();
        let plain = Datagram::parse(&packets).unwrap();
        assert_eq!((plain.sequence, plain.count()), (None, 2));
        let mut rtp = vec![0x80, 33, 1, 2, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(Datagram::parse(&rtp), None);
        rtp.extend(&packets);
        assert_eq!(Datagram::parse(&rtp).unwrap().sequence, Some(0x0102));
        assert_eq!(Datagram::parse(&[]), None);
    }

    #[test]
    fn packs_frames() {
        let mut muxer = Muxer::default();
        let mut continuity = Continuity::default();
        // Sizes around those where the last packet is just full.
        for size in 1..600 {
            let nal = vec![0x65; size];
            let packets = muxer.frame(size as u64 * 3600, size == 1, &[&nal]);
            assert!(is_transport_stream(&packets), "{size}");
            assert_eq!(tracks(&packets).as_deref(), Some("H264 video"));
            assert_eq!(continuity.missing(&packets), 0);
            let video = Packet::all(&packets).skip(2);
            let content: Vec<u8> = video.flat_map(|p| p.content().unwrap()).copied().collect();
            assert!(content.starts_with(&[0, 0, 1, 0xe0]));
            assert!(content.ends_with(&nal) && content.len() == 14 + 6 + 4 + size);
        }
    }

    #[test]
    fn carries_on_after_repeats() {
        let mut once = Muxer::default();
        once.frame(0, true, &[&[0x65; 300]]);
        let mut thrice = once.clone();
        thrice.frame(0, true, &[&[0x65; 300]]);
        thrice.frame(0, true, &[&[0x65; 300]]);
        assert_eq!(once.after(3).counters, thrice.counters);
    }

    #[test]
    fn counts_missing_packets() {
        let mut continuity = Continuity::default();
        let mut missing = |pid, number| continuity.missing(&packet(pid, number));
        assert_eq!(missing(256, 14), 0);
        assert_eq!(missing(256, 15), 0);
        assert_eq!(missing(256, 15), 0);
        assert_eq!(missing(257, 7), 0);
        assert_eq!(missing(256, 2), 2);
        assert_eq!(missing(NULL_PID, 9), 0);
        assert_eq!(missing(NULL_PID, 1), 0);
    }
}
