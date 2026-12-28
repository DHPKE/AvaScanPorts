//! Takes the video and sound of one program out of an MPEG transport stream.

use crate::protocols::mpegts::{Continuity, Packet, Track};

/// Largest frame put together; more is a stream gone wrong.
const MAX_UNIT: usize = 8 << 20;
/// Timestamps are 33 bits wide.
const TIME_BITS: u32 = 33;

/// A piece of one track with the time it is due, in units of 1/90000 s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    pub track: Track,
    pub shown: u64,
    pub decoded: u64,
    pub data: Vec<u8>,
    /// Packets were missing in or before it.
    pub damaged: bool,
}

/// A track being put together.
struct Assembly {
    track: Track,
    data: Vec<u8>,
    damaged: bool,
}

#[derive(Default)]
pub struct Demuxer {
    /// The packet id of the program map: the first program found is played.
    program: Option<u16>,
    tracks: Vec<Track>,
    assemblies: Vec<Assembly>,
    continuity: Continuity,
}

impl Demuxer {
    /// The tracks of the program, once known.
    pub fn tracks(&self) -> &[Track] {
        &self.tracks
    }

    /// Expects packets that are not numbered after the ones before.
    pub fn start_segment(&mut self) {
        self.continuity = Continuity::default();
    }

    /// The units that are complete after `packets`.
    pub fn units(&mut self, packets: &[u8]) -> Vec<Unit> {
        let mut done = Vec::new();
        for packet in Packet::all(packets) {
            let pid = packet.pid();
            if self.program.is_none_or(|program| program == pid) {
                if let Some(tracks) = packet.program_map() {
                    self.program = Some(pid);
                    self.play(tracks);
                    continue;
                }
            }
            let missing = self.continuity.missing_before(&packet) > 0;
            let Some(assembly) = self.assemblies.iter_mut().find(|a| a.track.pid == pid) else {
                continue;
            };
            assembly.damaged |= missing;
            let Some(content) = packet.content() else {
                continue;
            };
            if packet.starts_unit() {
                done.extend(assembly.finish());
            } else if assembly.data.is_empty() {
                continue; // joined in the middle of a unit
            }
            if assembly.data.len() + content.len() <= MAX_UNIT {
                assembly.data.extend(content);
            }
            // Sound tells its length, so it need not wait for the next unit.
            if assembly.is_complete() {
                done.extend(assembly.finish());
            }
        }
        done
    }

    fn play(&mut self, tracks: Vec<Track>) {
        if self.tracks == tracks {
            return;
        }
        let assemblies = tracks.iter().map(|track| Assembly {
            track: track.clone(),
            data: Vec::new(),
            damaged: false,
        });
        self.assemblies = assemblies.collect();
        self.tracks = tracks;
    }
}

impl Assembly {
    /// Whether everything the header promises is there.
    fn is_complete(&self) -> bool {
        match self.data[..] {
            [_, _, _, _, high, low, ..] => {
                let size = usize::from(u16::from_be_bytes([high, low]));
                size > 0 && self.data.len() >= 6 + size
            }
            _ => false,
        }
    }

    /// Reads the header of what was put together, and starts over.
    fn finish(&mut self) -> Option<Unit> {
        let mut data = std::mem::take(&mut self.data);
        let damaged = std::mem::take(&mut self.damaged);
        if !data.starts_with(&[0, 0, 1]) {
            return None;
        }
        let flags = *data.get(7)?;
        let start = 9 + usize::from(*data.get(8)?);
        let shown = (flags & 0x80 != 0).then(|| timestamp(&data, 9))??;
        let decoded = match flags & 0x40 {
            0 => shown,
            _ => timestamp(&data, 14)?,
        };
        if data.len() < start {
            return None;
        }
        data.drain(..start);
        Some(Unit {
            track: self.track.clone(),
            shown,
            decoded,
            data,
            damaged,
        })
    }
}

fn timestamp(data: &[u8], at: usize) -> Option<u64> {
    let [a, b, c, d, e] = data.get(at..at + 5)?.try_into().ok()?;
    let [a, b, c, d, e]: [u64; 5] = [a, b, c, d, e].map(|byte: u8| u64::from(byte));
    Some((a >> 1 & 7) << 30 | b << 22 | (c >> 1) << 15 | d << 7 | e >> 1)
}

/// How far `time` is ahead of `reference`, both of which wrap around.
pub fn ahead(time: u64, reference: u64) -> i64 {
    let shift = 64 - TIME_BITS;
    ((time.wrapping_sub(reference) << shift) as i64) >> shift
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::mpegts::Muxer;

    #[test]
    fn takes_frames_out_again() {
        let mut muxer = Muxer::default();
        let mut demuxer = Demuxer::default();
        let mut found = Vec::new();
        for n in 0..4 {
            let nal = vec![0x65; 100 + 300 * n];
            found.extend(demuxer.units(&muxer.frame(n as u64 * 3600, true, &[&nal])));
        }
        // The last frame is complete once another one starts.
        assert_eq!(found.len(), 3);
        assert!(found[2].data.ends_with(&[0x65; 700]) && !found[2].damaged);
        assert_eq!(ahead(found[2].shown, found[0].decoded), 7200);
    }

    #[test]
    fn marks_frames_with_gaps() {
        let mut muxer = Muxer::default();
        let mut demuxer = Demuxer::default();
        let first = muxer.frame(0, true, &[&[0x65; 900]]);
        let cut = [&first[..564], &first[752..]].concat();
        demuxer.units(&cut);
        assert!(demuxer.units(&muxer.frame(3600, true, &[&[0x65; 9]]))[0].damaged);
    }

    #[test]
    fn times_wrap_around() {
        assert_eq!(ahead(5, (1 << 33) - 5), 10);
        assert_eq!(ahead((1 << 33) - 5, 5), -10);
    }
}
