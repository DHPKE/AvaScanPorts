//! What a browser has to know about video and sound before it can play them,
//! read from the media itself.

/// Reads single bits and the variable-length numbers of H.264 and H.265.
struct Bits<'a> {
    data: &'a [u8],
    at: usize,
}

impl Bits<'_> {
    fn bits(&mut self, count: usize) -> Option<u32> {
        (0..count).try_fold(0, |value, _| {
            let byte = self.data.get(self.at / 8)?;
            let bit = byte >> (7 - self.at % 8) & 1;
            self.at += 1;
            Some(value << 1 | u32::from(bit))
        })
    }

    fn flag(&mut self) -> Option<bool> {
        self.bits(1).map(|bit| bit == 1)
    }

    /// An unsigned Exp-Golomb number.
    fn number(&mut self) -> Option<u32> {
        let mut zeros = 0;
        while !self.flag()? {
            zeros += 1;
            if zeros > 31 {
                return None;
            }
        }
        Some((1 << zeros) - 1 + self.bits(zeros)?)
    }

    /// A signed Exp-Golomb number.
    fn signed(&mut self) -> Option<i64> {
        let number = i64::from(self.number()?);
        Some(if number % 2 == 0 {
            -number / 2
        } else {
            number / 2 + 1
        })
    }
}

/// The content of a NAL unit without the bytes that keep start codes out of it.
fn unescape(nal: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(nal.len());
    let mut zeros = 0;
    for &byte in nal {
        if zeros >= 2 && byte == 3 {
            zeros = 0;
            continue;
        }
        zeros = if byte == 0 { zeros + 1 } else { 0 };
        out.push(byte);
    }
    out
}

/// The NAL units in a byte stream with start codes.
pub fn nals(data: &[u8]) -> Vec<&[u8]> {
    let mut starts = Vec::new();
    let mut at = 0;
    while at + 3 <= data.len() {
        // A third byte above 1 rules out a start code at any of the three.
        match data[at + 2] {
            0 => at += 1,
            1 if data[at] == 0 && data[at + 1] == 0 => {
                starts.push(at + 3);
                at += 3;
            }
            _ => at += 3,
        }
    }
    let ends = starts.iter().skip(1).map(|start| start - 3);
    let ends = ends.chain([data.len()]);
    starts
        .iter()
        .zip(ends)
        .map(|(&start, end)| {
            let nal = &data[start..end];
            // Zeros after a NAL unit belong to the next start code.
            let len = nal.iter().rposition(|&b| b != 0).map_or(0, |last| last + 1);
            &nal[..len]
        })
        .filter(|nal| !nal.is_empty())
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    H264,
    H265,
}

/// What a NAL unit is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A set of parameters, by its place among them.
    Parameters(usize),
    KeyFrame,
    Delimiter,
    Other,
}

impl VideoCodec {
    pub fn role(self, nal: &[u8]) -> Role {
        match self {
            Self::H264 => match nal[0] & 0x1f {
                5 => Role::KeyFrame,
                7 => Role::Parameters(0),
                8 => Role::Parameters(1),
                9 => Role::Delimiter,
                _ => Role::Other,
            },
            Self::H265 => match nal[0] >> 1 & 0x3f {
                16..=21 => Role::KeyFrame,
                kind @ 32..=34 => Role::Parameters(usize::from(kind) - 32),
                35 => Role::Delimiter,
                _ => Role::Other,
            },
        }
    }
}

/// The parameters of a video, which its key frames repeat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VideoFormat {
    pub codec: VideoCodec,
    /// Sequence and picture parameters; for H.265 the video parameters first.
    sets: [Vec<Vec<u8>>; 3],
    pub width: u32,
    pub height: u32,
    chroma: u8,
    /// Bits per sample above 8, of brightness and colour.
    depth: [u8; 2],
}

impl VideoFormat {
    /// Reads the parameters among the NAL units of a frame, if all are there.
    pub fn of(codec: VideoCodec, frame: &[&[u8]]) -> Option<Self> {
        let mut sets: [Vec<Vec<u8>>; 3] = Default::default();
        for nal in frame {
            if let Role::Parameters(kind) = codec.role(nal) {
                if !sets[kind].iter().any(|set| set == nal) {
                    sets[kind].push(nal.to_vec());
                }
            }
        }
        let format = Self {
            codec,
            sets,
            width: 0,
            height: 0,
            chroma: 1,
            depth: [0, 0],
        };
        match codec {
            VideoCodec::H264 => format.read_h264(),
            VideoCodec::H265 => format.read_h265(),
        }
    }

    fn read_h264(mut self) -> Option<Self> {
        const WITH_CHROMA: [u8; 13] =
            [100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135];
        self.sets[1].first()?;
        let sps = unescape(self.sets[0].first()?);
        let mut bits = Bits { data: &sps, at: 32 };
        bits.number()?;
        if WITH_CHROMA.contains(sps.get(1)?) {
            self.chroma = bits.number()? as u8;
            if self.chroma == 3 {
                bits.flag()?;
            }
            self.depth = [bits.number()? as u8, bits.number()? as u8];
            bits.flag()?;
            if bits.flag()? {
                for list in 0..if self.chroma == 3 { 12 } else { 8 } {
                    if bits.flag()? {
                        skip_scaling_list(&mut bits, if list < 6 { 16 } else { 64 })?;
                    }
                }
            }
        }
        bits.number()?;
        match bits.number()? {
            0 => {
                bits.number()?;
            }
            1 => {
                bits.flag()?;
                bits.signed()?;
                bits.signed()?;
                for _ in 0..bits.number()? {
                    bits.signed()?;
                }
            }
            _ => {}
        }
        bits.number()?;
        bits.flag()?;
        let width = bits.number()?.checked_add(1)?.checked_mul(16)?;
        let units = bits.number()?.checked_add(1)?.checked_mul(16)?;
        let progressive = bits.flag()?;
        if !progressive {
            bits.flag()?;
        }
        let fields = if progressive { 1 } else { 2 };
        bits.flag()?;
        self.crop(&mut bits, width, units.checked_mul(fields)?, fields)
    }

    fn read_h265(mut self) -> Option<Self> {
        self.sets[0].first()?;
        self.sets[2].first()?;
        let sps = unescape(self.sets[1].first()?);
        let layers = usize::from(sps.get(2)? >> 1 & 7);
        let mut bits = Bits {
            data: &sps,
            at: 15 * 8,
        };
        if layers > 0 {
            let mut present = Vec::new();
            for _ in 0..layers {
                present.push((bits.flag()?, bits.flag()?));
            }
            bits.at += 2 * (8 - layers);
            for (profile, level) in present {
                bits.at += if profile { 88 } else { 0 } + if level { 8 } else { 0 };
            }
        }
        bits.number()?;
        self.chroma = bits.number()? as u8;
        if self.chroma == 3 {
            bits.flag()?;
        }
        let (width, height) = (bits.number()?, bits.number()?);
        self = self.crop(&mut bits, width, height, 1)?;
        self.depth = [bits.number()? as u8, bits.number()? as u8];
        Some(self)
    }

    /// Takes off the margins that are coded but not shown.
    fn crop(mut self, bits: &mut Bits, width: u32, height: u32, fields: u32) -> Option<Self> {
        let mut margins = [0; 4];
        if bits.flag()? {
            for margin in &mut margins {
                *margin = bits.number()?;
            }
        }
        let [left, right, top, bottom] = margins;
        let across = if matches!(self.chroma, 1 | 2) { 2 } else { 1 };
        let down = fields * if self.chroma == 1 { 2 } else { 1 };
        let shown = |size: u32, before: u32, after: u32, unit: u32| {
            size.checked_sub(before.checked_add(after)?.checked_mul(unit)?)
        };
        self.width = shown(width, left, right, across)?;
        self.height = shown(height, top, bottom, down)?;
        (self.width > 0 && self.height > 0).then_some(self)
    }

    /// The name of the codec with its profile and level, as browsers want it.
    pub fn name(&self) -> String {
        let record = self.record();
        match self.codec {
            VideoCodec::H264 => h264_name(&record),
            VideoCodec::H265 => h265_name(&record),
        }
    }

    /// The decoder configuration record of an MP4 file (ISO/IEC 14496-15).
    pub fn record(&self) -> Vec<u8> {
        match self.codec {
            VideoCodec::H264 => self.h264_record(),
            VideoCodec::H265 => self.h265_record(),
        }
    }

    fn h264_record(&self) -> Vec<u8> {
        let [sequence, picture, _] = &self.sets;
        let mut out = vec![1];
        out.extend(&sequence[0][1..4]);
        out.push(0xff); // Lengths of NAL units take four bytes.
        out.push(0xe0 | sequence.len() as u8);
        push_sets(&mut out, sequence);
        out.push(picture.len() as u8);
        push_sets(&mut out, picture);
        // High profiles add what the others imply.
        if !matches!(sequence[0][1], 66 | 77 | 88) {
            out.extend([0xfc | self.chroma, 0xf8 | self.depth[0]]);
            out.extend([0xf8 | self.depth[1], 0]);
        }
        out
    }

    fn h265_record(&self) -> Vec<u8> {
        let sps = unescape(&self.sets[1][0]);
        let layers = (sps[2] >> 1 & 7) + 1;
        let nested = sps[2] & 1;
        let mut out = vec![1];
        out.extend(&sps[3..15]);
        out.extend([0xf0, 0, 0xfc, 0xfc | self.chroma]);
        out.extend([0xf8 | self.depth[0], 0xf8 | self.depth[1], 0, 0]);
        out.extend([layers << 3 | nested << 2 | 3, self.sets.len() as u8]);
        for (kind, sets) in (32..).zip(&self.sets) {
            out.push(0x80 | kind);
            out.extend((sets.len() as u16).to_be_bytes());
            push_sets(&mut out, sets);
        }
        out
    }
}

fn push_sets(out: &mut Vec<u8>, sets: &[Vec<u8>]) {
    for set in sets {
        out.extend((set.len() as u16).to_be_bytes());
        out.extend(set);
    }
}

fn skip_scaling_list(bits: &mut Bits, size: usize) -> Option<()> {
    let (mut last, mut next) = (8, 8);
    for _ in 0..size {
        if next != 0 {
            next = (last + bits.signed()? + 256) % 256;
        }
        last = if next == 0 { last } else { next };
    }
    Some(())
}

/// The codec name for an `avcC` record.
pub fn h264_name(record: &[u8]) -> String {
    let profile: String = record[1..4].iter().map(|b| format!("{b:02x}")).collect();
    format!("avc1.{profile}")
}

/// The codec name for an `hvcC` record.
pub fn h265_name(record: &[u8]) -> String {
    let profile = record[1];
    let space = ["", "A", "B", "C"][usize::from(profile >> 6)];
    let tier = if profile & 0x20 == 0 { 'L' } else { 'H' };
    let compatible = u32::from_be_bytes([record[2], record[3], record[4], record[5]]);
    let mut name = format!(
        "hvc1.{space}{}.{:x}.{tier}{}",
        profile & 0x1f,
        compatible.reverse_bits(),
        record[12]
    );
    let constraints = &record[6..12];
    let used = constraints.iter().rposition(|&b| b != 0);
    for byte in &constraints[..used.map_or(0, |last| last + 1)] {
        name += &format!(".{byte:x}");
    }
    name
}

/// The format of a sound track.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoundFormat {
    Aac {
        object: u8,
        rate_index: u8,
        channels: u8,
    },
    Opus {
        channels: u8,
    },
}

/// The sample rates AAC has a number for.
const AAC_RATES: [u32; 13] = [
    96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000, 7350,
];

impl SoundFormat {
    pub fn rate(&self) -> u32 {
        match self {
            Self::Aac { rate_index, .. } => AAC_RATES[usize::from(*rate_index)],
            Self::Opus { .. } => 48000,
        }
    }

    pub fn channels(&self) -> u8 {
        match *self {
            Self::Aac { channels: 7, .. } => 8,
            Self::Aac { channels, .. } | Self::Opus { channels } => channels,
        }
    }

    pub fn name(&self) -> String {
        match self {
            Self::Aac { object, .. } => format!("mp4a.40.{object}"),
            Self::Opus { .. } => "opus".into(),
        }
    }

    /// The two bytes that configure an AAC decoder.
    pub fn aac_config(object: u8, rate_index: u8, channels: u8) -> [u8; 2] {
        [
            object << 3 | rate_index >> 1,
            rate_index << 7 | channels << 3,
        ]
    }
}

/// A packet of sound: its content and how many samples it lasts.
pub type Packet<'a> = (SoundFormat, &'a [u8], u32);

/// Reads the AAC frame at the start of `data`. Gives its whole size too.
pub fn aac_frame(data: &[u8]) -> Option<(Packet<'_>, usize)> {
    let header = data.get(..7)?;
    if header[0] != 0xff || header[1] & 0xf6 != 0xf0 {
        return None;
    }
    let size = usize::from(header[3] & 3) << 11
        | usize::from(header[4]) << 3
        | usize::from(header[5] >> 5);
    let start = if header[1] & 1 == 1 { 7 } else { 9 };
    let format = SoundFormat::Aac {
        object: (header[2] >> 6) + 1,
        rate_index: header[2] >> 2 & 0xf,
        channels: (header[2] & 1) << 2 | header[3] >> 6,
    };
    let SoundFormat::Aac { rate_index, .. } = format else {
        return None;
    };
    AAC_RATES.get(usize::from(rate_index))?;
    let blocks = u32::from(header[6] & 3) + 1;
    Some(((format, data.get(start..size)?, 1024 * blocks), size))
}

/// Reads the Opus packet at the start of `data`, behind the header it has in
/// transport streams. Gives its whole size too.
pub fn opus_packet(data: &[u8], channels: u8) -> Option<(Packet<'_>, usize)> {
    let flags = *data.get(1)?;
    if data[0] != 0x7f || flags & 0xe0 != 0xe0 {
        return None;
    }
    let mut at = 2;
    let mut size = 0;
    loop {
        let byte = *data.get(at)?;
        at += 1;
        size += usize::from(byte);
        if byte != 0xff {
            break;
        }
    }
    at += if flags & 0x10 != 0 { 2 } else { 0 } + if flags & 0x08 != 0 { 2 } else { 0 };
    if flags & 0x04 != 0 {
        at += 1 + usize::from(*data.get(at)?);
    }
    let packet = data.get(at..at + size)?;
    let format = SoundFormat::Opus { channels };
    Some(((format, packet, opus_duration(packet)?), at + size))
}

/// How many samples an Opus packet lasts, at 48 kHz.
fn opus_duration(packet: &[u8]) -> Option<u32> {
    let config = packet.first()? >> 3;
    let frame = match config {
        0..=11 => [480, 960, 1920, 2880][usize::from(config % 4)],
        12..=15 => [480, 960][usize::from(config % 2)],
        _ => [120, 240, 480, 960][usize::from(config % 4)],
    };
    let frames = match packet[0] & 3 {
        0 => 1,
        1 | 2 => 2,
        _ => u32::from(packet.get(1)? & 0x3f),
    };
    Some(frame * frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_a_byte_stream() {
        let data = [0, 0, 0, 1, 9, 0xf0, 0, 0, 1, 0x65, 1, 0, 0, 0, 1, 0x41, 2];
        let expected: [&[u8]; 3] = [&[9, 0xf0], &[0x65, 1], &[0x41, 2]];
        assert_eq!(nals(&data), expected);
    }

    #[test]
    fn reads_aac_frames() {
        // AAC-LC, 48 kHz, stereo, 9 bytes in all.
        let frame = [0xff, 0xf1, 0x4c, 0x80, 0x01, 0x3f, 0xfc, 0xaa, 0xbb];
        let ((format, content, samples), size) = aac_frame(&frame).unwrap();
        assert_eq!((size, samples, content), (9, 1024, &[0xaa, 0xbb][..]));
        assert_eq!((format.rate(), format.channels()), (48000, 2));
        assert_eq!(format.name(), "mp4a.40.2");
        assert!(aac_frame(&frame[..8]).is_none());
    }

    #[test]
    fn reads_opus_packets() {
        // 20 ms frames, one per packet.
        let data = [0x7f, 0xe0, 3, 0xfc, 1, 2, 0x7f];
        let ((format, content, samples), size) = opus_packet(&data, 2).unwrap();
        assert_eq!((size, samples, content), (6, 960, &[0xfc, 1, 2][..]));
        assert_eq!(format.name(), "opus");
    }
}
