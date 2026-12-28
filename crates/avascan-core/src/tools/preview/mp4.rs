//! Fragmented MP4 (ISO/IEC 14496-12), the container browsers take live media
//! in: a header that describes one track, then fragments with its samples.

use super::codec::{h264_name, h265_name, SoundFormat, VideoCodec, VideoFormat};
use crate::util::be32;

/// Every file holds a single track.
const TRACK: u32 = 1;
/// The unity transformation of pictures, unused but required.
const MATRIX: [u32; 9] = [0x1_0000, 0, 0, 0, 0x1_0000, 0, 0, 0, 0x4000_0000];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    Video(VideoFormat),
    Sound(SoundFormat),
}

impl Format {
    /// Units of time per second.
    pub fn timescale(&self) -> u32 {
        match self {
            Self::Video(_) => 90_000,
            Self::Sound(sound) => sound.rate(),
        }
    }

    /// The content type to announce the track with.
    pub fn mime(&self) -> String {
        match self {
            Self::Video(video) => format!("video/mp4; codecs=\"{}\"", video.name()),
            Self::Sound(sound) => format!("audio/mp4; codecs=\"{}\"", sound.name()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sample {
    pub data: Vec<u8>,
    pub duration: u32,
    /// How much later than it is decoded the sample is shown.
    pub delay: i32,
    /// Playback can start here.
    pub key: bool,
}

fn boxed(name: &[u8; 4], content: &[&[u8]]) -> Vec<u8> {
    let size = 8 + content.iter().map(|part| part.len()).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    out.extend((size as u32).to_be_bytes());
    out.extend(name);
    for part in content {
        out.extend(*part);
    }
    out
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

/// The header of the file: `ftyp` and `moov`.
pub fn header(format: &Format) -> Vec<u8> {
    let (width, height) = match format {
        Format::Video(video) => (video.width, video.height),
        Format::Sound(_) => (0, 0),
    };
    let sound = matches!(format, Format::Sound(_));
    let timescale = format.timescale();

    let movie = [
        &[0, 0, 0, 1000, 0, 0x1_0000, 0x100_0000, 0, 0][..],
        &MATRIX,
        &[0, 0, 0, 0, 0, 0, TRACK + 1],
    ];
    let volume = if sound { 0x100_0000 } else { 0 };
    let track = [
        &[3, 0, 0, TRACK, 0, 0, 0, 0, 0, volume][..],
        &MATRIX,
        &[width << 16, height << 16],
    ];
    let undetermined = 0x55c4_0000; // the language "und"
    let (handler, media) = if sound {
        (b"soun", boxed(b"smhd", &[&[0; 8]]))
    } else {
        (b"vide", boxed(b"vmhd", &[&words(&[1, 0, 0])]))
    };
    let own_file = boxed(b"url ", &[&words(&[1])]);
    let tables = boxed(
        b"stbl",
        &[
            &boxed(b"stsd", &[&words(&[0, 1]), &sample_entry(format)]),
            &boxed(b"stts", &[&[0; 8]]),
            &boxed(b"stsc", &[&[0; 8]]),
            &boxed(b"stsz", &[&[0; 12]]),
            &boxed(b"stco", &[&[0; 8]]),
        ],
    );
    let media_box = boxed(
        b"mdia",
        &[
            &boxed(b"mdhd", &[&words(&[0, 0, 0, timescale, 0, undetermined])]),
            &boxed(b"hdlr", &[&[0; 8], handler, &[0; 13]]),
            &boxed(
                b"minf",
                &[
                    &media,
                    &boxed(b"dinf", &[&boxed(b"dref", &[&words(&[0, 1]), &own_file])]),
                    &tables,
                ],
            ),
        ],
    );
    let fragmented = boxed(b"trex", &[&words(&[0, TRACK, 1, 0, 0, 0])]);
    [
        boxed(b"ftyp", &[b"iso5", &[0; 4], b"iso5iso6mp41"]),
        boxed(
            b"moov",
            &[
                &boxed(b"mvhd", &[&words(&movie.concat())]),
                &boxed(
                    b"trak",
                    &[&boxed(b"tkhd", &[&words(&track.concat())]), &media_box],
                ),
                &boxed(b"mvex", &[&fragmented]),
            ],
        ),
    ]
    .concat()
}

fn sample_entry(format: &Format) -> Vec<u8> {
    // Six reserved bytes and the number of the data reference.
    const START: [u8; 8] = [0, 0, 0, 0, 0, 0, 0, 1];
    match format {
        Format::Video(video) => {
            let (name, record) = match video.codec {
                VideoCodec::H264 => (b"avc1", b"avcC"),
                VideoCodec::H265 => (b"hvc1", b"hvcC"),
            };
            let size = [video.width as u16, video.height as u16].map(u16::to_be_bytes);
            let resolution = words(&[0x48_0000, 0x48_0000, 0]);
            boxed(
                name,
                &[
                    &START,
                    &[0; 16],
                    size.as_flattened(),
                    &resolution,
                    &[0, 1], // one picture per sample
                    &[0; 32],
                    &[0, 0x18, 0xff, 0xff],
                    &boxed(record, &[&video.record()]),
                ],
            )
        }
        Format::Sound(sound) => {
            let (name, config) = match *sound {
                SoundFormat::Aac {
                    object,
                    rate_index,
                    channels,
                } => (b"mp4a", aac_box(object, rate_index, channels)),
                SoundFormat::Opus { channels } => (b"Opus", opus_box(channels)),
            };
            let rate = u16::try_from(sound.rate()).unwrap_or(0);
            boxed(
                name,
                &[
                    &START,
                    &[0; 8],
                    &[0, sound.channels(), 0, 16, 0, 0, 0, 0],
                    &rate.to_be_bytes(),
                    &[0, 0],
                    &config,
                ],
            )
        }
    }
}

/// An `esds` box: descriptors nested in each other, each with its size.
fn aac_box(object: u8, rate_index: u8, channels: u8) -> Vec<u8> {
    let config = SoundFormat::aac_config(object, rate_index, channels);
    let decoder = [&[0x04, 17, 0x40, 0x15][..], &[0; 11], &[0x05, 2], &config].concat();
    let stream = [&[0x03, 3 + 19 + 3, 0, 1, 0][..], &decoder, &[0x06, 1, 2]].concat();
    boxed(b"esds", &[&[0; 4], &stream])
}

fn opus_box(channels: u8) -> Vec<u8> {
    boxed(b"dOps", &[&[0, channels, 0, 0], &words(&[48000]), &[0; 3]])
}

/// A fragment with `samples`, the first of which is decoded at `start`.
pub fn fragment(number: u32, start: u64, samples: &[Sample]) -> Vec<u8> {
    const KEY: u32 = 0x0200_0000;
    const DEPENDS: u32 = 0x0101_0000;
    // Each sample has a duration, size, flags and delay; the data has an offset.
    const FIELDS: u32 = 0x0100_0f01;
    let header = |offset: u32| {
        let mut run = vec![FIELDS, samples.len() as u32, offset];
        for sample in samples {
            let flags = if sample.key { KEY } else { DEPENDS };
            let size = sample.data.len() as u32;
            run.extend([sample.duration, size, flags, sample.delay as u32]);
        }
        let relative_to_fragment = 0x02_0000;
        boxed(
            b"moof",
            &[
                &boxed(b"mfhd", &[&words(&[0, number])]),
                &boxed(
                    b"traf",
                    &[
                        &boxed(b"tfhd", &[&words(&[relative_to_fragment, TRACK])]),
                        &boxed(b"tfdt", &[&words(&[0x100_0000]), &start.to_be_bytes()]),
                        &boxed(b"trun", &[&words(&run)]),
                    ],
                ),
            ],
        )
    };
    let size = header(0).len() as u32;
    let data: Vec<&[u8]> = samples.iter().map(|sample| &sample.data[..]).collect();
    [header(size + 8), boxed(b"mdat", &data)].concat()
}

/// The content type of a file somebody else made, from its header.
pub fn mime(header: &[u8]) -> Option<String> {
    let movie = child(header, b"moov")?;
    let codecs: Vec<String> = children(movie)
        .filter(|(name, _)| *name == b"trak")
        .filter_map(|(_, track)| {
            let path = [b"mdia", b"minf", b"stbl", b"stsd"];
            let entries = path.iter().try_fold(track, |at, name| child(at, name))?;
            let (name, entry) = children(entries.get(8..)?).next()?;
            codec(name, entry)
        })
        .collect();
    let video = ["avc", "hvc", "hev", "av01", "vp0"];
    let is_video = |codec: &String| video.iter().any(|name| codec.starts_with(name));
    let kind = if codecs.iter().any(is_video) {
        "video"
    } else {
        "audio"
    };
    (!codecs.is_empty()).then(|| format!("{kind}/mp4; codecs=\"{}\"", codecs.join(",")))
}

/// The boxes in `data`, by name and content.
fn children(mut data: &[u8]) -> impl Iterator<Item = (&[u8; 4], &[u8])> {
    std::iter::from_fn(move || {
        let size = be32(data, 0)? as usize;
        let name = data.get(4..8)?.try_into().ok()?;
        let content = data.get(8..size)?;
        data = &data[size..];
        Some((name, content))
    })
}

fn child<'a>(data: &'a [u8], name: &[u8; 4]) -> Option<&'a [u8]> {
    children(data).find_map(|(found, content)| (found == name).then_some(content))
}

/// The name of the codec with its parameters, from the entry of a track.
fn codec(name: &[u8; 4], entry: &[u8]) -> Option<String> {
    let video = |record| entry.get(78..).and_then(|boxes| child(boxes, record));
    Some(match name {
        b"avc1" | b"avc3" => h264_name(video(b"avcC").filter(|r| r.len() > 4)?),
        b"hvc1" | b"hev1" => {
            let codec = h265_name(video(b"hvcC").filter(|r| r.len() > 13)?);
            codec.replacen("hvc1", std::str::from_utf8(name).ok()?, 1)
        }
        b"av01" => {
            let record = video(b"av1C").filter(|r| r.len() > 3)?;
            let tier = if record[2] & 0x80 == 0 { 'M' } else { 'H' };
            let depth = if record[2] & 0x40 == 0 { 8 } else { 10 };
            format!(
                "av01.{}.{:02}{tier}.{depth:02}",
                record[1] >> 5,
                record[1] & 0x1f
            )
        }
        b"vp09" => {
            let record = video(b"vpcC").filter(|r| r.len() > 6)?;
            format!(
                "vp09.{:02}.{:02}.{:02}",
                record[4],
                record[5],
                record[6] >> 4
            )
        }
        b"mp4a" => {
            let record = child(entry.get(28..)?, b"esds")?;
            match record.windows(2).position(|w| w == [0x40, 0x15]) {
                Some(at) => {
                    // The decoder's configuration follows: a tag, the size in
                    // one or more bytes, and the kind of AAC.
                    let mut config = record.get(at + 14..)?.iter();
                    config.find(|&size| size & 0x80 == 0)?;
                    format!("mp4a.40.{}", config.next()? >> 3)
                }
                None => "mp4a.6B".into(),
            }
        }
        b"Opus" => "opus".into(),
        other => String::from_utf8_lossy(other).to_ascii_lowercase(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEREO: Format = Format::Sound(SoundFormat::Aac {
        object: 2,
        rate_index: 3,
        channels: 2,
    });

    #[test]
    fn headers_name_their_codec() {
        assert_eq!(mime(&header(&STEREO)).unwrap(), STEREO.mime());
        let opus = Format::Sound(SoundFormat::Opus { channels: 2 });
        assert_eq!(mime(&header(&opus)).unwrap(), opus.mime());
        assert!(mime(b"no header").is_none());
    }

    #[test]
    fn fragments_point_at_their_data() {
        let sample = Sample {
            data: vec![7; 5],
            duration: 1024,
            delay: 0,
            key: true,
        };
        let file = fragment(1, 0, &[sample]);
        let run = child(
            child(child(&file, b"moof").unwrap(), b"traf").unwrap(),
            b"trun",
        )
        .unwrap();
        let offset = be32(run, 8).unwrap() as usize;
        assert_eq!(&file[offset..], [7; 5]);
    }
}
