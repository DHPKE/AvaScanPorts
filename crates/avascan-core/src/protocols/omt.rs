//! Open Media Transport (OMT 1.0): frames of video, audio and XML commands over
//! TCP, with all numbers in little-endian order.

use crate::util::{unescape, xml_text};
use std::net::{IpAddr, Ipv4Addr};

/// Where a discovery server waits, for networks without multicast.
pub const DISCOVERY_PORT: u16 = 6399;
/// The first port sources listen on; each further one takes the next.
pub const PORT: u16 = 6400;
pub const HEADER: usize = 16;
const VERSION: u8 = 1;
const METADATA: u8 = 1;
const VIDEO: u8 = 2;
const AUDIO: u8 = 4;
const INTERLACED: u32 = 1;
/// Larger than any frame the reference implementation sends.
const MAX_FRAME: u32 = 16 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An XML command or information.
    Metadata,
    Video,
    Audio,
}

impl Kind {
    /// The size of the format in front of the data.
    pub fn format_size(self) -> usize {
        match self {
            Self::Metadata => 0,
            Self::Video => 32,
            Self::Audio => 24,
        }
    }
}

/// Reads a frame header: what the frame holds, and how many bytes follow.
pub fn header(p: &[u8; HEADER]) -> Option<(Kind, usize)> {
    let kind = match (p[0], p[1]) {
        (VERSION, METADATA) => Kind::Metadata,
        (VERSION, VIDEO) => Kind::Video,
        (VERSION, AUDIO) => Kind::Audio,
        _ => return None,
    };
    let length = le32(p, 12).filter(|&length| length <= MAX_FRAME)? as usize;
    (length >= kind.format_size()).then_some((kind, length))
}

/// The picture or sound format in words, such as `VMX1 video, 1920x1080, 50.00 fps`.
pub fn describe(kind: Kind, format: &[u8]) -> Option<String> {
    let codec = String::from_utf8_lossy(format.get(..4)?);
    let number = |offset| le32(format, offset);
    match kind {
        Kind::Metadata => None,
        Kind::Video => {
            let rate = f64::from(number(12)?) / f64::from(number(16)?.max(1));
            let interlaced = match number(24)? & INTERLACED {
                0 => "",
                _ => ", interlaced",
            };
            let (width, height) = (number(4)?, number(8)?);
            Some(format!(
                "{codec} video, {width}x{height}, {rate:.2} fps{interlaced}"
            ))
        }
        Kind::Audio => {
            let (rate, channels) = (number(4)?, number(12)?);
            Some(format!("{codec} audio, {rate} Hz, {channels} channels"))
        }
    }
}

/// Asks a source to send its `Video`, `Audio` or `Metadata`; it sends nothing unasked.
pub fn subscribe(media: &str) -> Vec<u8> {
    metadata(&format!("<OMTSubscribe {media}=\"true\" />"))
}

fn metadata(xml: &str) -> Vec<u8> {
    let mut frame = vec![VERSION, METADATA];
    frame.extend([0; 10]);
    frame.extend((xml.len() as u32 + 1).to_le_bytes());
    frame.extend(xml.as_bytes());
    frame.push(0);
    frame
}

/// Asks a discovery server for everything it knows and hears from now on.
pub fn ask_discovery() -> Vec<u8> {
    text("<OMTSubscribe Metadata=\"true\" />")
}

/// An XML text without a final NUL, as programs and discovery servers exchange them.
pub fn text(xml: &str) -> Vec<u8> {
    let mut frame = vec![VERSION, METADATA];
    frame.extend([0; 10]);
    frame.extend((xml.len() as u32).to_le_bytes());
    frame.extend(xml.as_bytes());
    frame
}

/// What a discovery server says about a source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    /// Such as `STUDIO-PC (Camera 1)`.
    pub name: String,
    pub port: u16,
    pub ip: Option<Ipv4Addr>,
    pub is_removed: bool,
}

pub fn announcement(xml: &str) -> Option<Announcement> {
    let (_, xml) = xml.split_once("<OMTAddress")?;
    let addresses = xml.split("<IPAddress>").skip(1);
    let mut addresses = addresses.filter_map(|rest| {
        let address: IpAddr = rest.split('<').next()?.trim().parse().ok()?;
        match address {
            IpAddr::V4(ip) => Some(ip),
            IpAddr::V6(ip) => ip.to_ipv4_mapped(),
        }
    });
    Some(Announcement {
        name: xml_text(xml, "Name").filter(|name| !name.is_empty())?,
        port: xml_text(xml, "Port")?
            .parse()
            .ok()
            .filter(|port| *port > 0)?,
        ip: addresses.next(),
        is_removed: xml_text(xml, "Removed").is_some_and(|v| v.eq_ignore_ascii_case("true")),
    })
}

/// The product that sends, if `xml` introduces it.
pub fn product(xml: &str) -> Option<String> {
    let info = xml.trim_start().strip_prefix("<OMTInfo ")?;
    let attribute = |name: &str| {
        let (_, value) = info.split_once(&format!("{name}=\""))?;
        let value = unescape(value.split('"').next()?);
        (!value.is_empty()).then_some(value)
    };
    let name = attribute("ProductName")?;
    Some(match attribute("Version") {
        Some(version) => format!("{name} {version}"),
        None => name,
    })
}

fn le32(p: &[u8], offset: usize) -> Option<u32> {
    let bytes = p.get(offset..offset + 4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

#[cfg(test)]
pub mod tests {
    use super::*;

    fn frame(kind: u8, format: &[u32], data: usize) -> Vec<u8> {
        let mut frame = vec![VERSION, kind];
        frame.extend([0; 10]);
        frame.extend((format.len() as u32 * 4 + data as u32).to_le_bytes());
        frame.extend(format.iter().flat_map(|n| n.to_le_bytes()));
        frame.resize(frame.len() + data, 0);
        frame
    }

    pub fn video_frame(data: usize) -> Vec<u8> {
        let codec = u32::from_le_bytes(*b"VMX1");
        let format = [codec, 1920, 1080, 25, 1, 1.78f32.to_bits(), INTERLACED, 709];
        frame(VIDEO, &format, data)
    }

    pub fn audio_frame(data: usize) -> Vec<u8> {
        let codec = u32::from_le_bytes(*b"FPA1");
        frame(AUDIO, &[codec, 48000, 960, 2, 3, 0], data)
    }

    pub fn info() -> Vec<u8> {
        metadata(r#"<OMTInfo ProductName="Cam &amp; Co" Manufacturer="Me" Version="1.2" />"#)
    }

    fn read(frame: &[u8]) -> (Kind, usize) {
        header(frame.first_chunk().unwrap()).unwrap()
    }

    #[test]
    fn reads_frames() {
        let video = video_frame(100);
        assert_eq!(read(&video), (Kind::Video, 132));
        assert_eq!(
            describe(Kind::Video, &video[HEADER..]).as_deref(),
            Some("VMX1 video, 1920x1080, 25.00 fps, interlaced")
        );
        let audio = audio_frame(8);
        assert_eq!(read(&audio), (Kind::Audio, 32));
        assert_eq!(
            describe(Kind::Audio, &audio[HEADER..]).as_deref(),
            Some("FPA1 audio, 48000 Hz, 2 channels")
        );
    }

    #[test]
    fn asks_for_media() {
        let frame = subscribe("Video");
        assert_eq!(read(&frame), (Kind::Metadata, frame.len() - HEADER));
        assert!(frame.ends_with(b"<OMTSubscribe Video=\"true\" />\0"));
    }

    #[test]
    fn names_the_product() {
        let info = info();
        let xml = std::str::from_utf8(&info[HEADER..]).unwrap();
        assert_eq!(product(xml).as_deref(), Some("Cam & Co 1.2"));
        assert_eq!(product("<OMTTally Preview=\"true\" />"), None);
    }

    #[test]
    fn rejects_other_data() {
        assert_eq!(header(b"HTTP/1.1 400 Bad"), None);
        let mut short = video_frame(0);
        short[12] = 31;
        assert_eq!(header(short.first_chunk().unwrap()), None);
    }
}
