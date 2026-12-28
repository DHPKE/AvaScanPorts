//! HLS playlists (RFC 8216).

use std::time::Duration;

/// A decoded playlist.
#[derive(Debug, Clone, PartialEq)]
pub enum Playlist {
    /// Lists the same programme in several qualities, and sound tracks that
    /// have playlists of their own.
    Master(Vec<Variant>, Vec<Sound>),
    Media(Media),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Variant {
    pub uri: String,
    /// Peak bit rate in bits per second.
    pub bandwidth: u64,
    pub resolution: Option<String>,
    pub codecs: Option<String>,
    /// The group its sound is in.
    pub sound: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sound {
    pub group: String,
    pub uri: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Media {
    pub target_duration: Duration,
    /// Number of the first segment listed.
    pub first: u64,
    pub segments: Vec<Segment>,
    /// Complete: a recording, not a live stream.
    pub ended: bool,
    /// Encryption method of the segments.
    pub encryption: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Segment {
    pub uri: String,
    pub duration: Duration,
    /// Only a part of the file at `uri`.
    pub partial: bool,
    /// Missing on the server, as at the start of a stream.
    pub gap: bool,
    /// The file with the header of an MP4 segment.
    pub header: Option<String>,
}

pub fn parse(text: &str) -> Option<Playlist> {
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    if !lines
        .next()?
        .trim_start_matches('\u{feff}')
        .starts_with("#EXTM3U")
    {
        return None;
    }
    let mut variants = Vec::new();
    let mut media = Media::default();
    let mut sounds = Vec::new();
    let mut variant: Option<Variant> = None;
    let mut segment = Segment::default();
    for line in lines {
        let (tag, value) = line.split_once(':').unwrap_or((line, ""));
        match tag {
            "#EXT-X-STREAM-INF" => {
                variant = Some(Variant {
                    uri: String::new(),
                    bandwidth: attribute(value, "BANDWIDTH")
                        .and_then(|b| b.parse().ok())
                        .unwrap_or(0),
                    resolution: attribute(value, "RESOLUTION"),
                    codecs: attribute(value, "CODECS"),
                    sound: attribute(value, "AUDIO"),
                });
            }
            "#EXT-X-MEDIA" if attribute(value, "TYPE").as_deref() == Some("AUDIO") => {
                let sound = attribute(value, "GROUP-ID").zip(attribute(value, "URI"));
                sounds.extend(sound.map(|(group, uri)| Sound { group, uri }));
            }
            "#EXT-X-TARGETDURATION" => media.target_duration = seconds(value),
            "#EXT-X-MEDIA-SEQUENCE" => media.first = value.parse().unwrap_or(0),
            "#EXT-X-ENDLIST" => media.ended = true,
            "#EXT-X-KEY" => {
                media.encryption = attribute(value, "METHOD").filter(|method| method != "NONE");
            }
            "#EXT-X-BYTERANGE" => segment.partial = true,
            "#EXT-X-GAP" => segment.gap = true,
            "#EXT-X-MAP" => segment.header = attribute(value, "URI"),
            "#EXTINF" => segment.duration = seconds(value.split(',').next().unwrap_or_default()),
            _ if line.starts_with('#') => {}
            _ => match variant.take() {
                Some(variant) => variants.push(Variant {
                    uri: line.to_string(),
                    ..variant
                }),
                None => {
                    // The header is good for all segments that follow.
                    let next = Segment {
                        header: segment.header.clone(),
                        ..Default::default()
                    };
                    media.segments.push(Segment {
                        uri: line.to_string(),
                        ..std::mem::replace(&mut segment, next)
                    });
                }
            },
        }
    }
    Some(if variants.is_empty() {
        Playlist::Media(media)
    } else {
        Playlist::Master(variants, sounds)
    })
}

fn seconds(text: &str) -> Duration {
    let seconds = text.trim().parse().unwrap_or(0.0);
    Duration::try_from_secs_f64(seconds).unwrap_or_default()
}

/// The value of `name` in a list such as `BANDWIDTH=1280000,CODECS="avc1,mp4a"`.
fn attribute(list: &str, name: &str) -> Option<String> {
    let mut quoted = false;
    list.split(|c| {
        quoted ^= c == '"';
        c == ',' && !quoted
    })
    .find_map(|item| {
        let (key, value) = item.split_once('=')?;
        (key.trim() == name).then(|| value.trim_matches('"').to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_master_playlists() {
        let text = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=2500000,CODECS=\"avc1.64,mp4a.40\",RESOLUTION=1280x720\nhd/index.m3u8\n";
        let Some(Playlist::Master(variants, _)) = parse(text) else {
            panic!("not a master playlist");
        };
        assert_eq!(variants[0].uri, "hd/index.m3u8");
        assert_eq!(variants[0].bandwidth, 2_500_000);
        assert_eq!(variants[0].codecs.as_deref(), Some("avc1.64,mp4a.40"));
        assert_eq!(variants[0].resolution.as_deref(), Some("1280x720"));
    }

    #[test]
    fn reads_media_playlists() {
        let text = "#EXTM3U\r\n#EXT-X-TARGETDURATION:4\r\n#EXT-X-MEDIA-SEQUENCE:7\r\n\
            #EXT-X-KEY:METHOD=AES-128,URI=\"key\"\r\n#EXT-X-GAP\r\n#EXTINF:3.5,title\r\na.ts\r\n#EXTINF:-1\r\nb.ts\r\n";
        let Some(Playlist::Media(media)) = parse(text) else {
            panic!("not a media playlist");
        };
        assert_eq!(
            (media.first, media.segments.len(), media.ended),
            (7, 2, false)
        );
        assert_eq!(media.segments[0].duration, Duration::from_millis(3500));
        assert_eq!(media.segments[1].duration, Duration::ZERO);
        assert!(media.segments[0].gap && !media.segments[1].gap);
        assert_eq!(media.encryption.as_deref(), Some("AES-128"));
        assert_eq!(parse("<html>"), None);
    }

    #[test]
    fn reads_sound_and_headers_of_their_own() {
        let text = "#EXTM3U\n#EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID=\"a\",NAME=\"x\",URI=\"sound.m3u8\"\n#EXT-X-STREAM-INF:BANDWIDTH=1,AUDIO=\"a\"\nvideo.m3u8\n";
        let Some(Playlist::Master(variants, sounds)) = parse(text) else {
            panic!("not a master playlist");
        };
        assert_eq!(variants[0].sound.as_ref(), Some(&sounds[0].group));
        assert_eq!(sounds[0].uri, "sound.m3u8");

        let text = "#EXTM3U\n#EXT-X-MAP:URI=\"init.mp4\"\n#EXTINF:1,\n0.mp4\n#EXTINF:1,\n1.mp4\n";
        let Some(Playlist::Media(media)) = parse(text) else {
            panic!("not a media playlist");
        };
        let headers = media.segments.iter().map(|s| s.header.as_deref());
        assert_eq!(headers.collect::<Vec<_>>(), [Some("init.mp4"); 2]);
    }
}
