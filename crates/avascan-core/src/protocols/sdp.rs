//! The media sections of an SDP document (RFC 8866), as used by RTSP and WebRTC.

/// One audio, video or data track.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Track {
    pub media: String,
    /// 0 in a WebRTC answer turns the track down; RTSP leaves it at 0.
    pub port: u16,
    /// Codecs offered, such as `H264` or `opus/48000/2`.
    pub codecs: Vec<String>,
    /// The track's own address in RTSP.
    pub control: Option<String>,
}

impl Track {
    pub fn describe(&self) -> String {
        match self.codecs.is_empty() {
            true => self.media.clone(),
            false => format!("{} {}", self.codecs.join(" / "), self.media),
        }
    }
}

/// Codecs of retransmission and error correction, which are no tracks of their own.
const HELPERS: &[&str] = &[
    "rtx",
    "red",
    "ulpfec",
    "flexfec-03",
    "telephone-event",
    "CN",
];

pub fn tracks(sdp: &str) -> Vec<Track> {
    let mut tracks: Vec<Track> = Vec::new();
    for line in sdp.lines().map(str::trim) {
        if let Some(media) = line.strip_prefix("m=") {
            let mut fields = media.split_whitespace();
            tracks.push(Track {
                media: fields.next().unwrap_or_default().to_string(),
                port: fields.next().and_then(|p| p.parse().ok()).unwrap_or(0),
                codecs: fields.nth(1).and_then(static_codec).into_iter().collect(),
                control: None,
            });
        } else if let Some(track) = tracks.last_mut() {
            if let Some((_, codec)) = line
                .strip_prefix("a=rtpmap:")
                .and_then(|map| map.split_once(' '))
            {
                // Every video codec runs on the same 90 kHz clock.
                let codec = codec
                    .trim_end_matches("/90000")
                    .replacen("mpeg4-generic", "AAC", 1);
                let name = codec.split('/').next().unwrap_or_default();
                if !HELPERS.contains(&name) && !track.codecs.contains(&codec) {
                    // Says more than the name known from the payload type.
                    track.codecs.retain(|known| known != name);
                    track.codecs.push(codec);
                }
            } else if let Some(control) = line.strip_prefix("a=control:") {
                track.control = Some(control.to_string());
            }
        }
    }
    tracks
}

/// The tracks in words, such as `H264 video, opus/48000/2 audio`.
pub fn describe(tracks: &[Track]) -> String {
    crate::util::join(tracks.iter().map(Track::describe))
}

/// Codecs with a fixed payload type need no rtpmap line.
fn static_codec(payload_type: &str) -> Option<String> {
    let name = match payload_type {
        "0" => "PCMU",
        "8" => "PCMA",
        "9" => "G722",
        "14" => "MPEG audio",
        "26" => "JPEG",
        "32" => "MPEG video",
        "33" => "MPEG-TS",
        _ => return None,
    };
    Some(name.to_string())
}

/// The tracks a WebRTC answer accepts.
pub fn accepted(answer: &str) -> Vec<Track> {
    let mut tracks = tracks(answer);
    tracks.retain(|track| track.port != 0);
    tracks
}

/// The value of the first `a=<name>:` line.
pub fn attribute<'a>(sdp: &'a str, name: &str) -> Option<&'a str> {
    sdp.lines().find_map(|line| {
        line.trim()
            .strip_prefix("a=")?
            .strip_prefix(name)?
            .strip_prefix(':')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describes_tracks() {
        let sdp = "v=0\r\na=control:*\r\na=ice-ufrag:abc\r\nm=video 0 RTP/AVP 96 97\r\n\
            a=rtpmap:96 H264/90000\r\na=rtpmap:97 rtx/90000\r\na=control:trackID=0\r\n\
            m=audio 0 RTP/AVP 0\r\nm=audio 0 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n";
        let tracks = tracks(sdp);
        assert_eq!(describe(&tracks), "H264 video, PCMU audio, PCMA/8000 audio");
        assert_eq!(tracks[0].control.as_deref(), Some("trackID=0"));
        assert_eq!(attribute(sdp, "ice-ufrag"), Some("abc"));
    }

    #[test]
    fn leaves_out_tracks_turned_down() {
        let answer = "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 H264/90000\r\n\
            m=audio 0 UDP/TLS/RTP/SAVPF 0\r\n";
        assert_eq!(describe(&accepted(answer)), "H264 video");
    }
}
