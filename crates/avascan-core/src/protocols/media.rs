//! Works out what a media stream carries, from its SDP description when one
//! was announced, otherwise from the packets themselves.

use super::{mpegts::Datagram, sap::Sdp};

/// What the first bytes of a UDP payload reveal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayloadHint {
    /// RTP payload type, when the payload looks like RTP version 2.
    pub rtp_type: Option<u8>,
    /// MPEG transport stream packets (raw, or inside RTP).
    pub mpeg_ts: bool,
}

const RTP_HEADER: usize = 12;

/// Inspects a UDP payload for RTP and MPEG-TS signatures.
pub fn inspect(payload: &[u8]) -> PayloadHint {
    let rtp = payload.len() >= RTP_HEADER && payload[0] >> 6 == 2;
    PayloadHint {
        rtp_type: rtp.then(|| payload[1] & 0x7f),
        mpeg_ts: Datagram::parse(payload).is_some(),
    }
}

/// The broadcast and AV standards for uncompressed or lightly compressed
/// media that have a page of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Standard {
    St2110,
    Ipmx,
}

impl Standard {
    pub fn name(self) -> &'static str {
        match self {
            Self::St2110 => "ST 2110",
            Self::Ipmx => "IPMX",
        }
    }
}

/// The standard a described stream follows. `None` is anything else, such as
/// AES67 audio, which ST 2110-30 only differs from by naming its channel order.
pub fn standard(sdp: &Sdp) -> Option<Standard> {
    if sdp.parameters.contains_key("IPMX") {
        return Some(Standard::Ipmx);
    }
    let names_it = |parameter, prefix| {
        sdp.parameter(parameter)
            .is_some_and(|value| value.starts_with(prefix))
    };
    let encoding = sdp.encoding.to_ascii_lowercase();
    let is_st2110 = matches!(encoding.as_str(), "raw" | "jxsv" | "smpte291" | "am824")
        || names_it("SSN", "ST2110")
        || names_it("channel-order", "SMPTE2110");
    is_st2110.then_some(Standard::St2110)
}

/// Names the essence of an SDP-described stream from its RTP encoding name.
pub fn essence_from_sdp(encoding: &str) -> &'static str {
    match encoding.to_ascii_lowercase().as_str() {
        "l16" | "l24" => "AES67 / ST 2110-30 audio",
        "am824" => "ST 2110-31 AES3 audio",
        "raw" => "ST 2110-20 video",
        "jxsv" => "ST 2110-22 JPEG XS video",
        "smpte291" => "ST 2110-40 ancillary data",
        "smpte2022-6" => "ST 2022-6 SDI over IP",
        "mp2t" => "MPEG-TS over RTP",
        "h264" | "h265" => "Compressed video (RTP)",
        _ => "RTP media",
    }
}

/// What a stream without SDP is called when it looks like uncompressed video.
pub const LIKELY_VIDEO: &str = "Video, likely ST 2110-20";

/// Whether a stream is as heavy as uncompressed video.
pub fn looks_like_video(packets_per_sec: f64, avg_payload: f64) -> bool {
    packets_per_sec > 5_000.0 && avg_payload > 1_000.0
}

/// Guesses the content of a stream without SDP, from its protocol, payload
/// signature and traffic shape.
pub fn guess(protocol: &str, hint: PayloadHint, packets_per_sec: f64, avg_payload: f64) -> String {
    let label = match (hint.mpeg_ts, hint.rtp_type) {
        (true, Some(_)) => "MPEG-TS over RTP",
        (true, None) => "MPEG-TS over UDP",
        _ if protocol == "Dante Audio" => "Dante audio flow",
        (false, Some(10 | 11)) => "RTP audio (L16)",
        (false, Some(96..=127)) if looks_like_video(packets_per_sec, avg_payload) => LIKELY_VIDEO,
        (false, Some(96..=127)) if avg_payload < 1_000.0 => "Audio, likely AES67 / ST 2110-30",
        (false, Some(_)) => "RTP media",
        _ if matches!(protocol, "UDP" | "RTP (AES67/ST 2110)") => "UDP data",
        _ => return format!("{protocol} control"),
    };
    label.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::{mpegts, sap};

    fn rtp(payload_type: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x80;
        p[1] = payload_type;
        p
    }

    #[test]
    fn detects_payloads() {
        assert_eq!(inspect(&rtp(98, 300)).rtp_type, Some(98));
        assert!(inspect(&mpegts::tests::packet(256, 0)).mpeg_ts);
        assert_eq!(inspect(b"hello world!"), PayloadHint::default());
    }

    #[test]
    fn guesses_from_traffic_shape() {
        let audio = inspect(&rtp(97, 300));
        let video = inspect(&rtp(96, 1300));
        assert_eq!(
            guess("UDP", audio, 1000.0, 288.0),
            "Audio, likely AES67 / ST 2110-30"
        );
        assert_eq!(
            guess("UDP", video, 90_000.0, 1288.0),
            "Video, likely ST 2110-20"
        );
        assert_eq!(
            guess("Dante Audio", PayloadHint::default(), 1000.0, 200.0),
            "Dante audio flow"
        );
        assert_eq!(
            guess("PTP", PayloadHint::default(), 10.0, 44.0),
            "PTP control"
        );
    }

    #[test]
    fn tells_standards_apart() {
        let described = |media: &str| {
            let port = "m=audio 5004 RTP/AVP 97\r\n";
            standard(&sap::parse_sdp(&format!("{port}{media}")))
        };
        let audio = "a=rtpmap:97 L24/48000/2\r\n";
        assert_eq!(described(audio), None);
        let ordered = format!("{audio}a=fmtp:97 channel-order=SMPTE2110.(ST)\r\n");
        assert_eq!(described(&ordered), Some(Standard::St2110));
        let ipmx = format!("{audio}a=fmtp:97 channel-order=SMPTE2110.(ST); IPMX\r\n");
        assert_eq!(described(&ipmx), Some(Standard::Ipmx));
        let data = "a=rtpmap:97 smpte291/90000\r\n";
        assert_eq!(described(data), Some(Standard::St2110));
    }

    #[test]
    fn maps_sdp_encodings() {
        assert_eq!(essence_from_sdp("L24"), "AES67 / ST 2110-30 audio");
        assert_eq!(essence_from_sdp("raw"), "ST 2110-20 video");
    }
}
