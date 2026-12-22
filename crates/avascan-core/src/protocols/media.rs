//! Works out what a media stream carries, from its SDP description when one
//! was announced, otherwise from the packets themselves.

/// What the first bytes of a UDP payload reveal.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayloadHint {
    /// RTP payload type, when the payload looks like RTP version 2.
    pub rtp_type: Option<u8>,
    /// MPEG transport stream packets (raw, or inside RTP).
    pub mpeg_ts: bool,
}

const TS_SYNC: u8 = 0x47;
const TS_PACKET: usize = 188;
const RTP_HEADER: usize = 12;

/// Inspects a UDP payload for RTP and MPEG-TS signatures.
pub fn inspect(payload: &[u8]) -> PayloadHint {
    if is_transport_stream(payload) {
        return PayloadHint {
            rtp_type: None,
            mpeg_ts: true,
        };
    }
    let rtp = payload.len() >= RTP_HEADER && payload[0] >> 6 == 2;
    PayloadHint {
        rtp_type: rtp.then(|| payload[1] & 0x7f),
        mpeg_ts: rtp && is_transport_stream(&payload[RTP_HEADER..]),
    }
}

/// Whether `p` consists of whole MPEG transport stream packets.
pub fn is_transport_stream(p: &[u8]) -> bool {
    !p.is_empty() && p.len() % TS_PACKET == 0 && p.iter().step_by(TS_PACKET).all(|&b| b == TS_SYNC)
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

/// Guesses the content of a stream without SDP, from its protocol, payload
/// signature and traffic shape.
pub fn guess(protocol: &str, hint: PayloadHint, packets_per_sec: f64, avg_payload: f64) -> String {
    let label = match (hint.mpeg_ts, hint.rtp_type) {
        (true, Some(_)) => "MPEG-TS over RTP",
        (true, None) => "MPEG-TS over UDP",
        _ if protocol == "Dante Audio" => "Dante audio flow",
        (false, Some(10 | 11)) => "RTP audio (L16)",
        (false, Some(96..=127)) if packets_per_sec > 5_000.0 && avg_payload > 1_000.0 => {
            "Video, likely ST 2110-20"
        }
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

    fn rtp(payload_type: u8, len: usize) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[0] = 0x80;
        p[1] = payload_type;
        p
    }

    #[test]
    fn detects_payloads() {
        assert_eq!(inspect(&rtp(98, 300)).rtp_type, Some(98));
        let mut ts = vec![0u8; TS_PACKET * 7];
        ts.iter_mut().step_by(TS_PACKET).for_each(|b| *b = TS_SYNC);
        assert!(inspect(&ts).mpeg_ts);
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
    fn maps_sdp_encodings() {
        assert_eq!(essence_from_sdp("L24"), "AES67 / ST 2110-30 audio");
        assert_eq!(essence_from_sdp("raw"), "ST 2110-20 video");
    }
}
