//! Session Announcement Protocol (RFC 2974) and the subset of SDP (RFC 8866)
//! used by AES67 / SMPTE ST 2110 audio streams.

use std::net::Ipv4Addr;

/// SAP UDP port.
pub const PORT: u16 = 9875;
/// Multicast groups SAP announcements are commonly sent to.
pub const GROUPS: [Ipv4Addr; 2] = [
    Ipv4Addr::new(239, 255, 255, 255),
    Ipv4Addr::new(224, 2, 127, 254),
];

/// A decoded SAP announcement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    pub deletion: bool,
    pub origin: Ipv4Addr,
    pub msg_id_hash: u16,
    pub sdp: Sdp,
}

/// The stream description fields shown in the UI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sdp {
    pub session_name: String,
    pub origin_address: String,
    pub session_id: String,
    pub connection: Option<Ipv4Addr>,
    pub port: Option<u16>,
    pub encoding: String,
    pub sample_rate: Option<u32>,
    pub channels: Option<u32>,
    pub ptime: Option<String>,
    pub ptp_reference: Option<String>,
}

/// Parses a SAP packet carrying an SDP payload.
pub fn parse(buf: &[u8]) -> Option<Announcement> {
    let flags = *buf.first()?;
    if flags >> 5 != 1 || flags & 0x10 != 0 {
        return None; // Not SAPv1, or IPv6 origin (unsupported).
    }
    let deletion = flags & 0x04 != 0;
    let compressed = flags & 0x01 != 0;
    let auth_len = *buf.get(1)? as usize * 4;
    let msg_id_hash = crate::util::be16(buf, 2)?;
    let origin = crate::util::ipv4(buf, 4)?;
    let mut payload = buf.get(8 + auth_len..)?;
    if compressed {
        return None;
    }
    // Optional payload type, e.g. "application/sdp\0".
    if !payload.starts_with(b"v=") {
        let nul = payload.iter().position(|&b| b == 0)?;
        payload = &payload[nul + 1..];
    }
    let sdp = parse_sdp(&String::from_utf8_lossy(payload));
    Some(Announcement {
        deletion,
        origin,
        msg_id_hash,
        sdp,
    })
}

/// Parses the stream-relevant lines of an SDP document. Only the first media
/// section is described, so group, port and encoding always belong together
/// (later sections are usually the ST 2022-7 redundant copy).
pub fn parse_sdp(text: &str) -> Sdp {
    let mut sdp = Sdp::default();
    let mut payload_type = None;
    let mut in_media = false;
    for line in text.lines().map(str::trim) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "s" => sdp.session_name = value.to_string(),
            "o" => {
                let fields: Vec<_> = value.split_whitespace().collect();
                sdp.session_id = fields.get(1).unwrap_or(&"").to_string();
                sdp.origin_address = fields.get(5).unwrap_or(&"").to_string();
            }
            // A media-level connection overrides the session-level one.
            "c" if sdp.connection.is_none() || in_media => {
                sdp.connection = value
                    .split_whitespace()
                    .nth(2)
                    .and_then(|a| a.split('/').next())
                    .and_then(|a| a.parse().ok());
            }
            "m" if in_media => break,
            "m" => {
                in_media = true;
                let fields: Vec<_> = value.split_whitespace().collect();
                sdp.port = fields.get(1).and_then(|p| p.parse().ok());
                payload_type = fields.get(3).map(|p| p.to_string());
            }
            "a" => parse_attribute(&mut sdp, value, payload_type.as_deref()),
            _ => {}
        }
    }
    sdp
}

fn parse_attribute(sdp: &mut Sdp, attr: &str, payload_type: Option<&str>) {
    let (name, value) = attr.split_once(':').unwrap_or((attr, ""));
    match name {
        "rtpmap" => {
            let Some((pt, format)) = value.split_once(' ') else {
                return;
            };
            if payload_type.is_some_and(|p| p != pt) {
                return;
            }
            let mut parts = format.split('/');
            sdp.encoding = parts.next().unwrap_or_default().to_string();
            sdp.sample_rate = parts.next().and_then(|r| r.parse().ok());
            sdp.channels = Some(parts.next().and_then(|c| c.parse().ok()).unwrap_or(1));
        }
        "ptime" => sdp.ptime = Some(format!("{value} ms")),
        "ts-refclk" => {
            // e.g. "ptp=IEEE1588-2008:00-1D-C1-FF-FE-12-34-56:0"
            sdp.ptp_reference = Some(value.trim_start_matches("ptp=").to_string());
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SDP: &str = "v=0\r\no=- 1311738121 1311738121 IN IP4 192.168.1.20\r\n\
        s=Stage Box 1\r\nc=IN IP4 239.69.1.20/32\r\nt=0 0\r\n\
        m=audio 5004 RTP/AVP 98\r\na=rtpmap:98 L24/48000/8\r\na=ptime:1\r\n\
        a=ts-refclk:ptp=IEEE1588-2008:00-1D-C1-FF-FE-12-34-56:0\r\n";

    #[test]
    fn parses_sap_with_sdp() {
        let mut pkt = vec![0x20, 0, 0x12, 0x34, 192, 168, 1, 20];
        pkt.extend_from_slice(b"application/sdp\0");
        pkt.extend_from_slice(SDP.as_bytes());
        let a = parse(&pkt).unwrap();
        assert!(!a.deletion);
        assert_eq!(a.origin, Ipv4Addr::new(192, 168, 1, 20));
        let s = a.sdp;
        assert_eq!(s.session_name, "Stage Box 1");
        assert_eq!(s.connection, Some(Ipv4Addr::new(239, 69, 1, 20)));
        assert_eq!(s.port, Some(5004));
        assert_eq!(
            (s.encoding.as_str(), s.sample_rate, s.channels),
            ("L24", Some(48000), Some(8))
        );
        assert_eq!(s.ptime.as_deref(), Some("1 ms"));
        assert_eq!(
            s.ptp_reference.as_deref(),
            Some("IEEE1588-2008:00-1D-C1-FF-FE-12-34-56:0")
        );
    }

    #[test]
    fn describes_the_first_media_section() {
        let sdp = parse_sdp(
            "s=2022-7 pair\r\nm=video 5000 RTP/AVP 96\r\nc=IN IP4 239.1.1.1/64\r\n\
             a=rtpmap:96 raw/90000\r\nm=video 5000 RTP/AVP 97\r\n\
             c=IN IP4 239.2.2.2/64\r\na=rtpmap:97 jxsv/90000\r\n",
        );
        assert_eq!(sdp.connection, Some(Ipv4Addr::new(239, 1, 1, 1)));
        assert_eq!((sdp.port, sdp.encoding.as_str()), (Some(5000), "raw"));
    }

    #[test]
    fn rejects_non_sap() {
        assert!(parse(&[0x00, 0, 0, 0, 0, 0, 0, 0]).is_none());
    }
}
