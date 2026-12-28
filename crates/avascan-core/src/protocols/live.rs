//! Recognises live streams (RTSP, RTMP, HLS, SRT, WebRTC) in captured
//! traffic from the packets that set them up. RTSP, RTMP and SRT streams that
//! were already running show by their media, as does MPEG-TS, which is sent
//! without a setup.

use super::{mpegts, rtmp, sdp, srt, stun};
use std::net::SocketAddrV4;

/// Every protocol: the id and title of its table in the user interface, and its name.
pub const PROTOCOLS: [(&str, &str, &str); 6] = [
    ("stream-rtsp", "RTSP Streams", RTSP),
    ("stream-rtmp", "RTMP Streams", RTMP),
    ("stream-hls", "HLS Streams", HLS),
    ("stream-srt", "SRT Streams", SRT),
    ("stream-webrtc", "WebRTC Streams", WEBRTC),
    ("stream-mpeg-ts", "MPEG-TS Streams", MPEG_TS),
];
pub const RTSP: &str = "RTSP";
pub const RTMP: &str = "RTMP";
pub const HLS: &str = "HLS";
pub const SRT: &str = "SRT";
pub const WEBRTC: &str = "WebRTC";
pub const MPEG_TS: &str = "MPEG-TS";

/// Usual ports of RTSP servers.
const RTSP_PORTS: [u16; 2] = [554, 8554];

/// The server's and the client's end of a stream. HLS clients count without
/// their port, which changes with every connection.
pub type Ends = (SocketAddrV4, SocketAddrV4);

/// What one packet reveals about the stream it sets up.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sighting {
    pub protocol: &'static str,
    /// Sent by the server, rather than to it. `None` when the packet does not
    /// tell.
    pub from_server: Option<bool>,
    /// Where the stream is, without logins, keys and other parameters.
    pub address: Option<String>,
    pub details: Option<String>,
    /// UDP ports of server and client for the media, when it has its own flow.
    pub media_ports: Option<(u16, u16)>,
    /// The packet is part of the media itself.
    pub is_media: bool,
}

impl Sighting {
    /// Media of a stream whose setup was not seen. Servers wait on a fixed
    /// port, which is lower than the ones clients get.
    fn of_media(protocol: &'static str, src: SocketAddrV4, dst: SocketAddrV4) -> Self {
        Self {
            protocol,
            from_server: Some(src.port() < dst.port()),
            is_media: true,
            ..Default::default()
        }
    }

    /// Whether this shows a stream by itself. A server's answer does not, as
    /// anybody may have asked, such as a port scan.
    pub fn reveals_stream(&self) -> bool {
        self.from_server != Some(true) || self.is_media
    }
}

/// Looks at a TCP segment sent from `src` to `dst`.
pub fn in_tcp(src: SocketAddrV4, dst: SocketAddrV4, segment: &[u8]) -> Option<Sighting> {
    rtsp(segment)
        .or_else(|| hls(dst, segment))
        .or_else(|| rtmp(segment))
        .or_else(|| {
            let port = src.port().min(dst.port());
            let protocol = if RTSP_PORTS.contains(&port) && starts_with_rtp(segment) {
                RTSP
            } else if port == rtmp::PORT && rtmp::starts_with_media(segment) {
                RTMP
            } else {
                return None;
            };
            Some(Sighting::of_media(protocol, src, dst))
        })
}

/// Whether a segment starts with a media packet inside an RTSP connection.
fn starts_with_rtp(segment: &[u8]) -> bool {
    matches!(segment, [b'$', _, _, _, version, ..] if version >> 6 == 2)
}

/// Looks at a UDP datagram sent from `src` to `dst`.
pub fn in_udp(src: SocketAddrV4, dst: SocketAddrV4, datagram: &[u8]) -> Option<Sighting> {
    if let Some(message) = stun::parse(datagram) {
        return (message.ice && message.is_request()).then(|| Sighting {
            protocol: WEBRTC,
            ..Default::default()
        });
    }
    if let Some(sighting) = transport_stream(dst, datagram) {
        return Some(sighting);
    }
    let handshake = match srt::parse(datagram)? {
        srt::Packet::Handshake(handshake) => handshake,
        srt::Packet::Data(_) => return Some(Sighting::of_media(SRT, src, dst)),
        _ => return None,
    };
    // Callers knock on closed ports too; the second step shows that somebody is in.
    if handshake.kind != srt::CONCLUSION && handshake.rejection().is_none() {
        return None;
    }
    let address = (!handshake.answer).then(|| match &handshake.stream_id {
        Some(id) => format!("srt://{dst}?streamid={}", srt::public_stream_id(id)),
        None => format!("srt://{dst}"),
    });
    let details = [
        handshake.latency.map(|ms| format!("{ms} ms latency")),
        handshake.cipher().map(str::to_string),
        handshake.rejection().map(str::to_string),
    ];
    let details = crate::util::join(details.into_iter().flatten());
    Some(Sighting {
        protocol: SRT,
        from_server: Some(handshake.answer),
        address,
        details: (!details.is_empty()).then_some(details),
        ..Default::default()
    })
}

/// Looks at a UDP datagram sent to `dst` for MPEG-TS alone, which is what
/// goes to multicast groups.
pub fn transport_stream(dst: SocketAddrV4, datagram: &[u8]) -> Option<Sighting> {
    let content = mpegts::Datagram::parse(datagram)?;
    // One packet alone is too little to tell it from other data.
    if content.count() < 2 {
        return None;
    }
    let scheme = if content.sequence.is_some() {
        "rtp"
    } else {
        "udp"
    };
    Some(Sighting {
        protocol: MPEG_TS,
        from_server: Some(true),
        address: Some(format!("{scheme}://{dst}")),
        details: mpegts::tracks(content.packets),
        is_media: true,
        ..Default::default()
    })
}

fn rtsp(segment: &[u8]) -> Option<Sighting> {
    let text = readable(segment)?;
    let first = text.lines().next()?;
    let from_server = first.starts_with("RTSP/1.0 ");
    let mut address = None;
    if !from_server {
        let (method, rest) = first.split_once(' ')?;
        let (url, _) = rest.split_once(" RTSP/1.0")?;
        // A question about the server as a whole.
        if url == "*" {
            return None;
        }
        // Other requests address single tracks.
        address = matches!(method, "DESCRIBE" | "ANNOUNCE" | "OPTIONS").then(|| public_url(url));
    }
    let transport = header(&text, "Transport").filter(|_| from_server);
    let port = |name| {
        let (_, value) = transport?.split_once(name)?;
        value.split(['-', ';']).next()?.parse().ok()
    };
    let tracks = sdp::tracks(&text);
    Some(Sighting {
        protocol: RTSP,
        from_server: Some(from_server),
        address,
        details: (!tracks.is_empty()).then(|| sdp::describe(&tracks)),
        media_ports: port("server_port=").zip(port("client_port=")),
        is_media: false,
    })
}

fn hls(dst: SocketAddrV4, segment: &[u8]) -> Option<Sighting> {
    if !segment.starts_with(b"GET ") {
        return None;
    }
    let text = readable(segment)?;
    let path = text.split(' ').nth(1)?.split('?').next()?;
    if !path.ends_with(".m3u8") {
        return None;
    }
    let host = header(&text, "Host").map_or_else(|| dst.to_string(), str::to_string);
    Some(Sighting {
        protocol: HLS,
        from_server: Some(false),
        address: Some(format!("http://{host}{path}")),
        ..Default::default()
    })
}

fn rtmp(segment: &[u8]) -> Option<Sighting> {
    let command = rtmp::captured_command(segment)?;
    let name = command.first()?.text()?;
    let address = command
        .get(2)
        .and_then(|properties| properties.get("tcUrl"))
        .and_then(rtmp::Value::text)
        .map(public_url);
    // The stream name is left out: for a publisher it is the secret key.
    let details = match name {
        "publish" => Some("Publishing"),
        "play" => Some("Playing"),
        _ => None,
    };
    Some(Sighting {
        protocol: RTMP,
        from_server: Some(matches!(name, "onStatus" | "_error")),
        address,
        details: details.map(str::to_string),
        ..Default::default()
    })
}

/// A URL without user name, password and parameters.
pub fn public_url(url: &str) -> String {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let (authority, path) = match rest.find('/') {
                Some(slash) => rest.split_at(slash),
                None => (rest, ""),
            };
            let host = authority.rsplit('@').next().unwrap_or_default();
            format!("{scheme}://{host}{path}")
        }
        None => url.to_string(),
    }
}

/// The segment as text, if it starts like a request or an answer.
fn readable(segment: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    segment
        .first()?
        .is_ascii_uppercase()
        .then(|| String::from_utf8_lossy(segment))
}

fn header<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const SRC: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 50000);
    const DST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 5), 8888);

    fn tcp(segment: &str) -> Option<Sighting> {
        in_tcp(SRC, DST, segment.as_bytes())
    }

    #[test]
    fn reads_rtsp() {
        let request =
            tcp("DESCRIBE rtsp://me:pw@10.0.0.5/cam1?token=1 RTSP/1.0\r\nCSeq: 2\r\n\r\n");
        let request = request.unwrap();
        assert_eq!(request.address.as_deref(), Some("rtsp://10.0.0.5/cam1"));
        assert_eq!(request.from_server, Some(false));
        let answer = tcp("RTSP/1.0 200 OK\r\nTransport: RTP/AVP;unicast;client_port=5000-5001;server_port=8000-8001\r\n\r\n");
        assert_eq!(answer.unwrap().media_ports, Some((8000, 5000)));
        assert_eq!(tcp("OPTIONS * RTSP/1.0\r\n\r\n"), None);
        let answer =
            tcp("RTSP/1.0 200 OK\r\n\r\nv=0\r\nm=video 0 RTP/AVP 96\r\na=rtpmap:96 H265/90000\r\n");
        assert_eq!(answer.unwrap().details.as_deref(), Some("H265 video"));
    }

    #[test]
    fn reads_hls() {
        let request = tcp("GET /cam1/index.m3u8?key=1 HTTP/1.1\r\nHost: media.local\r\n\r\n");
        assert_eq!(
            request.unwrap().address.as_deref(),
            Some("http://media.local/cam1/index.m3u8")
        );
        assert_eq!(tcp("GET /index.html HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn reads_srt_and_webrtc() {
        let check = stun::connectivity_check([1; 12], "a:b", "c");
        assert_eq!(in_udp(SRC, DST, &check).unwrap().protocol, "WebRTC");
        let caller = srt::Caller {
            socket: 1,
            sequence: 1,
            latency: 120,
            stream_id: "read:cam1:me:pw".into(),
        };
        assert_eq!(in_udp(SRC, DST, &caller.induction()), None);
        let welcome = srt::Handshake {
            extension: 0x4a17,
            ..Default::default()
        };
        let call = in_udp(SRC, DST, &caller.conclusion(&welcome).unwrap()).unwrap();
        assert_eq!((call.protocol, call.from_server), ("SRT", Some(false)));
        assert_eq!(
            call.address.as_deref(),
            Some("srt://10.0.0.5:8888?streamid=read:cam1")
        );
        assert_eq!(in_udp(SRC, DST, &[0; 40]), None);
    }

    #[test]
    fn finds_running_streams_by_their_media() {
        let server = |port| SocketAddrV4::new(*DST.ip(), port);
        let rtp = b"$\0\0\x0c\x80\x60 and the rest";
        let video = [0x46, 0, 0, 0x28, 0, 0x1f, 0xe5, 9];
        for (protocol, port, segment) in [(RTSP, 8554, &rtp[..]), (RTMP, 1935, &video)] {
            let played = in_tcp(server(port), SRC, segment).unwrap();
            assert_eq!(
                (played.protocol, played.from_server),
                (protocol, Some(true))
            );
            assert!(played.reveals_stream());
            let published = in_tcp(SRC, server(port), segment).unwrap();
            assert_eq!(published.from_server, Some(false));
            assert_eq!(in_tcp(server(80), SRC, segment), None);
        }
        let srt = [&[0; 16][..], &mpegts::tests::packet(256, 0)].concat();
        let sighting = in_udp(server(8890), SRC, &srt).unwrap();
        assert_eq!((sighting.protocol, sighting.from_server), (SRT, Some(true)));
    }

    #[test]
    fn reads_mpeg_ts() {
        let packets = [
            mpegts::tests::packet(256, 0),
            mpegts::tests::program_map_packet(),
        ]
        .concat();
        let stream = in_udp(SRC, DST, &packets).unwrap();
        assert!(stream.reveals_stream());
        assert_eq!(stream.address.as_deref(), Some("udp://10.0.0.5:8888"));
        assert!(stream.details.unwrap().starts_with("H264 video"));
        let rtp = [&[0x80, 33], &[0; 10][..], &packets].concat();
        let address = in_udp(SRC, DST, &rtp).unwrap().address;
        assert_eq!(address.as_deref(), Some("rtp://10.0.0.5:8888"));
        assert_eq!(in_udp(SRC, DST, &packets[..188]), None);
    }
}
