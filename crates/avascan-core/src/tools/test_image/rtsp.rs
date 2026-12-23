//! Serves the test image over RTSP, with the media in RTP over UDP or inside
//! the RTSP connection, whichever the player asks for.

use super::{
    announce, listen, serve, with_viewer, Clock, Image, FRAMES_PER_SECOND, FRAME_TICKS,
    PICTURE_PARAMETERS, POLL, SEQUENCE_PARAMETERS,
};
use crate::tools::stream::{is_timeout, TIMEOUT};
use crate::tools::{Ctx, Runner, ToolConfig};
use base64::prelude::{Engine, BASE64_STANDARD};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;

pub(super) const IMAGE: &[u8] = include_bytes!("../../../assets/test-image/rtsp.h264");
const PAYLOAD_TYPE: u8 = 96;
/// Longest RTP payload that fits an Ethernet frame with every header.
const MAX_PAYLOAD: usize = 1400;
/// Longest request read.
const MAX_REQUEST: usize = 16 * 1024;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = listen(config)?;
    let port = config.port;
    Ok(Box::new(move |ctx| {
        announce(&ctx, |ip| format!("rtsp://{ip}:{port}/test"));
        let image = Image::new(IMAGE);
        serve(&ctx, &listener, &|stream, peer| {
            with_viewer(&ctx, &peer, || {
                Session::new(stream, peer)?.run(&ctx, &image)
            })
        });
    }))
}

/// Where the media goes.
enum Transport {
    /// Into the RTSP connection, on this channel.
    Channel(u8),
    Udp(UdpSocket),
}

struct Session {
    stream: TcpStream,
    peer: SocketAddr,
    id: u32,
    /// What was received and not understood yet.
    received: Vec<u8>,
    transport: Option<Transport>,
    playing: Option<Clock>,
    sequence: u16,
    source: u32,
}

impl Session {
    fn new(stream: TcpStream, peer: SocketAddr) -> io::Result<Self> {
        stream.set_write_timeout(Some(TIMEOUT))?;
        stream.set_nodelay(true)?;
        Ok(Self {
            stream,
            peer,
            id: rand::random(),
            received: Vec::new(),
            transport: None,
            playing: None,
            sequence: 0,
            source: rand::random(),
        })
    }

    fn run(&mut self, ctx: &Ctx, image: &Image) -> io::Result<()> {
        while ctx.running() {
            if !self.receive()? {
                return Ok(());
            }
            while let Some(request) = self.next_request() {
                if !self.answer(ctx, image, &request)? {
                    return Ok(());
                }
            }
            while let Some(number) = self.playing.as_mut().and_then(Clock::due) {
                self.send(image, number)?;
            }
        }
        Ok(())
    }

    /// Reads until the next frame is due. False once the player has left.
    fn receive(&mut self) -> io::Result<bool> {
        let wait = self.playing.as_ref().map_or(POLL, Clock::wait);
        self.stream
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
        let mut buf = [0; 4096];
        match self.stream.read(&mut buf) {
            Ok(0) => Ok(false),
            Ok(len) => {
                self.received.extend(&buf[..len]);
                Ok(self.received.len() <= MAX_REQUEST)
            }
            Err(e) if is_timeout(&e) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// The next complete request. Reports about the media are skipped.
    fn next_request(&mut self) -> Option<String> {
        while let [b'$', _, high, low, ..] = self.received[..] {
            let end = 4 + usize::from(u16::from_be_bytes([high, low]));
            if self.received.len() < end {
                return None;
            }
            self.received.drain(..end);
        }
        let end = 4 + self.received.windows(4).position(|w| w == b"\r\n\r\n")?;
        let request = self.received.drain(..end).collect::<Vec<u8>>();
        Some(String::from_utf8_lossy(&request).into_owned())
    }

    /// Answers a request. False when it ends the session.
    fn answer(&mut self, ctx: &Ctx, image: &Image, request: &str) -> io::Result<bool> {
        let mut words = request.split_whitespace();
        let (method, url) = (
            words.next().unwrap_or_default(),
            words.next().unwrap_or_default(),
        );
        let session = format!("Session: {:08x};timeout=60\r\n", self.id);
        let (status, headers, body) = match method {
            "OPTIONS" => (
                "200 OK",
                "Public: OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER\r\n".into(),
                String::new(),
            ),
            "DESCRIBE" => {
                let base = url.trim_end_matches('/');
                let headers = format!("Content-Base: {base}/\r\nContent-Type: application/sdp\r\n");
                ("200 OK", headers, self.description(image)?)
            }
            "SETUP" => match self.set_up(header(request, "Transport").unwrap_or_default())? {
                Some(transport) => {
                    let headers = format!("{session}Transport: {transport}\r\n");
                    ("200 OK", headers, String::new())
                }
                None => ("461 Unsupported Transport", String::new(), String::new()),
            },
            "PLAY" if self.transport.is_some() => {
                self.playing.get_or_insert_with(Clock::start);
                ctx.info_at(&self.peer, "Plays the image");
                ("200 OK", session + "Range: npt=0-\r\n", String::new())
            }
            "PAUSE" => {
                self.playing = None;
                ("200 OK", session, String::new())
            }
            "GET_PARAMETER" | "SET_PARAMETER" | "TEARDOWN" => ("200 OK", session, String::new()),
            "PLAY" => (
                "455 Method Not Valid in This State",
                String::new(),
                String::new(),
            ),
            _ => ("501 Not Implemented", String::new(), String::new()),
        };
        let number = header(request, "CSeq").unwrap_or("0");
        let length = body.len();
        write!(
            self.stream,
            "RTSP/1.0 {status}\r\nCSeq: {number}\r\n{headers}Content-Length: {length}\r\n\r\n{body}"
        )?;
        Ok(method != "TEARDOWN")
    }

    fn description(&self, image: &Image) -> io::Result<String> {
        let parameters = [SEQUENCE_PARAMETERS, PICTURE_PARAMETERS]
            .map(|kind| BASE64_STANDARD.encode(image.parameters(kind)));
        let profile = &image.parameters(SEQUENCE_PARAMETERS)[1..4];
        Ok(format!(
            "v=0\r\no=- {} 1 IN IP4 {}\r\ns=AvaScan Test Image\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
             a=control:*\r\nm=video 0 RTP/AVP {PAYLOAD_TYPE}\r\na=rtpmap:{PAYLOAD_TYPE} H264/90000\r\n\
             a=fmtp:{PAYLOAD_TYPE} packetization-mode=1;profile-level-id={};sprop-parameter-sets={}\r\n\
             a=framerate:{FRAMES_PER_SECOND}\r\na=control:track1\r\n",
            self.id,
            self.stream.local_addr()?.ip(),
            crate::util::hex(profile).replace(' ', ""),
            parameters.join(","),
        ))
    }

    /// Picks the first transport on offer that is possible, and describes it.
    fn set_up(&mut self, offered: &str) -> io::Result<Option<String>> {
        for offer in offered.split(',').map(str::trim) {
            let value = |name| offer.split(';').find_map(|p| p.trim().strip_prefix(name));
            if offer.contains("multicast") {
                continue;
            }
            if offer.starts_with("RTP/AVP/TCP") {
                let channels = value("interleaved=").unwrap_or("0-1");
                let channel = channels.split('-').next().and_then(|c| c.parse().ok());
                self.transport = Some(Transport::Channel(channel.unwrap_or(0)));
                return Ok(Some(format!("RTP/AVP/TCP;unicast;interleaved={channels}")));
            }
            let Some(ports) = value("client_port=") else {
                continue;
            };
            let Some(port) = ports.split('-').next().and_then(|p| p.parse().ok()) else {
                continue;
            };
            let socket = UdpSocket::bind((self.stream.local_addr()?.ip(), 0))?;
            socket.connect(SocketAddr::new(self.peer.ip(), port))?;
            let own = socket.local_addr()?.port();
            self.transport = Some(Transport::Udp(socket));
            return Ok(Some(format!(
                "RTP/AVP;unicast;client_port={ports};server_port={own}-{};ssrc={:08X}",
                own.saturating_add(1),
                self.source
            )));
        }
        Ok(None)
    }

    fn send(&mut self, image: &Image, number: u64) -> io::Result<()> {
        // The clock wraps around by design.
        let time = (number * FRAME_TICKS) as u32;
        let units = image.frame(number);
        for (i, unit) in units.iter().enumerate() {
            let payloads = payloads(unit);
            for (j, payload) in payloads.iter().enumerate() {
                let last = i + 1 == units.len() && j + 1 == payloads.len();
                self.packet(time, last, payload)?;
            }
        }
        Ok(())
    }

    fn packet(&mut self, time: u32, last: bool, payload: &[u8]) -> io::Result<()> {
        let mut packet = vec![0x80, u8::from(last) << 7 | PAYLOAD_TYPE];
        packet.extend(self.sequence.to_be_bytes());
        packet.extend(time.to_be_bytes());
        packet.extend(self.source.to_be_bytes());
        packet.extend(payload);
        self.sequence = self.sequence.wrapping_add(1);
        match &self.transport {
            Some(Transport::Channel(channel)) => {
                let [high, low] = (packet.len() as u16).to_be_bytes();
                packet.splice(..0, [b'$', *channel, high, low]);
                self.stream.write_all(&packet)
            }
            Some(Transport::Udp(socket)) => match socket.send(&packet) {
                // The player has closed its port and says goodbye next.
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(()),
                result => result.map(|_| ()),
            },
            None => Ok(()),
        }
    }
}

/// Cuts an H.264 unit into RTP payloads (RFC 6184): itself, or fragments.
fn payloads(unit: &[u8]) -> Vec<Vec<u8>> {
    const FRAGMENT: u8 = 28;
    if unit.len() <= MAX_PAYLOAD {
        return vec![unit.to_vec()];
    }
    let (kind, importance) = (super::kind_of(unit), unit[0] & 0x60);
    let pieces = unit[1..].chunks(MAX_PAYLOAD - 2);
    let count = pieces.len();
    pieces
        .enumerate()
        .map(|(i, piece)| {
            let ends = u8::from(i == 0) << 7 | u8::from(i + 1 == count) << 6;
            [&[importance | FRAGMENT, ends | kind], piece].concat()
        })
        .collect()
}

fn header<'a>(request: &'a str, name: &str) -> Option<&'a str> {
    request.lines().skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_large_units() {
        assert_eq!(payloads(&[0x65, 1, 2]), [[0x65, 1, 2]]);
        let unit = [&[0x65][..], &[7; 3000]].concat();
        let payloads = payloads(&unit);
        let heads: Vec<_> = payloads.iter().map(|p| [p[0], p[1]]).collect();
        assert_eq!(heads, [[0x7c, 0x85], [0x7c, 0x05], [0x7c, 0x45]]);
        assert_eq!(payloads.iter().map(|p| p.len() - 2).sum::<usize>(), 3000);
    }
}
