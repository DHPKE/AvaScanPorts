//! Receives an SRT stream as a caller. Lost packets are counted, not asked
//! for again, so the count shows how the network behaves.

use super::{failed, invalid, is_timeout, Address, Monitor, Sequence, POLL, TIMEOUT};
use crate::protocols::mpegts;
use crate::protocols::srt::{self, Caller, Handshake, Packet};
use std::io;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

const LATENCY_MS: u16 = 120;
const RESEND: Duration = Duration::from_millis(500);
const ACK_INTERVAL: Duration = Duration::from_millis(50);
const KEEP_ALIVE: Duration = Duration::from_secs(1);
const HEADER: usize = 16;

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    if address.url.port().is_none() {
        return Err(invalid("SRT addresses need a port, as in srt://host:8890"));
    }
    if address
        .parameter("mode")
        .is_some_and(|mode| mode != "caller")
    {
        return Err(invalid("AvaScan can only call an SRT listener"));
    }
    let stream_id = match address.stream_key.as_str() {
        "" => address.parameter("streamid").unwrap_or_default(),
        id => id.to_string(),
    };
    let caller = Caller {
        socket: rand::random::<u32>() >> 2 | 1,
        sequence: rand::random::<u32>() >> 1,
        latency: LATENCY_MS,
        stream_id,
    };
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(address.resolve(0)?)?;
    socket.set_read_timeout(Some(POLL))?;
    let link = Link { socket, monitor };

    let cookie = link.handshake(&caller.induction(), |h| h.kind != u32::MAX)?;
    let conclusion = caller
        .conclusion(&cookie)
        .ok_or_else(|| failed("The listener speaks an SRT version before 1.3"))?;
    let agreed = link.handshake(&conclusion, |h| h.kind != 1)?;
    if let Some(reason) = agreed.rejection() {
        return Err(failed(reason));
    }
    let latency = agreed.latency.unwrap_or(LATENCY_MS);
    link.monitor
        .info(format!("Connected, {latency} ms latency"));
    link.receive(agreed.socket)
}

struct Link<'a, 'b> {
    socket: UdpSocket,
    monitor: &'a mut Monitor<'b>,
}

impl Link<'_, '_> {
    /// Sends a handshake until an answer arrives that `fits`.
    fn handshake(&self, packet: &[u8], fits: impl Fn(&Handshake) -> bool) -> io::Result<Handshake> {
        let started = Instant::now();
        let mut buf = [0; 2048];
        while started.elapsed() < TIMEOUT {
            self.socket.send(packet)?;
            let sent = Instant::now();
            while sent.elapsed() < RESEND {
                if !self.monitor.running() {
                    return Err(failed("Stopped"));
                }
                match self.packet(&mut buf)? {
                    Some((Packet::Handshake(handshake), _)) if fits(&handshake) => {
                        return Ok(handshake);
                    }
                    _ => {}
                }
            }
        }
        Err(failed("No SRT listener answers there"))
    }

    /// The next SRT packet and its size, or nothing after a short wait.
    fn packet(&self, buf: &mut [u8]) -> io::Result<Option<(Packet, usize)>> {
        match self.socket.recv(buf) {
            Ok(len) => Ok(srt::parse_known(&buf[..len]).map(|packet| (packet, len))),
            Err(e) if is_timeout(&e) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                Err(failed("Nothing listens on this port"))
            }
            Err(e) => Err(e),
        }
    }

    fn receive(self, peer: u32) -> io::Result<()> {
        let mut buf = [0; 2048];
        let mut sequence = Sequence::default();
        let (mut acknowledged, mut kept_alive) = (Instant::now(), Instant::now());
        let mut last_media = Instant::now();
        while self.monitor.running() {
            match self.packet(&mut buf)? {
                Some((Packet::Data(data), len)) => {
                    last_media = Instant::now();
                    let payload = &buf[HEADER..len];
                    self.monitor.tracks(contents(payload, data.encrypted));
                    if let Some(tracks) = mpegts::tracks(payload) {
                        self.monitor.tracks(&tracks);
                    }
                    let lost = sequence.lost_before(data.sequence, srt::SEQUENCE_BITS);
                    self.monitor.packet(payload.len(), lost);
                }
                Some((Packet::Shutdown, _)) => {
                    return Err(failed("The listener closed the connection"));
                }
                _ => {}
            }
            // Without acknowledgements the sender stops once its window is full.
            if let Some(next) = sequence
                .next
                .filter(|_| acknowledged.elapsed() > ACK_INTERVAL)
            {
                self.socket.send(&srt::ack(peer, next))?;
                acknowledged = Instant::now();
            }
            if kept_alive.elapsed() > KEEP_ALIVE {
                self.socket.send(&srt::keep_alive(peer))?;
                kept_alive = Instant::now();
            }
            if last_media.elapsed() > TIMEOUT {
                self.socket.send(&srt::shutdown(peer))?;
                return Err(failed("Connected, but no media for 10 s"));
            }
        }
        self.socket.send(&srt::shutdown(peer)).map(|_| ())
    }
}

fn contents(payload: &[u8], encrypted: bool) -> &'static str {
    if encrypted {
        "encrypted data"
    } else if mpegts::is_transport_stream(payload) {
        "an MPEG transport stream"
    } else {
        "data"
    }
}
