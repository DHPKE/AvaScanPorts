//! Receives an SRT stream as a caller. A check counts lost packets and does not
//! ask for them again, so the count shows how the network behaves; a preview does.

use super::{failed, invalid, is_timeout, Address, Monitor, Sequence, POLL, TIMEOUT};
use crate::protocols::mpegts;
use crate::protocols::srt::{self, Caller, Handshake, Packet};
use std::collections::VecDeque;
use std::io;
use std::net::UdpSocket;
use std::time::{Duration, Instant};

const LATENCY_MS: u16 = 120;
const RESEND: Duration = Duration::from_millis(500);
const ACK_INTERVAL: Duration = Duration::from_millis(50);
const KEEP_ALIVE: Duration = Duration::from_secs(1);
const HEADER: usize = 16;
/// Wait between requests for the same lost packets.
const REPORT_AGAIN: Duration = Duration::from_millis(30);
/// Most packets kept behind a gap.
const MAX_HELD: usize = 8192;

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
    let caller = Caller {
        socket: rand::random::<u32>() >> 2 | 1,
        sequence: rand::random::<u32>() >> 1,
        latency: LATENCY_MS,
        stream_id: address.stream_id(),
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
    let order = Order::new(Duration::from_millis(latency.into()));
    let order = link.monitor.viewer.is_some().then_some(order);
    link.receive(agreed.socket, order)
}

/// Puts packets in order and finds gaps, which stay open for the latency.
struct Order {
    latency: Duration,
    next: Option<u32>,
    /// Packets behind a gap, in order, with their distance to `next`.
    held: VecDeque<(u32, Vec<u8>)>,
    gap_since: Instant,
    reported: Option<Instant>,
}

impl Order {
    fn new(latency: Duration) -> Self {
        Self {
            latency,
            next: None,
            held: VecDeque::new(),
            gap_since: Instant::now(),
            reported: None,
        }
    }

    /// Takes a packet, and gives those whose turn it is.
    fn add(&mut self, number: u32, payload: &[u8]) -> Vec<Vec<u8>> {
        let mask = u32::MAX >> (32 - srt::SEQUENCE_BITS);
        let next = *self.next.get_or_insert(number);
        let distance = number.wrapping_sub(next) & mask;
        if distance > mask / 2 {
            return Vec::new(); // came too late, or twice
        }
        if self.held.is_empty() {
            self.gap_since = Instant::now();
        }
        let at = self.held.partition_point(|(held, _)| *held < distance);
        if self.held.get(at).is_none_or(|(held, _)| *held != distance) {
            self.held.insert(at, (distance, payload.to_vec()));
        }
        let overdue = self.gap_since.elapsed() > self.latency || self.held.len() > MAX_HELD;
        let mut turn = match self.held.front() {
            Some((first, _)) if overdue => *first,
            _ => 0,
        };
        let mut ready = Vec::new();
        while self.held.front().is_some_and(|(held, _)| *held == turn) {
            ready.extend(self.held.pop_front().map(|(_, payload)| payload));
            turn += 1;
        }
        if !ready.is_empty() {
            self.next = Some(next.wrapping_add(turn) & mask);
            self.held.iter_mut().for_each(|(held, _)| *held -= turn);
            self.gap_since = Instant::now();
            self.reported = None;
        }
        ready
    }

    /// The first and last packet of the gap, when it is time to ask for them.
    fn missing(&mut self) -> Option<(u32, u32)> {
        let (distance, _) = self.held.front()?;
        let again = self.reported.is_none_or(|at| at.elapsed() > REPORT_AGAIN);
        let first = self.next.filter(|_| again)?;
        self.reported = Some(Instant::now());
        let mask = u32::MAX >> (32 - srt::SEQUENCE_BITS);
        Some((first, first.wrapping_add(distance - 1) & mask))
    }
}

/// A listener that closes sooner does not have the stream, later it got none itself.
const PATIENCE: Duration = Duration::from_secs(2);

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

    fn receive(self, peer: u32, mut order: Option<Order>) -> io::Result<()> {
        let mut buf = [0; 2048];
        let mut sequence = Sequence::default();
        let (mut acknowledged, mut kept_alive) = (Instant::now(), Instant::now());
        let mut last_media = Instant::now();
        while self.monitor.running() {
            match self.packet(&mut buf)? {
                Some((Packet::Data(data), len)) => {
                    last_media = Instant::now();
                    let payload = &buf[HEADER..len];
                    if let Some(tracks) = mpegts::tracks(payload) {
                        self.monitor.tracks(&tracks);
                    } else if self.monitor.tracks.borrow().is_empty() {
                        self.monitor.tracks(contents(payload, data.encrypted));
                    }
                    let lost = sequence.lost_before(data.sequence, srt::SEQUENCE_BITS);
                    self.monitor.packet(payload.len(), lost);
                    if let Some(order) = &mut order {
                        for payload in order.add(data.sequence, payload) {
                            self.monitor.show(&payload);
                        }
                        if let Some((first, last)) = order.missing() {
                            self.socket.send(&srt::loss_report(peer, first, last))?;
                        }
                    }
                }
                Some((Packet::Shutdown, _)) => {
                    if sequence.next.is_none() && last_media.elapsed() > PATIENCE {
                        // By its kind the search tells a listener that waits for a sender.
                        let problem = "The listener closed the connection, which had no media";
                        return Err(io::Error::new(io::ErrorKind::TimedOut, problem));
                    }
                    return Err(failed("The listener closed the connection"));
                }
                _ => {}
            }
            // Without acknowledgements the sender stops once its window is full.
            // It keeps the packets a preview still waits for.
            let arrived = order.as_ref().map_or(sequence.next, |order| order.next);
            if let Some(next) = arrived.filter(|_| acknowledged.elapsed() > ACK_INTERVAL) {
                self.socket.send(&srt::ack(peer, next))?;
                acknowledged = Instant::now();
            }
            if kept_alive.elapsed() > KEEP_ALIVE {
                self.socket.send(&srt::keep_alive(peer))?;
                kept_alive = Instant::now();
            }
            if last_media.elapsed() > TIMEOUT {
                self.socket.send(&srt::shutdown(peer))?;
                let problem = "Connected, but no media for 10 s";
                return Err(io::Error::new(io::ErrorKind::TimedOut, problem));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn puts_packets_in_order() {
        let mut order = Order::new(Duration::from_secs(9));
        let last = u32::MAX >> 1;
        assert_eq!(order.add(last - 1, b"a"), [b"a"]);
        assert!(order.missing().is_none());
        assert!(order.add(1, b"d").is_empty());
        assert_eq!(order.missing(), Some((last, 0)));
        assert!(order.missing().is_none(), "asks again too soon");
        assert!(order.add(0, b"c").is_empty());
        assert_eq!(order.add(last, b"b"), [b"b", b"c", b"d"]);
        assert!(order.add(last, b"b").is_empty());
        assert_eq!(order.next, Some(2));
    }

    #[test]
    fn gives_up_on_lost_packets() {
        let mut order = Order::new(Duration::from_millis(500));
        order.add(5, b"a");
        order.gap_since -= Duration::from_secs(1);
        assert!(order.add(7, b"c").is_empty(), "the gap has just opened");
        order.gap_since -= Duration::from_secs(1);
        assert_eq!(order.add(8, b"d"), [b"c", b"d"]);
        assert_eq!(order.next, Some(9));
    }
}
