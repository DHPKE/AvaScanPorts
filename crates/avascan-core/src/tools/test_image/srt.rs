//! Serves the test image over SRT, as a listener that any caller may connect
//! to. What a caller reports as lost is sent again.

use super::{announce, Clock, Image, FRAME_TICKS, MAX_VIEWERS, POLL};
use crate::protocols::mpegts::{Muxer, DATAGRAM};
use crate::protocols::srt::{self, Handshake, Listener, Packet, CONCLUSION, INDUCTION};
use crate::tools::stream::is_timeout;
use crate::tools::{Ctx, Runner, ToolConfig};
use crate::util::be32;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

pub(super) const IMAGE: &[u8] = include_bytes!("../../../assets/test-image/srt.h264");
/// Least time a receiver holds packets back, in milliseconds.
const LATENCY: u16 = 120;
/// Packets kept to be sent again, a few seconds' worth.
const KEPT: usize = 512;
/// A caller that says nothing for this long is gone.
const SILENCE: Duration = Duration::from_secs(5);

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let socket = UdpSocket::bind(("0.0.0.0", config.port))?;
    let port = config.port;
    Ok(Box::new(move |ctx| {
        announce(&ctx, |ip| format!("srt://{ip}:{port}"));
        let mut server = Server {
            ctx: &ctx,
            socket,
            // Shows that a caller got the first answer, so its address is real.
            cookie: rand::random(),
            viewers: HashMap::new(),
        };
        if let Err(e) = server.run() {
            ctx.error(e.to_string());
        }
    }))
}

struct Server<'a> {
    ctx: &'a Ctx,
    socket: UdpSocket,
    cookie: u32,
    viewers: HashMap<SocketAddr, Viewer>,
}

struct Viewer {
    listener: Listener,
    agreement: Vec<u8>,
    connected: Instant,
    last_heard: Instant,
    /// The last packets sent, with their sequence numbers.
    sent: VecDeque<(u32, Vec<u8>)>,
    /// Joined in at a key frame.
    playing: bool,
}

impl Server<'_> {
    fn run(&mut self) -> io::Result<()> {
        let image = Image::new(IMAGE);
        let mut muxer = Muxer::default();
        let mut clock = Clock::start();
        let mut buf = [0; 2048];
        while self.ctx.running() {
            let wait = clock.wait().clamp(Duration::from_millis(1), POLL);
            self.socket.set_read_timeout(Some(wait))?;
            match self.socket.recv_from(&mut buf) {
                Ok((len, peer)) => self.receive(peer, &buf[..len]),
                // Windows reports here that a viewer's port is closed.
                Err(e) if is_timeout(&e) || e.kind() == io::ErrorKind::ConnectionReset => {}
                Err(e) => return Err(e),
            }
            while let Some(number) = clock.due() {
                let key = image.is_key(number);
                let packets = muxer.frame(number * FRAME_TICKS, key, image.frame(number));
                self.send(&packets, key);
            }
            self.forget_silent();
        }
        for (peer, viewer) in &self.viewers {
            self.tell(peer, &srt::shutdown(viewer.listener.caller));
        }
        Ok(())
    }

    /// Sends a packet. One that does not get through counts as lost on the way.
    fn tell(&self, peer: &SocketAddr, packet: &[u8]) {
        let _ = self.socket.send_to(packet, peer);
    }

    fn receive(&mut self, peer: SocketAddr, p: &[u8]) {
        let packet = srt::parse_known(p);
        if let Some(Packet::Handshake(call)) = &packet {
            return self.shake_hands(peer, call);
        }
        let Some(viewer) = self.viewers.get_mut(&peer) else {
            return;
        };
        viewer.last_heard = Instant::now();
        let caller = viewer.listener.caller;
        match packet {
            // Light acknowledgements have no number and want no answer.
            Some(Packet::Ack(_)) => {
                if let Some(number) = be32(p, 4).filter(|&number| number > 0) {
                    self.tell(&peer, &srt::ack_ack(caller, number));
                }
            }
            Some(Packet::LossReport(lost)) => {
                for (number, packet) in &mut viewer.sent {
                    if lost.iter().any(|(a, b)| (a..=b).contains(&&*number)) {
                        srt::mark_repeated(packet);
                        let _ = self.socket.send_to(packet, peer);
                    }
                }
            }
            Some(Packet::KeepAlive) => self.tell(&peer, &srt::keep_alive(caller)),
            Some(Packet::Shutdown) => {
                self.viewers.remove(&peer);
                self.ctx.peer_left(&peer);
            }
            _ => {}
        }
    }

    fn shake_hands(&mut self, peer: SocketAddr, call: &Handshake) {
        let listener = Listener::new(rand::random::<u32>() >> 2 | 1, call);
        if call.kind == INDUCTION {
            return self.tell(&peer, &listener.induction(self.cookie));
        }
        if call.kind != CONCLUSION || call.cookie != self.cookie {
            return;
        }
        if call.encryption != 0 {
            return self.tell(&peer, &listener.refusal());
        }
        if !self.viewers.contains_key(&peer) {
            if self.viewers.len() >= MAX_VIEWERS {
                return;
            }
            let latency = call.latency.unwrap_or(0).max(LATENCY);
            self.ctx.peer_joined(&peer);
            let viewer = Viewer {
                agreement: listener.agreement(latency),
                listener,
                connected: Instant::now(),
                last_heard: Instant::now(),
                sent: VecDeque::new(),
                playing: false,
            };
            self.viewers.insert(peer, viewer);
        }
        // The same answer again if the first one got lost.
        self.tell(&peer, &self.viewers[&peer].agreement);
    }

    fn send(&mut self, packets: &[u8], key: bool) {
        for (peer, viewer) in &mut self.viewers {
            viewer.playing |= key;
            if !viewer.playing {
                continue;
            }
            for content in packets.chunks(DATAGRAM) {
                let sequence = viewer.listener.sequence;
                let packet = viewer.listener.data(viewer.connected.elapsed(), content);
                let _ = self.socket.send_to(&packet, peer);
                if viewer.sent.len() == KEPT {
                    viewer.sent.pop_front();
                }
                viewer.sent.push_back((sequence, packet));
            }
        }
    }

    fn forget_silent(&mut self) {
        self.viewers.retain(|peer, viewer| {
            let there = viewer.last_heard.elapsed() < SILENCE;
            if !there {
                self.ctx.peer_left(peer);
            }
            there
        });
    }
}
