//! Which local ports the scan sends its questions from, so that capture can
//! leave AvaScan's own probes and their answers out of the traffic figures.

use crate::protocols::frame::Ipv4;
use crate::protocols::{artnet, clx};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// How long a port counts as the scan's after it was last noted. Afterwards the
/// system may have given it to another program.
const OURS_FOR: u32 = 120;

/// Per port, until when it is the scan's, as counted by [`now`].
type Ports = [AtomicU32; 1 << 16];

static TCP: Ports = [const { AtomicU32::new(0) }; 1 << 16];
static UDP: Ports = [const { AtomicU32::new(0) }; 1 << 16];

/// Seconds since this was first asked.
fn now() -> u32 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs() as u32
}

fn note(ports: &Ports, socket: SockRef) {
    let address = socket.local_addr().ok().and_then(|a| a.as_socket());
    if let Some(address) = address {
        ports[usize::from(address.port())].store(now() + OURS_FOR, Ordering::Relaxed);
    }
}

/// Notes the port of a socket that is about to send a question.
pub fn note_udp(socket: &UdpSocket) {
    note(&UDP, socket.into());
}

/// Connects to a device from a port noted before the first packet leaves.
pub fn connect(ip: Ipv4Addr, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let socket = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
    socket.bind(&SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into())?;
    note(&TCP, (&socket).into());
    #[cfg(windows)]
    report_refusals_at_once(&socket);
    socket.connect_timeout(&SocketAddrV4::new(ip, port).into(), timeout)?;
    Ok(socket.into())
}

/// Windows asks a device that refuses a connection again and again, and reports the
/// refusal only after two seconds, when a probe has long given up. This turns
/// the repeats off; where that fails, the socket connects as usual.
#[cfg(windows)]
fn report_refusals_at_once(socket: &Socket) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        WSAIoctl, SIO_TCP_INITIAL_RTO, TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS,
        TCP_INITIAL_RTO_PARAMETERS,
    };
    let parameters = TCP_INITIAL_RTO_PARAMETERS {
        Rtt: u16::MAX, // Leave the round trip time as it is.
        MaxSynRetransmissions: TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS as u8,
    };
    let mut returned = 0;
    // SAFETY: the socket is open, the input points to `parameters` with its
    // size, there is no output buffer, and the call is not overlapped.
    unsafe {
        WSAIoctl(
            socket.as_raw_socket() as _,
            SIO_TCP_INITIAL_RTO,
            (&raw const parameters).cast(),
            size_of_val(&parameters) as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            None,
        );
    }
}

/// Whether a packet is a question the scan of the computer at `own` asked, or an answer to one.
pub fn is_probe(packet: &Ipv4, own: Ipv4Addr) -> bool {
    let sent = packet.src == own;
    if !sent && packet.dst != own {
        return false;
    }
    let ours = |ports: &Ports, src: u16, dst: u16| {
        let local = if sent { src } else { dst };
        ports[usize::from(local)].load(Ordering::Relaxed) > now()
    };
    if let Some(tcp) = packet.tcp() {
        return ours(&TCP, tcp.src_port, tcp.dst_port);
    }
    packet.udp().is_some_and(|udp| {
        // These go out from the port of the protocol, which other programs share.
        let request = match udp.dst_port {
            artnet::PORT => udp.payload == artnet::poll_packet(),
            clx::PORT => udp.payload == clx::RESYNC_REQUEST,
            _ => false,
        };
        ours(&UDP, udp.src_port, udp.dst_port) || (sent && request)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const OWN: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const DEVICE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 7);

    /// Whether a datagram between `src` and `dst` counts as a probe.
    fn probe(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), data: &[u8]) -> bool {
        let mut payload = [src.1.to_be_bytes(), dst.1.to_be_bytes(), [0; 2], [0; 2]].concat();
        payload.extend(data);
        let packet = Ipv4 {
            src: src.0,
            dst: dst.0,
            protocol: 17,
            payload: &payload,
        };
        is_probe(&packet, OWN)
    }

    #[test]
    fn knows_questions_and_their_answers() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        assert!(!probe((OWN, port), (DEVICE, 161), b""));
        note_udp(&socket);
        assert!(probe((OWN, port), (DEVICE, 161), b""));
        assert!(probe((DEVICE, 161), (OWN, port), b""));
        // The same port of another device is not ours.
        assert!(!probe((DEVICE, port), (OWN, 161), b""));
        assert!(!probe(
            (DEVICE, port),
            (Ipv4Addr::new(10, 0, 0, 8), port),
            b""
        ));
    }

    #[test]
    fn knows_its_art_net_poll() {
        let (poll, all) = (artnet::poll_packet(), Ipv4Addr::new(10, 0, 0, 255));
        let port = artnet::PORT;
        assert!(probe((OWN, port), (all, port), &poll));
        assert!(!probe((DEVICE, port), (all, port), &poll));
        assert!(!probe((OWN, port), (all, port), b"Art-Net\0 levels"));
    }

    #[test]
    fn notes_the_port_it_connects_from() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stream = connect(Ipv4Addr::LOCALHOST, port, Duration::from_secs(1)).unwrap();
        let local = stream.local_addr().unwrap().port();
        assert!(TCP[usize::from(local)].load(Ordering::Relaxed) > now());
        drop(listener);
        // As short as the scan waits: a refusal must not take longer.
        let refused = connect(Ipv4Addr::LOCALHOST, port, Duration::from_millis(400)).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
    }
}
