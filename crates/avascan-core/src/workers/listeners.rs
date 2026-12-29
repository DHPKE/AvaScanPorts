//! UDP listeners for the protocols that announce themselves or are asked by
//! broadcast: PTP, SAP, Art-Net, sACN, Q-SYS, PosiStageNet, Ableton Link, CLX
//! and SDVoE.

use super::Ctx;
use crate::ingest;
use crate::protocols::{ableton_link, artnet, clx, psn, ptp, qsys, sacn, sap, sdvoe};
use crate::sockets::{self, Transport};
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// PTP primary (v1 default + v2) and alternate v1 domain groups, plus peer delay.
const PTP_GROUPS: [Ipv4Addr; 5] = [
    Ipv4Addr::new(224, 0, 1, 129),
    Ipv4Addr::new(224, 0, 1, 130),
    Ipv4Addr::new(224, 0, 1, 131),
    Ipv4Addr::new(224, 0, 1, 132),
    Ipv4Addr::new(224, 0, 0, 107),
];

/// How often nodes are asked to identify themselves, as Art-Net controllers do.
const ARTPOLL_INTERVAL: Duration = Duration::from_secs(3);
/// How often CLX senders are asked for track titles, which they send only on change.
const CLX_RESYNC_INTERVAL: Duration = Duration::from_secs(60);

/// A UDP port to listen on.
struct Listener {
    name: &'static str,
    port: u16,
    groups: Vec<Ipv4Addr>,
    /// A request broadcast to the port when active probing is on.
    request: Option<Request>,
}

struct Request {
    packet: Vec<u8>,
    interval: Duration,
}

/// Starts one listener thread per protocol port.
pub fn start(ctx: &Ctx) -> Vec<Option<JoinHandle<()>>> {
    let sacn_discovery = sacn::universe_group(sacn::DISCOVERY_UNIVERSE);
    let passive = |name, port, groups: &[Ipv4Addr]| Listener {
        name,
        port,
        groups: groups.to_vec(),
        request: None,
    };
    let listeners = [
        passive("PTP", ptp::EVENT_PORT, &PTP_GROUPS),
        passive("PTP", ptp::GENERAL_PORT, &PTP_GROUPS),
        passive("SAP", sap::PORT, &sap::GROUPS),
        passive("sACN", sacn::PORT, &[sacn_discovery]),
        passive("Q-SYS Discovery", qsys::PORT, &[qsys::GROUP]),
        passive("SDVoE", sdvoe::PORT, &[sdvoe::GROUP]),
        passive("PosiStageNet", psn::PORT, &[psn::GROUP]),
        passive("Ableton Link", ableton_link::PORT, &[ableton_link::GROUP]),
        Listener {
            request: Some(Request {
                packet: clx::RESYNC_REQUEST.to_vec(),
                interval: CLX_RESYNC_INTERVAL,
            }),
            ..passive("CLX", clx::PORT, &[clx::GROUP])
        },
        Listener {
            request: Some(Request {
                packet: artnet::poll_packet(),
                interval: ARTPOLL_INTERVAL,
            }),
            ..passive("Art-Net", artnet::PORT, &[])
        },
    ];
    listeners
        .into_iter()
        .map(|listener| {
            let thread = format!("udp-{}", listener.port);
            ctx.spawn(&thread, move |ctx| listener.run(&ctx))
        })
        .collect()
}

impl Listener {
    /// Receives datagrams and feeds them to the matching parser.
    fn run(self, ctx: &Ctx) {
        let Self { name, port, .. } = self;
        let socket = match crate::net::udp_socket(port, &self.groups, ctx.iface.ipv4) {
            Ok(s) => s,
            Err(e) => {
                let problem = match e.kind() {
                    io::ErrorKind::AddrInUse => {
                        sockets::occupied(Transport::Udp, port, sockets::OWN)
                    }
                    io::ErrorKind::PermissionDenied if port < 1024 => {
                        format!("Port {port} needs administrator rights")
                    }
                    _ => format!("Port {port}: {e}"),
                };
                ctx.inventory
                    .log("Warning", format!("{name} listener unavailable. {problem}"));
                return;
            }
        };
        let request = self.request.filter(|_| ctx.options.active_probing);
        let broadcast = SocketAddr::from((ctx.iface.broadcast(), port));
        let mut last_request: Option<Instant> = None;
        let mut buf = [0u8; 2048];
        while ctx.running() {
            if let Some(request) = &request {
                if last_request.is_none_or(|t| t.elapsed() > request.interval) {
                    let _ = socket.send_to(&request.packet, broadcast);
                    last_request = Some(Instant::now());
                }
            }
            let Ok((len, SocketAddr::V4(src))) = socket.recv_from(&mut buf) else {
                continue;
            };
            let mut state = ctx.inventory.lock();
            if !state.capture_active {
                ingest::udp(&mut state, *src.ip(), port, &buf[..len]);
            }
        }
    }
}
