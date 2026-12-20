//! UDP listeners for PTP, SAP, Art-Net and sACN.

use super::Ctx;
use crate::ingest;
use crate::protocols::{artnet, ptp, qsys, sacn, sap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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

const ARTPOLL_INTERVAL: Duration = Duration::from_secs(3);

/// Starts one listener thread per protocol port.
pub fn start(ctx: &Ctx) -> Vec<Option<JoinHandle<()>>> {
    let sacn_discovery = sacn::universe_group(sacn::DISCOVERY_UNIVERSE);
    vec![
        ctx.spawn("ptp-event", |c| {
            listen(c, "PTP", ptp::EVENT_PORT, &PTP_GROUPS)
        }),
        ctx.spawn("ptp-general", |c| {
            listen(c, "PTP", ptp::GENERAL_PORT, &PTP_GROUPS)
        }),
        ctx.spawn("sap", |c| listen(c, "SAP", sap::PORT, &sap::GROUPS)),
        ctx.spawn("sacn", move |c| {
            listen(c, "sACN", sacn::PORT, &[sacn_discovery])
        }),
        ctx.spawn("qsys", |c| {
            listen(c, "Q-SYS Discovery", qsys::PORT, &[qsys::GROUP])
        }),
        ctx.spawn("artnet", |c| listen(c, "Art-Net", artnet::PORT, &[])),
    ]
}

/// Receives datagrams on `port` and feeds them to the matching parser.
fn listen(ctx: Ctx, name: &str, port: u16, groups: &[Ipv4Addr]) {
    let socket = match crate::net::udp_socket(port, groups, ctx.iface.ipv4) {
        Ok(s) => s,
        Err(e) => {
            let hint = if port < 1024 {
                " (requires administrator privileges)"
            } else {
                ""
            };
            ctx.inventory.log(
                "Warning",
                format!("{name} listener on port {port} unavailable: {e}{hint}"),
            );
            return;
        }
    };
    let mut buf = [0u8; 2048];
    let mut last_poll: Option<Instant> = None;
    while ctx.running() {
        if port == artnet::PORT
            && ctx.options.active_probing
            && last_poll.is_none_or(|t| t.elapsed() > ARTPOLL_INTERVAL)
        {
            let target = SocketAddr::new(IpAddr::V4(ctx.iface.broadcast()), artnet::PORT);
            let _ = socket.send_to(&artnet::poll_packet(), target);
            last_poll = Some(Instant::now());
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
