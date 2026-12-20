//! SNMP trap receiver (v1 and v2c traps and informs).

use super::{udp, Runner, ToolConfig};
use crate::protocols::snmp;
use std::io;

pub fn receiver(config: &ToolConfig) -> io::Result<Runner> {
    let socket = udp::open(config.port)?;
    Ok(Box::new(move |ctx| {
        let mut buf = [0u8; 65536];
        while ctx.running() {
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                ctx.peer_seen(&peer);
                match snmp::parse_trap(&buf[..n]) {
                    Some(trap) => ctx.decoded(&peer, describe(&trap)),
                    None => ctx.received(&peer, &buf[..n]),
                }
            }
            ctx.idle();
        }
    }))
}

fn describe(trap: &snmp::Trap) -> String {
    let bindings: Vec<String> = trap
        .bindings
        .iter()
        .map(|(oid, value)| format!("{oid} = {value}"))
        .collect();
    format!(
        "{} trap ({}) {} · {}",
        trap.version,
        trap.community,
        trap.kind,
        bindings.join(" · ")
    )
}
