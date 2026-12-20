//! This computer's TCP and UDP sockets (like `netstat`).

use super::Ctx;
use crate::records::Connection;
use netstat2::{AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
use std::time::Duration;

const REFRESH: Duration = Duration::from_secs(3);

pub fn run(ctx: Ctx) {
    loop {
        match netstat2::get_sockets_info(
            AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
            ProtocolFlags::TCP | ProtocolFlags::UDP,
        ) {
            Ok(sockets) => {
                let mut rows: Vec<Connection> = sockets.into_iter().map(to_row).collect();
                rows.sort_by(|a, b| (a.protocol, &a.local).cmp(&(b.protocol, &b.local)));
                ctx.inventory.lock().connections = rows;
            }
            Err(e) => {
                ctx.inventory
                    .log("Warning", format!("Cannot list connections: {e}"));
                return;
            }
        }
        if !ctx.sleep(REFRESH) {
            return;
        }
    }
}

fn to_row(socket: netstat2::SocketInfo) -> Connection {
    let pids = socket
        .associated_pids
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    match socket.protocol_socket_info {
        ProtocolSocketInfo::Tcp(t) => Connection {
            protocol: "TCP",
            local: format!("{}:{}", t.local_addr, t.local_port),
            remote: format!("{}:{}", t.remote_addr, t.remote_port),
            state: t.state.to_string(),
            pids,
        },
        ProtocolSocketInfo::Udp(u) => Connection {
            protocol: "UDP",
            local: format!("{}:{}", u.local_addr, u.local_port),
            remote: String::new(),
            state: String::new(),
            pids,
        },
    }
}
