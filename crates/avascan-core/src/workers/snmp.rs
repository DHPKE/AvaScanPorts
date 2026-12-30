//! Polls discovered hosts for the SNMP MIB-II system group.

use super::Ctx;
use crate::limits;
use crate::names::NameSource;
use crate::own_traffic;
use crate::protocols::snmp::{self, Value, SYSTEM_OIDS};
use crate::records::SnmpAgent;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

const REFRESH: Duration = Duration::from_secs(30);
const RESPONSE_WINDOW: Duration = Duration::from_secs(2);

pub fn run(ctx: Ctx) {
    let socket = match UdpSocket::bind((ctx.iface.ipv4, 0)) {
        Ok(s) => s,
        Err(e) => {
            return ctx
                .inventory
                .log("Warning", format!("SNMP unavailable: {e}"))
        }
    };
    let _ = socket.set_read_timeout(Some(Duration::from_millis(200)));
    let oids: Vec<&[u32]> = SYSTEM_OIDS.iter().map(|(_, oid)| *oid).collect();
    let request = snmp::get_request(&ctx.options.snmp_community, 1, &oids);

    loop {
        // Only neighbours are asked: the community string must not travel to
        // whatever address a forged announcement put into the device list.
        let targets: Vec<Ipv4Addr> = ctx
            .inventory
            .lock()
            .hosts
            .keys()
            .copied()
            .filter(|ip| ctx.iface.is_neighbor(*ip))
            .collect();
        own_traffic::note_udp(&socket);
        for ip in &targets {
            let _ = socket.send_to(&request, SocketAddr::new(IpAddr::V4(*ip), snmp::PORT));
        }
        collect_responses(&ctx, &socket, targets.into_iter().collect());
        if !ctx.sleep(REFRESH) {
            return;
        }
    }
}

fn collect_responses(ctx: &Ctx, socket: &UdpSocket, targets: HashSet<Ipv4Addr>) {
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + RESPONSE_WINDOW;
    while ctx.running() && Instant::now() < deadline {
        let Ok((len, SocketAddr::V4(src))) = socket.recv_from(&mut buf) else {
            continue;
        };
        let ip = *src.ip();
        let Some((_, bindings)) =
            snmp::parse_response(&buf[..len]).filter(|_| targets.contains(&ip))
        else {
            continue;
        };
        let agent = to_agent(ip, &bindings);
        let mut state = ctx.inventory.lock();
        if !state.snmp.contains_key(&ip) {
            state.log("Info", format!("SNMP agent {} at {ip}", agent.name));
        }
        state.name_host(ip, NameSource::Snmp, &agent.name);
        if let Some(model) = model(&agent.description) {
            state.learn_name(ip, NameSource::Model, model);
        }
        state.snmp.insert(ip, agent);
    }
}

/// The model a system description begins with. One of a general operating
/// system says nothing about the device.
fn model(description: &str) -> Option<&str> {
    const SYSTEMS: &[&str] = &["Linux ", "Darwin ", "FreeBSD ", "Hardware: "];
    let model = description.split([',', ';', '\r', '\n']).next()?.trim();
    (!SYSTEMS.iter().any(|system| model.starts_with(system))).then_some(model)
}

fn to_agent(ip: Ipv4Addr, bindings: &[(String, Value)]) -> SnmpAgent {
    let mut agent = SnmpAgent {
        ip: Some(ip),
        ..Default::default()
    };
    for (oid, value) in bindings {
        let text = match value {
            Value::Text(t) | Value::Oid(t) => limits::text(t.as_str()),
            Value::Number(n) => n.to_string(),
            Value::Ticks(t) => {
                agent.uptime = Some(*t);
                continue;
            }
            Value::Null => continue,
        };
        let field = SYSTEM_OIDS
            .iter()
            .find(|(_, o)| snmp::oid_string(o) == *oid)
            .map(|(name, _)| *name);
        match field {
            Some("sysDescr") => agent.description = text,
            Some("sysObjectID") => agent.object_id = text,
            Some("sysContact") => agent.contact = text,
            Some("sysName") => agent.name = text,
            Some("sysLocation") => agent.location = text,
            _ => {}
        }
    }
    agent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_model_in_a_description() {
        assert_eq!(model("Archer MR600, build 1"), Some("Archer MR600"));
        assert_eq!(model("Linux stagebox 5.10.0 #1 SMP"), None);
    }
}
