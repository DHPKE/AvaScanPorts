//! Asks projectors found by the port scan for their name, model and state.

use super::Ctx;
use crate::limits;
use crate::names::NameSource;
use crate::pjlink::{self, Session};
use crate::records::Projector;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How often a projector is asked. Many serve one connection at a time, so
/// asking more often could get in the way of the system controlling them.
const REFRESH: Duration = Duration::from_secs(60);
const ROUND_INTERVAL: Duration = Duration::from_secs(5);
const PARALLEL: usize = 8;

pub fn run(ctx: Ctx) {
    loop {
        let due = due(&ctx);
        std::thread::scope(|scope| {
            for batch in due.chunks(due.len().div_ceil(PARALLEL).max(1)) {
                let ctx = &ctx;
                scope.spawn(move || {
                    for &ip in batch {
                        if ctx.running() {
                            record(ctx, ip, query(&(ip, pjlink::PORT).into()));
                        }
                    }
                });
            }
        });
        if !ctx.sleep(ROUND_INTERVAL) {
            return;
        }
    }
}

/// Projectors not asked for a while. Forgets those that closed their port.
fn due(ctx: &Ctx) -> Vec<Ipv4Addr> {
    let mut state = ctx.inventory.lock();
    let found: Vec<Ipv4Addr> = state
        .hosts
        .values()
        .filter(|h| h.open_ports.contains(&pjlink::PORT) && ctx.iface.is_neighbor(h.ip))
        .map(|h| h.ip)
        .collect();
    state.projectors.retain(|ip, _| found.contains(ip));
    found
        .into_iter()
        .filter(|ip| {
            let known = state.projectors.get(ip);
            known
                .and_then(|p| p.asked)
                .is_none_or(|t| t.elapsed() > REFRESH)
        })
        .collect()
}

/// Asks for everything shown about a projector.
fn query(addr: &SocketAddr) -> io::Result<Projector> {
    let mut session = Session::open(addr, "")?;
    let mut ask = |command: &str| -> io::Result<String> {
        let value = session.ask(command)?;
        Ok(match pjlink::error(&value) {
            Some(_) => String::new(),
            None => limits::text(pjlink::describe(command, &value)),
        })
    };
    let power = ask("%1POWR ?")?;
    let class = ask("%1CLSS ?")?;
    // Class 2 projectors also tell their firmware.
    let firmware = if class.contains('2') {
        ask("%2SVER ?")?
    } else {
        String::new()
    };
    Ok(Projector {
        name: ask("%1NAME ?")?,
        manufacturer: ask("%1INF1 ?")?,
        model: ask("%1INF2 ?")?,
        power,
        input: ask("%1INPT ?")?,
        lamps: ask("%1LAMP ?")?,
        faults: ask("%1ERST ?")?,
        class,
        firmware,
        status: "Reachable",
        asked: Some(Instant::now()),
    })
}

fn record(ctx: &Ctx, ip: Ipv4Addr, answer: io::Result<Projector>) {
    let mut state = ctx.inventory.lock();
    let is_new = !state.projectors.contains_key(&ip);
    match answer {
        Ok(projector) => {
            state.learn_name(ip, NameSource::PjLink, &projector.name);
            state.projectors.insert(ip, projector);
        }
        // Keep what is known: the projector may just be busy with another controller.
        Err(e) => {
            let projector = state.projectors.entry(ip).or_default();
            projector.asked = Some(Instant::now());
            projector.status = match e.kind() {
                io::ErrorKind::PermissionDenied => "Password required",
                _ => "No answer",
            };
        }
    }
    if is_new {
        state.log("Info", format!("PJLink projector at {ip}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pjlink::tests::projector;

    #[test]
    fn queries_a_projector() {
        let found = query(&projector("")).unwrap();
        assert_eq!(found.name, "Screen left");
        assert_eq!((found.power.as_str(), found.class.as_str()), ("On", "1"));
        assert_eq!(
            (found.input.as_str(), found.lamps.as_str()),
            ("", "1200 h, 80 h")
        );
        let error = query(&projector("secret")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }
}
