//! Asks every vMix for its SRT outputs. Their senders call a receiver that
//! only they know, so a scan finds them nowhere else.

use super::{ports, Ctx};
use crate::inventory::State;
use crate::limits::{self, Capped};
use crate::protocols::{live, vmix};
use crate::records::StreamSender;
use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const ROUND_INTERVAL: Duration = Duration::from_secs(10);
/// How often other web servers on the port are asked whether they are a vMix now.
const ASK_AGAIN: Duration = Duration::from_secs(300);
const PARALLEL: usize = 8;
/// Most outputs of one vMix that are listed.
const MAX_OUTPUTS: usize = 64;

pub fn run(ctx: Ctx) {
    let mut others: BTreeMap<Ipv4Addr, Instant> = BTreeMap::new();
    let mut inputs: BTreeMap<Ipv4Addr, Vec<String>> = BTreeMap::new();
    loop {
        others.retain(|_, asked| asked.elapsed() < ASK_AGAIN);
        let servers: Vec<Ipv4Addr> = {
            let state = ctx.inventory.lock();
            let servers = state.services.keys();
            let servers =
                servers.filter(|(ip, port)| *port == vmix::PORT && !others.contains_key(ip));
            servers.map(|(ip, _)| *ip).collect()
        };
        for batch in servers.chunks(PARALLEL) {
            if !ctx.running() {
                return;
            }
            let answers: Vec<_> = std::thread::scope(|scope| {
                let threads = batch.iter().map(|&ip| scope.spawn(move || (ip, ask(ip))));
                let threads: Vec<_> = threads.collect();
                threads.into_iter().filter_map(|t| t.join().ok()).collect()
            });
            for (ip, answer) in answers {
                let Some(vmix) = answer else {
                    // The outputs of a vMix stay listed for a while, see `State::tick`.
                    if !inputs.contains_key(&ip) {
                        others.insert(ip, Instant::now());
                    }
                    continue;
                };
                let mut state = ctx.inventory.lock();
                if !ctx.running() {
                    return;
                }
                let twins = inputs.iter().filter(|(_, known)| **known == vmix.inputs);
                let mut twins = twins.map(|(twin, _)| *twin);
                if twins.any(|twin| is_second_address(&state, ip, twin)) {
                    state.stream_senders.retain(|(of, _), _| *of != ip);
                    continue;
                }
                record(&mut state, ip, &vmix);
                inputs.insert(ip, vmix.inputs);
            }
        }
        if !ctx.sleep(ROUND_INTERVAL) {
            return;
        }
    }
}

fn ask(ip: Ipv4Addr) -> Option<vmix::Vmix> {
    let server = SocketAddrV4::new(ip, vmix::PORT);
    vmix::parse(&ports::web_file(server, "/api")?)
}

/// Whether the vMix at `ip`, which has the inputs of the one at `twin`, is the
/// same program on a computer with two addresses. Two computers can share a
/// preset, but not their name.
fn is_second_address(state: &State, ip: Ipv4Addr, twin: Ipv4Addr) -> bool {
    let same_computer = || {
        let (host, other) = (state.hosts.get(&ip)?, state.hosts.get(&twin)?);
        Some(host.names.same_device(&other.names))
    };
    let is_listed = state.stream_senders.keys().any(|(of, _)| *of == twin);
    twin < ip && is_listed && same_computer().unwrap_or(false)
}

fn record(state: &mut State, ip: Ipv4Addr, vmix: &vmix::Vmix) {
    let started = Instant::now();
    for output in vmix.outputs.iter().filter(|o| o.srt).take(MAX_OUTPUTS) {
        let key = (ip, output.number);
        if !state.stream_senders.admits(&key) {
            continue; // others can be listed already
        }
        let name = format!("vMix Output {}", output.number);
        let also = [(output.ndi, "also NDI"), (output.omt, "also OMT")];
        let also = also.into_iter().filter(|(is_on, _)| *is_on);
        let details = [output.source.as_str(), "SRT is on"]
            .into_iter()
            .chain(also.map(|(_, text)| text))
            .chain([vmix.product.as_str()]);
        let sender = StreamSender {
            protocol: live::SRT,
            ip,
            name: name.clone(),
            details: limits::text(crate::util::join(details)),
            last_seen: Instant::now(),
        };
        if state.stream_senders.insert(key, sender).is_none() {
            state.log("Info", format!("SRT is on at {name} of {ip}"));
        }
    }
    // Outputs whose SRT was switched off.
    state
        .stream_senders
        .retain(|(of, _), s| *of != ip || s.last_seen >= started);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::NameSource;

    const ONE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const TWO: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    #[test]
    fn lists_outputs_while_srt_is_on() {
        let mut state = State::default();
        let mut vmix = vmix::Vmix {
            product: "vMix Pro 30".into(),
            inputs: Vec::new(),
            outputs: vec![vmix::Output {
                number: 2,
                source: "Mix 1".into(),
                srt: true,
                ndi: false,
                omt: true,
            }],
        };
        record(&mut state, ONE, &vmix);
        let sender = &state.stream_senders[&(ONE, 2)];
        assert_eq!(sender.details, "Mix 1, SRT is on, also OMT, vMix Pro 30");
        vmix.outputs[0].srt = false;
        record(&mut state, ONE, &vmix);
        assert!(state.stream_senders.is_empty());
    }

    #[test]
    fn keeps_listed_outputs_when_the_table_is_full() {
        let mut state = State::default();
        let sender = StreamSender {
            protocol: live::SRT,
            ip: ONE,
            name: String::new(),
            details: String::new(),
            last_seen: Instant::now(),
        };
        state.stream_senders.insert((ONE, 2), sender.clone());
        for number in 1..limits::MAX_RECORDS as u32 {
            state.stream_senders.insert((TWO, number), sender.clone());
        }
        let output = |number| vmix::Output {
            number,
            source: String::new(),
            srt: true,
            ndi: false,
            omt: false,
        };
        let vmix = vmix::Vmix {
            product: String::new(),
            inputs: Vec::new(),
            outputs: vec![output(1), output(2)],
        };
        record(&mut state, ONE, &vmix);
        assert!(!state.stream_senders.contains_key(&(ONE, 1)));
        assert!(state.stream_senders.contains_key(&(ONE, 2)));
    }

    #[test]
    fn knows_a_computer_with_two_addresses_by_its_name() {
        let mut state = State::default();
        let sender = StreamSender {
            protocol: live::SRT,
            ip: ONE,
            name: String::new(),
            details: String::new(),
            last_seen: Instant::now(),
        };
        state.stream_senders.insert((ONE, 1), sender);
        assert!(!is_second_address(&state, TWO, ONE), "without names");
        for ip in [ONE, TWO] {
            state.name_host(ip, NameSource::WebPage, "vMix Web Controller");
            state.name_host(ip, NameSource::Upnp, "Z8 Workstation");
        }
        assert!(!is_second_address(&state, TWO, ONE), "a title and a model");
        state.name_host(ONE, NameSource::Mdns, "VMIX-PC");
        state.name_host(TWO, NameSource::Mdns, "VMIX-BACKUP");
        assert!(!is_second_address(&state, TWO, ONE), "a backup");
        state.name_host(TWO, NameSource::Mdns, "vmix-pc");
        assert!(is_second_address(&state, TWO, ONE));
        assert!(!is_second_address(&state, ONE, TWO), "one of them stays");
    }
}
