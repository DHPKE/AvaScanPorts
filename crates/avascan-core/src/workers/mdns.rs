//! DNS-SD over mDNS: generic service browsing plus Dante and NMOS detection.

use super::{nmos, Ctx};
use crate::inventory::State;
use crate::limits::{self, Capped, CappedSet};
use crate::records::{DanteDevice, MdnsService, NdiSource};
use mdns_sd::{IfKind, ResolvedService, ServiceDaemon, ServiceEvent};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

/// Enumerates every service type advertised on the link.
const META_QUERY: &str = "_services._dns-sd._udp.local.";

/// Most service types browsed at once; each one costs a query stream.
const MAX_BROWSED_TYPES: usize = 256;

/// Types browsed even if a device does not answer the meta query.
const KNOWN_TYPES: &[&str] = &[
    "_ndi._tcp.local.",
    "_netaudio-arc._udp.local.",
    "_netaudio-cmc._udp.local.",
    "_netaudio-dbc._udp.local.",
    "_netaudio-chan._udp.local.",
    "_nmos-node._tcp.local.",
    "_nmos-register._tcp.local.",
    "_nmos-registration._tcp.local.",
    "_nmos-query._tcp.local.",
    "_ravenna_session._sub._rtsp._tcp.local.",
    "_rtsp._tcp.local.",
    "_http._tcp.local.",
    "_workstation._tcp.local.",
    "_osc._udp.local.",
    "_apple-midi._udp.local.",
    "_snmp._udp.local.",
];

pub fn run(ctx: Ctx) {
    let daemon = match ServiceDaemon::new() {
        Ok(d) => d,
        Err(e) => {
            return ctx
                .inventory
                .log("Warning", format!("mDNS unavailable: {e}"))
        }
    };
    let _ = daemon.disable_interface(IfKind::All);
    let _ = daemon.enable_interface(IfKind::Addr(IpAddr::V4(ctx.iface.ipv4)));

    let mut browsing = HashSet::new();
    let mut receivers = Vec::new();
    for ty in std::iter::once(META_QUERY).chain(KNOWN_TYPES.iter().copied()) {
        browse(&daemon, ty, &mut browsing, &mut receivers);
    }

    while ctx.running() {
        let mut new_types = Vec::new();
        for rx in &receivers {
            while let Ok(event) = rx.try_recv() {
                match event {
                    // Answers to the meta query name service types, not instances.
                    ServiceEvent::ServiceFound(ty, name) if ty == META_QUERY => {
                        new_types.push(name)
                    }
                    ServiceEvent::ServiceResolved(service) => on_resolved(&ctx, &service),
                    ServiceEvent::ServiceRemoved(_, fullname) => {
                        let mut state = ctx.inventory.lock();
                        state.mdns.remove(&fullname);
                        state.ndi.remove(&fullname);
                    }
                    _ => {}
                }
            }
        }
        for ty in new_types {
            browse(&daemon, &ty, &mut browsing, &mut receivers);
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let _ = daemon.shutdown();
}

fn browse(
    daemon: &ServiceDaemon,
    ty: &str,
    browsing: &mut HashSet<String>,
    receivers: &mut Vec<mdns_sd::Receiver<ServiceEvent>>,
) {
    if browsing.len() < MAX_BROWSED_TYPES && browsing.insert(ty.to_string()) {
        if let Ok(rx) = daemon.browse(ty) {
            receivers.push(rx);
        }
    }
}

fn on_resolved(ctx: &Ctx, service: &ResolvedService) {
    let instance = limits::text(mdns_sd::instance_name_unescaped(&service.fullname));
    let service_type = limits::text(service.get_primary_type().trim_end_matches(".local."));
    let mut addresses: Vec<_> = service.get_addresses_v4().into_iter().collect();
    addresses.sort();
    let host = limits::text(service.host.trim_end_matches('.'));
    let txt = limits::text(
        service
            .get_properties()
            .iter()
            .map(|p| format!("{}={}", p.key(), p.val_str()))
            .collect::<Vec<_>>()
            .join(" "),
    );

    let record = MdnsService {
        instance: instance.clone(),
        service_type: service_type.clone(),
        host: host.clone(),
        addresses: addresses.clone(),
        port: service.port,
        txt,
        last_seen: Instant::now(),
    };

    let mut state = ctx.inventory.lock();
    if !state.mdns.admits(&service.fullname) {
        return;
    }
    if !state.mdns.contains_key(&service.fullname) {
        state.log("Info", format!("mDNS {service_type}: {instance}"));
    }
    state.mdns.insert(service.fullname.clone(), record);
    // Only neighbours count as devices: an announcement can name any address.
    let neighbors: Vec<_> = addresses
        .iter()
        .copied()
        .filter(|ip| ctx.iface.is_neighbor(*ip))
        .collect();
    let ip = neighbors.first().or(addresses.first()).copied();
    let protocol = if service_type == "_ndi._tcp" {
        on_ndi(&mut state, ip, service, &instance);
        Some("NDI")
    } else if service_type.starts_with("_netaudio") {
        on_dante(&mut state, ip, service, &service_type, &instance);
        Some("Dante")
    } else {
        None
    };
    for ip in &neighbors {
        state.name_host(*ip, "mDNS", &host);
        if let Some(protocol) = protocol {
            state.host(*ip, protocol);
        }
    }
    if let (Some(role), Some(ip)) = (nmos::role(&service_type), neighbors.first()) {
        let url = format!("http://{ip}:{}", service.port);
        if !state.nmos.contains_key(&nmos::key(role, &url)) {
            drop(state);
            nmos::probe_in_background(ctx, role, url, instance);
        }
    }
}

fn on_dante(
    state: &mut State,
    ip: Option<Ipv4Addr>,
    service: &ResolvedService,
    service_type: &str,
    instance: &str,
) {
    // Channel services are named "<channel>@<device>".
    let (device_name, channel) = match instance.split_once('@') {
        Some((channel, device)) if service_type == "_netaudio-chan._udp" => (device, Some(channel)),
        _ => (instance, None),
    };
    if !state.dante.admits(&device_name.to_string()) {
        return;
    }
    let device = state
        .dante
        .entry(device_name.to_string())
        .or_insert_with(|| DanteDevice {
            name: device_name.to_string(),
            ip,
            manufacturer: String::new(),
            model: String::new(),
            services: Default::default(),
            channels: Default::default(),
            last_seen: Instant::now(),
        });
    device.last_seen = Instant::now();
    device.ip = device.ip.or(ip);
    device.services.insert_capped(
        service_type
            .trim_start_matches("_netaudio-")
            .trim_end_matches("._udp")
            .to_string(),
    );
    if let Some(ch) = channel {
        device.channels.insert_capped(ch.to_string());
    }
    if let Some(mf) = service.get_property_val_str("mf") {
        device.manufacturer = limits::text(mf);
    }
    if let Some(model) = service.get_property_val_str("model") {
        device.model = limits::text(model);
    }
}

/// NDI instances are named "MACHINE (Source name)".
fn on_ndi(state: &mut State, ip: Option<Ipv4Addr>, service: &ResolvedService, instance: &str) {
    let (machine, name) = parse_ndi_name(instance);
    if !state.ndi.admits(&service.fullname) {
        return;
    }
    if !state.ndi.contains_key(&service.fullname) {
        state.log("Info", format!("NDI source \"{name}\" on {machine}"));
    }
    state.ndi.insert(
        service.fullname.clone(),
        NdiSource {
            name,
            machine,
            ip,
            port: service.port,
            last_seen: Instant::now(),
        },
    );
}

fn parse_ndi_name(instance: &str) -> (String, String) {
    match instance.split_once(" (") {
        Some((machine, rest)) => (
            machine.to_string(),
            rest.strip_suffix(')').unwrap_or(rest).to_string(),
        ),
        None => (String::new(), instance.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_ndi_instance_names() {
        let (machine, name) = parse_ndi_name("STUDIO-PC (Camera 1 (Wide))");
        assert_eq!(
            (machine.as_str(), name.as_str()),
            ("STUDIO-PC", "Camera 1 (Wide)")
        );
        assert_eq!(parse_ndi_name("Plain").1, "Plain");
    }
}
