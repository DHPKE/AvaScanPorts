//! DNS-SD over mDNS: generic service browsing plus detection of Dante, NMOS, NDI,
//! OMT and OSCQuery.

use super::{nmos, oscquery, Ctx};
use crate::inventory::State;
use crate::limits::{self, Capped, CappedSet};
use crate::names::NameSource;
use crate::records::{DanteDevice, MdnsService, VideoSource};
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
    "_omt._tcp.local.",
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
    "_oscjson._tcp.local.",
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
                        state.video.remove(&fullname);
                        state.oscquery.remove(&fullname);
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
    let (source, name) = if let Some(source) = video_protocol(&service_type) {
        on_video(&mut state, source.label(), ip, service, &instance);
        (source, parse_video_name(&instance).0)
    } else if service_type.starts_with("_netaudio") {
        on_dante(&mut state, ip, service, &service_type, &instance);
        let (device, _) = parse_dante_name(&service_type, &instance);
        (NameSource::Dante, device.to_string())
    } else {
        let name = device_name(&service_type, &instance, |key| {
            service.get_property_val_str(key)
        });
        (NameSource::Bonjour, name.unwrap_or_default())
    };
    let model = model(|key| service.get_property_val_str(key));
    for ip in &neighbors {
        state.name_host(*ip, NameSource::Mdns, &host);
        if let Some(model) = &model {
            state.learn_name(*ip, NameSource::Model, model);
        }
        if source == NameSource::Bonjour {
            state.learn_name(*ip, source, &name);
        } else {
            state.name_host(*ip, source, &name);
        }
    }
    let Some(&ip) = neighbors.first() else {
        return;
    };
    if let Some(role) = nmos::role(&service_type) {
        let url = format!("http://{ip}:{}", service.port);
        if !state.nmos.contains_key(&nmos::key(role, &url)) {
            drop(state);
            nmos::probe_in_background(ctx, role, url, instance);
        }
    } else if service_type == oscquery::SERVICE_TYPE {
        match state.oscquery.get_mut(&service.fullname) {
            Some(known) if (known.ip, known.port) == (ip, service.port) => {
                known.last_seen = Instant::now();
            }
            _ => {
                drop(state);
                let fullname = service.fullname.clone();
                oscquery::probe_in_background(ctx, fullname, instance, ip, service.port);
            }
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
    let (device_name, channel) = parse_dante_name(service_type, instance);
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
    device.ip = ip.or(device.ip);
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

/// Splits a Dante instance into device and channel: channel services are
/// named "<channel>@<device>", all others after the device.
fn parse_dante_name<'a>(service_type: &str, instance: &'a str) -> (&'a str, Option<&'a str>) {
    match instance.split_once('@') {
        Some((channel, device)) if service_type == "_netaudio-chan._udp" => (device, Some(channel)),
        _ => (instance, None),
    }
}

/// The name a service gives its device, for service types whose instances are
/// named after the device rather than after what they offer.
fn device_name<'a>(
    service_type: &str,
    instance: &'a str,
    property: impl Fn(&str) -> Option<&'a str>,
) -> Option<String> {
    const NAMED_AFTER_DEVICE: &[&str] = &[
        "_airplay._tcp",
        "_companion-link._tcp",
        "_device-info._tcp",
        "_smb._tcp",
        "_afpovertcp._tcp",
        "_rfb._tcp",
        "_ipp._tcp",
        "_ipps._tcp",
        "_printer._tcp",
        "_pdl-datastream._tcp",
        "_hap._tcp",
        "_http._tcp",
    ];
    match service_type {
        "_googlecast._tcp" => property("fn"),
        // AirPlay audio: "<MAC>@<name>".
        "_raop._tcp" => instance.split_once('@').map(|(_, name)| name),
        _ => NAMED_AFTER_DEVICE
            .contains(&service_type)
            .then_some(instance),
    }
    .map(str::to_string)
}

/// The model of the device a service runs on, under the keys printers,
/// Chromecasts and HomeKit devices, AirPlay speakers and others use for it.
fn model<'a>(property: impl Fn(&str) -> Option<&'a str>) -> Option<String> {
    ["ty", "md", "am", "model"]
        .into_iter()
        .find_map(property)
        .map(str::to_string)
}

/// The video protocol of a service type.
fn video_protocol(service_type: &str) -> Option<NameSource> {
    match service_type {
        "_ndi._tcp" => Some(NameSource::Ndi),
        "_omt._tcp" => Some(NameSource::Omt),
        _ => None,
    }
}

fn on_video(
    state: &mut State,
    protocol: &'static str,
    ip: Option<Ipv4Addr>,
    service: &ResolvedService,
    instance: &str,
) {
    let (machine, name) = parse_video_name(instance);
    if !state.video.admits(&service.fullname) {
        return;
    }
    if !state.video.contains_key(&service.fullname) {
        state.log("Info", format!("{protocol} source \"{name}\" on {machine}"));
    }
    state.video.insert(
        service.fullname.clone(),
        VideoSource {
            protocol,
            name,
            machine,
            ip,
            port: service.port,
            last_seen: Instant::now(),
        },
    );
}

/// NDI and OMT instances are named "MACHINE (Source name)".
fn parse_video_name(instance: &str) -> (String, String) {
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
    fn finds_device_names_in_services() {
        let name = |ty, instance| device_name(ty, instance, |key| (key == "fn").then_some("Lobby"));
        assert_eq!(
            name("_airplay._tcp", "Studio TV").as_deref(),
            Some("Studio TV")
        );
        assert_eq!(
            name("_googlecast._tcp", "Chromecast-1f").as_deref(),
            Some("Lobby")
        );
        assert_eq!(
            name("_raop._tcp", "A1B2C3D4E5F6@Studio TV").as_deref(),
            Some("Studio TV")
        );
        assert_eq!(name("_osc._udp", "Cue list"), None);
        assert_eq!(
            model(|key| (key == "model").then_some("XT1144")).as_deref(),
            Some("XT1144")
        );
        assert_eq!(
            parse_dante_name("_netaudio-chan._udp", "Mic 1@Stagebox"),
            ("Stagebox", Some("Mic 1"))
        );
    }

    #[test]
    fn splits_video_instance_names() {
        let (machine, name) = parse_video_name("STUDIO-PC (Camera 1 (Wide))");
        assert_eq!(
            (machine.as_str(), name.as_str()),
            ("STUDIO-PC", "Camera 1 (Wide)")
        );
        assert_eq!(parse_video_name("Plain").1, "Plain");
    }
}
