//! AMWA NMOS IS-04 discovery: queries the Node and Query APIs of services
//! found over mDNS, and reads which ST 2110 and IPMX streams nodes send.

use super::{probes, Ctx};
use crate::limits::{self, Capped};
use crate::names::NameSource;
use crate::net::DeviceHttp;
use crate::protocols::sap;
use crate::records::NmosNode;
use crate::{ingest, limits::MAX_MEMBERS};
use serde_json::Value;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};
use url::{Host, Url};

/// How often nodes are asked what they send.
const SENDERS_INTERVAL: Duration = Duration::from_secs(60);
/// Longest one node may take to describe its senders.
const SENDERS_DEADLINE: Duration = Duration::from_secs(20);

/// Maps an mDNS service type onto the NMOS API role it represents.
pub fn role(service_type: &str) -> Option<&'static str> {
    match service_type {
        "_nmos-node._tcp" => Some("Node"),
        "_nmos-register._tcp" | "_nmos-registration._tcp" => Some("Registry"),
        "_nmos-query._tcp" => Some("Query"),
        _ => None,
    }
}

/// Inventory key of an NMOS API.
pub fn key(role: &str, base_url: &str) -> String {
    format!("{role}:{}", base_url.trim_start_matches("http://"))
}

/// Queries an NMOS API on its own thread, unless too many queries are already running.
pub fn probe_in_background(ctx: &Ctx, role: &'static str, base_url: String, label: String) {
    probes::in_background(ctx, "nmos", move |ctx| probe(ctx, role, &base_url, &label));
}

/// Fetches details from an NMOS API and records the result.
fn probe(ctx: &Ctx, role: &'static str, base_url: &str, label: &str) {
    let http = DeviceHttp::new();
    let get = |path: &str| -> Option<Value> {
        serde_json::from_str(&http.get(&format!("{base_url}{path}"))?).ok()
    };

    let api = match role {
        "Node" => "node",
        "Registry" => "registration",
        _ => "query",
    };
    let version = get(&format!("/x-nmos/{api}/"))
        .and_then(|v| latest_version(&v))
        .unwrap_or_else(|| "v1.3".to_string());
    let root = format!("/x-nmos/{api}/{version}");
    let count =
        |path: &str| get(&format!("{root}/{path}")).and_then(|v| v.as_array().map(Vec::len));

    let mut node = NmosNode {
        label: label.to_string(),
        role,
        address: base_url.trim_start_matches("http://").to_string(),
        api_version: version.clone(),
        node_id: String::new(),
        devices: None,
        senders: None,
        receivers: None,
        status: "Reachable".to_string(),
    };
    match role {
        "Node" => match get(&format!("{root}/self")) {
            Some(me) => {
                node.label = limits::text(me["label"].as_str().unwrap_or(label));
                node.node_id = limits::text(me["id"].as_str().unwrap_or_default());
                node.devices = count("devices");
                node.senders = count("senders");
                node.receivers = count("receivers");
            }
            None => node.status = "No response".to_string(),
        },
        "Query" => {
            node.devices = count("devices");
            node.senders = count("senders");
            node.receivers = count("receivers");
            if let Some(nodes) = get(&format!("{root}/nodes")) {
                record_registered_nodes(ctx, &nodes, &node.address);
            }
        }
        _ => {}
    }

    let mut state = ctx.inventory.lock();
    state.log(
        "Info",
        format!("NMOS {role} \"{}\" at {}", node.label, node.address),
    );
    if let Some(ip) = node.ip().filter(|_| role == "Node") {
        state.learn_name(ip, NameSource::Nmos, &node.label);
    }
    state.nmos.insert(key(role, base_url), node);
}

/// Keeps asking the known nodes for the streams they send.
pub fn watch_senders(ctx: Ctx) {
    while ctx.sleep(Duration::from_secs(5)) {
        let nodes: Vec<_> = {
            let state = ctx.inventory.lock();
            let nodes = state.nmos.values().filter(|node| node.role == "Node");
            nodes
                .filter_map(|node| Some((node.ip()?, format!("http://{}", node.address))))
                .filter(|(ip, _)| ctx.iface.is_neighbor(*ip))
                .collect()
        };
        for (ip, base_url) in &nodes {
            if !ctx.running() {
                return;
            }
            read_senders(&ctx, *ip, base_url);
        }
        // Until the first node is found, look again soon.
        if !nodes.is_empty() && !ctx.sleep(SENDERS_INTERVAL) {
            return;
        }
    }
}

/// Records the ST 2110 and IPMX streams a node describes.
fn read_senders(ctx: &Ctx, ip: Ipv4Addr, base_url: &str) {
    let http = DeviceHttp::new();
    let get = |path: &str| -> Option<Value> {
        serde_json::from_str(&http.get(&format!("{base_url}{path}"))?).ok()
    };
    let Some(version) = get("/x-nmos/node/").and_then(|v| latest_version(&v)) else {
        return;
    };
    let senders = get(&format!("/x-nmos/node/{version}/senders"));
    let started = Instant::now();
    for sender in senders
        .iter()
        .filter_map(Value::as_array)
        .flatten()
        .take(MAX_MEMBERS)
    {
        if !ctx.running() || started.elapsed() > SENDERS_DEADLINE {
            return;
        }
        let Some(url) = sender["manifest_href"]
            .as_str()
            .filter(|url| is_near(ctx, url))
        else {
            continue;
        };
        let Some(sdp) = http.get(url).map(|text| sap::parse_sdp(&text)) else {
            continue; // Senders that are switched off may have no description.
        };
        let mut state = ctx.inventory.lock();
        if let Some(stream) = ingest::described_stream(&mut state, &sdp, "NMOS", ip) {
            stream.active = sender["subscription"]["active"].as_bool();
            if let Some(label) = sender["label"].as_str().filter(|label| !label.is_empty()) {
                stream.name = limits::text(label);
            }
        }
    }
}

/// Whether a link given by a device leads to this network: nothing else is asked.
fn is_near(ctx: &Ctx, url: &str) -> bool {
    Url::parse(url).is_ok_and(|url| {
        let near = |host| matches!(host, Host::Ipv4(ip) if ctx.iface.is_neighbor(ip));
        url.scheme() == "http" && url.host().is_some_and(near)
    })
}

/// Nodes known to a registry are listed even if their own mDNS is filtered.
fn record_registered_nodes(ctx: &Ctx, nodes: &Value, registry: &str) {
    let mut state = ctx.inventory.lock();
    for n in nodes.as_array().into_iter().flatten() {
        let address = limits::text(
            n["href"]
                .as_str()
                .unwrap_or_default()
                .trim_start_matches("http://")
                .trim_end_matches('/'),
        );
        let key = key("Node", &address);
        if !state.nmos.admits(&key) {
            return;
        }
        let node = state.nmos.entry(key).or_insert_with(|| NmosNode {
            label: limits::text(n["label"].as_str().unwrap_or_default()),
            role: "Node",
            address,
            api_version: String::new(),
            node_id: limits::text(n["id"].as_str().unwrap_or_default()),
            devices: None,
            senders: None,
            receivers: None,
            status: format!("Registered at {registry}"),
        });
        let (ip, label) = (node.ip(), node.label.clone());
        if let Some(ip) = ip {
            state.learn_name(ip, NameSource::Nmos, &label);
        }
    }
}

/// Picks the highest API version from a listing like `["v1.2/", "v1.3/"]`.
fn latest_version(listing: &Value) -> Option<String> {
    listing
        .as_array()?
        .iter()
        .filter_map(|v| v.as_str())
        .map(|v| v.trim_end_matches('/').to_string())
        .filter(|v| is_version(v))
        .max_by_key(|v| {
            let mut parts = v
                .trim_start_matches('v')
                .split('.')
                .map(|p| p.parse::<u32>().unwrap_or(0));
            (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
        })
}

/// An API version such as `v1.3`. It becomes part of request paths, so
/// nothing else an API lists is accepted.
fn is_version(text: &str) -> bool {
    text.strip_prefix('v').is_some_and(|numbers| {
        numbers.len() <= 8
            && numbers
                .split('.')
                .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_latest_api_version() {
        let listing = serde_json::json!(["v1.0/", "v1.10/", "v1.3/"]);
        assert_eq!(latest_version(&listing).as_deref(), Some("v1.10"));
        let hostile = serde_json::json!(["v9/../../admin", "v1.2/"]);
        assert_eq!(latest_version(&hostile).as_deref(), Some("v1.2"));
    }

    #[test]
    fn maps_service_types() {
        assert_eq!(role("_nmos-query._tcp"), Some("Query"));
        assert_eq!(role("_http._tcp"), None);
    }
}
