//! AMWA NMOS IS-04 discovery: queries the Node and Query APIs of services
//! found over mDNS.

use super::Ctx;
use crate::limits::{self, Capped};
use crate::records::NmosNode;
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Most APIs queried at once; announcements beyond this wait for the next one.
const MAX_PROBES: usize = 8;
/// Largest answer read from an API.
const MAX_BODY: u64 = 1 << 20;
const TIMEOUT: Duration = Duration::from_secs(3);

/// Probes running right now, across all scans.
static PROBES: AtomicUsize = AtomicUsize::new(0);

/// The right to run one probe, given back when dropped.
struct Slot;

impl Slot {
    fn take() -> Option<Self> {
        // Claim first: dropping the claim hands it back when it overshoots,
        // so two callers cannot both take the last slot.
        let claimed = PROBES.fetch_add(1, Ordering::Relaxed);
        let slot = Self;
        (claimed < MAX_PROBES).then_some(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        PROBES.fetch_sub(1, Ordering::Relaxed);
    }
}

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
    let Some(slot) = Slot::take() else {
        return;
    };
    ctx.spawn("nmos", move |ctx| {
        let _slot = slot;
        probe(&ctx, role, &base_url, &label);
    });
}

/// Fetches details from an NMOS API and records the result.
fn probe(ctx: &Ctx, role: &'static str, base_url: &str, label: &str) {
    // The address comes from an mDNS announcement: never follow it anywhere else,
    // and never read more than a sensible answer.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .max_redirects(0)
        .build()
        .into();
    let get = |path: &str| -> Option<Value> {
        agent
            .get(&format!("{base_url}{path}"))
            .call()
            .ok()?
            .body_mut()
            .with_config()
            .limit(MAX_BODY)
            .read_json()
            .ok()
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
    state.nmos.insert(key(role, base_url), node);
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
        state.nmos.entry(key).or_insert_with(|| NmosNode {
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
