//! OSCQuery: servers announced over mDNS describe their OSC addresses as JSON.

use super::{probes, Ctx};
use crate::limits::{self, Capped};
use crate::net::DeviceHttp;
use crate::records::OscQueryServer;
use serde_json::Value;
use std::net::Ipv4Addr;
use std::time::Instant;

pub const SERVICE_TYPE: &str = "_oscjson._tcp";

/// Asks the server behind the mDNS service `fullname` what it offers.
pub fn probe_in_background(ctx: &Ctx, fullname: String, instance: String, ip: Ipv4Addr, port: u16) {
    probes::in_background(ctx, "oscquery", move |ctx| {
        let http = DeviceHttp::new();
        let get = |path: &str| -> Option<Value> {
            serde_json::from_str(&http.get(&format!("http://{ip}:{port}{path}"))?).ok()
        };
        let server = describe(&instance, ip, port, get("/?HOST_INFO"), get("/"));
        let mut state = ctx.inventory.lock();
        if state.oscquery.admits(&fullname) {
            state.log(
                "Info",
                format!("OSCQuery server \"{}\" at {ip}:{port}", server.name),
            );
            state.oscquery.insert(fullname, server);
        }
    });
}

/// `info` and `tree` are the server's answers for itself and its addresses.
fn describe(
    instance: &str,
    ip: Ipv4Addr,
    port: u16,
    info: Option<Value>,
    tree: Option<Value>,
) -> OscQueryServer {
    let status = if info.is_some() || tree.is_some() {
        "Reachable"
    } else {
        "No response"
    };
    let info = info.unwrap_or_default();
    let extensions = info["EXTENSIONS"].as_object().into_iter().flatten();
    OscQueryServer {
        name: limits::text(info["NAME"].as_str().unwrap_or(instance)),
        ip,
        port,
        // OSC goes to the port of the query server, over UDP, unless it says otherwise.
        osc_port: info["OSC_PORT"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(port),
        transport: limits::text(info["OSC_TRANSPORT"].as_str().unwrap_or("UDP")),
        extensions: limits::text(crate::util::join(
            extensions
                .filter(|(_, supported)| supported.as_bool() == Some(true))
                .map(|(name, _)| name),
        )),
        methods: tree.as_ref().map(count_methods),
        status,
        last_seen: Instant::now(),
    }
}

/// How many addresses in the tree take or give values.
fn count_methods(node: &Value) -> usize {
    let children = node["CONTENTS"].as_object().into_iter().flatten();
    usize::from(node["TYPE"].is_string())
        + children
            .map(|(_, child)| count_methods(child))
            .sum::<usize>()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

    #[test]
    fn describes_servers() {
        let info = json!({
            "NAME": "Lights", "OSC_PORT": 9000, "OSC_TRANSPORT": "TCP",
            "EXTENSIONS": { "ACCESS": true, "LISTEN": true, "CRITICAL": false },
        });
        let tree = json!({ "FULL_PATH": "/", "CONTENTS": {
            "go": { "TYPE": "N" },
            "dimmers": { "CONTENTS": { "1": { "TYPE": "f" }, "2": { "TYPE": "f" } } },
        }});
        let server = describe("lights-pc", IP, 8010, Some(info), Some(tree));
        assert_eq!((server.name.as_str(), server.osc_port), ("Lights", 9000));
        assert_eq!(server.transport, "TCP");
        assert_eq!(server.extensions, "ACCESS, LISTEN");
        assert_eq!(server.methods, Some(3));
    }

    #[test]
    fn falls_back_to_what_was_announced() {
        let server = describe("lights-pc", IP, 8010, None, None);
        assert_eq!((server.name.as_str(), server.osc_port), ("lights-pc", 8010));
        assert_eq!((server.methods, server.status), (None, "No response"));
    }
}
