//! Background discovery workers. Each runs on its own thread until the scan
//! is stopped, writing what it finds into the shared inventory.

pub mod capture;
pub mod connections;
pub mod hosts;
pub mod listeners;
pub mod mdns;
pub mod names;
pub mod ndi;
pub mod nmos;
pub mod omt_discovery;
pub mod oscquery;
pub mod pjlink;
pub mod ports;
pub mod probes;
pub mod saved_streams;
pub mod sdvoe;
pub mod snmp;
pub mod stream_search;
pub mod vmix;

use crate::inventory::Inventory;
use crate::net::NetInterface;
use crate::ScanOptions;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Everything a worker needs: where to scan, where to report, when to stop.
#[derive(Clone)]
pub struct Ctx {
    pub inventory: Arc<Inventory>,
    pub iface: NetInterface,
    pub options: ScanOptions,
    running: Arc<AtomicBool>,
}

impl Ctx {
    pub fn new(inventory: Arc<Inventory>, iface: NetInterface, options: ScanOptions) -> Self {
        Self {
            inventory,
            iface,
            options,
            running: Arc::new(AtomicBool::new(true)),
        }
    }

    pub fn running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
    }

    /// Sleeps for `duration`, returning early (with `false`) once the scan stops.
    pub fn sleep(&self, duration: Duration) -> bool {
        let until = Instant::now() + duration;
        while self.running() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
        self.running()
    }

    /// Runs `work` on a named thread. A worker that cannot start is reported
    /// in the activity log; the rest of the scan carries on without it.
    pub fn spawn(
        &self,
        name: &str,
        work: impl FnOnce(Ctx) + Send + 'static,
    ) -> Option<JoinHandle<()>> {
        let ctx = self.clone();
        std::thread::Builder::new()
            .name(format!("avascan-{name}"))
            .spawn(move || work(ctx))
            .inspect_err(|e| {
                self.inventory
                    .log("Warning", format!("Cannot start the {name} worker: {e}"));
            })
            .ok()
    }
}

/// Starts every worker for a scan.
pub fn start_all(ctx: &Ctx) -> Vec<JoinHandle<()>> {
    let mut handles = vec![
        ctx.spawn("mdns", mdns::run),
        ctx.spawn("hosts", hosts::run),
        ctx.spawn("dns", names::resolve),
        ctx.spawn("connections", connections::run),
        ctx.spawn("capture", capture::run),
        ctx.spawn("ticker", ticker),
    ];
    handles.extend(listeners::start(ctx));
    if ctx.options.active_probing {
        handles.push(ctx.spawn("names", names::ask));
        handles.push(ctx.spawn("upnp", names::search_upnp));
        handles.push(ctx.spawn("onvif", names::search_onvif));
        handles.push(ctx.spawn("snmp", snmp::run));
        handles.push(ctx.spawn("ports", ports::run));
        handles.push(ctx.spawn("pjlink", pjlink::run));
        handles.push(ctx.spawn("nmos-senders", nmos::watch_senders));
        handles.push(ctx.spawn("streams", saved_streams::run));
        handles.push(ctx.spawn("stream-search", stream_search::run));
        handles.push(ctx.spawn("vmix", vmix::run));
        handles.push(ctx.spawn("omt-discovery", omt_discovery::run));
        handles.push(ctx.spawn("ndi", ndi::run));
    }
    handles.into_iter().flatten().collect()
}

/// Once per second, closes the rate windows, looks for problems and compares
/// the network with its known good state.
fn ticker(ctx: Ctx) {
    let mut last = Instant::now();
    while ctx.sleep(Duration::from_secs(1)) {
        let now = Instant::now();
        let is_due = {
            let mut state = ctx.inventory.lock();
            ctx.inventory.memory.compare(&mut state);
            state.tick((now - last).as_secs_f64());
            ctx.inventory.memory.note_if_due(&state)
        };
        if is_due {
            ctx.inventory.write_memory();
        }
        last = now;
    }
}
