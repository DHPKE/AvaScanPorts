//! Starts and stops scans and produces snapshots for the user interface.

use crate::analyzer::{PacketDetail, PacketList, Query};
use crate::dhcp_server::{DhcpConfig, DhcpServer};
use crate::inventory::{Inventory, State, Table};
use crate::memory::{KnownGoodInfo, Memory};
use crate::net::{self, NetInterface};
use crate::protocols::snmp::MAX_COMMUNITY;
use crate::tools::ToolConfig;
use crate::workers::{self, Ctx};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// How often a running scan checks whether its interface got another address.
const ADDRESS_CHECK: Duration = Duration::from_secs(2);

/// User-selectable scan settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanOptions {
    /// Send probes (subnet sweep, ArtPoll, SNMP). When false, only listen.
    pub active_probing: bool,
    /// SNMPv2c read community.
    pub snmp_community: String,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            active_probing: true,
            snmp_community: "public".into(),
        }
    }
}

/// Everything the user interface shows, at one moment.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub scanning: bool,
    pub interface: Option<NetInterface>,
    pub elapsed_secs: u64,
    pub capture_status: String,
    /// Settings of the running DHCP server, if one is running.
    pub dhcp: Option<DhcpConfig>,
    /// DHCP servers seen answering, ours included.
    pub dhcp_servers: Vec<Ipv4Addr>,
    /// The known good state of the network being scanned, if one was saved.
    pub known_good: Option<KnownGoodInfo>,
    pub tables: Vec<Table>,
}

struct Session {
    ctx: Ctx,
    started: Instant,
    handles: Vec<JoinHandle<()>>,
}

/// The scanner. Cheap to share; all methods take `&self`.
#[derive(Default)]
pub struct Engine {
    inventory: Arc<Inventory>,
    session: Arc<Mutex<Option<Session>>>,
    dhcp: Mutex<Option<DhcpServer>>,
    /// The results cleared last, for undo.
    cleared: Mutex<Option<State>>,
}

impl Engine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Interfaces a scan can run on.
    pub fn interfaces(&self) -> Vec<NetInterface> {
        net::interfaces()
    }

    /// Starts scanning on the interface named `name`, stopping any running scan.
    pub fn start(&self, name: &str, options: ScanOptions) -> Result<(), String> {
        let iface = net::interfaces()
            .into_iter()
            .find(|i| i.name == name)
            .ok_or_else(|| format!("Interface {name} is not available"))?;
        if options.snmp_community.len() > MAX_COMMUNITY {
            return Err(format!(
                "The SNMP community can be at most {MAX_COMMUNITY} characters"
            ));
        }
        self.stop();
        {
            let mut state = self.inventory.lock();
            state.capture_status = "Starting".into();
            state.log("Info", format!("Scan started on {}", iface.label));
            self.inventory.memory.scan_started(&mut state, &iface);
        }
        let ctx = Ctx::new(self.inventory.clone(), iface, options);
        let handles = workers::start_all(&ctx);
        *lock(&self.session) = Some(Session {
            ctx: ctx.clone(),
            started: Instant::now(),
            handles,
        });
        let session = self.session.clone();
        ctx.spawn("address", move |ctx| follow_address(&session, ctx));
        Ok(())
    }

    /// Stops the running scan. Workers wind down in the background.
    pub fn stop(&self) {
        let Some(session) = lock(&self.session).take() else {
            return;
        };
        session.ctx.stop();
        self.inventory.log("Info", "Scan stopped");
        self.inventory.memory.scan_stopped(&self.inventory.lock());
        self.inventory.write_memory();
        std::thread::spawn(move || session.handles.into_iter().for_each(|h| drop(h.join())));
    }

    /// Clears all results; [`Engine::restore`] brings them back.
    pub fn clear(&self) {
        self.inventory.memory.start_over();
        let results = self.inventory.lock().clear();
        *lock(&self.cleared) = Some(results);
    }

    /// Brings back the results cleared last, in place of what was found since.
    pub fn restore(&self) {
        if let Some(results) = lock(&self.cleared).take() {
            self.inventory.lock().replace(results);
        }
    }

    /// Reads the saved streams and what is remembered of each network from
    /// `folder`, and keeps later changes there.
    pub fn load(&self, folder: &Path) {
        let Inventory {
            saved_streams,
            memory,
            ..
        } = &*self.inventory;
        let streams = folder.join("streams.json");
        let networks = folder.join("networks.json");
        for (file, result) in [
            (&streams, saved_streams.load(streams.clone())),
            (&networks, memory.load(networks.clone())),
        ] {
            if let Err(e) = result {
                let problem = format!("Cannot read {}: {e}", file.display());
                self.inventory.log("Warning", problem);
            }
        }
    }

    /// Saves the devices the scan sees now as the known good state of their
    /// network; scans list what differs from it from then on.
    pub fn save_known_good(&self) -> Result<(), String> {
        self.change_known_good(Memory::save_known_good)
    }

    /// Stops comparing the network with a known good state.
    pub fn forget_known_good(&self) -> Result<(), String> {
        self.change_known_good(|memory, _| memory.forget_known_good())
    }

    /// Brings back the known good state saved over or forgotten last.
    pub fn restore_known_good(&self) -> Result<(), String> {
        self.change_known_good(|memory, _| memory.restore_known_good())
    }

    fn change_known_good(
        &self,
        change: impl FnOnce(&Memory, &State) -> Result<(), String>,
    ) -> Result<(), String> {
        let memory = &self.inventory.memory;
        let mut state = self.inventory.lock();
        let result = change(memory, &state);
        memory.compare(&mut state);
        result
    }

    /// Saves the stream a check is set to; scans check it from then on.
    pub fn save_stream(&self, check: &ToolConfig) -> Result<(), String> {
        self.inventory.saved_streams.add(check)
    }

    pub fn remove_stream(&self, protocol: &str, address: &str) -> Result<(), String> {
        self.inventory.saved_streams.remove(protocol, address)
    }

    /// Renders the current state.
    pub fn snapshot(&self) -> Snapshot {
        let session = lock(&self.session);
        let interface = session.as_ref().map(|s| s.ctx.iface.clone());
        let dhcp = lock(&self.dhcp).as_ref().map(|d| d.config.clone());
        // The DHCP server's network, or else the one being scanned.
        let network = dhcp
            .as_ref()
            .map(|d| (d.server_ip, d.prefix))
            .or(interface.as_ref().map(|i| (i.ipv4, i.prefix)));
        let mut tables = self.inventory.tables();
        tables.extend(network.map(|(ip, prefix)| self.inventory.network_table(ip, prefix)));
        // Capture ends with the scan; only why it cannot work is worth showing after that.
        let capture_status = Some(self.inventory.capture_status())
            .filter(|status| session.is_some() || status.starts_with("Unavailable"))
            .unwrap_or_default();
        Snapshot {
            scanning: session.is_some(),
            interface,
            elapsed_secs: session
                .as_ref()
                .map_or(0, |s| s.started.elapsed().as_secs()),
            capture_status,
            dhcp,
            dhcp_servers: self.inventory.dhcp_servers(),
            known_good: self.inventory.memory.known_good(),
            tables,
        }
    }

    /// Starts recording the packets of the device at `ip` for analysis, or
    /// stops and forgets them when `ip` is `None`. Packets arrive while a scan
    /// is capturing.
    pub fn analyze(&self, ip: Option<Ipv4Addr>) {
        let mac = ip.and_then(|ip| self.inventory.lock().hosts.get(&ip)?.mac);
        self.inventory.analyzer.focus(ip, mac);
    }

    /// Pauses or resumes recording for the analyzer.
    pub fn pause_analysis(&self, paused: bool) {
        self.inventory.analyzer.pause(paused);
    }

    /// Forgets the packets recorded for the analyzer.
    pub fn clear_packets(&self) {
        self.inventory.analyzer.clear();
    }

    /// The newest recorded packets matching `query`.
    pub fn packets(&self, query: &Query) -> PacketList {
        self.inventory.analyzer.list(query)
    }

    /// The recorded packets as a pcap file.
    pub fn packets_pcap(&self) -> Vec<u8> {
        self.inventory.analyzer.pcap()
    }

    /// One recorded packet, decoded.
    pub fn packet(&self, id: u64) -> Option<PacketDetail> {
        self.inventory.analyzer.detail(id)
    }

    /// Starts the DHCP server, replacing any running one.
    pub fn start_dhcp(&self, config: DhcpConfig) -> Result<(), String> {
        self.stop_dhcp();
        let iface = net::interfaces()
            .into_iter()
            .find(|i| i.name == config.interface)
            .ok_or_else(|| format!("Interface {} is not available", config.interface))?;
        let server = DhcpServer::start(self.inventory.clone(), &iface, config)?;
        *lock(&self.dhcp) = Some(server);
        Ok(())
    }

    /// Stops the DHCP server.
    pub fn stop_dhcp(&self) {
        if let Some(server) = lock(&self.dhcp).take() {
            server.stop();
            self.inventory.log("Info", "DHCP server stopped");
        }
    }
}

/// Restarts the workers of a scan when its interface gets another address:
/// their sockets and the subnet they search belong to the old one.
fn follow_address(session: &Mutex<Option<Session>>, mut ctx: Ctx) {
    while ctx.sleep(ADDRESS_CHECK) {
        let Some(iface) = readdressed(&ctx.iface, net::interfaces()) else {
            continue;
        };
        let mut session = lock(session);
        // Stopped, or replaced by another scan, in the meantime.
        let Some(session) = session.as_mut().filter(|_| ctx.running()) else {
            return;
        };
        ctx.stop();
        ctx.inventory.log(
            "Info",
            format!("Address changed, scan continues on {}", iface.label),
        );
        ctx = Ctx::new(ctx.inventory.clone(), iface, ctx.options.clone());
        let mut state = ctx.inventory.lock();
        ctx.inventory.memory.scan_stopped(&state);
        ctx.inventory.memory.scan_started(&mut state, &ctx.iface);
        drop(state);
        session.handles = workers::start_all(&ctx);
        session.ctx = ctx.clone();
    }
}

/// The interface `old` as it is now, if its address or subnet changed. While
/// it has no address (cable out, waiting for DHCP) there is nothing to move to.
fn readdressed(old: &NetInterface, now: Vec<NetInterface>) -> Option<NetInterface> {
    now.into_iter()
        .find(|i| i.name == old.name)
        .filter(|i| (i.ipv4, i.prefix) != (old.ipv4, old.prefix))
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
        self.stop_dhcp();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(name: &str, ipv4: [u8; 4], prefix: u8) -> NetInterface {
        NetInterface {
            name: name.into(),
            label: String::new(),
            ipv4: ipv4.into(),
            prefix,
            mac: None,
            index: 0,
        }
    }

    #[test]
    fn notices_a_new_address_of_the_scanned_interface() {
        let old = iface("lan1", [10, 0, 0, 5], 24);
        let other = iface("lan2", [10, 0, 1, 5], 24);
        let now = |lan1| readdressed(&old, vec![other.clone(), lan1]);

        assert!(now(old.clone()).is_none());
        assert!(readdressed(&old, vec![other.clone()]).is_none());
        let moved = now(iface("lan1", [10, 0, 0, 6], 24)).unwrap();
        assert_eq!(moved.ipv4, Ipv4Addr::new(10, 0, 0, 6));
        assert_eq!(now(iface("lan1", [10, 0, 0, 5], 16)).unwrap().prefix, 16);
    }
}
