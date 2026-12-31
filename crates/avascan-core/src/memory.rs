//! What is remembered of each network from one run to the next: the devices
//! seen there, and the state the user saved as known good, which every later
//! scan is compared with.

use crate::inventory::State;
use crate::limits::{Capped, MAX_RECORDS};
use crate::names::Names;
use crate::net::NetInterface;
use crate::records::{Change, ChangeKind, Host};
use crate::util::{self, hex_colon};
use crate::workers::ports::{service_name, APPLE_MOBILE};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How long a scan looks before it calls a device missing.
const SETTLE: Duration = Duration::from_secs(60);
/// How often changes are written, and how often the times alone.
const SAVE_CHANGES: Duration = Duration::from_secs(60);
const SAVE_TIMES: Duration = Duration::from_secs(600);
/// How long a device that does not come back is remembered.
const FORGET_AFTER: Duration = Duration::from_secs(30 * 86_400);

/// The networks scanned so far, and the file that keeps them.
#[derive(Default)]
pub struct Memory(Mutex<Store>);

#[derive(Default)]
struct Store {
    file: Option<PathBuf>,
    /// By subnet, such as `10.0.0.0/24`.
    networks: BTreeMap<String, Network>,
    scan: Option<Scan>,
    /// The known good state replaced or forgotten last, with its network, for undo.
    previous: Option<(String, Option<KnownGood>)>,
}

/// The scan that runs, or ran last.
struct Scan {
    iface: NetInterface,
    network: String,
    /// When it started to look, or started over.
    since: Instant,
    saved: Instant,
}

#[derive(Default, Serialize, Deserialize)]
struct Network {
    devices: Vec<Device>,
    known_good: Option<KnownGood>,
}

#[derive(Clone, Serialize, Deserialize)]
struct KnownGood {
    saved: u64,
    devices: Vec<Device>,
}

/// A device as it was when it was saved.
#[derive(Clone, Serialize, Deserialize)]
struct Device {
    ip: Ipv4Addr,
    mac: Option<[u8; 6]>,
    names: Names,
    /// Its open ports, once they had all been probed.
    ports: Option<BTreeSet<u16>>,
    last_seen: u64,
}

/// The known good state of the network scanned last, for the user interface.
#[derive(Debug, Clone, Serialize)]
pub struct KnownGoodInfo {
    pub network: String,
    /// When it was saved, in seconds since the Unix epoch.
    pub saved: u64,
    pub devices: usize,
}

impl Memory {
    /// Reads what `file` remembers, and keeps later changes there.
    pub fn load(&self, file: PathBuf) -> io::Result<()> {
        let networks = util::read_json(&file)?.unwrap_or_default();
        let mut store = self.lock();
        store.networks = networks;
        store.file = Some(file);
        Ok(())
    }

    /// A scan starts on `iface`: lists the devices known from earlier scans.
    pub fn scan_started(&self, state: &mut State, iface: &NetInterface) {
        let mut store = self.lock();
        let (network, now) = (iface.network(), Instant::now());
        let remembered = store.networks.get(&network).map(|n| n.devices.as_slice());
        for device in remembered.unwrap_or_default() {
            if state.hosts.admits(&device.ip) {
                let host = || Host::remembered(device.ip, device.mac, &device.names, device.time());
                state.hosts.entry(device.ip).or_insert_with(host);
            }
        }
        state.changes.clear();
        store.scan = Some(Scan {
            iface: iface.clone(),
            network,
            since: now,
            saved: now,
        });
    }

    /// The scan ends: notes the devices it found, to [`Memory::write`] them.
    pub fn scan_stopped(&self, state: &State) {
        self.lock().note_devices(state);
    }

    /// The results were cleared, so the scan needs time to find the devices again.
    pub fn start_over(&self) {
        if let Some(scan) = &mut self.lock().scan {
            scan.since = Instant::now();
        }
    }

    /// Compares what the scan has found with the known good state.
    pub fn compare(&self, state: &mut State) {
        let store = self.lock();
        let Some(scan) = &store.scan else { return };
        let known_good = store.known_good(&scan.network);
        let changes = known_good.map_or_else(BTreeMap::new, |known| {
            let mut changes = changes(&known.devices, state, &scan.iface);
            if scan.since.elapsed() < SETTLE {
                changes.retain(|_, change| change.kind != ChangeKind::Missing);
            }
            changes
        });
        let mut before = std::mem::replace(&mut state.changes, changes);
        let mut messages = Vec::new();
        for (ip, change) in &mut state.changes {
            match before.remove(ip).filter(|old| old.kind == change.kind) {
                Some(old) => change.since = old.since,
                // A missing device is an issue, which the activity log has already.
                None if change.kind == ChangeKind::Missing => {}
                None => messages.push(format!("{} {}", change.kind.label(), change.subject())),
            }
        }
        let now = Instant::now();
        let is_online = |ip| state.hosts.get(ip).is_some_and(|h: &Host| h.is_online(now));
        let back = before
            .values()
            .filter(|old| old.kind == ChangeKind::Missing && is_online(&old.ip));
        messages.extend(back.map(|old| format!("{} is back", old.subject())));
        for message in messages {
            state.log("Info", message);
        }
    }

    /// Notes the devices found, if that is due. Returns whether to [`Memory::write`] them.
    pub fn note_if_due(&self, state: &State) -> bool {
        let mut store = self.lock();
        let Some(saved) = store.scan.as_ref().map(|s| s.saved.elapsed()) else {
            return false;
        };
        if saved < SAVE_CHANGES || (!store.note_devices(state) && saved < SAVE_TIMES) {
            return false;
        }
        if let Some(scan) = &mut store.scan {
            scan.saved = Instant::now();
        }
        true
    }

    /// Writes down what is remembered.
    pub fn write(&self) -> Result<(), String> {
        self.lock().write()
    }

    /// Saves what the scan sees now as known good.
    pub fn save_known_good(&self, state: &State) -> Result<(), String> {
        let mut store = self.lock();
        let Some(scan) = &store.scan else {
            return Err("Start a scan first".into());
        };
        let devices: Vec<_> = online(state, &scan.iface).map(Device::of).collect();
        if devices.is_empty() {
            return Err("No devices are online yet".into());
        }
        let saved = seconds(SystemTime::now());
        store.replace_known_good(Some(KnownGood { saved, devices }))
    }

    pub fn forget_known_good(&self) -> Result<(), String> {
        self.lock().replace_known_good(None)
    }

    /// Undoes the last change of the known good state.
    pub fn restore_known_good(&self) -> Result<(), String> {
        let mut store = self.lock();
        if let Some((network, known_good)) = store.previous.take() {
            store.networks.entry(network).or_default().known_good = known_good;
        }
        store.write()
    }

    pub fn known_good(&self) -> Option<KnownGoodInfo> {
        let store = self.lock();
        let network = &store.scan.as_ref()?.network;
        let known = store.known_good(network)?;
        Some(KnownGoodInfo {
            network: network.clone(),
            saved: known.saved,
            devices: known.devices.len(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Store {
    fn known_good(&self, network: &str) -> Option<&KnownGood> {
        self.networks.get(network)?.known_good.as_ref()
    }

    fn replace_known_good(&mut self, known_good: Option<KnownGood>) -> Result<(), String> {
        let Some(scan) = &self.scan else {
            return Err("Start a scan first".into());
        };
        let network = scan.network.clone();
        let entry = self.networks.entry(network.clone()).or_default();
        self.previous = Some((
            network,
            std::mem::replace(&mut entry.known_good, known_good),
        ));
        self.write()
    }

    /// Takes in the devices found. Returns whether they differ from before in more than the time.
    fn note_devices(&mut self, state: &State) -> bool {
        let Some(scan) = &self.scan else { return false };
        let oldest = seconds(SystemTime::now()).saturating_sub(FORGET_AFTER.as_secs());
        let network = self.networks.entry(scan.network.clone()).or_default();
        let listed: BTreeSet<_> = state.hosts.values().filter_map(|h| h.mac).collect();
        let is_listed = |device: &Device| {
            state.hosts.contains_key(&device.ip) || device.mac.is_some_and(|m| listed.contains(&m))
        };
        // Clearing the results drops devices that are offline; they stay remembered.
        let unlisted = network.devices.iter().filter(|d| !is_listed(d)).cloned();
        let found = of_network(state, &scan.iface).map(|host| Device {
            // Which ports were open is found out again by the next scan.
            ports: None,
            ..Device::of(host)
        });
        let mut devices: Vec<_> = found
            .chain(unlisted)
            .filter(|device| device.last_seen >= oldest)
            .take(MAX_RECORDS)
            .collect();
        devices.sort_by_key(|device| device.ip);
        let is_same =
            |(a, b): (&Device, &Device)| (a.ip, a.mac, &a.names) == (b.ip, b.mac, &b.names);
        let changed = devices.len() != network.devices.len()
            || !devices.iter().zip(&network.devices).all(is_same);
        network.devices = devices;
        changed
    }

    fn write(&self) -> Result<(), String> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        util::write_json(file, &self.networks)
            .map_err(|e| format!("Cannot write {}: {e}", file.display()))
    }
}

impl Device {
    fn of(host: &Host) -> Self {
        let mut ports = host.open_ports.clone();
        // Phones answer only while they are awake.
        ports.remove(&APPLE_MOBILE);
        Self {
            ip: host.ip,
            mac: host.mac,
            names: host.names.clone(),
            ports: host.ports_checked.then_some(ports),
            last_seen: seconds(host.seen_at()),
        }
    }

    fn time(&self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.last_seen))
            .unwrap_or(UNIX_EPOCH)
    }

    /// Whether `host` can be this device, as far as their MAC addresses tell.
    fn may_be(&self, host: &Host) -> bool {
        self.mac.is_none() || host.mac.is_none() || self.mac == host.mac
    }

    /// How `host` differs from this device, or nothing.
    fn differences(&self, host: &Host) -> Vec<String> {
        let now = Self::of(host);
        let mut found = Vec::new();
        if let Some(mac) = self.mac.filter(|_| !self.may_be(host)) {
            found.push(format!("MAC address was {}", hex_colon(&mac)));
        }
        if self.ip != host.ip {
            found.push(format!("Address was {}", self.ip));
        }
        if let Some(old) = self.names.renamed(&host.names) {
            found.push(format!("Name was {old}"));
        }
        if let (Some(before), Some(now)) = (&self.ports, &now.ports) {
            let list = |ports: BTreeSet<u16>| {
                util::join(ports.iter().map(|&p| format!("{} {p}", service_name(p))))
            };
            let (closed, opened) = (before - now, now - before);
            if !closed.is_empty() {
                found.push(format!("No longer open: {}", list(closed)));
            }
            if !opened.is_empty() {
                found.push(format!("Newly open: {}", list(opened)));
            }
        }
        found
    }
}

/// The devices of the network of `iface`, without this computer.
fn of_network<'a>(state: &'a State, iface: &'a NetInterface) -> impl Iterator<Item = &'a Host> {
    let hosts = state.hosts.values();
    hosts.filter(|h| iface.contains(h.ip) && iface.is_neighbor(h.ip))
}

fn online<'a>(state: &'a State, iface: &'a NetInterface) -> impl Iterator<Item = &'a Host> {
    let now = Instant::now();
    of_network(state, iface).filter(move |h| h.is_online(now))
}

/// What is new, missing or different compared with the `known` devices, by address.
fn changes(known: &[Device], state: &State, iface: &NetInterface) -> BTreeMap<Ipv4Addr, Change> {
    let mut found: BTreeMap<Ipv4Addr, &Host> = online(state, iface).map(|h| (h.ip, h)).collect();
    let mut changes = BTreeMap::new();
    let mut compare = |device: &Device, host: &Host| {
        let details = device.differences(host);
        if !details.is_empty() {
            let change = Change::new(ChangeKind::Changed, host, details.join("; "));
            changes.insert(host.ip, change);
        }
    };

    // Devices at their address first, then those that moved, then those replaced by another.
    let mut left = Vec::new();
    for device in known {
        match found.get(&device.ip).filter(|h| device.may_be(h)) {
            Some(host) => {
                compare(device, host);
                found.remove(&device.ip);
            }
            None => left.push(device),
        }
    }
    left.retain(|device| {
        let mut hosts = found.values();
        let moved = hosts.find(|h| device.mac.is_some() && h.mac == device.mac);
        let Some(host) = moved.copied() else {
            return true;
        };
        compare(device, host);
        found.remove(&host.ip);
        false
    });
    left.retain(|device| match found.remove(&device.ip) {
        Some(host) => {
            compare(device, host);
            false
        }
        None => true,
    });

    for device in left {
        let host = Host::remembered(device.ip, device.mac, &device.names, device.time());
        let change = Change::new(ChangeKind::Missing, &host, String::new());
        changes.insert(device.ip, change);
    }
    for (ip, host) in found {
        changes.insert(ip, Change::new(ChangeKind::New, host, String::new()));
    }
    changes
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::names::NameSource;

    const MAC: [u8; 6] = [0, 0x1d, 0xc1, 0, 0, 1];

    fn iface() -> NetInterface {
        NetInterface {
            name: "eth0".into(),
            label: String::new(),
            ipv4: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 24,
            mac: None,
            index: 1,
        }
    }

    fn ip(last: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, last)
    }

    /// A network with the devices at .5, .6, .7 and .8.
    fn network() -> State {
        let mut state = State::default();
        for n in 5..9 {
            add(&mut state, ip(n), n);
        }
        state
    }

    fn add(state: &mut State, ip: Ipv4Addr, mac: u8) {
        state.host_mac(ip, [0, 0x1d, 0xc1, 0, 0, mac], "ARP");
        state.name_host(ip, NameSource::Mdns, &format!("device-{mac}"));
        let host = state.hosts.get_mut(&ip).unwrap();
        host.open_ports = [22, 80].into();
        host.ports_checked = true;
    }

    fn listed(state: &State) -> Vec<(String, &'static str, &str)> {
        let changes = state.changes.values();
        changes
            .map(|c| (c.ip.to_string(), c.kind.label(), c.details.as_str()))
            .collect()
    }

    /// Skips the time a scan needs before it calls devices missing.
    fn settle(memory: &Memory) {
        let mut store = memory.lock();
        let since = &mut store.scan.as_mut().unwrap().since;
        *since = since.checked_sub(SETTLE).unwrap();
    }

    #[test]
    fn lists_what_differs_from_the_known_good_state() {
        let memory = Memory::default();
        let mut state = network();
        assert!(memory.save_known_good(&state).is_err());
        memory.scan_started(&mut state, &iface());
        memory.compare(&mut state);
        assert!(state.changes.is_empty() && memory.known_good().is_none());
        memory.save_known_good(&state).unwrap();
        memory.compare(&mut state);
        assert!(state.changes.is_empty());

        // .5 is gone, .6 moved to .16, another device took the place of .7,
        // .8 has another name and other services, and .20 is new.
        let mut state = State::default();
        add(&mut state, ip(16), 6);
        add(&mut state, ip(7), 77);
        add(&mut state, ip(8), 8);
        state.name_host(ip(8), NameSource::Mdns, "renamed");
        state.hosts.get_mut(&ip(8)).unwrap().open_ports = [22, 443].into();
        add(&mut state, ip(20), 20);
        memory.compare(&mut state);
        assert_eq!(state.changes.len(), 4, "nothing is missing right away");
        settle(&memory);
        memory.compare(&mut state);
        assert_eq!(
            listed(&state),
            [
                ("10.0.0.5".into(), "Missing", ""),
                (
                    "10.0.0.7".into(),
                    "Changed",
                    "MAC address was 00:1d:c1:00:00:07; Name was device-7"
                ),
                (
                    "10.0.0.8".into(),
                    "Changed",
                    "Name was device-8; No longer open: HTTP 80; Newly open: HTTPS 443"
                ),
                ("10.0.0.16".into(), "Changed", "Address was 10.0.0.6"),
                ("10.0.0.20".into(), "New", ""),
            ]
        );
        add(&mut state, ip(5), 5);
        memory.compare(&mut state);
        assert_eq!(state.events[0].message, "device-5 (10.0.0.5) is back");

        // Saved again without a device, that one is no longer missing, but not back either.
        state.hosts.remove(&ip(5));
        memory.compare(&mut state);
        let missing = |change: &Change| change.kind == ChangeKind::Missing;
        assert!(state.changes.values().any(missing));
        memory.save_known_good(&state).unwrap();
        let events = state.events.len();
        memory.compare(&mut state);
        assert!(state.changes.is_empty() && state.events.len() == events);
        memory.restore_known_good().unwrap();

        memory.forget_known_good().unwrap();
        memory.compare(&mut state);
        assert!(state.changes.is_empty());
        memory.restore_known_good().unwrap();
        assert_eq!(memory.known_good().unwrap().devices, 4);
    }

    #[test]
    fn waits_for_ports_to_be_probed() {
        let memory = Memory::default();
        let mut state = network();
        memory.scan_started(&mut state, &iface());
        memory.save_known_good(&state).unwrap();
        let host = state.hosts.get_mut(&ip(5)).unwrap();
        host.open_ports.clear();
        host.ports_checked = false;
        memory.compare(&mut state);
        assert!(state.changes.is_empty());
    }

    #[test]
    fn remembers_devices_over_a_restart() {
        let folder = std::env::temp_dir().join(format!("avascan-memory-{}", std::process::id()));
        let file = folder.join("networks.json");
        let memory = Memory::default();
        memory.load(file.clone()).unwrap();
        let mut state = network();
        state.host(Ipv4Addr::new(192, 168, 1, 9), "ARP");
        memory.scan_started(&mut state, &iface());
        memory.save_known_good(&state).unwrap();
        memory.scan_stopped(&state);
        memory.write().unwrap();

        let memory = Memory::default();
        memory.load(file).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        let mut state = State::default();
        add(&mut state, ip(5), 5);
        memory.scan_started(&mut state, &iface());
        assert_eq!(state.hosts.len(), 4);
        assert_eq!(state.hosts[&ip(6)].display_name(), "device-6");
        assert_eq!(memory.known_good().unwrap().devices, 4);

        // Another device at a remembered address is no conflict.
        state.host_mac(ip(6), MAC, "ARP");
        assert!(state.watch.address_conflicts.is_empty());
        assert_eq!(state.hosts[&ip(6)].names.best(), None);
    }

    #[test]
    fn remembers_each_network_for_itself() {
        let memory = Memory::default();
        let mut state = network();
        memory.scan_started(&mut state, &iface());
        memory.scan_stopped(&state);
        let mut state = State::default();
        let elsewhere = NetInterface {
            ipv4: Ipv4Addr::new(10, 0, 1, 1),
            ..iface()
        };
        memory.scan_started(&mut state, &elsewhere);
        assert!(state.hosts.is_empty());
    }

    #[test]
    fn clearing_the_results_forgets_no_device() {
        let memory = Memory::default();
        let mut state = network();
        memory.scan_started(&mut state, &iface());
        memory.scan_stopped(&state);

        // Found again after that: .5 at its address, and .6 at .16.
        state.clear();
        memory.start_over();
        add(&mut state, ip(5), 5);
        add(&mut state, ip(16), 6);
        memory.scan_stopped(&state);
        let store = memory.lock();
        let devices = store.networks["10.0.0.0/24"].devices.iter();
        let addresses: Vec<_> = devices.map(|device| device.ip).collect();
        assert_eq!(addresses, [5, 7, 8, 16].map(ip));
    }
}
