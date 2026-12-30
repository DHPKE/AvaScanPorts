//! Network health checks: address conflicts, loops, spanning tree changes,
//! multicast and timing problems, worked out from what the scan has seen.

use crate::inventory::State;
use crate::limits::{Capped, CappedSet, MAX_RECORDS};
use crate::protocols::ptp::Version;
use crate::records::{ChangeKind, Issue, Meter};
use crate::util::{ago, hex_colon, join};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

pub const ERROR: &str = "Error";
pub const WARNING: &str = "Warning";
pub const INFO: &str = "Info";

/// How long an observed event (a conflict, a topology change) stays listed.
const RECENT: Duration = Duration::from_secs(300);
/// Announcements older than this no longer count as current.
const LIVE: Duration = Duration::from_secs(10);
/// IGMP queriers send general queries every 125 s by default.
const QUERY_INTERVAL: Duration = Duration::from_secs(130);
/// Identical ARP broadcasts within one second that point to a loop.
const LOOP_REPEATS: u32 = 5;
const LOOP_WINDOW: Duration = Duration::from_secs(1);
/// Distinct ARP frames counted per window; a flood beyond this proves nothing more.
const MAX_ARP_FRAMES: usize = 1024;
const STORM_PACKETS_PER_SEC: f64 = 1000.0;
/// How long bridges keep flagging one topology change (two hello times).
const TC_REPEAT: Duration = Duration::from_secs(5);

/// Observations kept only to diagnose problems.
#[derive(Default)]
pub struct Watch {
    /// Addresses answered by more than one MAC.
    pub address_conflicts: BTreeMap<Ipv4Addr, (BTreeSet<[u8; 6]>, Instant)>,
    pub dhcp_servers: BTreeMap<Ipv4Addr, Instant>,
    pub igmp_querier: Option<(Ipv4Addr, Instant)>,
    pub stp_roots: BTreeMap<String, Instant>,
    /// Spanning tree topology changes: count and last time.
    pub topology_changes: Option<(u32, Instant)>,
    /// ARP broadcasts that arrived again and again: count and last time.
    pub repeated_frames: Option<(u32, Instant)>,
    /// ARP frames seen in the current window, with how often.
    recent_arp: HashMap<Vec<u8>, u32>,
    arp_window: Option<Instant>,
    pub broadcast: Meter,
    /// When packet capture started; checks that rely on it wait for enough traffic.
    pub capture_since: Option<Instant>,
}

impl Watch {
    /// Notes that `mac` answers for `ip`, which `previous` answered for before.
    pub fn address_seen(&mut self, ip: Ipv4Addr, previous: Option<[u8; 6]>, mac: [u8; 6]) {
        let Some(previous) = previous.filter(|p| *p != mac) else {
            return;
        };
        if !self.address_conflicts.admits(&ip) {
            return;
        }
        let (macs, last) = self
            .address_conflicts
            .entry(ip)
            .or_insert_with(|| (BTreeSet::new(), Instant::now()));
        macs.insert_capped(previous);
        macs.insert_capped(mac);
        *last = Instant::now();
    }

    /// Notes a DHCP server that offered or acknowledged an address.
    pub fn dhcp_server(&mut self, server: Ipv4Addr) {
        if self.dhcp_servers.admits(&server) {
            self.dhcp_servers.insert(server, Instant::now());
        }
    }

    /// Notes the root bridge a BPDU names.
    pub fn stp_root(&mut self, root: String) {
        if self.stp_roots.admits(&root) {
            self.stp_roots.insert(root, Instant::now());
        }
    }

    /// Counts identical ARP frames: a loop delivers the same broadcast many times.
    pub fn arp_frame(&mut self, frame: &[u8]) {
        let now = Instant::now();
        if self
            .arp_window
            .is_none_or(|start| now - start >= LOOP_WINDOW)
        {
            self.recent_arp.clear();
            self.arp_window = Some(now);
        }
        if self.recent_arp.len() >= MAX_ARP_FRAMES && !self.recent_arp.contains_key(frame) {
            return;
        }
        let count = self.recent_arp.entry(frame.to_vec()).or_insert(0);
        *count += 1;
        if *count == LOOP_REPEATS {
            let total = self.repeated_frames.map_or(0, |(n, _)| n);
            self.repeated_frames = Some((total.saturating_add(1), now));
        }
    }

    /// Notes a BPDU flagging a topology change. Bridges repeat the flag for
    /// a few seconds, so flags close together count as one change.
    pub fn topology_change(&mut self) {
        let now = Instant::now();
        let (count, last) = self.topology_changes.unzip();
        let repeat = last.is_some_and(|last| now - last < TC_REPEAT);
        let count = count.unwrap_or(0).saturating_add(u32::from(!repeat));
        self.topology_changes = Some((count, now));
    }
}

/// A problem found by one check: (severity, problem, subject, details).
type Finding = (&'static str, &'static str, String, String);

/// What to do about a problem, for the person looking at it.
pub fn advice(problem: &str) -> &'static str {
    match problem {
        "IP address conflict" => "Find both devices by MAC address and give one of them another address",
        "Several DHCP servers" => "Turn off all but one DHCP server, unless they share the work on purpose",
        "Waiting for DHCP" => "Check the DHCP server and the port's VLAN, or give the device a fixed address",
        "DHCP address in use" => "Take the address out of the DHCP pool, or change the device that uses it",
        "Link-local address" => "Start a DHCP server on this network, or give the device a fixed address",
        "Several spanning tree roots" => "Check the links between the switches and their spanning tree settings",
        "Spanning tree topology change" => "Look for a port that goes up and down; set ports to end devices as edge ports",
        "Possible network loop" => "Look for a cable that connects switches twice, and turn on spanning tree",
        "Broadcast storm" => "Unplug links one at a time until it stops; a loop is the usual cause",
        "No IGMP querier" => "Turn on the IGMP querier on one switch of this VLAN",
        "Competing PTP masters" => "Give the wanted grandmaster the lowest priority 1, and check that PTP passes the switches",
        "Several lighting sources" => "Stop the source that is not meant to send, or set different priorities",
        "Multicast address collision" => "Give one of the streams another multicast address",
        "Several senders on one stream" => "Give each sender its own multicast address",
        "Packet capture unavailable" => "Install Npcap on Windows, or run AvaScan with the rights to capture packets",
        "Device missing" => "Check its power, cable and switch port; if it was removed on purpose, save the known good state again",
        "Table full" => "Clear the results, or scan a smaller network",
        _ => "",
    }
}

/// Runs every check and updates the list of issues, keeping when each began.
pub fn update(state: &mut State) {
    let now = Instant::now();
    let findings = [
        missing_devices,
        address_conflicts,
        dhcp,
        link_local_hosts,
        spanning_tree,
        loops,
        igmp_querier,
        ptp_masters,
        lighting_merges,
        multicast_collisions,
        capture,
        full_tables,
    ]
    .iter()
    .flat_map(|check| check(state, now))
    .collect::<Vec<_>>();

    let mut issues = BTreeMap::new();
    for (severity, problem, subject, detail) in findings {
        let key = (problem, subject.clone());
        let since = match state.issues.get(&key) {
            Some(old) => old.since,
            None => {
                if severity != INFO {
                    state.log(severity, format!("{problem}: {subject}"));
                }
                now
            }
        };
        let issue = Issue {
            severity,
            problem,
            subject,
            detail,
            since,
        };
        issues.insert(key, issue);
    }
    state.issues = issues;
}

fn recent(at: Instant, now: Instant) -> bool {
    now - at < RECENT
}

fn missing_devices(s: &State, _now: Instant) -> Vec<Finding> {
    s.changes
        .values()
        .filter(|change| change.kind == ChangeKind::Missing)
        .map(|change| {
            let known = "It was there when the known good state was saved".to_string();
            (WARNING, "Device missing", change.subject(), known)
        })
        .collect()
}

fn address_conflicts(s: &State, now: Instant) -> Vec<Finding> {
    s.watch
        .address_conflicts
        .iter()
        .filter(|(_, (_, last))| recent(*last, now))
        .map(|(ip, (macs, _))| {
            (
                ERROR,
                "IP address conflict",
                ip.to_string(),
                format!(
                    "Answered by {} (or the device was replaced)",
                    join(macs.iter().map(|m| hex_colon(m)))
                ),
            )
        })
        .collect()
}

fn dhcp(s: &State, now: Instant) -> Vec<Finding> {
    let mut found = Vec::new();
    let servers: Vec<_> = s
        .watch
        .dhcp_servers
        .iter()
        .filter(|(_, at)| recent(**at, now))
        .map(|(ip, _)| ip)
        .collect();
    if servers.len() > 1 {
        found.push((
            WARNING,
            "Several DHCP servers",
            "Network".to_string(),
            format!("Offers from {}", join(servers)),
        ));
    }
    for client in s.dhcp.values().filter(|c| recent(c.last_seen, now)) {
        let name = if client.hostname.is_empty() {
            hex_colon(&client.mac)
        } else {
            format!("{} ({})", client.hostname, hex_colon(&client.mac))
        };
        match client.state {
            "Waiting" => found.push((
                WARNING,
                "Waiting for DHCP",
                name,
                "No DHCP server answers this device".to_string(),
            )),
            "Declined" => found.push((
                ERROR,
                "DHCP address in use",
                name,
                format!(
                    "The device refused {} because another device already uses it",
                    client
                        .address
                        .map_or("its address".into(), |a| a.to_string())
                ),
            )),
            _ => {}
        }
    }
    found
}

fn link_local_hosts(s: &State, now: Instant) -> Vec<Finding> {
    s.hosts
        .values()
        .filter(|h| h.ip.is_link_local() && h.silence(now) < RECENT)
        .map(|h| {
            (
                WARNING,
                "Link-local address",
                h.ip.to_string(),
                "Got no address from DHCP; the DHCP server can give it one".to_string(),
            )
        })
        .collect()
}

fn spanning_tree(s: &State, now: Instant) -> Vec<Finding> {
    let mut found = Vec::new();
    let roots: Vec<_> = s
        .watch
        .stp_roots
        .iter()
        .filter(|(_, at)| now - **at < Duration::from_secs(60))
        .map(|(root, _)| root.as_str())
        .collect();
    match roots.as_slice() {
        [] => {}
        [root] => found.push((
            INFO,
            "Spanning tree root",
            root.to_string(),
            "Root bridge of this segment".to_string(),
        )),
        _ => found.push((
            ERROR,
            "Several spanning tree roots",
            "Network".to_string(),
            format!(
                "BPDUs name {} as root: the tree is split or misconfigured",
                join(roots)
            ),
        )),
    }
    if let Some((count, last)) = s.watch.topology_changes.filter(|(_, at)| recent(*at, now)) {
        found.push((
            WARNING,
            "Spanning tree topology change",
            "Network".to_string(),
            format!(
                "{count} changes, the last {} ago: links or switches went up or down",
                ago(now - last)
            ),
        ));
    }
    found
}

fn loops(s: &State, now: Instant) -> Vec<Finding> {
    let mut found = Vec::new();
    if let Some((count, last)) = s.watch.repeated_frames.filter(|(_, at)| recent(*at, now)) {
        found.push((
            ERROR,
            "Possible network loop",
            "Network".to_string(),
            format!(
                "The same ARP broadcast arrived {LOOP_REPEATS}+ times within a second ({count}×, last {} ago)",
                ago(now - last)
            ),
        ));
    }
    let rate = s.watch.broadcast.packets_per_sec;
    if rate > STORM_PACKETS_PER_SEC {
        found.push((
            ERROR,
            "Broadcast storm",
            "Network".to_string(),
            format!("{rate:.0} broadcast frames per second"),
        ));
    }
    found
}

fn igmp_querier(s: &State, now: Instant) -> Vec<Finding> {
    let Some(since) = s.watch.capture_since.filter(|t| now - *t > QUERY_INTERVAL) else {
        return Vec::new();
    };
    let streaming = s.multicast.values().any(|g| {
        g.meter.packets_per_sec > 0.0 && g.group.is_some_and(|ip| ip.octets()[..3] != [224, 0, 0])
    });
    match s.watch.igmp_querier {
        Some((ip, at)) if now - at < QUERY_INTERVAL => vec![(
            INFO,
            "IGMP querier",
            ip.to_string(),
            "Sends IGMP queries for this segment".to_string(),
        )],
        _ if streaming => vec![(
            WARNING,
            "No IGMP querier",
            "Network".to_string(),
            format!(
                "Multicast flows but no IGMP query was seen for {}: snooping switches may flood or drop streams",
                ago(now - since)
            ),
        )],
        _ => Vec::new(),
    }
}

fn ptp_masters(s: &State, now: Instant) -> Vec<Finding> {
    let mut masters: BTreeMap<(Version, u8), Vec<&str>> = BTreeMap::new();
    for clock in s
        .ptp
        .values()
        .filter(|c| c.is_grandmaster() && now - c.last_seen < LIVE)
    {
        masters
            .entry((clock.version, clock.domain))
            .or_default()
            .push(&clock.clock_id);
    }
    masters
        .into_iter()
        .filter(|(_, clocks)| clocks.len() > 1)
        .map(|((version, domain), clocks)| {
            (
                WARNING,
                "Competing PTP masters",
                format!("{version} domain {domain}"),
                format!("{} all announce as grandmaster", join(clocks)),
            )
        })
        .collect()
}

fn lighting_merges(s: &State, _: Instant) -> Vec<Finding> {
    let mut sources: BTreeMap<(&str, u16), Vec<Ipv4Addr>> = BTreeMap::new();
    for u in s
        .universes
        .values()
        .filter(|u| u.meter.packets_per_sec > 0.0)
    {
        sources
            .entry((u.protocol, u.universe))
            .or_default()
            .extend(u.source);
    }
    let priority = |ip: &Ipv4Addr| {
        s.sacn
            .values()
            .find(|src| src.ip == Some(*ip))
            .and_then(|src| src.priority)
    };
    sources
        .into_iter()
        .filter(|(_, ips)| ips.len() > 1)
        .map(|((protocol, universe), ips)| {
            let priorities: BTreeSet<_> = ips.iter().map(priority).collect();
            let detail = if protocol == "sACN" && priorities.len() > 1 {
                format!("{} send it; the highest priority wins", join(&ips))
            } else {
                format!("{} send it; receivers merge them or flicker", join(&ips))
            };
            (
                WARNING,
                "Several lighting sources",
                format!("{protocol} universe {universe}"),
                detail,
            )
        })
        .collect()
}

fn multicast_collisions(s: &State, _: Instant) -> Vec<Finding> {
    let mut announced: BTreeMap<(Ipv4Addr, u16), Vec<&str>> = BTreeMap::new();
    for stream in s.streams.values() {
        if let (Some(group), Some(port)) = (stream.group, stream.port) {
            announced
                .entry((group, port))
                .or_default()
                .push(&stream.name);
        }
    }
    let mut found: Vec<Finding> = announced
        .into_iter()
        .filter(|(_, names)| names.len() > 1)
        .map(|((group, port), names)| {
            (
                ERROR,
                "Multicast address collision",
                format!("{group}:{port}"),
                format!("Announced by {}", join(names)),
            )
        })
        .collect();
    let media = |protocol: &str| protocol.starts_with("RTP") || protocol == "Dante Audio";
    found.extend(
        s.multicast
            .values()
            .filter(|g| media(g.protocol) && g.sources.len() > 1)
            .map(|g| {
                (
                    ERROR,
                    "Several senders on one stream",
                    g.group.map(|ip| ip.to_string()).unwrap_or_default(),
                    format!("{} send to the same group", join(&g.sources)),
                )
            }),
    );
    found
}

fn capture(s: &State, _: Instant) -> Vec<Finding> {
    if s.capture_status.starts_with("Unavailable") {
        vec![(
            INFO,
            "Packet capture unavailable",
            "This computer".to_string(),
            "Loop, spanning tree and IGMP checks need packet capture".to_string(),
        )]
    } else {
        Vec::new()
    }
}

/// A full table drops new records, so the user should know the list is cut short.
fn full_tables(s: &State, _: Instant) -> Vec<Finding> {
    let sizes = [
        ("Devices", s.hosts.len()),
        ("mDNS Services", s.mdns.len()),
        ("PTP Clocks", s.ptp.len()),
        ("AES67 / SAP", s.streams.len()),
        ("DHCP", s.dhcp.len()),
        ("Multicast", s.multicast.len()),
        ("LLDP Neighbors", s.lldp.len()),
        ("DMX Universes", s.universes.len()),
    ];
    sizes
        .into_iter()
        .filter(|(_, len)| *len >= MAX_RECORDS)
        .map(|(table, len)| {
            (
                WARNING,
                "Table full",
                table.to_string(),
                format!("Only the first {len} entries are kept; clear the results to start over"),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn found_problems_come_with_advice() {
        let mut s = State {
            capture_status: "Unavailable: test".into(),
            ..State::default()
        };
        s.host(Ipv4Addr::new(169, 254, 1, 1), "ARP");
        update(&mut s);
        assert_eq!(s.issues.len(), 2);
        assert!(s.issues.values().all(|i| !advice(i.problem).is_empty()));
    }

    #[test]
    fn reports_address_conflicts_once_with_their_start() {
        let mut state = State::default();
        let ip = Ipv4Addr::new(10, 0, 0, 5);
        state
            .watch
            .address_seen(ip, Some([0, 0, 0, 0, 0, 1]), [0, 0, 0, 0, 0, 2]);
        update(&mut state);
        let since = state.issues.values().next().unwrap().since;
        update(&mut state);
        let issue = state.issues.values().next().unwrap();
        assert_eq!(
            (issue.severity, issue.subject.as_str()),
            (ERROR, "10.0.0.5")
        );
        assert_eq!(issue.since, since);
        assert_eq!(state.events.len(), 1);
    }

    #[test]
    fn detects_repeated_arp_broadcasts() {
        let mut watch = Watch::default();
        for _ in 0..LOOP_REPEATS {
            watch.arp_frame(&[1, 2, 3]);
        }
        assert_eq!(watch.repeated_frames.map(|(n, _)| n), Some(1));
    }

    #[test]
    fn an_arp_flood_is_counted_within_bounds() {
        let mut watch = Watch::default();
        for i in 0..(MAX_ARP_FRAMES as u32 * 2) {
            watch.arp_frame(&i.to_be_bytes());
        }
        assert_eq!(watch.recent_arp.len(), MAX_ARP_FRAMES);
    }
}
