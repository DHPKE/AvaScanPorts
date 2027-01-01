//! Thread-safe store of everything discovered, and its rendering into
//! table snapshots for the user interface.

use crate::analyzer::Analyzer;
use crate::diagnostics::{self, Watch};
use crate::ingest;
use crate::limits::{Capped, CappedSet};
use crate::memory::Memory;
use crate::names::NameSource;
use crate::protocols::media::{self, Standard};
use crate::protocols::{live, ptp::Version, vendor};
use crate::records::*;
use crate::saved_streams::SavedStreams;
use crate::util::hex_colon;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Debug;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const MAX_EVENTS: usize = 500;
/// How long a device must have been silent at its old address before its MAC
/// at a new address counts as a move rather than as a second address.
const MOVE_QUIET: Duration = Duration::from_secs(10);
/// How long a live stream may be silent before it counts as over.
const STREAM_GONE: Duration = Duration::from_secs(60);
/// How long a sender may not tell of its outputs before they count as gone.
const SENDER_GONE: Duration = Duration::from_secs(60);
/// The same for an SRT caller, which tries again every few seconds.
const CALLER_GONE: Duration = Duration::from_secs(15);
/// The same for ST 2110 and IPMX streams, whose announcements can be minutes apart.
const MEDIA_STREAM_GONE: Duration = Duration::from_secs(900);

/// Everything discovered so far, keyed for de-duplication.
#[derive(Default)]
pub struct State {
    pub hosts: BTreeMap<Ipv4Addr, Host>,
    /// Addresses devices moved away from, which the OS neighbour cache can
    /// keep listing for minutes; dropped once the cache forgets them.
    pub moved_from: BTreeSet<(Ipv4Addr, [u8; 6])>,
    pub services: BTreeMap<(Ipv4Addr, u16), Service>,
    pub video: BTreeMap<String, VideoSource>,
    pub dhcp: BTreeMap<[u8; 6], DhcpClient>,
    pub vendors: BTreeMap<(&'static str, String), VendorDevice>,
    pub mdns: BTreeMap<String, MdnsService>,
    pub dante: BTreeMap<String, DanteDevice>,
    pub nmos: BTreeMap<String, NmosNode>,
    pub streams: BTreeMap<(Ipv4Addr, u16), Stream>,
    /// ST 2110 and IPMX streams, by where they go.
    pub media_streams: BTreeMap<(Ipv4Addr, u16), MediaStream>,
    pub sdvoe: BTreeMap<String, SdvoeDevice>,
    pub live_streams: BTreeMap<live::Ends, LiveStream>,
    /// Outputs that send streams, by the sender's address and their number.
    pub stream_senders: BTreeMap<(Ipv4Addr, u32), StreamSender>,
    /// SRT callers nobody answers, by their address and the one they call.
    pub srt_callers: BTreeMap<(Ipv4Addr, SocketAddrV4), SrtCaller>,
    /// Streams found on servers, by protocol, server and address.
    pub found_streams: BTreeMap<(&'static str, SocketAddrV4, String), FoundStream>,
    /// The separate UDP flows that carry the media of some live streams.
    pub live_media: BTreeMap<live::Ends, live::Ends>,
    /// Protocol, server and client of the checks of known streams, whose own
    /// traffic is not worth listing.
    pub own_checks: BTreeSet<(&'static str, Ipv4Addr, Ipv4Addr)>,
    pub ptp: BTreeMap<(Version, u8, String), PtpClock>,
    pub artnet: BTreeMap<(Ipv4Addr, u8), ArtNetNode>,
    pub sacn: BTreeMap<String, SacnSource>,
    pub universes: BTreeMap<(&'static str, u16, Ipv4Addr), Universe>,
    pub trackers: BTreeMap<(Ipv4Addr, u16), Tracker>,
    pub projectors: BTreeMap<Ipv4Addr, Projector>,
    pub link_peers: BTreeMap<String, LinkPeer>,
    pub clx_decks: BTreeMap<(Ipv4Addr, u8), ClxDeck>,
    pub oscquery: BTreeMap<String, OscQueryServer>,
    pub lldp: BTreeMap<(String, String), LldpNeighbor>,
    pub snmp: BTreeMap<Ipv4Addr, SnmpAgent>,
    pub connections: Vec<Connection>,
    pub multicast: BTreeMap<Ipv4Addr, MulticastGroup>,
    pub vlans: BTreeMap<u16, Vlan>,
    pub protocols: BTreeMap<&'static str, ProtocolStat>,
    pub events: VecDeque<Event>,
    pub issues: BTreeMap<(&'static str, String), Issue>,
    /// How the network differs from its known good state.
    pub changes: BTreeMap<Ipv4Addr, Change>,
    pub watch: Watch,
    pub capture_status: String,
    /// True while packet capture feeds UDP protocol data (listeners then stay passive).
    pub capture_active: bool,
}

impl State {
    /// Returns the host for `ip`, creating it, and records that it was heard
    /// from through `source`. `None` once the table is full and `ip` is not in it.
    pub fn host(&mut self, ip: Ipv4Addr, source: &'static str) -> Option<&mut Host> {
        let host = self.listed_host(ip, source)?;
        host.last_heard = Some(Instant::now());
        Some(host)
    }

    /// Notes that the known host at `ip` answered.
    pub fn heard(&mut self, ip: Ipv4Addr) {
        if let Some(host) = self.hosts.get_mut(&ip) {
            host.last_heard = Some(Instant::now());
        }
    }

    /// Like [`State::host`], for a listing that does not prove the host is still there.
    fn listed_host(&mut self, ip: Ipv4Addr, source: &'static str) -> Option<&mut Host> {
        if !self.hosts.admits(&ip) {
            return None;
        }
        let host = self.hosts.entry(ip).or_insert_with(|| Host::new(ip));
        host.sources.insert(source);
        Some(host)
    }

    /// Records a name the host at `ip` announced itself.
    pub fn name_host(&mut self, ip: Ipv4Addr, source: NameSource, name: &str) {
        if let Some(host) = self.host(ip, source.label()) {
            host.names.learn(ip, source, name);
        }
    }

    /// Records a name for a known host without having heard from the host itself.
    pub fn learn_name(&mut self, ip: Ipv4Addr, source: NameSource, name: &str) {
        if let Some(host) = self.hosts.get_mut(&ip) {
            host.names.learn(ip, source, name);
        }
    }

    /// Records the MAC heard answering for `ip`.
    pub fn host_mac(&mut self, ip: Ipv4Addr, mac: [u8; 6], source: &'static str) {
        self.moved_from.remove(&(ip, mac));
        if self.host(ip, source).is_some() {
            self.bind(ip, mac, |_| true);
        }
    }

    /// Takes in the OS neighbour cache, which may keep listing an address its
    /// device has left: such entries are skipped until the cache drops them.
    pub fn neighbor_cache(&mut self, entries: &[(Ipv4Addr, [u8; 6])], source: &'static str) {
        let listed: BTreeSet<_> = entries.iter().copied().collect();
        self.moved_from.retain(|entry| listed.contains(entry));
        for &(ip, mac) in &listed {
            if !self.moved_from.contains(&(ip, mac)) && self.listed_host(ip, source).is_some() {
                self.bind(ip, mac, |other| listed.contains(&(other, mac)));
            }
        }
    }

    /// Gives the host at `ip` its MAC, noting a conflict with a different one,
    /// and moves the device there from an address it has gone quiet at: one
    /// heard from less recently, or no longer `listed`.
    fn bind(&mut self, ip: Ipv4Addr, mac: [u8; 6], listed: impl Fn(Ipv4Addr) -> bool) {
        let heard_here = self.hosts.get(&ip).and_then(|h| h.last_heard);
        let left = self
            .hosts
            .values()
            .find(|h| {
                h.mac == Some(mac)
                    && h.ip != ip
                    && h.is_quiet(MOVE_QUIET)
                    && (h.last_heard < heard_here || !listed(h.ip))
            })
            .map(|h| h.ip);
        if let Some(old) = left {
            self.move_host(old, ip, mac);
        }
        let Some(host) = self.hosts.get_mut(&ip) else {
            return;
        };
        let mut previous = host.mac.replace(mac);
        // What an earlier scan saw here can be another device; that is no conflict.
        if host.remembered.take().is_some() && previous != Some(mac) {
            host.names.forget_earlier();
            previous = None;
        }
        self.watch.address_seen(ip, previous, mac);
    }

    /// Moves a device that changed its address from `old` to `new`, dropping
    /// what was learned through the old address and pointing every record
    /// that names the device at the new one.
    fn move_host(&mut self, old: Ipv4Addr, new: Ipv4Addr, mac: [u8; 6]) {
        let Some(moved) = self.hosts.remove(&old) else {
            return;
        };
        self.moved_from.insert_capped((old, mac));
        let name = moved
            .names
            .best()
            .map_or_else(|| hex_colon(&mac), str::to_string);
        self.log("Info", format!("{name} moved from {old} to {new}"));
        if let Some(host) = self.hosts.get_mut(&new) {
            host.names.inherit(moved.names);
            host.sources.extend(moved.sources);
        }

        self.services.retain(|(ip, _), _| *ip != old);
        self.snmp.remove(&old);
        self.artnet.retain(|(ip, _), _| *ip != old);
        self.streams.retain(|(origin, _), _| *origin != old);
        self.media_streams.retain(|_, s| s.source != Some(old));
        self.live_streams
            .retain(|(server, client), _| *server.ip() != old && *client.ip() != old);
        self.stream_senders.retain(|(ip, _), _| *ip != old);
        self.srt_callers.retain(|(ip, _), _| *ip != old);
        self.trackers.retain(|(server, _), _| *server != old);
        self.projectors.remove(&old);
        self.link_peers.retain(|_, p| p.ip != old);
        self.clx_decks.retain(|(sender, _), _| *sender != old);
        self.oscquery.retain(|_, s| s.ip != old);
        let old_url = format!("{old}:");
        self.nmos.retain(|_, n| !n.address.starts_with(&old_url));

        let follow = |ip: &mut Option<Ipv4Addr>| {
            if *ip == Some(old) {
                *ip = Some(new);
            }
        };
        self.dante.values_mut().for_each(|d| follow(&mut d.ip));
        self.video.values_mut().for_each(|d| follow(&mut d.ip));
        self.sacn.values_mut().for_each(|d| follow(&mut d.ip));
        self.ptp.values_mut().for_each(|d| follow(&mut d.ip));
        self.vendors.values_mut().for_each(|d| follow(&mut d.ip));
        self.sdvoe.values_mut().for_each(|d| follow(&mut d.ip));
    }

    /// Lists an NDI or OMT source, which may be known in another way already.
    pub fn list_video(&mut self, key: String, source: VideoSource) {
        let is_same = |v: &VideoSource| {
            v.protocol == source.protocol
                && v.name.eq_ignore_ascii_case(&source.name)
                && v.machine.eq_ignore_ascii_case(&source.machine)
        };
        let is_known = self.video.contains_key(&key) || self.video.values().any(is_same);
        if !is_known {
            let VideoSource {
                protocol,
                name,
                machine,
                ..
            } = &source;
            self.log("Info", format!("{protocol} source \"{name}\" on {machine}"));
        }
        self.video.insert(key, source);
    }

    /// Appends a line to the activity log.
    pub fn log(&mut self, level: &'static str, message: impl Into<String>) {
        if self.events.len() == MAX_EVENTS {
            self.events.pop_back();
        }
        let id = self.events.front().map_or(0, |newest| newest.id + 1);
        self.events.push_front(Event {
            id,
            at: Instant::now(),
            level,
            message: message.into(),
        });
    }

    /// Closes the rate measurement window on every meter.
    pub fn tick(&mut self, secs: f64) {
        let meters = self
            .protocols
            .values_mut()
            .map(|p| &mut p.meter)
            .chain(self.multicast.values_mut().map(|g| &mut g.meter))
            .chain(self.vlans.values_mut().map(|v| &mut v.meter))
            .chain(self.universes.values_mut().map(|u| &mut u.meter))
            .chain(self.live_streams.values_mut().map(|s| &mut s.meter))
            .chain(std::iter::once(&mut self.watch.broadcast));
        for meter in meters {
            meter.tick(secs);
        }
        self.live_streams
            .retain(|_, stream| stream.last_seen.elapsed() < STREAM_GONE);
        self.stream_senders
            .retain(|_, sender| sender.last_seen.elapsed() < SENDER_GONE);
        self.srt_callers
            .retain(|_, caller| caller.last_seen.elapsed() < CALLER_GONE);
        self.live_media
            .retain(|_, ends| self.live_streams.contains_key(ends));
        let total = self
            .protocols
            .values()
            .map(|p| p.meter.bytes)
            .sum::<u64>()
            .max(1) as f64;
        for p in self.protocols.values_mut() {
            p.share = p.meter.bytes as f64 / total;
        }
        self.name_hosts_by_mac();
        self.name_services();
        self.name_sdvoe_devices();
        self.rank_ptp_masters();
        self.describe_multicast();
        self.follow_media_streams();
        diagnostics::update(self);
    }

    /// Names hosts from what they said before their address was known: DHCP
    /// requests and LLDP announcements carry only a MAC.
    fn name_hosts_by_mac(&mut self) {
        let announced: BTreeMap<_, _> = self
            .lldp
            .values()
            .map(|n| (n.source_mac, n.neighbor.system_name.as_str()))
            .collect();
        for host in self.hosts.values_mut() {
            let Some(mac) = host.mac else { continue };
            if let Some(client) = self.dhcp.get(&mac) {
                host.names
                    .learn(host.ip, NameSource::Dhcp, &client.hostname);
            }
            if let Some(name) = announced.get(&mac) {
                host.names.learn(host.ip, NameSource::Lldp, name);
            }
        }
    }

    /// Shows each service under the current name of its host.
    fn name_services(&mut self) {
        for service in self.services.values_mut() {
            if let Some(host) = self.hosts.get(&service.ip) {
                service.device = host.display_name();
            }
        }
    }

    /// Names the SDVoE devices no control server has named yet.
    fn name_sdvoe_devices(&mut self) {
        for device in self.sdvoe.values_mut().filter(|d| d.name.is_empty()) {
            let host = device.ip.and_then(|ip| self.hosts.get(&ip));
            device.name = host.and_then(|h| h.names.best()).unwrap_or_default().into();
        }
    }

    /// Measures the ST 2110 and IPMX streams in captured traffic, adds those
    /// only their traffic gives away and drops those not heard of any more.
    fn follow_media_streams(&mut self) {
        for ((destination, _), stream) in &mut self.media_streams {
            let group = self.multicast.get(destination);
            stream.bits_per_sec = group.map_or(0.0, |group| group.meter.bits_per_sec);
            let Some(group) = group.filter(|_| stream.bits_per_sec > 0.0) else {
                continue;
            };
            stream.last_seen = Instant::now();
            if stream.format.is_empty() {
                stream.content.clone_from(&group.content);
            }
        }
        self.media_streams
            .retain(|_, stream| stream.last_seen.elapsed() < MEDIA_STREAM_GONE);

        let video: Vec<_> = self
            .multicast
            .values()
            .filter(|group| group.content == media::LIKELY_VIDEO)
            .filter_map(|group| {
                let destination = SocketAddrV4::new(group.group?, group.port?);
                Some((destination, group.sources.first().copied()))
            })
            .collect();
        for (destination, source) in video {
            if self
                .media_streams
                .contains_key(&(*destination.ip(), destination.port()))
            {
                continue;
            }
            let stream = ingest::media_stream(self, Standard::St2110, destination, "Traffic");
            if let Some(stream) = stream {
                stream.content = media::LIKELY_VIDEO.to_string();
                stream.source = source;
            }
        }
    }

    /// Names what each multicast group carries, preferring announced SDP.
    fn describe_multicast(&mut self) {
        let sdvoe: BTreeSet<_> = self.sdvoe.values().filter_map(|d| d.ip).collect();
        for group in self.multicast.values_mut() {
            let same_group = || self.streams.values().filter(|s| s.group == group.group);
            let announced = same_group()
                .find(|s| s.port == group.port)
                .or_else(|| same_group().next());
            let described = self
                .media_streams
                .values()
                .find(|s| group.group == Some(*s.destination.ip()) || group.group == s.redundant);
            let media_port = described
                .filter(|s| group.group == Some(*s.destination.ip()))
                .map(|s| s.destination.port());
            // The known media port beats whichever port was seen first.
            group.port = announced.and_then(|s| s.port).or(media_port).or(group.port);
            let is_video =
                media::looks_like_video(group.meter.packets_per_sec, group.avg_payload());
            group.content = match (announced, described) {
                (Some(s), _) => format!(
                    "{} · {} ({})",
                    media::essence_from_sdp(&s.encoding),
                    s.format,
                    s.name
                ),
                (None, Some(s)) if !s.format.is_empty() => {
                    format!("{} · {} ({})", s.content, s.format, s.name)
                }
                _ if is_video && group.sources.iter().any(|ip| sdvoe.contains(ip)) => {
                    "SDVoE video".to_string()
                }
                _ if group.meter.packets == 0 => "IGMP membership only".to_string(),
                _ => media::guess(
                    group.protocol,
                    group.hint,
                    group.meter.packets_per_sec,
                    group.avg_payload(),
                ),
            };
        }
    }

    /// Marks the best grandmaster of each PTP version and domain, as the BMCA would.
    fn rank_ptp_masters(&mut self) {
        let mut best: BTreeMap<(Version, u8), (String, crate::protocols::ptp::GrandmasterInfo)> =
            BTreeMap::new();
        for clock in self.ptp.values().filter(|c| c.is_grandmaster()) {
            let gm = clock.grandmaster.clone().unwrap_or_default();
            let entry = best
                .entry((clock.version, clock.domain))
                .or_insert((clock.clock_id.clone(), gm.clone()));
            if gm.bmca_cmp(&entry.1).is_lt() {
                *entry = (clock.clock_id.clone(), gm);
            }
        }
        for clock in self.ptp.values_mut() {
            clock.best_master = best
                .get(&(clock.version, clock.domain))
                .is_some_and(|(id, _)| *id == clock.clock_id);
        }
    }

    /// Forgets everything discovered and returns it, so it can be restored.
    pub fn clear(&mut self) -> State {
        self.replace(State::default())
    }

    /// The streams of some protocols: those saved, those found on servers, the
    /// servers whose streams are unknown, and the streams in captured traffic.
    fn stream_table(
        &self,
        id: &'static str,
        title: &'static str,
        saved: &[SavedStream],
        has: impl Fn(&str) -> bool,
    ) -> Table {
        let now = Instant::now();
        let is_saved = |found: &FoundStream| {
            let mut saved = saved.iter();
            saved.any(|s| s.protocol == found.protocol && s.address == found.address)
        };
        let has_found = |protocol: &str, service: &Service| {
            let server = SocketAddrV4::new(service.ip, service.port);
            let mut found = self.found_streams.values();
            found.any(|s| s.protocol == protocol && s.server == server)
        };
        let found = self
            .found_streams
            .iter()
            .filter(|(_, stream)| has(stream.protocol) && !is_saved(stream));
        let listed = saved.iter().filter(|s| has(s.protocol));
        let listed = listed.map(|s| ((s.protocol, &s.address), s));
        let servers: Vec<_> = self
            .services
            .values()
            .flat_map(|service| {
                let protocols = service.streams.iter();
                let unknown = protocols.filter(|p| has(p) && !has_found(p, service));
                unknown.map(move |protocol| StreamServer { protocol, service })
            })
            .collect();
        let servers = servers
            .iter()
            .map(|s| ((s.protocol, s.service.ip, s.service.port), s));
        let traffic = self
            .live_streams
            .iter()
            .filter(|(_, stream)| has(stream.protocol));

        let mut table = Table::new(id, title, listed, now);
        table.rows.extend(Table::new(id, title, found, now).rows);
        let senders = self.stream_senders.iter();
        let senders = senders.filter(|(_, sender)| has(sender.protocol));
        table.rows.extend(Table::new(id, title, senders, now).rows);
        let callers = self.srt_callers.iter();
        let callers = callers.filter(|(_, caller)| has(live::SRT) && caller.is_waiting());
        table.rows.extend(Table::new(id, title, callers, now).rows);
        table.rows.extend(Table::new(id, title, servers, now).rows);
        table.rows.extend(Table::new(id, title, traffic, now).rows);
        table
    }

    /// Swaps in other results. The state of the packet capture stays.
    pub fn replace(&mut self, results: State) -> State {
        let mut old = std::mem::replace(self, results);
        self.capture_status = std::mem::take(&mut old.capture_status);
        self.capture_active = old.capture_active;
        self.watch.capture_since = old.watch.capture_since;
        old
    }
}

/// Shared, lock-protected inventory.
#[derive(Default)]
pub struct Inventory {
    state: Mutex<State>,
    /// Records the packets of one device; has its own lock, so decoding never holds up discovery.
    pub analyzer: Analyzer,
    /// Kept apart from the results, which can be cleared.
    pub saved_streams: SavedStreams,
    pub memory: Memory,
}

impl Inventory {
    /// Locks the inventory for reading or updating.
    pub fn lock(&self) -> MutexGuard<'_, State> {
        // A panicking worker must not take the whole UI down with it.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Convenience wrapper for logging from workers.
    pub fn log(&self, level: &'static str, message: impl Into<String>) {
        self.lock().log(level, message);
    }

    /// Writes down what is remembered of the networks scanned.
    pub fn write_memory(&self) {
        if let Err(problem) = self.memory.write() {
            self.log("Warning", problem);
        }
    }

    /// Renders every table for the user interface.
    pub fn tables(&self) -> Vec<Table> {
        let saved = self.saved_streams.list();
        let s = self.lock();
        let now = Instant::now();
        let vendor_tables = vendor::ALL.iter().map(|p| {
            let devices = s.vendors.iter().filter(|(_, d)| d.protocol == p.name);
            Table::new(p.id, p.name, devices, now)
        });
        let stream_tables = live::PROTOCOLS
            .iter()
            .map(|&(id, title, protocol)| s.stream_table(id, title, &saved, |of| of == protocol));
        let video = |protocol| {
            // A source can be known in several ways. The latest that tells its address counts.
            let mut sources: BTreeMap<_, &VideoSource> = BTreeMap::new();
            for source in s.video.values().filter(|v| v.protocol == protocol) {
                let listed = sources.entry(source.full_name()).or_insert(source);
                let rank = |s: &VideoSource| (s.ip.is_some(), s.last_seen);
                if rank(source) > rank(listed) {
                    *listed = source;
                }
            }
            sources.into_iter()
        };
        let media = |standard| {
            let streams = s.media_streams.iter();
            streams.filter(move |(_, stream)| stream.standard == standard)
        };
        let projectors: Vec<_> = s.projectors.iter().collect();
        let connections = s.connections.iter();
        let mut tables = vec![
            Table::new("issues", "Issues", s.issues.iter(), now),
            Table::new("changes", "Changes", s.changes.iter(), now),
            Table::new("hosts", "Devices", s.hosts.iter(), now),
            Table::new("services", "Services & Ports", s.services.iter(), now),
            Table::new("ndi", "NDI", video("NDI"), now),
            Table::new("stream-omt", "OMT Sources", video("OMT"), now),
            Table::new("dante", "Dante", s.dante.iter(), now),
            Table::new("nmos", "NMOS", s.nmos.iter(), now),
            Table::new("streams", "AES67 / SAP", s.streams.iter(), now),
            Table::new("st2110", "ST 2110 Streams", media(Standard::St2110), now),
            Table::new("ipmx", "IPMX Streams", media(Standard::Ipmx), now),
            Table::new("sdvoe", "SDVoE Devices", s.sdvoe.iter(), now),
            s.stream_table("live-streams", "Live Streams", &saved, |_| true),
            Table::new("ptp", "PTP Clocks", s.ptp.iter(), now),
            Table::new("artnet", "Art-Net", s.artnet.iter(), now),
            Table::new("sacn", "sACN", s.sacn.iter(), now),
            Table::new("universes", "DMX Universes", s.universes.iter(), now),
            Table::new(
                "projectors",
                "Projectors",
                projectors.iter().map(|p| (p.0, p)),
                now,
            ),
            Table::new("psn", "PosiStageNet", s.trackers.iter(), now),
            Table::new("ableton-link", "Ableton Link", s.link_peers.iter(), now),
            Table::new("oscquery", "OSCQuery", s.oscquery.iter(), now),
            Table::new("clx", "CLX Decks", s.clx_decks.iter(), now),
            Table::new("mdns", "mDNS Services", s.mdns.iter(), now),
            Table::new("lldp", "LLDP Neighbors", s.lldp.iter(), now),
            Table::new("dhcp", "DHCP", s.dhcp.iter(), now),
            Table::new("snmp", "SNMP Agents", s.snmp.iter(), now),
            Table::new("multicast", "Multicast", s.multicast.iter(), now),
            Table::new("vlans", "VLANs & Trunks", s.vlans.iter(), now),
            Table::new("protocols", "Protocols", s.protocols.iter(), now),
            Table::new(
                "connections",
                "Connections",
                connections.map(|c| (c.ends(), c)),
                now,
            ),
            Table::new(
                "events",
                "Activity",
                s.events.iter().map(|e| (e.id, e)),
                now,
            ),
        ];
        tables.extend(stream_tables);
        tables.extend(vendor_tables);
        tables
    }

    /// Devices on the network `ip`/`prefix`: the hosts found there, joined
    /// by MAC address with the DHCP clients asking for an address on it.
    pub fn network_table(&self, ip: Ipv4Addr, prefix: u8) -> Table {
        let s = self.lock();
        let mask = crate::util::netmask(prefix);
        let on_network = |a: Ipv4Addr| u32::from(a) & mask == u32::from(ip) & mask;
        let mut clients: BTreeMap<_, _> = s
            .dhcp
            .iter()
            .filter(|(_, c)| c.address.is_none_or(on_network))
            .collect();
        let mut devices: Vec<_> = s
            .hosts
            .values()
            .filter(|h| on_network(h.ip))
            .map(|h| {
                let client = h.mac.and_then(|mac| clients.remove(&mac));
                (h.ip.to_string(), NetworkDevice::new(Some(h), client))
            })
            .collect();
        devices.extend(
            clients
                .into_iter()
                .map(|(mac, c)| (hex_colon(mac), NetworkDevice::new(None, Some(c)))),
        );
        Table::new(
            "dhcp-network",
            "Devices on This Network",
            devices.iter().map(|(key, d)| (key, d)),
            Instant::now(),
        )
    }

    /// DHCP servers seen answering.
    pub fn dhcp_servers(&self) -> Vec<Ipv4Addr> {
        self.lock().watch.dhcp_servers.keys().copied().collect()
    }

    /// Current packet capture status message.
    pub fn capture_status(&self) -> String {
        self.lock().capture_status.clone()
    }
}

/// A rendered table.
#[derive(Debug, Clone, Serialize)]
pub struct Table {
    pub id: &'static str,
    pub title: &'static str,
    pub columns: &'static [&'static str],
    /// Whether rows of this table can have links, now or later.
    pub opens: bool,
    pub rows: Vec<TableRow>,
}

/// A rendered row.
#[derive(Debug, Clone, Serialize)]
pub struct TableRow {
    /// Identifies the record for as long as it is listed, whatever its cells say.
    pub key: String,
    pub cells: Vec<String>,
    pub highlight: bool,
    pub links: Vec<Link>,
}

impl Table {
    pub(crate) fn new<'a, K: Debug, R: Row + 'a>(
        id: &'static str,
        title: &'static str,
        records: impl Iterator<Item = (K, &'a R)>,
        now: Instant,
    ) -> Self {
        let rows = records
            .map(|(key, r)| TableRow {
                key: format!("{key:?}"),
                cells: r.cells(now),
                highlight: r.highlight(),
                links: r.links(),
            })
            .collect();
        Self {
            id,
            title,
            columns: R::COLUMNS,
            opens: R::OPENS,
            rows,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::ptp::GrandmasterInfo;

    fn clock(id: &str, priority1: u8) -> PtpClock {
        PtpClock {
            version: Version::V2,
            domain: 0,
            clock_id: id.into(),
            ip: None,
            is_master: true,
            grandmaster: Some(GrandmasterInfo {
                identity: id.into(),
                priority1,
                ..Default::default()
            }),
            sync_interval: None,
            best_master: false,
            last_seen: Instant::now(),
        }
    }

    #[test]
    fn ranks_best_master_per_domain() {
        let mut s = State::default();
        for (id, p1) in [("a", 128), ("b", 100)] {
            s.ptp.insert((Version::V2, 0, id.into()), clock(id, p1));
        }
        s.tick(1.0);
        assert!(!s.ptp[&(Version::V2, 0, "a".into())].best_master);
        assert!(s.ptp[&(Version::V2, 0, "b".into())].best_master);
    }

    #[test]
    fn rows_keep_their_key_while_cells_change() {
        let inventory = Inventory::default();
        let key = |inventory: &Inventory| {
            let tables = inventory.tables();
            let hosts = tables.iter().find(|t| t.id == "hosts").unwrap();
            hosts.rows[0].key.clone()
        };
        inventory.lock().host(OLD, "ARP");
        let before = key(&inventory);
        inventory.lock().host_mac(OLD, MAC, "ARP");
        assert_eq!(key(&inventory), before);
    }

    #[test]
    fn cleared_results_come_back() {
        let mut s = State::default();
        s.host(OLD, "ARP");
        let cleared = s.clear();
        s.capture_status = "Capturing".into();
        assert!(s.hosts.is_empty());
        s.replace(cleared);
        assert_eq!(addresses(&s), [OLD]);
        assert_eq!(s.capture_status, "Capturing");
    }

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const OLD: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);
    const NEW: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 6);

    /// Makes the host at `ip` look as if it was last heard from a minute ago.
    fn silence(s: &mut State, ip: Ipv4Addr) {
        let host = s.hosts.get_mut(&ip).unwrap();
        host.last_heard = Instant::now().checked_sub(Duration::from_secs(60));
    }

    fn addresses(s: &State) -> Vec<Ipv4Addr> {
        s.hosts.keys().copied().collect()
    }

    #[test]
    fn follows_a_device_to_its_new_address() {
        let mut s = State::default();
        s.host_mac(OLD, MAC, "ARP");
        s.name_host(OLD, NameSource::Mdns, "stagebox");
        s.dante.insert(
            "stagebox".into(),
            DanteDevice {
                name: "stagebox".into(),
                ip: Some(OLD),
                manufacturer: String::new(),
                model: String::new(),
                services: Default::default(),
                channels: Default::default(),
                last_seen: Instant::now(),
            },
        );
        s.snmp.insert(OLD, SnmpAgent::default());
        silence(&mut s, OLD);

        s.host_mac(NEW, MAC, "Traffic");
        assert_eq!(addresses(&s), [NEW]);
        assert_eq!(s.hosts[&NEW].names.best(), Some("stagebox"));
        assert_eq!(s.dante["stagebox"].ip, Some(NEW));
        assert!(s.snmp.is_empty());
        assert!(s.watch.address_conflicts.is_empty());
        assert_eq!(
            s.events[0].message,
            "stagebox moved from 10.0.0.5 to 10.0.0.6"
        );
    }

    #[test]
    fn keeps_both_addresses_of_a_device_heard_on_both() {
        let mut s = State::default();
        s.host_mac(OLD, MAC, "Traffic");
        s.host_mac(NEW, MAC, "Traffic");
        assert_eq!(addresses(&s), [OLD, NEW]);
    }

    #[test]
    fn stale_neighbor_cache_entries_do_not_bring_a_device_back() {
        let mut s = State::default();
        s.host_mac(OLD, MAC, "ARP");
        silence(&mut s, OLD);
        s.host(NEW, "mDNS");
        let cache = [(OLD, MAC), (NEW, MAC)];
        s.neighbor_cache(&cache, "ARP");
        assert_eq!(addresses(&s), [NEW]);
        s.neighbor_cache(&cache, "ARP");
        assert_eq!(addresses(&s), [NEW]);
        assert_eq!(s.hosts[&NEW].mac, Some(MAC));
    }

    #[test]
    fn neighbor_cache_alone_moves_a_device_once_it_drops_the_old_entry() {
        let mut s = State::default();
        s.neighbor_cache(&[(OLD, MAC)], "ARP");
        s.neighbor_cache(&[(OLD, MAC), (NEW, MAC)], "ARP");
        assert_eq!(addresses(&s), [OLD, NEW]);
        s.neighbor_cache(&[(NEW, MAC)], "ARP");
        assert_eq!(addresses(&s), [NEW]);
    }

    #[test]
    fn marks_hosts_not_heard_from_lately_offline() {
        let mut s = State::default();
        s.neighbor_cache(&[(OLD, MAC)], "ARP");
        s.host(NEW, "mDNS");
        for host in s.hosts.values_mut() {
            host.found = Instant::now() - 2 * Host::OFFLINE_AFTER;
        }
        s.heard(NEW);
        let status = |ip| s.hosts[&ip].cells(Instant::now())[4].clone();
        assert_eq!(
            (status(OLD), status(NEW)),
            ("Offline".into(), "Online".into())
        );
    }

    #[test]
    fn names_hosts_by_mac_and_services_by_host() {
        let mut s = State::default();
        s.host_mac(OLD, MAC, "ARP");
        s.dhcp.insert(MAC, dhcp_client(MAC, None, "Leased"));
        s.services.insert((OLD, 80), web_server(Vec::new()));
        s.tick(1.0);
        assert_eq!(s.hosts[&OLD].names.describe(), "dev (DHCP)");
        assert_eq!(s.services[&(OLD, 80)].device, "dev");
    }

    #[test]
    fn lists_a_source_known_in_several_ways_once() {
        let inventory = Inventory::default();
        let source = |ip| VideoSource {
            protocol: "OMT",
            name: "Cam".into(),
            machine: "studio".into(),
            ip,
            port: 6400,
            last_seen: Instant::now(),
        };
        let rows = || {
            let tables = inventory.tables();
            let table = tables.iter().find(|t| t.id == "stream-omt").unwrap();
            let rows = table.rows.iter();
            rows.map(|r| (r.key.clone(), r.cells[2].clone()))
                .collect::<Vec<_>>()
        };
        let list = |key: &str, ip| inventory.lock().list_video(key.into(), source(ip));
        list("omt-server/10.0.0.1/studio (cam)", None);
        let first = rows();
        assert_eq!(first.len(), 1);
        list(
            "studio (Cam)._omt._tcp.local.",
            Some(Ipv4Addr::new(10, 0, 0, 7)),
        );
        let both = rows();
        assert_eq!(both.len(), 1);
        assert_eq!(both[0].1, "10.0.0.7", "the one with an address");
        assert_eq!(both[0].0, first[0].0, "the row stays selected");
    }

    #[test]
    fn forgets_senders_that_tell_nothing_any_more() {
        let mut state = State::default();
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let now = Instant::now();
        let Some(long_ago) = now.checked_sub(SENDER_GONE) else {
            return; // the computer has just started
        };
        for (number, last_seen) in [(1, now), (2, long_ago)] {
            let sender = StreamSender {
                protocol: live::SRT,
                ip,
                name: String::new(),
                details: String::new(),
                last_seen,
            };
            state.stream_senders.insert((ip, number), sender);
        }
        state.tick(1.0);
        assert_eq!(state.stream_senders.keys().collect::<Vec<_>>(), [&(ip, 1)]);
    }

    #[test]
    fn lists_a_server_until_its_streams_are_found() {
        let mut s = State::default();
        s.services
            .insert((OLD, 80), web_server(vec![live::HLS, live::WEBRTC]));
        let listed = |s: &State| -> Vec<(String, String)> {
            let table = s.stream_table("live-streams", "", &[], |_| true);
            let rows = table.rows.into_iter();
            rows.map(|row| (row.cells[0].clone(), row.cells[4].clone()))
                .collect()
        };
        let unknown = |protocol: &str| (protocol.to_string(), String::new());
        assert_eq!(listed(&s), [unknown("HLS"), unknown("WebRTC")]);

        let server = SocketAddrV4::new(OLD, 80);
        let address = format!("http://{server}/live/encoder/index.m3u8");
        let stream = FoundStream {
            protocol: live::HLS,
            server,
            address: address.clone(),
            sample: Default::default(),
            last_seen: Instant::now(),
        };
        s.found_streams
            .insert((live::HLS, server, address.clone()), stream);
        assert_eq!(listed(&s), [("HLS".into(), address), unknown("WebRTC")]);
    }

    fn web_server(streams: Vec<&'static str>) -> Service {
        Service {
            ip: OLD,
            device: String::new(),
            port: 80,
            name: "HTTP",
            detail: String::new(),
            streams,
            last_seen: Instant::now(),
        }
    }

    fn dhcp_client(mac: [u8; 6], address: Option<Ipv4Addr>, state: &'static str) -> DhcpClient {
        DhcpClient {
            mac,
            hostname: "dev".into(),
            vendor: String::new(),
            last_message: "",
            address,
            server: None,
            state,
            last_seen: Instant::now(),
        }
    }

    #[test]
    fn renders_tables() {
        let inv = Inventory::default();
        inv.lock().host(Ipv4Addr::new(10, 0, 0, 1), "ARP");
        let hosts = inv.tables().into_iter().find(|t| t.id == "hosts").unwrap();
        assert_eq!(hosts.rows[0].cells[0], "10.0.0.1");
        assert_eq!(hosts.rows[0].cells.len(), hosts.columns.len());
    }

    #[test]
    fn lists_devices_on_a_network() {
        let inv = Inventory::default();
        {
            let mut s = inv.lock();
            s.host_mac(Ipv4Addr::new(10, 0, 0, 5), [1; 6], "ARP");
            s.host(Ipv4Addr::new(192, 168, 1, 5), "ARP");
            s.dhcp.insert(
                [1; 6],
                dhcp_client([1; 6], Some(Ipv4Addr::new(10, 0, 0, 5)), "Leased"),
            );
            s.dhcp.insert([2; 6], dhcp_client([2; 6], None, "Waiting"));
            s.dhcp.insert(
                [3; 6],
                dhcp_client([3; 6], Some(Ipv4Addr::new(172, 16, 0, 9)), "Leased"),
            );
        }
        let table = inv.network_table(Ipv4Addr::new(10, 0, 0, 1), 24);
        let rows: Vec<_> = table
            .rows
            .iter()
            .map(|r| (r.cells[0].as_str(), r.cells[3].as_str()))
            .collect();
        assert_eq!(rows, [("10.0.0.5", "Leased"), ("", "Waiting")]);
        assert!(table.rows[1].highlight);
    }
}
