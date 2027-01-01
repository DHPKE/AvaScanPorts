//! What a device is called. Many devices have no hostname, so every name one
//! goes by is kept with where it came from, and the best one is shown.

use crate::records::Host;
use crate::util::hex_colon;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

/// Where a name came from, best first: names of the device itself, then
/// labels people gave it, then names of what runs on it, then what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum NameSource {
    ThisComputer,
    Lldp,
    Dns,
    Snmp,
    Mdns,
    NetBios,
    Llmnr,
    Dhcp,
    Dante,
    Nmos,
    Qsys,
    Sdvoe,
    PjLink,
    Upnp,
    Onvif,
    Bonjour,
    ArtNet,
    Ndi,
    Omt,
    Sacn,
    WebPage,
    Certificate,
    Model,
    /// What the device was called in an earlier scan.
    EarlierScan,
}

impl NameSource {
    pub fn label(self) -> &'static str {
        match self {
            Self::ThisComputer => "This computer",
            Self::Lldp => "LLDP",
            Self::Dns => "DNS",
            Self::Snmp => "SNMP",
            Self::Mdns => "mDNS",
            Self::NetBios => "NetBIOS",
            Self::Llmnr => "LLMNR",
            Self::Dhcp => "DHCP",
            Self::Dante => "Dante",
            Self::Nmos => "NMOS",
            Self::Qsys => "Q-SYS",
            Self::Sdvoe => "SDVoE",
            Self::PjLink => "PJLink",
            Self::Upnp => "UPnP",
            Self::Onvif => "ONVIF",
            Self::Bonjour => "Bonjour",
            Self::ArtNet => "Art-Net",
            Self::Ndi => "NDI",
            Self::Omt => "OMT",
            Self::Sacn => "sACN",
            Self::WebPage => "Web page",
            Self::Certificate => "Certificate",
            Self::Model => "Model",
            Self::EarlierScan => "Earlier scan",
        }
    }

    /// Whether this is the name of the computer itself. The others can be a
    /// model or a title, which several devices share.
    fn is_hostname(self) -> bool {
        matches!(
            self,
            Self::ThisComputer
                | Self::Lldp
                | Self::Dns
                | Self::Snmp
                | Self::Mdns
                | Self::NetBios
                | Self::Llmnr
                | Self::Dhcp
        )
    }

    /// Whether one device can use several of these names at once. The first
    /// one then stays, so the name shown does not keep changing.
    fn is_shared(self) -> bool {
        matches!(
            self,
            Self::Bonjour
                | Self::ArtNet
                | Self::Ndi
                | Self::Omt
                | Self::Sacn
                | Self::WebPage
                | Self::Certificate
                | Self::Model
        )
    }
}

/// The names one device goes by.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names(BTreeMap<NameSource, String>);

impl Names {
    /// Keeps `name` if it tells the device at `ip` apart from others.
    pub fn learn(&mut self, ip: Ipv4Addr, source: NameSource, name: &str) {
        if source.is_shared() && self.0.contains_key(&source) {
            return;
        }
        let name = tidy(name);
        if identifies(&name, ip) {
            self.0.insert(source, name);
        }
    }

    pub fn best(&self) -> Option<&str> {
        self.0.values().next().map(String::as_str)
    }

    /// Whether both have a computer name in common.
    pub fn same_device(&self, other: &Names) -> bool {
        let own = |names: &Names| -> Vec<String> {
            let names = names.0.iter();
            let names = names.filter(|(source, _)| source.is_hostname());
            names.map(|(_, name)| name.to_lowercase()).collect()
        };
        let known = own(other);
        own(self).iter().any(|name| known.contains(name))
    }

    /// Every distinct name with its sources, e.g. `stagebox (mDNS, Dante)`.
    pub fn describe(&self) -> String {
        let mut distinct: Vec<(&str, Vec<&str>)> = Vec::new();
        for (source, name) in &self.0 {
            match distinct
                .iter_mut()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
            {
                Some((_, sources)) => sources.push(source.label()),
                None => distinct.push((name, vec![source.label()])),
            }
        }
        distinct
            .iter()
            .map(|(name, sources)| format!("{name} ({})", sources.join(", ")))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// The best of these names, as those of an earlier scan.
    pub fn remembered(&self) -> Self {
        let best = self
            .best()
            .map(|name| (NameSource::EarlierScan, name.into()));
        Self(best.into_iter().collect())
    }

    /// Drops the name from an earlier scan: another device has the address now.
    pub fn forget_earlier(&mut self) {
        self.0.remove(&NameSource::EarlierScan);
    }

    /// The old name of a device whose names are `now`, if one source calls it
    /// something else than before. The DNS name belongs to the address.
    pub fn renamed(&self, now: &Names) -> Option<&str> {
        let own = |source: &NameSource| {
            !source.is_shared() && !matches!(source, NameSource::Dns | NameSource::EarlierScan)
        };
        let mut before = self.0.iter().filter(|(source, _)| own(source));
        let changed = before.find(|(source, old)| {
            let new = now.0.get(source);
            new.is_some_and(|new| !new.eq_ignore_ascii_case(old))
        });
        changed.map(|(_, old)| old.as_str())
    }

    /// Takes over the names a device had at its previous address, except the
    /// DNS name, which belongs to the address.
    pub fn inherit(&mut self, mut previous: Names) {
        previous.0.remove(&NameSource::Dns);
        previous.0.append(&mut self.0);
        *self = previous;
    }
}

impl Host {
    /// The best name known, or else who made the device.
    pub fn display_name(&self) -> String {
        match self.names.best() {
            Some(name) => name.to_string(),
            None => self
                .mac
                .and_then(manufacturer)
                .map(|maker| format!("{} device", without_legal_form(maker)))
                .unwrap_or_default(),
        }
    }

    /// Who made the device's network port. Phones and computers may use a
    /// made-up MAC address instead, which names nobody.
    pub fn manufacturer(&self) -> &'static str {
        const LOCALLY_ADMINISTERED: u8 = 0x02;
        match self.mac {
            Some(mac) => manufacturer(mac).unwrap_or(if mac[0] & LOCALLY_ADMINISTERED != 0 {
                "Private MAC address"
            } else {
                ""
            }),
            None => "",
        }
    }
}

/// The owner of the MAC address block in the IEEE registry.
fn manufacturer(mac: [u8; 6]) -> Option<&'static str> {
    oui_data::lookup(&hex_colon(&mac))
        .map(|block| block.organization())
        .filter(|name| !name.is_empty() && *name != "Private")
}

/// A company name without what follows the name itself: `Apple, Inc.` is `Apple`.
pub fn without_legal_form(company: &str) -> &str {
    const LEGAL_FORMS: &[&str] = &[
        "inc",
        "corp",
        "corporation",
        "co",
        "company",
        "ltd",
        "limited",
        "llc",
        "gmbh",
        "ag",
        "pty",
        "bv",
        "ab",
        "sa",
        "spa",
        "srl",
    ];
    let is_legal_form = |word: &str| {
        let letters = word
            .split(['.', ','])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        LEGAL_FORMS.contains(&letters.as_str())
    };
    company
        .match_indices(' ')
        .find(|(at, _)| {
            let next = company[at + 1..].split(' ').next();
            next.is_some_and(is_legal_form)
        })
        .map_or(company, |(at, _)| &company[..at])
        .trim_end_matches([',', ' '])
}

/// Drops the `.local` domain, control characters and surplus space.
fn tidy(name: &str) -> String {
    let printable = name.replace(char::is_control, " ");
    let words = printable.split_whitespace().collect::<Vec<_>>().join(" ");
    let name = words.trim_end_matches('.');
    crate::limits::text(name.strip_suffix(".local").unwrap_or(name))
}

/// Whether `name` stands for no name at all. An address does too: devices
/// come with certificates for the one they had in the factory.
pub fn is_placeholder(name: &str) -> bool {
    const PLACEHOLDERS: &[&str] = &[
        "localhost",
        "localhost.localdomain",
        "(none)",
        "none",
        "unknown",
        "default",
    ];
    name.is_empty()
        || name.parse::<IpAddr>().is_ok()
        || PLACEHOLDERS.contains(&name.to_ascii_lowercase().as_str())
}

/// Whether `name` says anything about the device: placeholders, serial
/// numbers and names made from the address do not.
fn identifies(name: &str, ip: Ipv4Addr) -> bool {
    /// Shortest run of hex digits taken for a MAC address or UUID.
    const SERIAL_DIGITS: usize = 12;
    let address = ip.to_string();
    let digits: String = name.chars().filter(|c| !"-:_ ".contains(*c)).collect();
    let is_serial = digits.len() >= SERIAL_DIGITS && digits.chars().all(|c| c.is_ascii_hexdigit());
    !is_placeholder(name)
        && !is_serial
        && !name.contains(&address)
        && !name.contains(&address.replace('.', "-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

    fn names(known: &[(NameSource, &str)]) -> Names {
        let mut names = Names::default();
        for (source, name) in known {
            names.learn(IP, *source, name);
        }
        names
    }

    #[test]
    fn prefers_the_best_source_and_lists_all() {
        let names = names(&[
            (NameSource::WebPage, "Yamaha CL5"),
            (NameSource::Dante, "Stagebox"),
            (NameSource::Mdns, "stagebox.local."),
        ]);
        assert_eq!(names.best(), Some("stagebox"));
        assert_eq!(
            names.describe(),
            "stagebox (mDNS, Dante), Yamaha CL5 (Web page)"
        );
    }

    #[test]
    fn follows_renames_but_keeps_one_of_several_shared_names() {
        let renamed = names(&[(NameSource::Dante, "Old"), (NameSource::Dante, "New")]);
        assert_eq!(renamed.best(), Some("New"));
        let shared = names(&[(NameSource::Sacn, "Desk A"), (NameSource::Sacn, "Desk B")]);
        assert_eq!(shared.best(), Some("Desk A"));
    }

    #[test]
    fn ignores_names_that_identify_nothing() {
        for name in [
            "",
            "10.0.0.5",
            "0.0.0.0",
            "host-10-0-0-5.lan",
            "localhost",
            "(none)",
            "001dc14a0b21",
            "5f2c1b9e-8a3d-4c55-9f10-2b7d6a1c3e4f.local",
        ] {
            assert_eq!(names(&[(NameSource::Dns, name)]).best(), None, "{name}");
        }
    }

    #[test]
    fn shortens_company_names() {
        for (company, short) in [
            ("Apple, Inc.", "Apple"),
            ("Yamaha Corporation", "Yamaha"),
            ("Hon Hai Precision Ind. Co.,Ltd.", "Hon Hai Precision Ind."),
            ("Cisco Systems, Inc", "Cisco Systems"),
            ("Raspberry Pi Trading Ltd", "Raspberry Pi Trading"),
            ("Sonos", "Sonos"),
        ] {
            assert_eq!(without_legal_form(company), short);
        }
    }

    #[test]
    fn falls_back_to_the_manufacturer() {
        let mut host = Host::new(IP);
        assert_eq!(host.display_name(), "");
        host.mac = Some([0x00, 0x1d, 0xc1, 1, 2, 3]);
        assert!(host.manufacturer().contains("Audinate"));
        assert_eq!(host.display_name(), "Audinate device");
        host.mac = Some([0x06, 0, 0, 1, 2, 3]);
        assert_eq!(host.manufacturer(), "Private MAC address");
        assert_eq!(host.display_name(), "");
    }
}
