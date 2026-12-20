//! Q-SYS Discovery Protocol (QDP): Q-SYS cores and peripherals announce
//! themselves on Q-LAN with small XML documents.

use std::net::Ipv4Addr;

/// QDP UDP port.
pub const PORT: u16 = 2467;
/// QDP multicast group.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 23, 175);

/// A device announced over QDP.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Announcement {
    pub name: String,
    pub kind: String,
    pub lan_a: Option<Ipv4Addr>,
}

/// Parses a QDP announcement.
pub fn parse(buf: &[u8]) -> Option<Announcement> {
    let text = std::str::from_utf8(buf).ok()?;
    if !text.contains("<QDP") {
        return None;
    }
    Some(Announcement {
        name: tag(text, "name").unwrap_or_default(),
        kind: tag(text, "type")
            .or_else(|| tag(text, "platform"))
            .unwrap_or_default(),
        lan_a: tag(text, "lan_a_ip").and_then(|ip| ip.parse().ok()),
    })
}

fn tag(text: &str, name: &str) -> Option<String> {
    let start = text.find(&format!("<{name}>"))? + name.len() + 2;
    let end = start + text[start..].find(&format!("</{name}>"))?;
    Some(text[start..end].trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_announcement() {
        let xml = b"<QDP><device><ref>core</ref><name>Core-110f</name><type>lcqln</type>\
                    <lan_a_ip>10.0.0.10</lan_a_ip></device></QDP>";
        let a = parse(xml).unwrap();
        assert_eq!(a.name, "Core-110f");
        assert_eq!(a.kind, "lcqln");
        assert_eq!(a.lan_a, Some(Ipv4Addr::new(10, 0, 0, 10)));
        assert!(parse(b"hello").is_none());
    }
}
