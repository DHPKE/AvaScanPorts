//! SSDP, the discovery part of UPnP: devices answer a search with the
//! address of an XML document describing them.

use crate::util::xml_text;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const PORT: u16 = 1900;
pub const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);

/// Asks every device to answer within two seconds.
pub const SEARCH: &str = "M-SEARCH * HTTP/1.1\r\n\
    HOST: 239.255.255.250:1900\r\n\
    MAN: \"ssdp:discover\"\r\n\
    MX: 2\r\n\
    ST: upnp:rootdevice\r\n\r\n";

/// Where the device at `ip` says its description is. Addresses of anything
/// but the device itself are not returned.
pub fn description_url(answer: &[u8], ip: Ipv4Addr) -> Option<String> {
    let url = std::str::from_utf8(answer)
        .ok()?
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(header, _)| header.eq_ignore_ascii_case("location"))
        .map(|(_, value)| value.trim())?;
    let host = url.strip_prefix("http://")?.split('/').next()?;
    let address = host
        .parse::<SocketAddrV4>()
        .map(|a| *a.ip())
        .or_else(|_| host.parse())
        .ok()?;
    (address == ip).then(|| url.to_string())
}

/// The names in a device description, best last: its model, then what its owner called it.
pub fn names(description: &str) -> impl Iterator<Item = String> + '_ {
    ["modelName", "friendlyName"]
        .into_iter()
        .filter_map(|tag| xml_text(description, tag))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 5);

    #[test]
    fn reads_the_description_address() {
        let answer = |url: &str| format!("HTTP/1.1 200 OK\r\nST: x\r\nLocation: {url}\r\n\r\n");
        let url = |u: &str| description_url(answer(u).as_bytes(), IP);
        let own = "http://10.0.0.5:1400/xml/device.xml";
        assert_eq!(url(own).as_deref(), Some(own));
        assert!(url("http://10.0.0.5/d.xml").is_some());
        for other in [
            "http://10.0.0.6/d.xml",
            "http://10.0.0.5@example.com/d.xml",
            "https://10.0.0.5/d.xml",
            "",
        ] {
            assert_eq!(url(other), None, "{other}");
        }
    }

    #[test]
    fn reads_names_from_the_description() {
        let xml = "<device><friendlyName>Ann&apos;s TV &amp; Radio</friendlyName>\
                   <modelName>OLED55</modelName></device>";
        assert_eq!(
            names(xml).collect::<Vec<_>>(),
            ["OLED55", "Ann's TV & Radio"]
        );
    }
}
