//! IEEE 802.1AB Link Layer Discovery Protocol.

use crate::util::{be16, hex_colon};
use std::net::Ipv4Addr;

/// LLDP ethertype.
pub const ETHERTYPE: u16 = 0x88cc;
/// VLAN ids are twelve bits wide.
const VLAN_ID_MASK: u16 = 0x0fff;

/// A neighbor as advertised in one LLDPDU.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Neighbor {
    pub chassis_id: String,
    pub port_id: String,
    pub ttl: u16,
    pub port_description: String,
    pub system_name: String,
    pub system_description: String,
    pub capabilities: Vec<&'static str>,
    pub management_ip: Option<Ipv4Addr>,
    pub port_vlan: Option<u16>,
    pub vlans: Vec<(u16, String)>,
}

/// Parses an LLDPDU (the Ethernet payload after the ethertype).
pub fn parse(mut buf: &[u8]) -> Option<Neighbor> {
    let mut n = Neighbor::default();
    while buf.len() >= 2 {
        let header = be16(buf, 0)?;
        let (kind, len) = (header >> 9, usize::from(header & 0x01ff));
        let value = buf.get(2..2 + len)?;
        buf = &buf[2 + len..];
        match kind {
            0 => break,
            1 => n.chassis_id = id_value(value),
            2 => n.port_id = id_value(value),
            3 => n.ttl = be16(value, 0)?,
            4 => n.port_description = text(value),
            5 => n.system_name = text(value),
            6 => n.system_description = text(value),
            7 => n.capabilities = capabilities(be16(value, 2)?),
            8 => n.management_ip = management_ip(value).or(n.management_ip),
            127 => org_specific(&mut n, value),
            _ => {}
        }
    }
    (!n.chassis_id.is_empty()).then_some(n)
}

fn text(v: &[u8]) -> String {
    String::from_utf8_lossy(v)
        .trim_end_matches('\0')
        .trim()
        .to_string()
}

/// Chassis and port IDs: a subtype byte followed by a MAC, address or text.
fn id_value(v: &[u8]) -> String {
    match (v.first(), v.len()) {
        (Some(3 | 4), 7) => hex_colon(&v[1..]),
        (Some(5), 7) if v[1] == 1 => Ipv4Addr::new(v[3], v[4], v[5], v[6]).to_string(),
        (Some(_), _) => text(&v[1..]),
        (None, _) => String::new(),
    }
}

fn capabilities(enabled: u16) -> Vec<&'static str> {
    const NAMES: [&str; 8] = [
        "Other",
        "Repeater",
        "Bridge",
        "WLAN AP",
        "Router",
        "Telephone",
        "DOCSIS",
        "Station",
    ];
    NAMES
        .iter()
        .enumerate()
        .filter(|(bit, _)| enabled & (1 << bit) != 0)
        .map(|(_, name)| *name)
        .collect()
}

fn management_ip(v: &[u8]) -> Option<Ipv4Addr> {
    // Address string length (including the subtype), then subtype 1 = IPv4.
    match v {
        [5, 1, a, b, c, d, ..] => Some(Ipv4Addr::new(*a, *b, *c, *d)),
        _ => None,
    }
}

fn org_specific(n: &mut Neighbor, v: &[u8]) {
    const IEEE_802_1: &[u8] = &[0x00, 0x80, 0xc2];
    if v.len() < 4 || &v[..3] != IEEE_802_1 {
        return;
    }
    let vlan_id = be16(v, 4).map(|id| id & VLAN_ID_MASK);
    match v[3] {
        1 => n.port_vlan = vlan_id,
        3 => {
            if let (Some(vid), Some(&len)) = (vlan_id, v.get(6)) {
                let name = v.get(7..7 + usize::from(len)).map(text).unwrap_or_default();
                n.vlans.push((vid, name));
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlv(kind: u16, value: &[u8]) -> Vec<u8> {
        let mut t = ((kind << 9) | value.len() as u16).to_be_bytes().to_vec();
        t.extend_from_slice(value);
        t
    }

    #[test]
    fn parses_neighbor() {
        let mut p = Vec::new();
        p.extend(tlv(1, &[4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]));
        p.extend(tlv(2, b"\x05Gi1/0/1"));
        p.extend(tlv(3, &[0, 120]));
        p.extend(tlv(5, b"core-sw"));
        p.extend(tlv(7, &[0, 0x14, 0, 0x14]));
        p.extend(tlv(8, &[5, 1, 10, 0, 0, 1, 2, 0, 0, 0, 1, 0]));
        p.extend(tlv(127, &[0x00, 0x80, 0xc2, 1, 0, 10]));
        p.extend(tlv(
            127,
            &[0x00, 0x80, 0xc2, 3, 0, 20, 5, b'a', b'u', b'd', b'i', b'o'],
        ));
        p.extend(tlv(0, &[]));
        let n = parse(&p).unwrap();
        assert_eq!(n.chassis_id, "00:11:22:33:44:55");
        assert_eq!(n.port_id, "Gi1/0/1");
        assert_eq!(n.system_name, "core-sw");
        assert_eq!(n.capabilities, vec!["Bridge", "Router"]);
        assert_eq!(n.management_ip, Some(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(n.port_vlan, Some(10));
        assert_eq!(n.vlans, vec![(20, "audio".to_string())]);
    }

    #[test]
    fn survives_truncated_tlvs() {
        let chassis = tlv(1, &[4, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        for management in [&[5u8, 1][..], &[5, 1, 10, 0, 0], &[]] {
            let frame = [chassis.clone(), tlv(8, management)].concat();
            assert_eq!(parse(&frame).unwrap().management_ip, None);
        }
        let frame = [chassis, tlv(127, &[0x00, 0x80, 0xc2, 3, 0, 20, 200, b'a'])].concat();
        assert_eq!(parse(&frame).unwrap().vlans, vec![(20, String::new())]);
    }
}
