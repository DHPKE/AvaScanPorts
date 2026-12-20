//! DHCP (RFC 2131 / 2132) message parsing and server reply encoding.

use crate::util::{be16, be32, c_string, ipv4};
use std::net::Ipv4Addr;

/// Port DHCP servers listen on.
pub const SERVER_PORT: u16 = 67;
/// Port DHCP clients listen on.
pub const CLIENT_PORT: u16 = 68;

const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const OPTIONS_OFFSET: usize = 240;
const MIN_PACKET_LEN: usize = 300;
const FLAG_BROADCAST: u16 = 0x8000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl MessageType {
    fn from_code(code: u8) -> Option<Self> {
        use MessageType::*;
        [Discover, Offer, Request, Decline, Ack, Nak, Release, Inform]
            .into_iter()
            .find(|t| *t as u8 == code)
    }

    pub fn name(self) -> &'static str {
        match self {
            MessageType::Discover => "Discover",
            MessageType::Offer => "Offer",
            MessageType::Request => "Request",
            MessageType::Decline => "Decline",
            MessageType::Ack => "Ack",
            MessageType::Nak => "Nak",
            MessageType::Release => "Release",
            MessageType::Inform => "Inform",
        }
    }
}

/// A decoded DHCP message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub kind: MessageType,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub mac: [u8; 6],
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub vendor_class: Option<String>,
}

/// Network settings handed to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub server: Ipv4Addr,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
    pub lease_secs: u32,
}

/// Parses a BOOTP packet carrying DHCP options.
pub fn parse(buf: &[u8]) -> Option<Message> {
    if buf.len() < OPTIONS_OFFSET || buf[1] != 1 || buf[2] != 6 || buf[236..240] != MAGIC_COOKIE {
        return None; // Not Ethernet, or plain BOOTP.
    }
    let mut kind = None;
    let mut msg = Message {
        kind: MessageType::Discover,
        xid: be32(buf, 4)?,
        flags: be16(buf, 10)?,
        ciaddr: ipv4(buf, 12)?,
        yiaddr: ipv4(buf, 16)?,
        mac: crate::util::bytes(buf, 28)?,
        requested_ip: None,
        server_id: None,
        hostname: None,
        vendor_class: None,
    };
    let mut options = &buf[OPTIONS_OFFSET..];
    while let Some((&code, rest)) = options.split_first() {
        match code {
            0 => options = rest,
            255 => break,
            _ => {
                let len = usize::from(*rest.first()?);
                let value = rest.get(1..1 + len)?;
                options = &rest[1 + len..];
                match code {
                    53 => kind = value.first().and_then(|&c| MessageType::from_code(c)),
                    50 => msg.requested_ip = ipv4(value, 0),
                    54 => msg.server_id = ipv4(value, 0),
                    12 => msg.hostname = Some(c_string(value, 0, value.len())),
                    60 => msg.vendor_class = Some(c_string(value, 0, value.len())),
                    _ => {}
                }
            }
        }
    }
    msg.kind = kind?;
    Some(msg)
}

/// Encodes a server reply (Offer, Ack or Nak) to `request`.
pub fn reply(request: &Message, kind: MessageType, address: Ipv4Addr, lease: &Lease) -> Vec<u8> {
    let mut p = vec![0u8; OPTIONS_OFFSET];
    p[0] = 2; // BOOTREPLY
    p[1] = 1;
    p[2] = 6;
    p[4..8].copy_from_slice(&request.xid.to_be_bytes());
    p[10..12].copy_from_slice(&(request.flags | FLAG_BROADCAST).to_be_bytes());
    if kind != MessageType::Nak {
        p[16..20].copy_from_slice(&address.octets());
        p[20..24].copy_from_slice(&lease.server.octets());
    }
    p[28..34].copy_from_slice(&request.mac);
    p[236..240].copy_from_slice(&MAGIC_COOKIE);

    let mut option = |code: u8, value: &[u8]| {
        p.push(code);
        p.push(value.len() as u8);
        p.extend_from_slice(value);
    };
    option(53, &[kind as u8]);
    option(54, &lease.server.octets());
    if kind != MessageType::Nak {
        let mask = crate::util::netmask(lease.prefix);
        option(51, &lease.lease_secs.to_be_bytes());
        option(58, &(lease.lease_secs / 2).to_be_bytes());
        option(59, &(lease.lease_secs / 8 * 7).to_be_bytes());
        option(1, &mask.to_be_bytes());
        if let Some(router) = lease.router {
            option(3, &router.octets());
        }
        if let Some(dns) = lease.dns {
            option(6, &dns.octets());
        }
    }
    p.push(255);
    p.resize(p.len().max(MIN_PACKET_LEN), 0);
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    fn discover() -> Vec<u8> {
        let mut p = vec![0u8; OPTIONS_OFFSET];
        p[0] = 1;
        p[1] = 1;
        p[2] = 6;
        p[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
        p[28..34].copy_from_slice(&[0, 0x1d, 0xc1, 1, 2, 3]);
        p[236..240].copy_from_slice(&MAGIC_COOKIE);
        p.extend_from_slice(&[
            53, 1, 1, 12, 4, b'd', b'i', b'o', b'1', 50, 4, 10, 0, 0, 50, 255,
        ]);
        p
    }

    #[test]
    fn parses_discover() {
        let m = parse(&discover()).unwrap();
        assert_eq!(m.kind, MessageType::Discover);
        assert_eq!(m.xid, 0xdead_beef);
        assert_eq!(m.mac, [0, 0x1d, 0xc1, 1, 2, 3]);
        assert_eq!(m.hostname.as_deref(), Some("dio1"));
        assert_eq!(m.requested_ip, Some(Ipv4Addr::new(10, 0, 0, 50)));
    }

    #[test]
    fn encodes_offer() {
        let request = parse(&discover()).unwrap();
        let lease = Lease {
            server: Ipv4Addr::new(10, 0, 0, 1),
            prefix: 24,
            router: None,
            dns: None,
            lease_secs: 3600,
        };
        let offer = parse(&reply(
            &request,
            MessageType::Offer,
            Ipv4Addr::new(10, 0, 0, 50),
            &lease,
        ))
        .unwrap();
        assert_eq!(offer.kind, MessageType::Offer);
        assert_eq!(offer.yiaddr, Ipv4Addr::new(10, 0, 0, 50));
        assert_eq!(offer.server_id, Some(lease.server));
        assert_eq!(offer.xid, request.xid);
    }
}
