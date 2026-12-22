//! STUN (RFC 8489) as used by ICE to open the paths of WebRTC sessions.

use crate::util::{be16, be32, bytes};
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use std::net::{Ipv4Addr, SocketAddrV4};

const MAGIC_COOKIE: u32 = 0x2112_a442;
const HEADER: usize = 20;
const BINDING_REQUEST: u16 = 0x0001;
const USERNAME: u16 = 0x0006;
const MESSAGE_INTEGRITY: u16 = 0x0008;
const ERROR_CODE: u16 = 0x0009;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const PRIORITY: u16 = 0x0024;
const USE_CANDIDATE: u16 = 0x0025;
const SOFTWARE: u16 = 0x8022;
const FINGERPRINT: u16 = 0x8028;
const ICE_CONTROLLED: u16 = 0x8029;
const ICE_CONTROLLING: u16 = 0x802a;

/// A decoded STUN message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub kind: u16,
    pub transaction: [u8; 12],
    pub username: Option<String>,
    pub software: Option<String>,
    /// The sender's address as the other side sees it.
    pub mapped: Option<SocketAddrV4>,
    pub error: Option<u16>,
    /// Sent by an ICE agent checking a path.
    pub ice: bool,
}

impl Message {
    pub fn is_request(&self) -> bool {
        self.kind & 0x0110 == 0
    }

    pub fn name(&self) -> &'static str {
        match self.kind {
            BINDING_REQUEST => "Binding request",
            0x0011 => "Binding indication",
            0x0101 => "Binding response",
            0x0111 => "Binding error",
            0x0003 => "Allocate request (TURN)",
            0x0103 => "Allocate response (TURN)",
            0x0113 => "Allocate error (TURN)",
            _ => "STUN message",
        }
    }
}

pub fn parse(p: &[u8]) -> Option<Message> {
    let (kind, length) = (be16(p, 0)?, usize::from(be16(p, 2)?));
    if kind >> 14 != 0 || be32(p, 4)? != MAGIC_COOKIE || length % 4 != 0 {
        return None;
    }
    let mut message = Message {
        kind,
        transaction: bytes(p, 8)?,
        ..Default::default()
    };
    let mut attributes = p.get(HEADER..HEADER + length)?;
    while let (Some(kind), Some(length)) = (be16(attributes, 0), be16(attributes, 2)) {
        let value = attributes.get(4..4 + usize::from(length))?;
        let text = || Some(String::from_utf8_lossy(value).into_owned());
        match kind {
            USERNAME => message.username = text(),
            SOFTWARE => message.software = text(),
            XOR_MAPPED_ADDRESS => message.mapped = unmask(value),
            ERROR_CODE => {
                message.error = bytes::<2>(value, 2)
                    .map(|[class, number]| u16::from(class & 7) * 100 + u16::from(number));
            }
            ICE_CONTROLLED | ICE_CONTROLLING => message.ice = true,
            _ => {}
        }
        let padded = 4 + usize::from(length).next_multiple_of(4);
        attributes = attributes.get(padded..).unwrap_or_default();
    }
    Some(message)
}

/// The IPv4 address of an XOR-MAPPED-ADDRESS attribute.
fn unmask(value: &[u8]) -> Option<SocketAddrV4> {
    if value.get(1) != Some(&1) {
        return None;
    }
    let port = be16(value, 2)? ^ (MAGIC_COOKIE >> 16) as u16;
    Some(SocketAddrV4::new(
        Ipv4Addr::from(be32(value, 4)? ^ MAGIC_COOKIE),
        port,
    ))
}

/// An ICE connectivity check from the controlling side, signed with the
/// `password` the other side gave out.
pub fn connectivity_check(transaction: [u8; 12], username: &str, password: &str) -> Vec<u8> {
    let mut packet = BINDING_REQUEST.to_be_bytes().to_vec();
    packet.extend([0, 0]);
    packet.extend(MAGIC_COOKIE.to_be_bytes());
    packet.extend(transaction);
    attribute(&mut packet, USERNAME, username.as_bytes());
    attribute(&mut packet, PRIORITY, &0x7eff_ffff_u32.to_be_bytes());
    attribute(&mut packet, ICE_CONTROLLING, &transaction[..8]);
    attribute(&mut packet, USE_CANDIDATE, &[]);
    // Both checksums cover a header that already counts their own attribute.
    set_length(&mut packet, 24);
    let mut mac =
        Hmac::<Sha1>::new_from_slice(password.as_bytes()).expect("HMAC takes keys of any length");
    mac.update(&packet);
    attribute(&mut packet, MESSAGE_INTEGRITY, &mac.finalize().into_bytes());
    set_length(&mut packet, 8);
    let fingerprint = crc32(&packet) ^ 0x5354_554e;
    attribute(&mut packet, FINGERPRINT, &fingerprint.to_be_bytes());
    packet
}

fn attribute(packet: &mut Vec<u8>, kind: u16, value: &[u8]) {
    packet.extend(kind.to_be_bytes());
    packet.extend((value.len() as u16).to_be_bytes());
    packet.extend(value);
    packet.resize(packet.len().next_multiple_of(4), 0);
    set_length(packet, 0);
}

/// Writes the length of the attributes, `more` bytes to come included.
fn set_length(packet: &mut [u8], more: usize) {
    let length = (packet.len() - HEADER + more) as u16;
    packet[2..4].copy_from_slice(&length.to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(u32::MAX, |crc, &byte| {
        (0..8).fold(crc ^ u32::from(byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & 0_u32.wrapping_sub(crc & 1))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_its_own_checks() {
        let packet = connectivity_check([7; 12], "them:us", "secret");
        let message = parse(&packet).unwrap();
        assert!(message.is_request() && message.ice);
        assert_eq!(message.username.as_deref(), Some("them:us"));
        assert_eq!(message.transaction, [7; 12]);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn unmasks_addresses() {
        // The address of the sample response in RFC 5769.
        let value = [0, 1, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43];
        assert_eq!(unmask(&value), Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn rejects_other_traffic() {
        assert_eq!(parse(&[0x80; 32]), None);
        let mut cut = connectivity_check([7; 12], "a:b", "c");
        cut.pop();
        assert_eq!(parse(&cut), None);
    }
}
