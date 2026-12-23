//! NetBIOS node status: asks a Windows or Samba computer for its names.

use crate::util::{be16, c_string};

pub const PORT: u16 = 137;

const HEADER: usize = 12;
/// An encoded name with its length byte and terminator, then type and class.
const QUESTION: usize = 34 + 4;
/// The answer up to its list of names: the question, TTL and data length.
const ANSWER: usize = QUESTION + 6;
/// A name in the list: 15 characters, a suffix giving its use, and flags.
const ENTRY: usize = 18;
const NODE_STATUS: u16 = 0x21;
const RESPONSE: u16 = 0x8000;
const GROUP_NAME: u16 = 0x8000;
const WORKSTATION: u8 = 0x00;

/// Asks for every name the receiver uses.
pub fn status_request(id: u16) -> Vec<u8> {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    // The wildcard name "*", padded with zeros, each half-byte sent as a letter from "A".
    packet.push(32);
    packet.extend(b"CK");
    packet.extend([b'A'; 30]);
    packet.push(0);
    packet.extend(NODE_STATUS.to_be_bytes());
    packet.extend([0, 1]);
    packet
}

/// The computer name in the answer to the request `id`.
pub fn computer_name(buf: &[u8], id: u16) -> Option<String> {
    if be16(buf, 0)? != id
        || be16(buf, 2)? & RESPONSE == 0
        || be16(buf, HEADER + 34)? != NODE_STATUS
    {
        return None;
    }
    let names = buf.get(HEADER + ANSWER..)?;
    let (&count, names) = names.split_first()?;
    names
        .as_chunks::<ENTRY>()
        .0
        .iter()
        .take(usize::from(count))
        .find(|entry| {
            entry[15] == WORKSTATION && be16(*entry, 16).is_some_and(|f| f & GROUP_NAME == 0)
        })
        .map(|entry| c_string(entry, 0, 15))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(entries: &[(&str, u8, u16)]) -> Vec<u8> {
        let mut packet = status_request(7);
        packet[2] = 0x84;
        packet.extend([0; 6]);
        packet.push(entries.len() as u8);
        for (name, suffix, flags) in entries {
            packet.extend(format!("{name:<15}").bytes());
            packet.push(*suffix);
            packet.extend(flags.to_be_bytes());
        }
        packet
    }

    #[test]
    fn finds_the_computer_name() {
        let packet = answer(&[
            ("WORKGROUP", 0x00, 0x8400),
            ("FOH-PC", 0x20, 0x0400),
            ("FOH-PC", 0x00, 0x0400),
        ]);
        assert_eq!(computer_name(&packet, 7).as_deref(), Some("FOH-PC"));
        assert_eq!(computer_name(&packet, 8), None);
    }

    #[test]
    fn survives_truncation_and_its_own_request() {
        let packet = answer(&[("FOH-PC", 0x00, 0x0400)]);
        for len in 0..packet.len() {
            assert_eq!(computer_name(&packet[..len], 7), None);
        }
        assert_eq!(computer_name(&status_request(7), 7), None);
    }
}
