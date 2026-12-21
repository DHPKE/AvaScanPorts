//! Just enough DNS to describe mDNS, DNS and LLMNR messages, and to ask a
//! device for the name belonging to its address.

use crate::util::be16;
use std::net::Ipv4Addr;

/// UDP port and, for LLMNR, multicast group of the local-link name services.
pub const MDNS_PORT: u16 = 5353;
pub const LLMNR_PORT: u16 = 5355;
pub const LLMNR_GROUP: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);

/// Longest name read, and most compression pointers followed.
const MAX_NAME: usize = 255;
const MAX_JUMPS: usize = 8;
const HEADER: usize = 12;
const POINTER: u16 = 12;

/// The outline of a DNS message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub response: bool,
    pub questions: u16,
    pub answers: u16,
    /// Name and record type of the first question, or else the first answer.
    pub first: Option<(String, &'static str)>,
}

pub fn parse(buf: &[u8]) -> Option<Message> {
    let flags = be16(buf, 2)?;
    let (questions, answers) = (be16(buf, 4)?, be16(buf, 6)?);
    be16(buf, 10)?;
    let first =
        name(buf, HEADER).and_then(|(name, end)| Some((name, record_type(be16(buf, end)?))));
    Some(Message {
        response: flags & 0x8000 != 0,
        questions,
        answers,
        first: first.filter(|_| questions > 0 || answers > 0),
    })
}

/// The name a reverse lookup of `ip` asks for.
fn reverse_name(ip: Ipv4Addr) -> String {
    let [a, b, c, d] = ip.octets();
    format!("{d}.{c}.{b}.{a}.in-addr.arpa")
}

/// Asks for the name belonging to `ip`.
pub fn reverse_query(id: u16, ip: Ipv4Addr) -> Vec<u8> {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in reverse_name(ip).split('.') {
        packet.push(label.len() as u8);
        packet.extend(label.bytes());
    }
    packet.push(0);
    packet.extend(POINTER.to_be_bytes());
    packet.extend([0, 1]);
    packet
}

/// The name given to `ip` in the answer to the reverse query `id`.
pub fn reverse_answer(buf: &[u8], id: u16, ip: Ipv4Addr) -> Option<String> {
    let message = parse(buf).filter(|m| m.response)?;
    if be16(buf, 0)? != id {
        return None;
    }
    let mut offset = HEADER;
    for _ in 0..message.questions {
        offset = name(buf, offset)?.1 + 4; // Type and class follow the name.
    }
    for _ in 0..message.answers {
        let (owner, end) = name(buf, offset)?;
        // Type, class, TTL and data length come before the data.
        let data = end + 10;
        if be16(buf, end)? == POINTER && owner.eq_ignore_ascii_case(&reverse_name(ip)) {
            return name(buf, data).map(|(name, _)| name);
        }
        offset = data + usize::from(be16(buf, end + 8)?);
    }
    None
}

/// Reads the name at `offset`, returning it with the offset just past it.
fn name(buf: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = usize::from(*buf.get(offset)?);
        match len {
            0 => break,
            // A pointer to an earlier name, used to compress messages.
            0xc0.. => {
                end.get_or_insert(offset + 2);
                jumps += 1;
                if jumps > MAX_JUMPS {
                    return None;
                }
                offset = usize::from(be16(buf, offset)? & 0x3fff);
            }
            _ => {
                let label = buf.get(offset + 1..offset + 1 + len)?;
                if !name.is_empty() {
                    name.push('.');
                }
                name.push_str(&String::from_utf8_lossy(label));
                if name.len() > MAX_NAME {
                    return None;
                }
                offset += 1 + len;
            }
        }
    }
    Some((name, end.unwrap_or(offset + 1)))
}

fn record_type(code: u16) -> &'static str {
    match code {
        1 => "A",
        2 => "NS",
        5 => "CNAME",
        12 => "PTR",
        16 => "TXT",
        28 => "AAAA",
        33 => "SRV",
        47 => "NSEC",
        255 => "ANY",
        _ => "record",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_question() {
        let mut query = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x05_http\x04_tcp\x05local\x00\x00\x0c\x00\x01");
        let message = parse(&query).unwrap();
        assert!(!message.response);
        assert_eq!(message.first, Some(("_http._tcp.local".into(), "PTR")));
    }

    #[test]
    fn asks_for_and_reads_the_name_of_an_address() {
        let ip = Ipv4Addr::new(10, 0, 0, 5);
        let mut answer = reverse_query(9, ip);
        assert_eq!(
            parse(&answer).unwrap().first,
            Some(("5.0.0.10.in-addr.arpa".into(), "PTR"))
        );
        answer[2] = 0x84;
        answer[7] = 1;
        answer.extend([0xc0, 12, 0, 12, 0x80, 1, 0, 0, 0, 10, 0, 11]);
        answer.extend(b"\x03amp\x05local\x00");
        assert_eq!(reverse_answer(&answer, 9, ip).as_deref(), Some("amp.local"));
        assert_eq!(reverse_answer(&answer, 8, ip), None);
        assert_eq!(reverse_answer(&answer, 9, Ipv4Addr::new(10, 0, 0, 6)), None);
        for len in 0..answer.len() {
            assert_eq!(reverse_answer(&answer[..len], 9, ip), None);
        }
    }

    #[test]
    fn survives_pointer_loops_and_truncation() {
        let mut looping = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        looping.extend_from_slice(&[0xc0, 12, 0, 1]);
        assert_eq!(parse(&looping).unwrap().first, None);
        assert_eq!(parse(&looping[..11]), None);
        let cut = [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 9, b'a'];
        assert_eq!(parse(&cut).unwrap().first, None);
    }
}
