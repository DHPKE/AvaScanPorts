//! Minimal SNMP (BER) encoding: v2c GET requests for the MIB-II system
//! group, and decoding of their responses and of traps.

/// SNMP agent UDP port.
pub const PORT: u16 = 161;
/// Longest community string a request is built with.
pub const MAX_COMMUNITY: usize = 255;
/// Bytes a BER long-form length may take.
const MAX_LENGTH_BYTES: usize = 4;

/// MIB-II `system` objects queried from every agent, with display labels.
pub const SYSTEM_OIDS: [(&str, &[u32]); 6] = [
    ("sysDescr", &[1, 3, 6, 1, 2, 1, 1, 1, 0]),
    ("sysObjectID", &[1, 3, 6, 1, 2, 1, 1, 2, 0]),
    ("sysUpTime", &[1, 3, 6, 1, 2, 1, 1, 3, 0]),
    ("sysContact", &[1, 3, 6, 1, 2, 1, 1, 4, 0]),
    ("sysName", &[1, 3, 6, 1, 2, 1, 1, 5, 0]),
    ("sysLocation", &[1, 3, 6, 1, 2, 1, 1, 6, 0]),
];

/// A decoded variable binding value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Text(String),
    Oid(String),
    Number(u64),
    Ticks(u64),
    Null,
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Text(t) | Value::Oid(t) => f.write_str(t),
            Value::Number(n) => write!(f, "{n}"),
            Value::Ticks(t) => f.write_str(&crate::util::timeticks(*t)),
            Value::Null => f.write_str("null"),
        }
    }
}

/// A received SNMP trap or inform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trap {
    pub version: &'static str,
    pub community: String,
    /// The trap's identity: the enterprise and trap numbers (v1) or `snmpTrapOID` (v2c).
    pub kind: String,
    pub bindings: Vec<(String, Value)>,
}

/// Decodes an SNMPv1 Trap, or an SNMPv2c Trap or Inform.
pub fn parse_trap(buf: &[u8]) -> Option<Trap> {
    const SNMP_TRAP_OID: &str = "1.3.6.1.6.3.1.1.4.1.0";
    let (_, message, _) = read_tlv(buf, 0x30)?;
    let (_, _, rest) = read_tlv(message, 0x02)?;
    let (_, community, rest) = read_tlv(rest, 0x04)?;
    let community = String::from_utf8_lossy(community).into_owned();
    let (tag, pdu, _) = read_any(rest)?;
    match tag {
        0xa4 => {
            let (_, enterprise, rest) = read_tlv(pdu, 0x06)?;
            let (_, _agent, rest) = read_tlv(rest, 0x40)?;
            let (_, generic, rest) = read_tlv(rest, 0x02)?;
            let (_, specific, rest) = read_tlv(rest, 0x02)?;
            let (_, _time, rest) = read_tlv(rest, 0x43)?;
            Some(Trap {
                version: "v1",
                community,
                kind: format!(
                    "{} generic {} specific {}",
                    decode_oid(enterprise),
                    decode_uint(generic),
                    decode_uint(specific)
                ),
                bindings: read_bindings(rest)?,
            })
        }
        0xa6 | 0xa7 => {
            let (_, _id, rest) = read_tlv(pdu, 0x02)?;
            let (_, _status, rest) = read_tlv(rest, 0x02)?;
            let (_, _index, rest) = read_tlv(rest, 0x02)?;
            let mut bindings = read_bindings(rest)?;
            let kind = bindings
                .iter()
                .position(|(oid, _)| oid == SNMP_TRAP_OID)
                .map(|i| bindings.remove(i).1.to_string())
                .unwrap_or_default();
            Some(Trap {
                version: if tag == 0xa6 { "v2c inform" } else { "v2c" },
                community,
                kind,
                bindings,
            })
        }
        _ => None,
    }
}

/// Encodes an SNMPv2c GetRequest for the given OIDs.
pub fn get_request(community: &str, request_id: i32, oids: &[&[u32]]) -> Vec<u8> {
    let varbinds: Vec<u8> = oids
        .iter()
        .flat_map(|oid| {
            tlv(
                0x30,
                &[tlv(0x06, &encode_oid(oid)), vec![0x05, 0x00]].concat(),
            )
        })
        .collect();
    let pdu = [
        tlv(0x02, &encode_int(i64::from(request_id))),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x30, &varbinds),
    ]
    .concat();
    let community = community.as_bytes();
    let message = [
        tlv(0x02, &[1]),
        tlv(0x04, &community[..community.len().min(MAX_COMMUNITY)]),
        tlv(0xa0, &pdu),
    ]
    .concat();
    tlv(0x30, &message)
}

/// Decodes a GetResponse into `(request_id, [(oid, value)])`.
pub fn parse_response(buf: &[u8]) -> Option<(i32, Vec<(String, Value)>)> {
    let (_, message, _) = read_tlv(buf, 0x30)?;
    let (_, _version, rest) = read_tlv(message, 0x02)?;
    let (_, _community, rest) = read_tlv(rest, 0x04)?;
    let (_, pdu, _) = read_tlv(rest, 0xa2)?;
    let (_, id, rest) = read_tlv(pdu, 0x02)?;
    let (_, _status, rest) = read_tlv(rest, 0x02)?;
    let (_, _index, rest) = read_tlv(rest, 0x02)?;
    Some((decode_uint(id) as i32, read_bindings(rest)?))
}

/// Decodes a variable binding list.
fn read_bindings(buf: &[u8]) -> Option<Vec<(String, Value)>> {
    let (_, mut list, _) = read_tlv(buf, 0x30)?;
    let mut bindings = Vec::new();
    while !list.is_empty() {
        let (_, bind, rest) = read_tlv(list, 0x30)?;
        list = rest;
        let (_, oid, rest) = read_tlv(bind, 0x06)?;
        let (tag, value, _) = read_any(rest)?;
        bindings.push((decode_oid(oid), decode_value(tag, value)));
    }
    Some(bindings)
}

/// Formats a dotted OID.
pub fn oid_string(oid: &[u32]) -> String {
    oid.iter().map(u32::to_string).collect::<Vec<_>>().join(".")
}

fn decode_value(tag: u8, v: &[u8]) -> Value {
    match tag {
        0x04 => Value::Text(
            String::from_utf8_lossy(v)
                .trim_end_matches('\0')
                .to_string(),
        ),
        0x06 => Value::Oid(decode_oid(v)),
        0x40 if v.len() == 4 => {
            Value::Text(std::net::Ipv4Addr::new(v[0], v[1], v[2], v[3]).to_string())
        }
        0x43 => Value::Ticks(decode_uint(v)),
        0x02 | 0x41 | 0x42 | 0x46 => Value::Number(decode_uint(v)),
        _ => Value::Null,
    }
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match value.len() {
        len @ 0..=0x7f => out.push(len as u8),
        len if len <= 0xff => out.extend_from_slice(&[0x81, len as u8]),
        len => out.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
    }
    out.extend_from_slice(value);
    out
}

fn read_any(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let first = *buf.get(1)?;
    let (len, header) = if first & 0x80 == 0 {
        (usize::from(first), 2)
    } else {
        // Long form: the length itself takes `n` bytes. No datagram needs more than four.
        let n = usize::from(first & 0x7f);
        if n > MAX_LENGTH_BYTES {
            return None;
        }
        let len = buf
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |acc, &b| acc << 8 | usize::from(b));
        (len, 2 + n)
    };
    let end = header.checked_add(len)?;
    Some((tag, buf.get(header..end)?, &buf[end..]))
}

fn read_tlv(buf: &[u8], expected: u8) -> Option<(u8, &[u8], &[u8])> {
    read_any(buf).filter(|(tag, _, _)| *tag == expected)
}

fn encode_int(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    bytes[start..].to_vec()
}

/// Decodes an unsigned integer; bytes beyond eight are dropped from the top.
fn decode_uint(v: &[u8]) -> u64 {
    v.iter().fold(0u64, |acc, &b| acc << 8 | u64::from(b))
}

fn encode_oid(oid: &[u32]) -> Vec<u8> {
    let mut out = vec![(oid[0] * 40 + oid[1]) as u8];
    for &arc in &oid[2..] {
        let mut chunk = vec![(arc & 0x7f) as u8];
        let mut rest = arc >> 7;
        while rest > 0 {
            chunk.insert(0, (rest & 0x7f) as u8 | 0x80);
            rest >>= 7;
        }
        out.extend(chunk);
    }
    out
}

fn decode_oid(v: &[u8]) -> String {
    let Some((&first, rest)) = v.split_first() else {
        return String::new();
    };
    let mut arcs = vec![u32::from(first / 40), u32::from(first % 40)];
    let mut acc = 0u32;
    for &b in rest {
        acc = acc << 7 | u32::from(b & 0x7f);
        if b & 0x80 == 0 {
            arcs.push(acc);
            acc = 0;
        }
    }
    oid_string(&arcs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_and_decodes_oids() {
        let oid = [1, 3, 6, 1, 4, 1, 300_000, 1];
        assert_eq!(decode_oid(&encode_oid(&oid)), "1.3.6.1.4.1.300000.1");
    }

    #[test]
    fn encodes_get_request() {
        let req = get_request("public", 1, &[SYSTEM_OIDS[0].1]);
        let expected = [
            0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xa0,
            0x19, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0e, 0x30, 0x0c,
            0x06, 0x08, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
        ];
        assert_eq!(req, expected);
    }

    #[test]
    fn parses_response() {
        let varbind = tlv(
            0x30,
            &[tlv(0x06, &encode_oid(SYSTEM_OIDS[4].1)), tlv(0x04, b"sw1")].concat(),
        );
        let pdu = [
            tlv(0x02, &[7]),
            tlv(0x02, &[0]),
            tlv(0x02, &[0]),
            tlv(0x30, &varbind),
        ]
        .concat();
        let msg = tlv(
            0x30,
            &[tlv(0x02, &[1]), tlv(0x04, b"public"), tlv(0xa2, &pdu)].concat(),
        );
        let (id, binds) = parse_response(&msg).unwrap();
        assert_eq!(id, 7);
        assert_eq!(
            binds,
            vec![("1.3.6.1.2.1.1.5.0".into(), Value::Text("sw1".into()))]
        );
    }

    #[test]
    fn rejects_lengths_past_the_buffer() {
        assert!(read_any(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 1]).is_none());
        assert!(read_any(&[0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]).is_none());
        assert!(read_any(&[0x30, 0xff]).is_none());
        assert!(parse_response(&[0x30, 0x82, 0xff, 0xff]).is_none());
        assert!(parse_trap(&[]).is_none());
    }

    #[test]
    fn parses_v2c_trap() {
        let bind =
            |oid: &[u32], value: Vec<u8>| tlv(0x30, &[tlv(0x06, &encode_oid(oid)), value].concat());
        let binds = [
            bind(
                &[1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0],
                tlv(0x06, &encode_oid(&[1, 3, 6, 1, 6, 3, 1, 1, 5, 3])),
            ),
            bind(&[1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 7], tlv(0x02, &[7])),
        ]
        .concat();
        let pdu = [
            tlv(0x02, &[1]),
            tlv(0x02, &[0]),
            tlv(0x02, &[0]),
            tlv(0x30, &binds),
        ]
        .concat();
        let msg = tlv(
            0x30,
            &[tlv(0x02, &[1]), tlv(0x04, b"public"), tlv(0xa7, &pdu)].concat(),
        );
        let trap = parse_trap(&msg).unwrap();
        assert_eq!(trap.kind, "1.3.6.1.6.3.1.1.5.3");
        assert_eq!(
            trap.bindings,
            vec![("1.3.6.1.2.1.2.2.1.1.7".into(), Value::Number(7))]
        );
    }
}
