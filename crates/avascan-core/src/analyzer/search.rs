//! Searching recorded packets: text in the decoded headers, text or raw
//! bytes in the packet itself.

use super::{dissect, Packet};
use serde::Deserialize;

/// Longest search text looked at.
const MAX_TEXT: usize = 128;

/// Which part of a packet a search looks at.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Scope {
    #[default]
    All,
    Headers,
    Payload,
}

/// What the user is looking for.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Query {
    /// Text, or bytes written as hex: `0x0800`, `01 00 5e` or `01:00:5e`.
    pub text: String,
    pub scope: Scope,
    /// Only packets that have something wrong with them.
    pub problems_only: bool,
}

/// A query prepared for matching many packets.
pub struct Matcher {
    /// Lowercase search text; empty matches everything.
    text: String,
    /// The bytes the text spells out, when it is written as hex.
    bytes: Option<Vec<u8>>,
    scope: Scope,
    problems_only: bool,
}

impl Matcher {
    pub fn new(query: &Query) -> Self {
        let text: String = query.text.trim().chars().take(MAX_TEXT).collect();
        Self {
            bytes: hex_bytes(&text),
            text: text.to_lowercase(),
            scope: query.scope,
            problems_only: query.problems_only,
        }
    }

    pub fn matches(&self, packet: &Packet) -> bool {
        if self.problems_only && packet.problems.is_empty() {
            return false;
        }
        if self.text.is_empty() {
            return true;
        }
        let split = packet.payload.min(packet.data.len());
        let (headers, payload) = packet.data.split_at(split);
        match self.scope {
            Scope::Headers => self.in_headers(packet, headers),
            Scope::Payload => self.in_bytes(payload),
            Scope::All => self.in_bytes(&packet.data) || self.in_headers(packet, &[]),
        }
    }

    /// Looks for the text, and the bytes it may spell out, in raw data.
    fn in_bytes(&self, data: &[u8]) -> bool {
        let text = self.text.as_bytes();
        data.windows(text.len())
            .any(|window| window.eq_ignore_ascii_case(text))
            || self.hex_in(data)
    }

    fn hex_in(&self, data: &[u8]) -> bool {
        self.bytes
            .as_ref()
            .is_some_and(|bytes| data.windows(bytes.len()).any(|window| window == bytes))
    }

    /// Looks for the text in the packet list line, the problems and every
    /// decoded header field, and for hex bytes in the raw `headers`.
    fn in_headers(&self, packet: &Packet, headers: &[u8]) -> bool {
        let contains = |text: &str| text.to_lowercase().contains(&self.text);
        let summary = &packet.summary;
        let info = (!summary.quotes_payload).then_some(summary.info.as_str());
        let listed = [&summary.source, &summary.destination, summary.protocol];
        if listed.into_iter().chain(info).any(contains)
            || packet.problems.iter().any(|problem| contains(problem))
            || self.hex_in(headers)
        {
            return true;
        }
        // Decoding is the slow part, so it comes last.
        dissect::dissect(&packet.data)
            .layers
            .iter()
            .flat_map(|layer| &layer.fields)
            .any(|field| contains(&format!("{}: {}", field.name, field.value)))
    }
}

/// Reads bytes written as hex: with a `0x` prefix, or as pairs of digits
/// separated by spaces, colons or dashes. Plain words are never hex.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let prefixed = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let digits = prefixed.unwrap_or(text);
    let separated = digits.contains([' ', ':', '-']);
    if !separated && (prefixed.is_none() || !digits.len().is_multiple_of(2)) {
        return None;
    }
    let pairs: Vec<&str> = if separated {
        digits
            .split([' ', ':', '-'])
            .filter(|pair| !pair.is_empty())
            .collect()
    } else {
        (0..digits.len())
            .step_by(2)
            .map(|i| digits.get(i..i + 2))
            .collect::<Option<_>>()?
    };
    let bytes: Option<Vec<u8>> = pairs
        .iter()
        .map(|pair| {
            (pair.len() == 2)
                .then(|| u8::from_str_radix(pair, 16).ok())
                .flatten()
        })
        .collect();
    bytes.filter(|bytes| !bytes.is_empty())
}

#[cfg(test)]
mod tests {
    use super::super::tests::udp_frame;
    use super::*;
    use std::time::Duration;

    fn packet(data: Vec<u8>, problems: &[&str]) -> Packet {
        let dissection = dissect::dissect(&data);
        Packet {
            id: 1,
            at: Duration::ZERO,
            wire_len: data.len() as u32,
            data: data.into(),
            summary: dissection.summary,
            payload: dissection.payload,
            problems: problems.iter().map(|p| p.to_string()).collect(),
        }
    }

    fn matches(packet: &Packet, text: &str, scope: Scope) -> bool {
        let query = Query {
            text: text.into(),
            scope,
            problems_only: false,
        };
        Matcher::new(&query).matches(packet)
    }

    #[test]
    fn reads_hex_patterns() {
        assert_eq!(hex_bytes("0x0800"), Some(vec![8, 0]));
        assert_eq!(hex_bytes("01 00 5e"), Some(vec![1, 0, 0x5e]));
        assert_eq!(hex_bytes("00:1d:c1"), Some(vec![0, 0x1d, 0xc1]));
        for text in ["face", "80", "0x123", "0xzz", "10.0.0.7", "a b", "é:é", ""] {
            assert_eq!(hex_bytes(text), None, "{text}");
        }
    }

    #[test]
    fn searches_headers_and_payload_apart() {
        let packet = packet(
            udp_frame([10, 0, 0, 9], 40_000, 40_001, b"Hello World"),
            &[],
        );
        assert!(matches(&packet, "hello", Scope::Payload));
        assert!(matches(&packet, "hello", Scope::All));
        assert!(!matches(&packet, "hello", Scope::Headers));
        assert!(matches(&packet, "10.0.0.9", Scope::Headers));
        assert!(matches(&packet, "destination port: 40001", Scope::Headers));
        assert!(matches(&packet, "DSCP: 46", Scope::All));
        assert!(!matches(&packet, "10.0.0.9", Scope::Payload));
        assert!(matches(&packet, "48 65 6c 6c 6f", Scope::Payload));
        assert!(matches(&packet, "00:1d:c1:01:02:03", Scope::Headers));
        assert!(!matches(&packet, "00:1d:c1:01:02:03", Scope::Payload));
        assert!(!matches(&packet, "goodbye", Scope::All));
    }

    #[test]
    fn narrows_to_problems() {
        let fine = packet(udp_frame([10, 0, 0, 9], 40_000, 40_001, b"x"), &[]);
        let broken = packet(
            udp_frame([10, 0, 0, 9], 40_000, 40_001, b"x"),
            &["RTP sequence gap: 2 packets lost"],
        );
        let query = Query {
            problems_only: true,
            ..Default::default()
        };
        let matcher = Matcher::new(&query);
        assert!(!matcher.matches(&fine));
        assert!(matcher.matches(&broken));
        assert!(matches(&broken, "sequence gap", Scope::Headers));
    }
}
