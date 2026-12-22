//! CLX: DJ software sends the state of its decks as a type byte followed by
//! a MessagePack map, several dozen times per second.

use crate::limits;
use crate::util::bytes;
use std::net::Ipv4Addr;

/// Default UDP port.
pub const PORT: u16 = 3650;
/// Default multicast group; senders may also broadcast.
pub const GROUP: Ipv4Addr = Ipv4Addr::new(239, 0, 0, 1);

const DECK: u8 = 1;
const META: u8 = 2;
const RESYNC: u8 = 9;
/// Maps and lists inside each other are followed this deep.
const MAX_DEPTH: usize = 8;

/// Asks senders to repeat what they send only on change, such as track titles.
pub const RESYNC_REQUEST: [u8; 1] = [RESYNC];

/// What a packet says about one deck. Playback and track data come separately.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Deck {
    pub number: u8,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub bpm: Option<f64>,
    /// Seconds into the track.
    pub position: Option<f64>,
    /// Seconds the track lasts.
    pub length: Option<f64>,
}

impl Deck {
    /// Takes over what `news` says, keeping everything it does not mention.
    pub fn update(&mut self, news: Deck) {
        *self = Deck {
            number: news.number,
            title: news.title.or(self.title.take()),
            artist: news.artist.or(self.artist.take()),
            bpm: news.bpm.or(self.bpm),
            position: news.position.or(self.position),
            length: news.length.or(self.length),
        };
    }
}

/// Parses a deck or track packet; other packets describe no deck.
pub fn parse(buf: &[u8]) -> Option<Deck> {
    let (&kind, mut rest) = buf.split_first()?;
    if !matches!(kind, DECK | META) {
        return None;
    }
    let mut deck = Deck::default();
    for _ in 0..map_length(&mut rest)? {
        let key = read_value(&mut rest, MAX_DEPTH)?;
        let value = read_value(&mut rest, MAX_DEPTH)?;
        let Value::Text(key) = key else { continue };
        match (key.as_str(), value) {
            ("Deck", Value::Number(n)) => deck.number = n as u8,
            ("Title", Value::Text(t)) => deck.title = Some(t),
            ("Artist", Value::Text(t)) => deck.artist = Some(t),
            ("BPM", Value::Number(n)) => deck.bpm = Some(n),
            ("Position", Value::Number(n)) => deck.position = Some(n),
            ("Length", Value::Number(n)) => deck.length = Some(n),
            _ => {}
        }
    }
    (deck.number > 0).then_some(deck)
}

/// A MessagePack value, as far as decks need it.
enum Value {
    Number(f64),
    Text(String),
    Other,
}

fn take<'a>(buf: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (taken, rest) = (buf.get(..len)?, &buf[len..]);
    *buf = rest;
    Some(taken)
}

/// Reads a big-endian unsigned number of `size` bytes.
fn unsigned(buf: &mut &[u8], size: usize) -> Option<u64> {
    let number = take(buf, size)?;
    Some(number.iter().fold(0, |n, b| n << 8 | u64::from(*b)))
}

fn length(buf: &mut &[u8], size: usize) -> Option<usize> {
    usize::try_from(unsigned(buf, size)?).ok()
}

fn map_length(buf: &mut &[u8]) -> Option<usize> {
    match unsigned(buf, 1)? {
        n @ 0x80..=0x8f => Some(n as usize & 0x0f),
        0xde => length(buf, 2),
        0xdf => length(buf, 4),
        _ => None,
    }
}

fn read_value(buf: &mut &[u8], depth: usize) -> Option<Value> {
    let tag = *buf.first()?;
    // Containers: only their extent matters.
    let items = match tag {
        0x80..=0x8f | 0xde | 0xdf => Some(map_length(buf)?.checked_mul(2)?),
        0x90..=0x9f => take(buf, 1).map(|_| usize::from(tag & 0x0f)),
        0xdc | 0xdd => {
            take(buf, 1)?;
            Some(length(buf, if tag == 0xdc { 2 } else { 4 })?)
        }
        _ => None,
    };
    if let Some(items) = items {
        let depth = depth.checked_sub(1)?;
        for _ in 0..items {
            read_value(buf, depth)?;
        }
        return Some(Value::Other);
    }

    take(buf, 1)?;
    let text = |raw: &[u8]| Value::Text(limits::text(String::from_utf8_lossy(raw)));
    Some(match tag {
        0x00..=0x7f => Value::Number(f64::from(tag)),
        0xe0..=0xff => Value::Number(f64::from(tag as i8)),
        0xa0..=0xbf => text(take(buf, usize::from(tag & 0x1f))?),
        0xd9..=0xdb => {
            let len = length(buf, 1 << (tag - 0xd9))?;
            text(take(buf, len)?)
        }
        0xca => Value::Number(f32::from_be_bytes(bytes(take(buf, 4)?, 0)?).into()),
        0xcb => Value::Number(f64::from_be_bytes(bytes(take(buf, 8)?, 0)?)),
        0xcc..=0xcf => Value::Number(unsigned(buf, 1 << (tag - 0xcc))? as f64),
        0xd0..=0xd3 => {
            let size = 1 << (tag - 0xd0);
            let unused_bits = 64 - 8 * size as u32;
            let number = (unsigned(buf, size)? << unused_bits) as i64 >> unused_bits;
            Value::Number(number as f64)
        }
        // Binary data, and extensions with one more byte for their type.
        0xc4..=0xc6 => {
            let len = length(buf, 1 << (tag - 0xc4))?;
            take(buf, len).map(|_| Value::Other)?
        }
        0xc7..=0xc9 => {
            let len = length(buf, 1 << (tag - 0xc7))?.checked_add(1)?;
            take(buf, len).map(|_| Value::Other)?
        }
        0xd4..=0xd8 => take(buf, (1 << (tag - 0xd4)) + 1).map(|_| Value::Other)?,
        _ => Value::Other, // nil, true and false
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn text(value: &str) -> Vec<u8> {
        let mut out = vec![0xa0 | value.len() as u8];
        out.extend(value.as_bytes());
        out
    }

    /// Deck 2 at 128 BPM, with a cue list to skip.
    pub fn deck_packet() -> Vec<u8> {
        let mut packet = vec![DECK, 0x84];
        packet.extend([text("Deck"), vec![2]].concat());
        packet.extend([text("Cues"), vec![0x92, 1, 0xc0]].concat());
        packet.extend([text("BPM"), vec![0xcb]].concat());
        packet.extend(128f64.to_be_bytes());
        packet.extend([text("Position"), vec![0xd1, 0xff, 0xfe]].concat());
        packet
    }

    #[test]
    fn parses_decks_and_tracks() {
        let deck = parse(&deck_packet()).unwrap();
        assert_eq!((deck.number, deck.bpm), (2, Some(128.0)));
        assert_eq!(deck.position, Some(-2.0));

        let mut meta = vec![META, 0x82];
        meta.extend([text("Deck"), vec![1]].concat());
        meta.extend([text("Title"), vec![0xd9, 3], b"One".to_vec()].concat());
        assert_eq!(parse(&meta).unwrap().title.as_deref(), Some("One"));
    }

    #[test]
    fn rejects_requests_and_malformed_packets() {
        assert_eq!(parse(&RESYNC_REQUEST), None);
        let packet = deck_packet();
        for len in 0..packet.len() {
            assert_eq!(parse(&packet[..len]), None);
        }
        // Lists nested without end, and a map that claims four billion entries.
        assert_eq!(
            parse(&[[DECK, 0x81].as_slice(), &[0x91; 100]].concat()),
            None
        );
        assert_eq!(parse(&[DECK, 0xdf, 0xff, 0xff, 0xff, 0xff, 1]), None);
    }
}
