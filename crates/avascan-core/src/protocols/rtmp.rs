//! RTMP: the chunk stream, and the AMF0 values of its commands and metadata.

use crate::util::{be16, be32, bytes};
use std::collections::BTreeMap;
use std::io::{self, Read};

/// RTMP TCP port.
pub const PORT: u16 = 1935;
/// Length of each part of the handshake.
pub const HANDSHAKE: usize = 1536;
/// Chunk size until a peer announces another one.
const DEFAULT_CHUNK: usize = 128;
/// Longest message accepted; key frames of high bit rate video stay well below.
const MAX_MESSAGE: usize = 8 << 20;
/// Most chunk streams a peer may interleave.
const MAX_CHUNK_STREAMS: usize = 64;
/// Deepest nesting of AMF0 objects read.
const MAX_DEPTH: usize = 8;

pub mod kind {
    pub const SET_CHUNK_SIZE: u8 = 1;
    pub const ACKNOWLEDGEMENT: u8 = 3;
    pub const USER_CONTROL: u8 = 4;
    pub const WINDOW_SIZE: u8 = 5;
    pub const AUDIO: u8 = 8;
    pub const VIDEO: u8 = 9;
    pub const DATA: u8 = 18;
    pub const COMMAND: u8 = 20;
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub kind: u8,
    pub body: Vec<u8>,
}

/// Puts messages together from the chunks of a stream.
pub struct ChunkReader<R> {
    input: R,
    chunk_size: usize,
    streams: BTreeMap<u32, ChunkStream>,
    /// Bytes read so far, for acknowledgements.
    pub received: u64,
}

/// What a chunk stream remembers between chunks.
#[derive(Default)]
struct ChunkStream {
    kind: u8,
    length: usize,
    extended: bool,
    body: Vec<u8>,
}

impl<R: Read> ChunkReader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            chunk_size: DEFAULT_CHUNK,
            streams: BTreeMap::new(),
            received: 0,
        }
    }

    /// The next complete message.
    pub fn message(&mut self) -> io::Result<Message> {
        loop {
            if let Some(message) = self.chunk()? {
                if message.kind != kind::SET_CHUNK_SIZE {
                    return Ok(message);
                }
                let size = be32(&message.body, 0).unwrap_or(0) as usize;
                if size == 0 {
                    return Err(invalid("RTMP chunk size of zero"));
                }
                self.chunk_size = size.min(MAX_MESSAGE);
            }
        }
    }

    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let mut buf = [0; N];
        self.input.read_exact(&mut buf)?;
        self.received += N as u64;
        Ok(buf)
    }

    /// Reads one chunk; a message once it is the last of one.
    fn chunk(&mut self) -> io::Result<Option<Message>> {
        let [first] = self.take()?;
        let id = match first & 0x3f {
            0 => 64 + u32::from(self.take::<1>()?[0]),
            1 => 64 + u32::from(u16::from_le_bytes(self.take()?)),
            id => u32::from(id),
        };
        let format = first >> 6;
        // The header shrinks as more of it repeats the previous one.
        let mut header = [0; 11];
        let header_len = [11, 7, 3, 0][usize::from(format)];
        self.input.read_exact(&mut header[..header_len])?;
        self.received += header_len as u64;
        if !self.streams.contains_key(&id) && self.streams.len() >= MAX_CHUNK_STREAMS {
            return Err(invalid("Too many RTMP chunk streams"));
        }
        let mut stream = self.streams.remove(&id).unwrap_or_default();
        if format < 3 {
            stream.extended = header[..3] == [0xff; 3];
            stream.body.clear();
        }
        if format < 2 {
            stream.length = u32::from_be_bytes([0, header[3], header[4], header[5]]) as usize;
            stream.kind = header[6];
        }
        if stream.length > MAX_MESSAGE {
            return Err(invalid("RTMP message too long"));
        }
        if stream.extended {
            self.take::<4>()?;
        }
        let size = (stream.length - stream.body.len()).min(self.chunk_size);
        let start = stream.body.len();
        stream.body.resize(start + size, 0);
        self.input.read_exact(&mut stream.body[start..])?;
        self.received += size as u64;
        let message = (stream.body.len() == stream.length).then(|| Message {
            kind: stream.kind,
            body: std::mem::take(&mut stream.body),
        });
        self.streams.insert(id, stream);
        Ok(message)
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// A message cut into chunks of the default size.
pub fn encode(kind: u8, stream: u32, body: &[u8]) -> Vec<u8> {
    encode_at(0, kind, stream, body)
}

/// A message due `time` milliseconds after the start of its stream.
pub fn encode_at(time: u32, kind: u8, stream: u32, body: &[u8]) -> Vec<u8> {
    const COMMANDS: u8 = 3;
    const LONG_TIME: u32 = 0xff_ffff;
    let extended = (time >= LONG_TIME).then(|| time.to_be_bytes());
    let mut out = vec![COMMANDS];
    out.extend(&time.min(LONG_TIME).to_be_bytes()[1..]);
    out.extend(&(body.len() as u32).to_be_bytes()[1..]);
    out.push(kind);
    out.extend(stream.to_le_bytes());
    for (i, chunk) in body.chunks(DEFAULT_CHUNK).enumerate() {
        if i > 0 {
            out.push(0xc0 | COMMANDS);
        }
        out.extend(extended.iter().flatten());
        out.extend(chunk);
    }
    out
}

/// A command or data message with these values.
pub fn encode_values(kind: u8, stream: u32, values: &[Value]) -> Vec<u8> {
    let mut body = Vec::new();
    values.iter().for_each(|value| value.write(&mut body));
    encode(kind, stream, &body)
}

/// An AMF0 value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Number(f64),
    Bool(bool),
    Text(String),
    Object(Vec<(String, Value)>),
    Null,
}

pub fn text(text: &str) -> Value {
    Value::Text(text.into())
}

impl Value {
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Text(text) => Some(text),
            _ => None,
        }
    }

    pub fn number(&self) -> Option<f64> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }

    /// A property of an object.
    pub fn get(&self, name: &str) -> Option<&Value> {
        match self {
            Self::Object(fields) => fields.iter().find(|(k, _)| k == name).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        match self {
            Self::Number(number) => {
                out.push(0);
                out.extend(number.to_be_bytes());
            }
            Self::Bool(value) => out.extend([1, u8::from(*value)]),
            Self::Text(text) => {
                out.push(2);
                write_text(out, text);
            }
            Self::Object(fields) => {
                out.push(3);
                for (name, value) in fields {
                    write_text(out, name);
                    value.write(out);
                }
                out.extend([0, 0, 9]);
            }
            Self::Null => out.push(5),
        }
    }
}

fn write_text(out: &mut Vec<u8>, text: &str) {
    let text = &text.as_bytes()[..text.len().min(usize::from(u16::MAX))];
    out.extend((text.len() as u16).to_be_bytes());
    out.extend(text);
}

/// The values of a command or data message, up to the first one not understood.
pub fn values(body: &[u8]) -> Vec<Value> {
    let mut rest = body;
    std::iter::from_fn(|| value(&mut rest, 0)).collect()
}

fn value(rest: &mut &[u8], depth: usize) -> Option<Value> {
    if depth > MAX_DEPTH {
        return None;
    }
    let marker = take(rest, 1)?[0];
    Some(match marker {
        0 => Value::Number(number(rest)?),
        1 => Value::Bool(take(rest, 1)?[0] != 0),
        2 => Value::Text(short_text(rest)?),
        3 | 8 => {
            if marker == 8 {
                take(rest, 4)?; // The number of entries is only a hint.
            }
            let mut fields = Vec::new();
            loop {
                let name = short_text(rest)?;
                if name.is_empty() && rest.first() == Some(&9) {
                    take(rest, 1)?;
                    break;
                }
                fields.push((name, value(rest, depth + 1)?));
            }
            Value::Object(fields)
        }
        5 | 6 => Value::Null,
        10 => {
            let count = be32(take(rest, 4)?, 0)?;
            for _ in 0..count {
                value(rest, depth + 1)?;
            }
            Value::Null
        }
        11 => {
            let date = number(rest)?;
            take(rest, 2)?;
            Value::Number(date)
        }
        12 => {
            let len = be32(take(rest, 4)?, 0)?;
            Value::Text(String::from_utf8_lossy(take(rest, len as usize)?).into_owned())
        }
        _ => return None,
    })
}

fn take<'a>(rest: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
    let (taken, left) = rest.split_at_checked(len)?;
    *rest = left;
    Some(taken)
}

fn number(rest: &mut &[u8]) -> Option<f64> {
    bytes(take(rest, 8)?, 0).map(f64::from_be_bytes)
}

fn short_text(rest: &mut &[u8]) -> Option<String> {
    let len = be16(take(rest, 2)?, 0)?;
    Some(String::from_utf8_lossy(take(rest, len.into())?).into_owned())
}

/// Commands worth recognising in captured packets.
const COMMANDS: &[&str] = &["connect", "publish", "play", "onStatus", "_error"];

/// The command message that starts in a captured TCP segment, as its values.
pub fn captured_command(segment: &[u8]) -> Option<Vec<Value>> {
    COMMANDS.iter().find_map(|name| {
        let mut start = Vec::new();
        Value::Text((*name).into()).write(&mut start);
        let at = segment.windows(start.len()).position(|w| w == start)?;
        if at == 0 {
            // FFmpeg sends the header of a message in a segment of its own.
            return Some(values(&without_chunk_headers(segment)));
        }
        // The message starts with a header of 12 bytes, or of 8 on a busy chunk stream.
        [12, 8].into_iter().find_map(|header| {
            let chunks = segment.get(at.checked_sub(header)?..)?;
            let message = ChunkReader::new(chunks).first_message().ok()?;
            let values = values(&message.body);
            (message.kind == kind::COMMAND && values.first()?.text() == Some(name))
                .then_some(values)
        })
    })
}

/// A message whose header is missing, without the byte that starts each further chunk.
fn without_chunk_headers(body: &[u8]) -> Vec<u8> {
    let (first, rest) = body.split_at(body.len().min(DEFAULT_CHUNK));
    let further = rest.chunks(1 + DEFAULT_CHUNK).flat_map(|chunk| &chunk[1..]);
    first.iter().chain(further).copied().collect()
}

/// Whether a captured TCP segment starts with an audio or video message, as
/// the first segment of nearly every picture does.
pub fn starts_with_media(segment: &[u8]) -> bool {
    let &[first, _, _, _, l1, l2, l3, kind, ..] = segment else {
        return false;
    };
    // Only the two longer kinds of chunk header tell what the message is.
    first >> 6 < 2 && [l1, l2, l3] != [0; 3] && matches!(kind, kind::AUDIO | kind::VIDEO)
}

impl ChunkReader<&[u8]> {
    /// Puts together the first message, as far as the segment reaches.
    fn first_message(mut self) -> io::Result<Message> {
        loop {
            if let Some(message) = self.chunk()? {
                return Ok(message);
            }
        }
    }
}

/// The codec of a video message.
pub fn video_codec(body: &[u8]) -> Option<String> {
    let first = *body.first()?;
    // Enhanced RTMP names the codec by its four characters.
    if first & 0x80 != 0 {
        return bytes::<4>(body, 1).map(four_characters);
    }
    let name = match first & 0x0f {
        2 => "H.263",
        4 => "VP6",
        7 => "H.264",
        12 => "H.265",
        _ => "Unknown",
    };
    Some(name.to_string())
}

/// The codec of an audio message.
pub fn audio_codec(body: &[u8]) -> Option<String> {
    let name = match body.first()? >> 4 {
        2 | 14 => "MP3",
        3 => "PCM",
        7 => "G.711 A-law",
        8 => "G.711 µ-law",
        9 => return bytes::<4>(body, 1).map(four_characters),
        10 => "AAC",
        11 => "Speex",
        13 => "Opus",
        _ => "Unknown",
    };
    Some(name.to_string())
}

fn four_characters(code: [u8; 4]) -> String {
    match &code {
        b"hvc1" => "H.265".into(),
        b"avc1" => "H.264".into(),
        b"av01" => "AV1".into(),
        b"vp09" => "VP9".into(),
        b"mp4a" => "AAC".into(),
        _ => String::from_utf8_lossy(&code).trim().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn connect() -> Vec<u8> {
        let url = format!("rtmp://10.0.0.5/{}", "live".repeat(40));
        let values = [
            Value::Text("connect".into()),
            Value::Number(1.0),
            Value::Object(vec![
                ("app".into(), Value::Text("live".into())),
                ("tcUrl".into(), Value::Text(url)),
            ]),
        ];
        encode_values(kind::COMMAND, 0, &values)
    }

    #[test]
    fn puts_chunks_together() {
        let mut input = encode(kind::SET_CHUNK_SIZE, 0, &4096u32.to_be_bytes());
        // One message in a single chunk of the new size, with a timestamp of its own.
        input.extend([0x04, 0xff, 0xff, 0xff, 0, 1, 0x2c, kind::VIDEO, 1, 0, 0, 0]);
        input.extend([0, 0, 0, 1]);
        input.extend([0x17; 300]);
        let mut reader = ChunkReader::new(input.as_slice());
        let message = reader.message().unwrap();
        assert_eq!((message.kind, message.body.len()), (kind::VIDEO, 300));
        assert_eq!(video_codec(&message.body).as_deref(), Some("H.264"));
        assert_eq!(reader.received, input.len() as u64);
        assert!(reader.message().is_err());
    }

    #[test]
    fn repeats_long_times_in_every_chunk() {
        for time in [40, 0xff_ffff, 20_000_000] {
            let message = encode_at(time, kind::VIDEO, 1, &[0x17; 300]);
            let mut reader = ChunkReader::new(message.as_slice());
            assert_eq!(reader.message().unwrap().body, [0x17; 300]);
            assert_eq!(reader.received, message.len() as u64);
        }
    }

    #[test]
    fn finds_commands_in_captured_segments() {
        let mut segment = vec![0x55; 100]; // The end of the handshake.
        segment.extend(connect());
        let values = captured_command(&segment).unwrap();
        let url = values[2].get("tcUrl").and_then(Value::text).unwrap();
        assert!(url.starts_with("rtmp://10.0.0.5/livelive") && url.len() == 176);
        assert!(captured_command(&segment[..180]).is_none());
        assert!(captured_command(b"play").is_none());
        // FFmpeg sends the 12 bytes of the header before the rest.
        assert_eq!(captured_command(&connect()[12..]).unwrap(), values);
    }

    #[test]
    fn tells_media_from_the_handshake() {
        assert!(starts_with_media(&encode(kind::VIDEO, 1, &[0x17, 1])));
        assert!(!starts_with_media(&connect()));
        let mut hello = vec![3];
        hello.resize(1 + HANDSHAKE, 0);
        assert!(!starts_with_media(&hello));
    }

    #[test]
    fn nested_values_have_a_limit() {
        let mut body = Vec::new();
        for _ in 0..100_000 {
            body.extend([3, 0, 1, b'a']);
        }
        assert!(values(&body).is_empty());
        assert!(values(&[10, 0xff, 0xff, 0xff, 0xff]).is_empty());
    }
}
