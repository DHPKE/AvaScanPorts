//! Plays an RTMP stream.

use super::{failed, Address, Connection, Monitor};
use crate::protocols::rtmp::{self, kind, text, ChunkReader, Message, Value};
use crate::util::{be16, be32, bitrate, join};
use std::io::{self, BufReader, Read, Write};
use std::net::TcpStream;

/// Transaction numbers of the two commands that get an answer.
const CONNECT: f64 = 1.0;
const CREATE_STREAM: f64 = 2.0;
const PING: u16 = 6;
const PONG: u16 = 7;

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    let (app, stream) = target(address);
    let host = address.url.host_str().unwrap_or_default();
    let port = address.url.port().unwrap_or(rtmp::PORT);

    let mut connection = Connection::open(&address.resolve(rtmp::PORT)?, monitor.ctx)?;
    shake_hands(&mut connection)?;
    let mut session = Session {
        writer: connection.writer()?,
        reader: ChunkReader::new(BufReader::new(connection)),
        window: u64::MAX,
        acknowledged: 0,
    };
    session.command(
        0,
        &[
            text("connect"),
            Value::Number(CONNECT),
            Value::Object(vec![
                ("app".into(), text(app)),
                ("flashVer".into(), text("LNX 9,0,124,2")),
                ("tcUrl".into(), text(&format!("rtmp://{host}:{port}/{app}"))),
                ("fpad".into(), Value::Bool(false)),
                ("capabilities".into(), Value::Number(15.0)),
                ("audioCodecs".into(), Value::Number(4071.0)),
                ("videoCodecs".into(), Value::Number(252.0)),
                ("videoFunction".into(), Value::Number(1.0)),
            ]),
        ],
    )?;

    let mut codecs = [None, None];
    while monitor.running() {
        let message = session.receive()?;
        match message.kind {
            kind::COMMAND => session
                .answer(&stream, &rtmp::values(&message.body), monitor)
                .map_err(|e| hide_key(e, &address.stream_key))?,
            kind::DATA => describe(&rtmp::values(&message.body), monitor),
            kind::AUDIO | kind::VIDEO => {
                let video = message.kind == kind::VIDEO;
                let codec = &mut codecs[usize::from(!video)];
                if codec.is_none() {
                    *codec = match video {
                        true => rtmp::video_codec(&message.body).map(|c| c + " video"),
                        false => rtmp::audio_codec(&message.body).map(|c| c + " audio"),
                    };
                    monitor.tracks(&join(codecs.iter().flatten()));
                }
                monitor.media(message.body.len());
            }
            _ => {}
        }
    }
    Ok(())
}

/// The application and the stream to play. Without a stream key both are in the
/// address, rtmp://host/app/stream, and the application may contain slashes too.
fn target(address: &Address) -> (&str, String) {
    let path = address.url.path().trim_matches('/');
    if !address.stream_key.is_empty() {
        return (path, address.stream_key.clone());
    }
    // Some servers take the application alone.
    let (app, stream) = path.rsplit_once('/').unwrap_or((path, ""));
    let query = address.url.query().map(|query| format!("?{query}"));
    (app, stream.to_string() + &query.unwrap_or_default())
}

fn shake_hands(connection: &mut Connection) -> io::Result<()> {
    let mut hello = vec![3];
    hello.resize(1 + rtmp::HANDSHAKE, 0);
    connection.write_all(&hello)?;
    let mut answer = vec![0; 1 + 2 * rtmp::HANDSHAKE];
    connection.read_exact(&mut answer)?;
    if answer[0] != 3 {
        return Err(failed("This does not look like an RTMP server"));
    }
    connection.write_all(&answer[1..=rtmp::HANDSHAKE])
}

struct Session<'a> {
    reader: ChunkReader<BufReader<Connection<'a>>>,
    writer: TcpStream,
    /// How many bytes the server sends before it wants an acknowledgement.
    window: u64,
    acknowledged: u64,
}

impl Session<'_> {
    fn command(&mut self, stream: u32, values: &[Value]) -> io::Result<()> {
        let message = rtmp::encode_values(kind::COMMAND, stream, values);
        self.writer.write_all(&message)
    }

    fn send(&mut self, kind: u8, stream: u32, body: &[u8]) -> io::Result<()> {
        self.writer.write_all(&rtmp::encode(kind, stream, body))
    }

    /// The next message, taking care of those that keep the connection going.
    fn receive(&mut self) -> io::Result<Message> {
        let message = self.reader.message()?;
        match message.kind {
            kind::WINDOW_SIZE => {
                self.window = be32(&message.body, 0).unwrap_or(u32::MAX).max(1).into();
            }
            kind::USER_CONTROL if be16(&message.body, 0) == Some(PING) => {
                let mut pong = PONG.to_be_bytes().to_vec();
                pong.extend(&message.body[2..]);
                self.send(kind::USER_CONTROL, 0, &pong)?;
            }
            _ => {}
        }
        if self.reader.received - self.acknowledged >= self.window {
            self.acknowledged = self.reader.received;
            // The counter wraps around by design.
            let count = self.acknowledged as u32;
            self.send(kind::ACKNOWLEDGEMENT, 0, &count.to_be_bytes())?;
        }
        Ok(message)
    }

    /// Takes the next step after a command of the server.
    fn answer(&mut self, stream: &str, values: &[Value], monitor: &Monitor) -> io::Result<()> {
        let name = values.first().and_then(Value::text).unwrap_or_default();
        let transaction = values.get(1).and_then(Value::number);
        let info = values.get(3);
        let field = |name| info.and_then(|i| i.get(name)).and_then(Value::text);
        match name {
            "_result" if transaction == Some(CONNECT) => {
                monitor.info("Connected");
                self.command(
                    0,
                    &[
                        text("createStream"),
                        Value::Number(CREATE_STREAM),
                        Value::Null,
                    ],
                )
            }
            "_result" if transaction == Some(CREATE_STREAM) => {
                let id = info.and_then(Value::number).unwrap_or(1.0) as u32;
                self.command(
                    id,
                    &[text("play"), Value::Number(3.0), Value::Null, text(stream)],
                )
            }
            "_error" | "onStatus" => {
                let code = field("code").unwrap_or_default();
                let bad = name == "_error"
                    || field("level") == Some("error")
                    || code.ends_with("UnpublishNotify")
                    || code.ends_with("Play.Stop");
                if !bad {
                    return Ok(());
                }
                let reason = field("description").filter(|d| !d.is_empty());
                Err(failed(match (code, reason) {
                    (code, _) if code.ends_with("StreamNotFound") => {
                        "There is no stream at this address".to_string()
                    }
                    (code, Some(reason)) => format!("The server says {code}: {reason}"),
                    (code, None) => format!("The server says {code}"),
                }))
            }
            _ => Ok(()),
        }
    }
}

/// Servers may repeat the stream key in their errors, which end up in the log.
fn hide_key(error: io::Error, key: &str) -> io::Error {
    let text = error.to_string();
    match !key.is_empty() && text.contains(key) {
        true => failed(text.replace(key, "…")),
        false => error,
    }
}

/// Logs the picture and sound format from the stream's metadata.
fn describe(values: &[Value], monitor: &Monitor) {
    if values.first().and_then(Value::text) != Some("onMetaData") {
        return;
    }
    let number = |name| {
        let value = values.get(1)?.get(name)?.number()?;
        (value > 0.0).then_some(value)
    };
    // Bit rates are announced in kbit/s.
    let rate = |name| number(name).map(|kbits| bitrate(kbits * 1000.0));
    let details = [
        number("width")
            .zip(number("height"))
            .map(|(width, height)| format!("{width}x{height}")),
        number("framerate").map(|fps| format!("{fps:.2} fps")),
        rate("videodatarate").map(|rate| format!("video {rate}")),
        rate("audiodatarate").map(|rate| format!("audio {rate}")),
        number("audiosamplerate").map(|hz| format!("{hz} Hz")),
    ];
    let details = join(details.into_iter().flatten());
    if !details.is_empty() {
        monitor.info(format!("Announced as {details}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_stream_in_the_address_or_the_key() {
        let mut address = Address::parse("rtmp://10.0.0.5/live/cam/one?key=a", "", "").unwrap();
        assert_eq!(target(&address), ("live/cam", "one?key=a".into()));
        address = Address::parse("rtmp://10.0.0.5/live/", "", "").unwrap();
        address.stream_key = "abcd-1234?x=1".into();
        assert_eq!(target(&address), ("live", "abcd-1234?x=1".into()));
    }

    #[test]
    fn keeps_the_key_out_of_the_log() {
        let error = hide_key(failed("No stream live/abcd-1234"), "abcd-1234");
        assert_eq!(error.to_string(), "No stream live/…");
        let error = hide_key(failed("No stream live/cam"), "");
        assert_eq!(error.to_string(), "No stream live/cam");
    }
}
