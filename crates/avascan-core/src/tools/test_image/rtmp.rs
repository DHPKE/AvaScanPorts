//! Serves the test image over RTMP to every player that connects.

use super::{
    announce, listen, serve, with_viewer, Clock, Image, FRAMES_PER_SECOND, HEIGHT,
    PICTURE_PARAMETERS, SEQUENCE_PARAMETERS, WIDTH,
};
use crate::protocols::rtmp::{self, kind, text, ChunkReader, Value};
use crate::tools::stream::{failed, is_timeout, Connection};
use crate::tools::{Ctx, Runner, ToolConfig};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

pub(super) const IMAGE: &[u8] = include_bytes!("../../../assets/test-image/rtmp.h264");
/// How many bytes to send before the player acknowledges them.
const WINDOW: u32 = 2_500_000;
/// The id of the one stream a connection gets.
const STREAM: u32 = 1;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = listen(config)?;
    let port = config.port;
    Ok(Box::new(move |ctx| {
        announce(&ctx, |ip| format!("rtmp://{ip}:{port}/live/test"));
        let image = Image::new(IMAGE);
        serve(&ctx, &listener, &|stream, peer| {
            with_viewer(&ctx, &peer, || play(&ctx, &image, stream, &peer))
        });
    }))
}

fn play(ctx: &Ctx, image: &Image, stream: TcpStream, peer: &SocketAddr) -> io::Result<()> {
    stream.set_nodelay(true)?;
    let mut connection = Connection::new(stream, ctx)?;
    let mut output = connection.writer()?;
    shake_hands(&mut connection)?;
    wait_for_play(&mut ChunkReader::new(connection), &mut output)?;
    ctx.info_at(peer, "Plays the image");

    output.write_all(&introduction(image))?;
    // From here on, the player's messages are only read to see whether it is still there.
    output.set_read_timeout(Some(Duration::from_millis(1)))?;
    let mut clock = Clock::start();
    let mut ignored = [0; 4096];
    while ctx.running() {
        match output.read(&mut ignored) {
            Ok(0) => break,
            Err(e) if !is_timeout(&e) => return Err(e),
            _ => {}
        }
        match clock.due() {
            Some(number) => output.write_all(&frame(image, number))?,
            None => std::thread::sleep(clock.wait()),
        }
    }
    Ok(())
}

fn shake_hands(connection: &mut Connection) -> io::Result<()> {
    let mut hello = vec![0; 1 + rtmp::HANDSHAKE];
    connection.read_exact(&mut hello)?;
    if hello[0] != 3 {
        return Err(failed("This is not an RTMP player"));
    }
    let own = [0; rtmp::HANDSHAKE];
    connection.write_all(&[&[3], &own[..], &hello[1..]].concat())?;
    connection.read_exact(&mut hello[1..])
}

/// Answers commands until the player asks for a stream. Any name will do.
fn wait_for_play(input: &mut ChunkReader<Connection>, output: &mut TcpStream) -> io::Result<()> {
    loop {
        let message = input.message()?;
        if message.kind != kind::COMMAND {
            continue;
        }
        let values = rtmp::values(&message.body);
        let name = values.first().and_then(Value::text).unwrap_or_default();
        let number = values.get(1).cloned().unwrap_or(Value::Number(0.0));
        match name {
            "connect" => {
                let window = WINDOW.to_be_bytes();
                output.write_all(&rtmp::encode(kind::WINDOW_SIZE, 0, &window))?;
                let info = status("NetConnection.Connect.Success", "Connected");
                let values = [text("_result"), number, Value::Null, info];
                output.write_all(&rtmp::encode_values(kind::COMMAND, 0, &values))?;
            }
            "createStream" => {
                let id = Value::Number(STREAM.into());
                let values = [text("_result"), number, Value::Null, id];
                output.write_all(&rtmp::encode_values(kind::COMMAND, 0, &values))?;
            }
            "play" => return Ok(()),
            "publish" => {
                return Err(failed(
                    "Wants to send a stream here; this server only plays the test image",
                ))
            }
            _ => {}
        }
    }
}

fn status(code: &str, description: &str) -> Value {
    Value::Object(vec![
        ("level".into(), text("status")),
        ("code".into(), text(code)),
        ("description".into(), text(description)),
    ])
}

/// What comes before the first frame: the go-ahead, the format, the parameters.
fn introduction(image: &Image) -> Vec<u8> {
    let started = [
        text("onStatus"),
        Value::Number(0.0),
        Value::Null,
        status("NetStream.Play.Start", "Playing the test image"),
    ];
    let format = [
        text("onMetaData"),
        Value::Object(vec![
            ("width".into(), Value::Number(WIDTH)),
            ("height".into(), Value::Number(HEIGHT)),
            ("framerate".into(), Value::Number(FRAMES_PER_SECOND as f64)),
            ("videocodecid".into(), Value::Number(7.0)),
        ]),
    ];
    [
        rtmp::encode_values(kind::COMMAND, STREAM, &started),
        rtmp::encode_values(kind::DATA, STREAM, &format),
        rtmp::encode(kind::VIDEO, STREAM, &decoder_configuration(image)),
    ]
    .concat()
}

/// The video message with the parameters of the decoder, as in an MP4 file.
fn decoder_configuration(image: &Image) -> Vec<u8> {
    let sequence = image.parameters(SEQUENCE_PARAMETERS);
    let picture = image.parameters(PICTURE_PARAMETERS);
    let mut body = vec![0x17, 0, 0, 0, 0, 1];
    body.extend(&sequence[1..4]);
    // Units have lengths of four bytes; one set of each kind of parameters.
    for (count, parameters) in [(&[0xff, 0xe1][..], sequence), (&[1], picture)] {
        body.extend(count);
        body.extend((parameters.len() as u16).to_be_bytes());
        body.extend(parameters);
    }
    body
}

fn frame(image: &Image, number: u64) -> Vec<u8> {
    let first = if image.is_key(number) { 0x17 } else { 0x27 };
    let mut body = vec![first, 1, 0, 0, 0];
    for unit in image.frame(number) {
        body.extend((unit.len() as u32).to_be_bytes());
        body.extend(*unit);
    }
    // The clock wraps around by design.
    let time = (number * 1000 / FRAMES_PER_SECOND) as u32;
    rtmp::encode_at(time, kind::VIDEO, STREAM, &body)
}
