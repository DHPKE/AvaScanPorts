//! Receives an Open Media Transport source.

use super::{failed, Address, Connection, Monitor};
use crate::protocols::omt::{self, Kind};
use std::io::{self, BufReader, Read, Write};

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    let connection = Connection::open(&address.resolve(omt::PORT)?, monitor.ctx)?;
    let mut writer = connection.writer()?;
    for media in ["Video", "Audio", "Metadata"] {
        writer.write_all(&omt::subscribe(media))?;
    }
    monitor.info("Connected");

    let mut reader = BufReader::new(connection);
    while monitor.running() {
        let mut header = [0; omt::HEADER];
        reader.read_exact(&mut header)?;
        let (kind, length) =
            omt::header(&header).ok_or_else(|| failed("This does not look like an OMT source"))?;
        let mut content = vec![0; length];
        reader.read_exact(&mut content)?;
        if kind == Kind::Metadata {
            if let Some(product) = omt::product(&String::from_utf8_lossy(&content)) {
                monitor.found(format!("Sent by {product}"));
            }
            continue;
        }
        if let Some(format) = omt::describe(kind, &content) {
            monitor.tracks(&format);
        }
        monitor.media(length);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::protocols::omt;
    use crate::tools::tests::texts;
    use crate::tools::{Kind, ToolConfig, Tools};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    #[test]
    fn receives_a_source() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let source = std::thread::spawn(move || {
            let (mut viewer, _) = listener.accept().unwrap();
            let mut asked = vec![0; omt::subscribe("Video").len()];
            viewer.read_exact(&mut asked).unwrap();
            assert_eq!(asked, omt::subscribe("Video"));
            viewer.write_all(&omt::tests::info()).unwrap();
            for _ in 0..12 {
                viewer.write_all(&omt::tests::video_frame(50_000)).unwrap();
                viewer.write_all(&omt::tests::audio_frame(7_680)).unwrap();
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        let tools = Tools::default();
        tools
            .start(ToolConfig {
                host: format!("omt://{address}"),
                ..ToolConfig::new(Kind::OmtClient, 0)
            })
            .unwrap();
        source.join().unwrap();
        let found = texts(&tools, Kind::OmtClient, "in");
        assert_eq!(
            found[..3],
            [
                "Sent by Cam & Co 1.2",
                "Carries VMX1 video, 1920x1080, 25.00 fps, interlaced",
                "Carries FPA1 audio, 48000 Hz, 2 channels",
            ]
        );
        assert!(found[3].ends_with("b/s"), "{found:?}");
    }
}
