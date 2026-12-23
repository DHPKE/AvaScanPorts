//! Serves the test image over HLS: a live playlist whose segments are one
//! round of the image each.

use super::http::{self, Answer};
use super::{announce, listen, serve, Image, FRAMES_PER_SECOND, FRAME_TICKS};
use crate::protocols::mpegts::Muxer;
use crate::tools::{lock, Runner, ToolConfig};
use std::collections::BTreeSet;
use std::io;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Instant;

pub(super) const IMAGE: &[u8] = include_bytes!("../../../assets/test-image/hls.h264");
const PLAYLIST: &str = "/test.m3u8";
/// Segments in the playlist; the first ones are there from the start.
const LISTED: u64 = 5;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = listen(config)?;
    let port = config.port;
    Ok(Box::new(move |ctx| {
        announce(&ctx, |ip| format!("http://{ip}:{port}{PLAYLIST}"));
        let segments = Segments::new();
        let viewers: Mutex<BTreeSet<IpAddr>> = Mutex::default();
        serve(&ctx, &listener, &|stream, peer| {
            http::respond(&ctx, stream, |request| {
                if request.path == PLAYLIST && lock(&viewers).insert(peer.ip()) {
                    ctx.info_at(&peer, "Asks for the playlist");
                }
                Ok(segments.answer(&request.path))
            })
        });
    }))
}

struct Segments {
    image: Image,
    started: Instant,
    /// The state of the muxer after one round of the image.
    round: Muxer,
}

impl Segments {
    fn new() -> Self {
        let image = Image::new(IMAGE);
        let mut round = Muxer::default();
        segment(&image, &mut round, 0);
        Self {
            image,
            started: Instant::now(),
            round,
        }
    }

    fn answer(&self, path: &str) -> Answer {
        let newest = LISTED + self.started.elapsed().as_secs() / self.seconds();
        if path == PLAYLIST {
            return Answer::ok("application/vnd.apple.mpegurl", self.playlist(newest));
        }
        let number = path
            .strip_prefix("/test")
            .and_then(|name| name.strip_suffix(".ts"))
            .and_then(|number| number.parse().ok())
            .filter(|&number| number < newest);
        match number {
            Some(number) => {
                let mut muxer = self.round.after(number);
                Answer::ok("video/mp2t", segment(&self.image, &mut muxer, number))
            }
            None => Answer::error("404 Not Found", "The playlist is at /test.m3u8"),
        }
    }

    fn seconds(&self) -> u64 {
        self.image.len() / FRAMES_PER_SECOND
    }

    /// Lists the segments before the `newest`th.
    fn playlist(&self, newest: u64) -> String {
        let (first, seconds) = (newest - LISTED, self.seconds());
        let mut playlist = format!(
            "#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:{seconds}\n#EXT-X-MEDIA-SEQUENCE:{first}\n"
        );
        for number in first..newest {
            playlist += &format!("#EXTINF:{seconds}.0,\ntest{number}.ts\n");
        }
        playlist
    }
}

fn segment(image: &Image, muxer: &mut Muxer, round: u64) -> Vec<u8> {
    let first = round * image.len();
    (first..first + image.len())
        .flat_map(|n| muxer.frame(n * FRAME_TICKS, image.is_key(n), image.frame(n)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::mpegts::Continuity;

    #[test]
    fn segments_follow_each_other() {
        let segments = Segments::new();
        let playlist = String::from_utf8(segments.answer(PLAYLIST).body).unwrap();
        let mut continuity = Continuity::default();
        let names = playlist.lines().filter(|l| !l.starts_with('#'));
        let sizes: Vec<usize> = names
            .map(|name| {
                let segment = segments.answer(&format!("/{name}")).body;
                assert_eq!(continuity.missing(&segment), 0);
                segment.len()
            })
            .collect();
        assert_eq!(sizes.len(), 5);
        assert!(segments.answer("/test99.ts").status.starts_with("404"));
    }
}
