//! Follows an HLS playlist and downloads every new segment, as a player does.

use super::{failed, http_agent, Address, Monitor};
use crate::protocols::hls::{self, Media, Playlist, Segment};
use crate::protocols::mpegts;
use crate::util::{bitrate, join};
use std::io;
use std::time::{Duration, Instant};
use ureq::Agent;
use url::Url;

const MAX_PLAYLIST: u64 = 4 << 20;
/// Largest segment downloaded.
const MAX_SEGMENT: u64 = 256 << 20;
/// Players start this many segments before the end of a live playlist.
const START_BEHIND: usize = 3;
/// A live playlist without a new segment for this many segment lengths has stalled.
const STALLED: u32 = 3;

pub fn check(address: &Address, monitor: &mut Monitor) -> io::Result<()> {
    let client = Client {
        agent: http_agent(),
        login: address.basic_login(),
    };
    let mut url = address.url.clone();
    let mut playlist = client.playlist(&url)?;
    if let Playlist::Master(variants) = &playlist {
        for variant in variants {
            let details = [
                variant.resolution.clone(),
                Some(bitrate(variant.bandwidth as f64)),
                variant.codecs.clone(),
            ];
            monitor.info(format!("Offers {}", join(details.into_iter().flatten())));
        }
        let best = variants.iter().max_by_key(|variant| variant.bandwidth);
        if let Some(best) = best {
            let details = [&best.resolution, &best.codecs].into_iter().flatten();
            monitor.tracks.replace(join(details));
        }
        url = best
            .and_then(|variant| url.join(&variant.uri).ok())
            .ok_or_else(|| failed("The playlist offers nothing to play"))?;
        playlist = client.playlist(&url)?;
    }

    let mut next = None;
    let mut last_new = Instant::now();
    loop {
        let Playlist::Media(media) = playlist else {
            return Err(failed("The playlist leads to another list of variants"));
        };
        let first = next.is_none();
        if first {
            describe(&media, monitor);
        }
        let start = next.unwrap_or_else(|| start(&media));
        if start < media.first {
            monitor.warn(format!(
                "Fell behind: {} segments are gone from the playlist",
                media.first - start
            ));
        }
        for (number, segment) in (media.first..).zip(&media.segments) {
            if number < start {
                continue;
            }
            if !monitor.running() {
                return Ok(());
            }
            if !segment.gap {
                client.check_segment(&url, number, segment, monitor)?;
            }
            last_new = Instant::now();
        }
        next = Some(start.max(media.first + media.segments.len() as u64));
        if media.ended {
            monitor.info("End of the recording");
            return Ok(());
        }
        let length = media.target_duration.max(Duration::from_secs(1));
        if last_new.elapsed() > length * STALLED {
            return Err(failed("The playlist gets no new segments"));
        }
        // Players look for news every half segment.
        let wait = Instant::now() + length / 2;
        while Instant::now() < wait {
            if !monitor.running() {
                return Ok(());
            }
            monitor.ctx.idle();
        }
        playlist = client.playlist(&url)?;
    }
}

/// The number of the segment to start with.
fn start(media: &Media) -> u64 {
    let behind = match media.ended {
        true => media.segments.len(),
        false => START_BEHIND,
    };
    media.first + media.segments.len().saturating_sub(behind) as u64
}

fn describe(media: &Media, monitor: &Monitor) {
    let length: Duration = media.segments.iter().map(|s| s.duration).sum();
    monitor.info(format!(
        "{}: {} segments, {:.0} s in the playlist",
        if media.ended { "Recording" } else { "Live" },
        media.segments.len(),
        length.as_secs_f64()
    ));
    if let Some(method) = &media.encryption {
        monitor.info(format!("Encrypted with {method}"));
    }
}

struct Client {
    agent: Agent,
    login: Option<String>,
}

impl Client {
    fn playlist(&self, url: &Url) -> io::Result<Playlist> {
        let body = self.get(url, MAX_PLAYLIST)?;
        hls::parse(&String::from_utf8_lossy(&body)).ok_or_else(|| failed("Not an HLS playlist"))
    }

    fn get(&self, url: &Url, limit: u64) -> io::Result<Vec<u8>> {
        let mut request = self.agent.get(url.as_str()).header("User-Agent", "AvaScan");
        if let Some(login) = &self.login {
            request = request.header("Authorization", login);
        }
        let mut answer = request.call().map_err(|e| failed(e.to_string()))?;
        match answer.status().as_u16() {
            200..=299 => {}
            401 | 403 => return Err(failed("The server refuses access: check the login")),
            404 => return Err(failed("There is no stream at this address (404)")),
            status => return Err(failed(format!("The server answers with HTTP {status}"))),
        }
        let body = answer.body_mut().with_config().limit(limit);
        body.read_to_vec().map_err(|e| failed(e.to_string()))
    }

    /// Downloads a segment and compares the time that took with its length.
    fn check_segment(
        &self,
        playlist: &Url,
        number: u64,
        segment: &Segment,
        monitor: &mut Monitor,
    ) -> io::Result<()> {
        if segment.partial {
            // Would download a whole recording for each of its segments.
            return Err(failed("Playlists with byte ranges are not supported"));
        }
        let url = playlist
            .join(&segment.uri)
            .map_err(|e| failed(e.to_string()))?;
        let started = Instant::now();
        let content = self.get(&url, MAX_SEGMENT)?;
        let took = started.elapsed();
        let seconds = segment.duration.as_secs_f64();
        if let Some(tracks) = mpegts::tracks(&content) {
            monitor.tracks(&tracks);
        }
        monitor.rate = (seconds > 0.0).then_some(content.len() as f64 * 8.0 / seconds);
        let rate = monitor.rate.map_or("unknown rate".to_string(), bitrate);
        monitor.played = true;
        monitor.progress(format!(
            "Segment {number}: {seconds:.1} s at {rate}, downloaded in {} ms",
            took.as_millis()
        ));
        if took > segment.duration && seconds > 0.0 {
            monitor.warn("The download is slower than playback: players will stop to buffer");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{free_port, texts};
    use crate::tools::{Kind, ToolConfig, Tools};

    #[test]
    fn checks_a_recording() {
        let folder = std::env::temp_dir().join(format!("avascan-hls-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let master = "#EXTM3U\n#EXT-X-STREAM-INF:BANDWIDTH=8000,RESOLUTION=640x360\nmedia.m3u8\n";
        let media = "#EXTM3U\n#EXT-X-TARGETDURATION:4\n#EXTINF:4,\na.ts\n#EXT-X-ENDLIST\n";
        std::fs::write(folder.join("index.m3u8"), master).unwrap();
        std::fs::write(folder.join("media.m3u8"), media).unwrap();
        std::fs::write(folder.join("a.ts"), [0; 4000]).unwrap();
        let port = free_port();
        let tools = Tools::default();
        tools
            .start(ToolConfig {
                folder: folder.to_string_lossy().into(),
                ..ToolConfig::new(Kind::HttpServer, port)
            })
            .unwrap();
        tools
            .start(ToolConfig {
                host: format!("http://127.0.0.1:{port}/index.m3u8"),
                ..ToolConfig::new(Kind::HlsClient, 0)
            })
            .unwrap();
        std::thread::sleep(Duration::from_secs(1));
        std::fs::remove_dir_all(&folder).unwrap();
        let found = texts(&tools, Kind::HlsClient, "in");
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with("Segment 0: 4.0 s at 8.0 kb/s"),
            "{found:?}"
        );
        let info = texts(&tools, Kind::HlsClient, "info");
        assert_eq!(info.last().unwrap(), "End of the recording");
    }

    #[test]
    fn starts_near_the_end_of_live_streams() {
        let mut media = Media {
            first: 10,
            segments: vec![Segment::default(); 5],
            ..Default::default()
        };
        assert_eq!(start(&media), 12);
        media.ended = true;
        assert_eq!(start(&media), 10);
    }
}
