//! Follows an HLS playlist and downloads every new segment, as a player does.

use super::{failed, http_agent, http_agent_following, Address, Monitor};
use crate::protocols::hls::{self, Media, Playlist, Segment, Variant};
use crate::protocols::mpegts;
use crate::tools::preview::mp4;
use crate::util::{bitrate, join};
use std::io;
use std::time::{Duration, Instant};
use ureq::http::Response;
use ureq::{Agent, Body};
use url::Url;

const MAX_PLAYLIST: u64 = 4 << 20;
/// Largest segment downloaded.
const MAX_SEGMENT: u64 = 256 << 20;
/// Most redirects followed to a playlist within the server.
const MAX_REDIRECTS: usize = 3;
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
    let mut sound = None;
    if let Playlist::Master(variants, sounds) = &playlist {
        for variant in variants {
            let details = [
                variant.resolution.clone(),
                Some(bitrate(variant.bandwidth as f64)),
                variant.codecs.clone(),
            ];
            monitor.info(format!("Offers {}", join(details.into_iter().flatten())));
        }
        let best = best_of(variants)?;
        monitor.tracks.replace(describe_variant(best));
        // A check plays the picture only; a preview its sound too.
        let group = best.sound.as_ref().filter(|_| monitor.viewer.is_some());
        let own = group.and_then(|group| sounds.iter().find(|sound| sound.group == *group));
        sound = own.and_then(|sound| url.join(&sound.uri).ok());
        url = url
            .join(&best.uri)
            .map_err(|_| failed("The playlist offers nothing to play"))?;
        playlist = client.playlist(&url)?;
    }

    let mut main = Follower::new(url, media(playlist)?);
    describe(&main.media, monitor);
    let mut sound = match sound {
        Some(url) => Some(Follower::new(url.clone(), media(client.playlist(&url)?)?)),
        None => None,
    };
    if monitor.viewer.is_some() {
        announce(&client, &main, &mut sound, monitor)?;
    }
    loop {
        for (track, follower) in (0..).zip([&mut main].into_iter().chain(&mut sound)) {
            follower.catch_up(&client, track, monitor)?;
        }
        if !monitor.running() {
            return Ok(());
        }
        if main.media.ended {
            monitor.info("End of the recording");
            return Ok(());
        }
        // Players look for news every half segment.
        let wait = Instant::now() + main.segment_length() / 2;
        while Instant::now() < wait {
            if !monitor.running() {
                return Ok(());
            }
            monitor.ctx.idle();
        }
        for follower in [&mut main].into_iter().chain(&mut sound) {
            follower.media = media(client.playlist(&follower.url)?)?;
        }
    }
}

/// What the playlist at an address offers, without playing it.
pub fn look(address: &Address) -> io::Result<String> {
    let client = Client {
        agent: http_agent_following(0),
        login: None,
    };
    let mut url = address.url.clone();
    for _ in 0..MAX_REDIRECTS {
        let answer = client.ask(&url)?;
        let location = answer.headers().get("Location");
        let target = location.and_then(|to| url.join(to.to_str().ok()?).ok());
        match target.filter(|to| answer.status().is_redirection() && to.origin() == url.origin()) {
            Some(target) => url = target,
            None => break,
        }
    }
    match client.playlist(&url)? {
        Playlist::Master(variants, _) => Ok(describe_variant(best_of(&variants)?)),
        Playlist::Media(_) => Ok(String::new()),
    }
}

fn best_of(variants: &[Variant]) -> io::Result<&Variant> {
    let best = variants.iter().max_by_key(|variant| variant.bandwidth);
    best.ok_or_else(|| failed("The playlist offers nothing to play"))
}

fn describe_variant(variant: &Variant) -> String {
    let details = [&variant.resolution, &variant.codecs];
    join(details.into_iter().flatten())
}

fn media(playlist: Playlist) -> io::Result<Media> {
    match playlist {
        Playlist::Media(media) => Ok(media),
        Playlist::Master(..) => Err(failed("The playlist leads to another list of variants")),
    }
}

/// Tells the preview window which tracks come, if their segments are MP4:
/// those of transport streams tell it themselves.
fn announce(
    client: &Client,
    main: &Follower,
    sound: &mut Option<Follower>,
    monitor: &Monitor,
) -> io::Result<()> {
    if main.media.encryption.is_some() {
        return Err(failed("Encrypted streams cannot be shown"));
    }
    let Some(viewer) = &monitor.viewer else {
        return Ok(());
    };
    let Some(header) = main.header(client)? else {
        if sound.take().is_some() {
            monitor.info("Without sound: it comes as a stream of its own");
        }
        return Ok(());
    };
    let mut headers = vec![header];
    if let Some(follower) = sound {
        match follower.header(client)? {
            Some(header) => headers.push(header),
            None => *sound = None,
        }
    }
    let mimes: Option<Vec<String>> = headers.iter().map(|header| mp4::mime(header)).collect();
    let mimes = mimes.ok_or_else(|| failed("The format of the stream is unknown"))?;
    viewer.screen.tracks(&mimes);
    for (track, header) in (0..).zip(headers) {
        viewer.screen.media(track, header);
    }
    Ok(())
}

/// Plays the new segments of a playlist that changes.
struct Follower {
    url: Url,
    media: Media,
    /// The file with the header of MP4 segments.
    header: Option<String>,
    /// The number of the next segment.
    next: u64,
    last_new: Instant,
}

impl Follower {
    fn new(url: Url, media: Media) -> Self {
        let next = start(&media);
        let header = media.segments.last().and_then(|s| s.header.clone());
        Self {
            url,
            header,
            next,
            media,
            last_new: Instant::now(),
        }
    }

    fn header(&self, client: &Client) -> io::Result<Option<Vec<u8>>> {
        let header = self.header.as_ref().map(|uri| self.join(uri)).transpose()?;
        let content = header.map(|url| client.get(&url, MAX_PLAYLIST));
        content.transpose()
    }

    fn join(&self, uri: &str) -> io::Result<Url> {
        self.url.join(uri).map_err(|e| failed(e.to_string()))
    }

    fn segment_length(&self) -> Duration {
        self.media.target_duration.max(Duration::from_secs(1))
    }

    fn catch_up(&mut self, client: &Client, track: u8, monitor: &mut Monitor) -> io::Result<()> {
        let media = &self.media;
        if self.next < media.first {
            monitor.warn(format!(
                "Fell behind: {} segments are gone from the playlist",
                media.first - self.next
            ));
        }
        for (number, segment) in (media.first..).zip(&media.segments) {
            if number < self.next {
                continue;
            }
            monitor.wait_for_viewer();
            if !monitor.running() {
                return Ok(());
            }
            if !segment.gap {
                let url = self.join(&segment.uri)?;
                let content = client.check_segment(&url, number, segment, monitor)?;
                self.show(track, segment, content, monitor)?;
            }
            self.last_new = Instant::now();
        }
        self.next = self.next.max(media.first + media.segments.len() as u64);
        if !media.ended && self.last_new.elapsed() > self.segment_length() * STALLED {
            return Err(failed("The playlist gets no new segments"));
        }
        Ok(())
    }

    fn show(
        &self,
        track: u8,
        segment: &Segment,
        content: Vec<u8>,
        monitor: &mut Monitor,
    ) -> io::Result<()> {
        let Some(viewer) = &mut monitor.viewer else {
            return Ok(());
        };
        if segment.header != self.header {
            return Err(failed("The format of the stream changes"));
        }
        if self.header.is_some() {
            viewer.screen.media(track, content);
        } else {
            viewer.remuxer.start_segment();
            monitor.show(&content);
        }
        Ok(())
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

    fn ask(&self, url: &Url) -> io::Result<Response<Body>> {
        let mut request = self.agent.get(url.as_str()).header("User-Agent", "AvaScan");
        if let Some(login) = &self.login {
            request = request.header("Authorization", login);
        }
        request.call().map_err(|e| failed(e.to_string()))
    }

    fn get(&self, url: &Url, limit: u64) -> io::Result<Vec<u8>> {
        let mut answer = self.ask(url)?;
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
        url: &Url,
        number: u64,
        segment: &Segment,
        monitor: &mut Monitor,
    ) -> io::Result<Vec<u8>> {
        if segment.partial {
            // Would download a whole recording for each of its segments.
            return Err(failed("Playlists with byte ranges are not supported"));
        }
        let started = Instant::now();
        let content = self.get(url, MAX_SEGMENT)?;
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
        Ok(content)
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
