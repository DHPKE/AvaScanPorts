//! Repacks an MPEG transport stream for a browser, without decoding it: the
//! frames and pieces of sound go into fragments of MP4 as they are.

use super::codec::{self, Role, VideoCodec, VideoFormat};
use super::demux::{ahead, Demuxer, Unit};
use super::mp4::{self, Format, Sample};
use super::Screen;
use crate::protocols::mpegts::Track;

/// Units of time per second.
const CLOCK: i64 = 90_000;
/// How much media a fragment holds.
const FRAGMENT: i64 = CLOCK / 5;
/// Longest wait for the format of the sound before the picture starts alone.
const SOUND_WAIT: i64 = CLOCK;
/// A larger step in time is a new start of the stream.
const LARGEST_STEP: i64 = 5 * CLOCK;
/// Sound this far off its place in time is a gap, not rounding.
const SOUND_GAP: i64 = CLOCK / 10;

/// Something about a stream that keeps it from being shown whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    NoPicture(String),
    NoSound(String),
}

#[derive(Default)]
pub struct Remuxer {
    demuxer: Demuxer,
    tracks: Vec<Track>,
    video: Option<Output>,
    sound: Option<Output>,
    /// The time of the first key frame, once the browser knows the tracks.
    start: Option<u64>,
}

/// One track on its way to the browser.
struct Output {
    source: Track,
    format: Option<Format>,
    /// Samples with the time they are decoded, that wait to be sent.
    waiting: Vec<(u64, Sample)>,
    /// When the latest unit was due.
    latest: Option<u64>,
    /// Frames are missing since the last key frame.
    broken: bool,
    /// Where the next sample goes, in the time of the track.
    next: Option<u64>,
    fragments: u32,
}

impl Output {
    fn new(source: &Track) -> Self {
        Self {
            source: source.clone(),
            format: None,
            waiting: Vec::new(),
            latest: None,
            broken: true,
            next: None,
            fragments: 0,
        }
    }

    /// Whether `unit` follows the ones before it. Sound that is off by a
    /// little is not: only a step tells that the stream started over.
    fn follows(&mut self, unit: &Unit) -> bool {
        let before = self.latest.replace(unit.decoded);
        before.is_none_or(|before| {
            let step = ahead(unit.decoded, before);
            (-CLOCK..LARGEST_STEP).contains(&step)
        })
    }

    /// Adds a frame. False when its format is not the one before.
    fn add_frame(&mut self, unit: &Unit, codec: VideoCodec) -> bool {
        let nals = codec::nals(&unit.data);
        let format = VideoFormat::of(codec, &nals);
        // Some encoders never send a full key frame, but repeat the format
        // where playback can start.
        let key = format.is_some() || nals.iter().any(|nal| codec.role(nal) == Role::KeyFrame);
        self.broken = unit.damaged || self.broken && !key;
        if self.broken {
            return true;
        }
        if let Some(format) = format.map(Format::Video) {
            if *self.format.get_or_insert_with(|| format.clone()) != format {
                return false;
            }
        }
        if self.format.is_none() {
            self.broken = true;
            return true;
        }
        let mut data = Vec::with_capacity(unit.data.len() + 16);
        for nal in nals {
            if !matches!(codec.role(nal), Role::Parameters(_) | Role::Delimiter) {
                data.extend((nal.len() as u32).to_be_bytes());
                data.extend(nal);
            }
        }
        if let Some((decoded, last)) = self.waiting.last_mut() {
            last.duration = ahead(unit.decoded, *decoded).max(1) as u32;
        }
        let sample = Sample {
            data,
            duration: 0, // known once the next frame arrives
            delay: ahead(unit.shown, unit.decoded) as i32,
            key,
        };
        self.waiting.push((unit.decoded, sample));
        true
    }

    /// Adds the pieces of sound in a unit. False when the format changes.
    fn add_sound(&mut self, unit: &Unit) -> bool {
        let opus = opus_channels(&self.source);
        let mut rest = &unit.data[..];
        let mut time = unit.shown;
        loop {
            let packet = match opus {
                Some(channels) => codec::opus_packet(rest, channels),
                None => codec::aac_frame(rest),
            };
            let Some(((format, data, samples), size)) = packet else {
                return true;
            };
            let rate = u64::from(format.rate());
            let format = Format::Sound(format);
            if *self.format.get_or_insert_with(|| format.clone()) != format {
                return false;
            }
            let sample = Sample {
                data: data.to_vec(),
                duration: samples,
                delay: 0,
                key: true,
            };
            self.waiting.push((time, sample));
            time += u64::from(samples) * CLOCK as u64 / rate;
            rest = &rest[size..];
        }
    }

    /// How much media waits to be sent.
    fn waiting_time(&self) -> i64 {
        match (self.waiting.first(), self.waiting.last()) {
            (Some((first, _)), Some((last, _))) => ahead(*last, *first),
            _ => 0,
        }
    }

    /// Sends what waits, as far as it is complete.
    fn send(&mut self, index: u8, start: u64, screen: &Screen) {
        let Some(format) = &self.format else { return };
        let timescale = i64::from(format.timescale());
        let is_video = matches!(format, Format::Video(_));
        // The last frame stays, as it does not know its duration yet.
        let complete = self.waiting.len() - usize::from(is_video && !self.waiting.is_empty());
        let samples: Vec<_> = self.waiting.drain(..complete).collect();
        let samples = samples
            .into_iter()
            .map(|(time, sample)| (ahead(time, start), sample))
            .filter(|(time, _)| *time >= 0);
        let mut run: Vec<Sample> = Vec::new();
        let mut run_start = 0;
        for (time, sample) in samples {
            let place = (time * timescale / CLOCK) as u64;
            let next = self.next.unwrap_or(place);
            let off = (place as i64 - next as i64).abs() > SOUND_GAP * timescale / CLOCK;
            let place = if is_video || off { place } else { next };
            if place != next || run.is_empty() {
                self.fragments += send_run(index, self.fragments, run_start, &run, screen);
                run.clear();
                run_start = place;
            }
            self.next = Some(place + u64::from(sample.duration));
            run.push(sample);
        }
        self.fragments += send_run(index, self.fragments, run_start, &run, screen);
    }
}

/// Sends samples that follow each other. Gives the number of fragments sent.
fn send_run(index: u8, sent: u32, start: u64, run: &[Sample], screen: &Screen) -> u32 {
    if run.is_empty() {
        return 0;
    }
    screen.media(index, mp4::fragment(sent + 1, start, run));
    1
}

impl Remuxer {
    /// Expects a file of its own next, as HLS has them.
    pub fn start_segment(&mut self) {
        self.demuxer.start_segment();
    }

    /// Takes the next `packets` of the stream, and says what of it cannot be shown.
    pub fn play(&mut self, packets: &[u8], screen: &Screen) -> Vec<Problem> {
        let units = self.demuxer.units(packets);
        let mut problems = Vec::new();
        if self.tracks != self.demuxer.tracks() {
            self.tracks = self.demuxer.tracks().to_vec();
            problems = self.choose_tracks();
        }
        if screen.take_overflow() {
            self.choose_tracks();
        }
        for unit in units {
            if !self.add(&unit) {
                // Another format or time: the browser has to start over.
                self.choose_tracks();
                self.add(&unit);
            }
            self.send(screen);
        }
        problems
    }

    /// Picks the first video and sound a browser may play.
    fn choose_tracks(&mut self) -> Vec<Problem> {
        let mut problems = Vec::new();
        let mut choose = |playable: fn(&Track) -> bool, kind, problem: fn(String) -> Problem| {
            let track = self.tracks.iter().find(|track| playable(track));
            if track.is_none() {
                let others = self.tracks.iter().map(Track::name);
                if let Some(name) = { others }.find(|name| name.ends_with(kind)) {
                    problems.push(problem(name.to_string()));
                }
            }
            track.map(Output::new)
        };
        self.video = choose(|t| video_codec(t).is_some(), "video", Problem::NoPicture);
        self.sound = choose(is_playable_sound, "audio", Problem::NoSound);
        self.start = None;
        problems
    }

    /// Adds a unit to its track. False when it starts something new.
    fn add(&mut self, unit: &Unit) -> bool {
        let video = self.video.as_mut().filter(|v| v.source == unit.track);
        if let (Some(video), Some(codec)) = (video, video_codec(&unit.track)) {
            return video.follows(unit) && video.add_frame(unit, codec);
        }
        match self.sound.as_mut().filter(|s| s.source == unit.track) {
            Some(sound) => sound.follows(unit) && sound.add_sound(unit),
            None => true,
        }
    }

    fn send(&mut self, screen: &Screen) {
        let main = self.video.as_ref().or(self.sound.as_ref());
        let Some(waiting) = main.map(Output::waiting_time) else {
            return;
        };
        let Some(start) = self.start.or_else(|| self.begin(waiting, screen)) else {
            // Sound from before the picture is of no use.
            if let (Some(video), Some(sound)) = (&self.video, &mut self.sound) {
                if video.waiting.is_empty() && sound.waiting_time() > SOUND_WAIT {
                    sound.waiting.clear();
                }
            }
            return;
        };
        if waiting < FRAGMENT {
            return;
        }
        for (index, output) in (0..).zip(self.video.iter_mut().chain(&mut self.sound)) {
            output.send(index, start, screen);
        }
    }

    /// Announces the tracks once their formats are known.
    fn begin(&mut self, waiting: i64, screen: &Screen) -> Option<u64> {
        let is_known = |output: &Option<Output>| output.as_ref().is_none_or(|o| o.format.is_some());
        if !is_known(&self.video) {
            return None;
        }
        if !is_known(&self.sound) {
            if waiting < SOUND_WAIT {
                return None;
            }
            self.sound = None;
        }
        let outputs = || self.video.iter().chain(&self.sound);
        let (start, _) = outputs().next()?.waiting.first()?;
        let formats: Vec<_> = outputs().filter_map(|o| o.format.as_ref()).collect();
        screen.tracks(&formats.iter().map(|f| f.mime()).collect::<Vec<_>>());
        for (index, format) in (0..).zip(formats) {
            screen.media(index, mp4::header(format));
        }
        self.start = Some(*start);
        self.start
    }
}

fn video_codec(track: &Track) -> Option<VideoCodec> {
    match track.name() {
        "H264 video" => Some(VideoCodec::H264),
        "H265 video" => Some(VideoCodec::H265),
        _ => None,
    }
}

fn is_playable_sound(track: &Track) -> bool {
    // AAC in LATM (0x11) is packed in another way, and hardly used.
    track.stream_type == 0x0f || opus_channels(track).is_some()
}

/// The channels of an Opus track, if it is one a browser can play.
fn opus_channels(track: &Track) -> Option<u8> {
    if track.name() != "Opus audio" {
        return None;
    }
    let mut descriptors = &track.descriptors[..];
    while let [tag, len, rest @ ..] = descriptors {
        let value = rest.get(..usize::from(*len))?;
        if let (0x7f, [0x80, channels @ 1..=2, ..]) = (tag, value) {
            return Some(*channels);
        }
        descriptors = &rest[value.len()..];
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::mpegts::Muxer;

    /// Parameters of a 1280x720 stream in the baseline profile.
    const SEQUENCE: &[u8] = &[
        0x67, 0x42, 0xc0, 0x1f, 0xd9, 0x00, 0x50, 0x05, 0xbb, 0x01, 0x10, 0x00, 0x00, 0x03, 0x00,
        0x10, 0x00, 0x00, 0x03, 0x03, 0x20, 0xf1, 0x83, 0x24, 0x80,
    ];
    const PICTURE: &[u8] = &[0x68, 0xcb, 0x83, 0xcb, 0x20];

    /// The kinds of the pieces waiting for the browser.
    fn pieces(screen: &Screen) -> Vec<u8> {
        let mut out = Vec::new();
        screen.take(&mut out);
        let mut kinds = Vec::new();
        let mut rest = &out[..];
        while let [kind, _, a, b, c, d, content @ ..] = rest {
            kinds.push(*kind);
            rest = &content[u32::from_be_bytes([*a, *b, *c, *d]) as usize..];
        }
        kinds
    }

    #[test]
    fn announces_and_fragments_a_stream() {
        let screen = Screen::default();
        let mut remuxer = Remuxer::default();
        let mut muxer = Muxer::default();
        let mut play = |time: u64, key: bool| {
            let nals: &[&[u8]] = match key {
                true => &[SEQUENCE, PICTURE, &[0x65, 1, 2]],
                false => &[&[0x41, 1, 2]],
            };
            let packets = muxer.frame(time * 3600, key, nals);
            assert_eq!(remuxer.play(&packets, &screen), []);
        };
        // Nothing can be shown before the first key frame.
        play(0, false);
        assert!(pieces(&screen).is_empty());
        (1..14).for_each(|n| play(n, n == 1));
        // The tracks, their header, and two fragments of 200 ms.
        assert_eq!(pieces(&screen), [1, 2, 2, 2]);
        // A step in time starts over.
        (9000..9003).for_each(|n| play(n, n == 9000));
        assert_eq!(pieces(&screen), [1, 2]);
    }

    #[test]
    fn says_what_cannot_be_shown() {
        let track = |stream_type| Track {
            pid: 256,
            stream_type,
            descriptors: Vec::new(),
        };
        let mut remuxer = Remuxer {
            tracks: vec![track(0x02), track(0x03)],
            ..Default::default()
        };
        assert_eq!(
            remuxer.choose_tracks(),
            [
                Problem::NoPicture("MPEG-2 video".into()),
                Problem::NoSound("MPEG audio".into())
            ]
        );
    }
}
