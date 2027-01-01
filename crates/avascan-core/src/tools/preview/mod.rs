//! Shows live streams in the interface. AvaScan receives a stream the way the
//! stream checks do and repacks it for the browser engine the interface runs
//! in, which fetches it with short requests, so that it also works behind a
//! proxy with a login. WebRTC is the exception: there AvaScan only passes on
//! the offer, and the media goes straight to the browser.

mod codec;
mod demux;
pub(super) mod mp4;
pub(super) mod ndi;
mod remux;

pub use ndi::Finder as NdiFinder;
pub(super) use remux::{Problem, Remuxer};

use super::{lock, stream, Ctx, Shared, ToolConfig};
use serde::Serialize;
use serde_json::json;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Most previews at the same time.
const MAX_PREVIEWS: usize = 6;
/// A preview nobody asks for in this time has been closed.
const ABANDONED: Duration = Duration::from_secs(15);
/// Media that waits for the browser before a download pauses.
const ENOUGH: usize = 8 << 20;
/// Most media kept; a browser this far behind starts over.
const MAX_WAITING: usize = 48 << 20;
/// Most media in one answer, unless a single piece is larger.
const MAX_ANSWER: usize = 2 << 20;

/// What a piece of an answer holds: JSON about the preview, the content types
/// of its tracks, media of one track, a WebRTC answer, or a JPEG picture behind
/// its time in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Piece {
    Status = 0,
    Tracks = 1,
    Media = 2,
    Answer = 3,
    Picture = 4,
}

/// What waits for the browser to fetch it. Every piece has a header: its
/// kind, its track, and its size in four bytes.
#[derive(Default)]
pub struct Screen(Mutex<Waiting>);

#[derive(Default)]
struct Waiting {
    pieces: VecDeque<Vec<u8>>,
    size: usize,
    /// Media got lost here because the browser is too slow.
    overflowed: bool,
}

impl Screen {
    /// Announces the content types of tracks, which start anew.
    pub fn tracks(&self, mimes: &[String]) {
        self.push(Piece::Tracks, 0, json!(mimes).to_string().as_bytes());
    }

    pub fn media(&self, track: u8, media: Vec<u8>) {
        self.push(Piece::Media, track, &media);
    }

    pub fn answer(&self, sdp: &str) {
        self.push(Piece::Answer, 0, sdp.as_bytes());
    }

    /// Shows a picture that is due `time` after the start.
    pub fn picture(&self, time: Duration, jpeg: &[u8]) {
        let time = (time.as_millis() as u32).to_be_bytes();
        self.push(Piece::Picture, 0, &[&time, jpeg].concat());
    }

    fn push(&self, piece: Piece, track: u8, content: &[u8]) {
        let mut waiting = lock(&self.0);
        if waiting.size + content.len() > MAX_WAITING {
            *waiting = Waiting::default();
            waiting.overflowed = true;
        }
        // The browser can only go on at a new start.
        if waiting.overflowed && piece == Piece::Media {
            return;
        }
        waiting.size += content.len();
        waiting.pieces.push_back(packed(piece, track, content));
    }

    /// Whether media was dropped since the last call, so that it has to start anew.
    pub fn take_overflow(&self) -> bool {
        std::mem::take(&mut lock(&self.0).overflowed)
    }

    pub fn has_enough(&self) -> bool {
        lock(&self.0).size > ENOUGH
    }

    /// Moves what fits an answer to `out`.
    fn take(&self, out: &mut Vec<u8>) {
        let mut waiting = lock(&self.0);
        let start = out.len();
        while let Some(piece) = waiting.pieces.front() {
            if out.len() > start && out.len() - start + piece.len() > MAX_ANSWER {
                return;
            }
            waiting.size -= piece.len() - HEADER;
            out.extend(waiting.pieces.pop_front().unwrap_or_default());
        }
    }
}

const HEADER: usize = 6;

fn packed(piece: Piece, track: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + content.len());
    out.extend([piece as u8, track]);
    out.extend((content.len() as u32).to_be_bytes());
    out.extend(content);
    out
}

/// A line for the preview window.
#[derive(Serialize)]
struct Note {
    direction: &'static str,
    text: String,
}

struct Preview {
    screen: Arc<Screen>,
    shared: Arc<Shared>,
    /// The last line of the log the browser has.
    seen: u64,
    asked: Instant,
}

/// The previews on show.
#[derive(Default)]
pub struct Previews {
    open: Arc<Mutex<BTreeMap<u32, Preview>>>,
}

impl Previews {
    /// Starts to receive a stream. A WebRTC stream needs the browser's `offer`.
    pub fn open(&self, config: ToolConfig, offer: Option<String>) -> Result<u32, String> {
        let screen = Arc::new(Screen::default());
        let runner = stream::viewer(&config, offer, screen.clone()).map_err(|e| e.to_string())?;
        let ctx = Ctx::detached(config.kind);
        let shared = ctx.shared.clone();
        let mut open = lock(&self.open);
        if open.len() >= MAX_PREVIEWS {
            return Err(format!(
                "{MAX_PREVIEWS} previews are open. Close one of them first"
            ));
        }
        let ended = shared.clone();
        thread::Builder::new()
            .name("avascan-preview".into())
            .spawn(move || {
                runner(ctx);
                ended.finished.store(true, Ordering::Relaxed);
            })
            .map_err(|e| e.to_string())?;
        if open.is_empty() {
            self.watch();
        }
        let id = (1..).find(|id| !open.contains_key(id)).unwrap_or_default();
        let preview = Preview {
            screen,
            shared,
            seen: 0,
            asked: Instant::now(),
        };
        open.insert(id, preview);
        Ok(id)
    }

    /// What arrived since the last call; without `room` only how it is going.
    pub fn read(&self, id: u32, room: bool) -> Result<Vec<u8>, String> {
        let mut open = lock(&self.open);
        let preview = open.get_mut(&id).ok_or("This preview was closed")?;
        preview.asked = Instant::now();
        let ended = preview.shared.finished.load(Ordering::Relaxed);
        let lines = preview.shared.log.since(preview.seen);
        preview.seen = lines.last().map_or(preview.seen, |line| line.seq);
        let notes: Vec<Note> = lines
            .into_iter()
            .map(|line| Note {
                direction: line.direction,
                text: line.text,
            })
            .collect();
        let status = json!({ "notes": notes, "ended": ended });
        let mut answer = packed(Piece::Status, 0, status.to_string().as_bytes());
        if room {
            preview.screen.take(&mut answer);
        }
        Ok(answer)
    }

    pub fn close(&self, id: u32) {
        if let Some(preview) = lock(&self.open).remove(&id) {
            preview.stop();
        }
    }

    /// Closes the previews whose window is gone, as long as there are any.
    fn watch(&self) {
        let open = Arc::downgrade(&self.open);
        thread::spawn(move || loop {
            thread::sleep(Duration::from_secs(1));
            let Some(open) = open.upgrade() else { return };
            let mut open = lock(&open);
            open.retain(|_, preview| {
                let wanted = preview.asked.elapsed() < ABANDONED;
                if !wanted {
                    preview.stop();
                }
                wanted
            });
            if open.is_empty() {
                return;
            }
        });
    }
}

impl Preview {
    fn stop(&self) {
        self.shared.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for Previews {
    fn drop(&mut self) {
        lock(&self.open).values().for_each(Preview::stop);
    }
}
