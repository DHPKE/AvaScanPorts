//! The tools' shared log, read incrementally by the interface.

use super::{lock, Kind};
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

pub const IN: &str = "in";
pub const OUT: &str = "out";
pub const INFO: &str = "info";
pub const ERROR: &str = "error";

const MAX_ENTRIES: usize = 5000;
/// Bytes of a message kept for display.
const MAX_SHOWN: usize = 2048;
/// Longest line of text kept, whatever it describes.
const MAX_TEXT: usize = 4 * MAX_SHOWN;

/// One line of the log.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub seq: u64,
    /// Milliseconds since the Unix epoch, shown in local time by the interface.
    pub at: u64,
    pub tool: Kind,
    pub direction: &'static str,
    pub peer: String,
    pub text: String,
    pub hex: String,
    pub bytes: usize,
}

#[derive(Default)]
pub struct Log(Mutex<(u64, VecDeque<LogEntry>)>);

impl Log {
    pub fn add(&self, tool: Kind, direction: &'static str, peer: &str, text: String, data: &[u8]) {
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut guard = lock(&self.0);
        let (seq, entries) = &mut *guard;
        *seq += 1;
        if entries.len() == MAX_ENTRIES {
            entries.pop_front();
        }
        entries.push_back(LogEntry {
            seq: *seq,
            at,
            tool,
            direction,
            peer: peer.to_string(),
            text: crate::util::truncate(text, MAX_TEXT),
            hex: hex(&data[..data.len().min(MAX_SHOWN)]),
            bytes: data.len(),
        });
    }

    pub fn since(&self, seq: u64) -> Vec<LogEntry> {
        let guard = lock(&self.0);
        guard.1.iter().filter(|e| e.seq > seq).cloned().collect()
    }

    /// Forgets the lines of one tool.
    pub fn clear(&self, tool: Kind) {
        lock(&self.0).1.retain(|e| e.tool != tool);
    }
}

/// Shows bytes as text on one line, escaping line breaks and control bytes.
pub fn render(data: &[u8]) -> String {
    let shown = &data[..data.len().min(MAX_SHOWN)];
    let mut text = String::with_capacity(shown.len());
    for c in String::from_utf8_lossy(shown).chars() {
        match c {
            '\r' => text.push_str("\\r"),
            '\n' => text.push_str("\\n"),
            '\t' => text.push_str("\\t"),
            c if c.is_control() => text.push_str(&format!("\\x{:02x}", c as u32)),
            c => text.push(c),
        }
    }
    if data.len() > MAX_SHOWN {
        text.push('…');
    }
    text
}

fn hex(data: &[u8]) -> String {
    data.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clears_one_tool_only() {
        let log = Log::default();
        for tool in [Kind::Syslog, Kind::Osc] {
            log.add(tool, INFO, "", "Started".into(), &[]);
        }
        log.clear(Kind::Syslog);
        let left: Vec<_> = log.since(0).into_iter().map(|e| e.tool).collect();
        assert_eq!(left, [Kind::Osc]);
    }

    #[test]
    fn renders_control_bytes_visibly() {
        assert_eq!(render(b"ok\r\n\x01"), "ok\\r\\n\\x01");
    }
}
