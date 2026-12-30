//! Small formatting and byte-reading helpers shared by the protocol parsers.

use serde::de::DeserializeOwned;
use serde::Serialize;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

/// Reads a file of AvaScan's own; `None` if there is none yet.
pub fn read_json<T: DeserializeOwned>(file: &Path) -> io::Result<Option<T>> {
    match std::fs::read(file) {
        Ok(text) => Ok(Some(serde_json::from_slice(&text)?)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Replaces a file as a whole, so a crash never leaves half of it. Only the
/// user AvaScan runs as can read it.
pub fn write_json(file: &Path, contents: &impl Serialize) -> io::Result<()> {
    let text = serde_json::to_vec_pretty(contents)?;
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let new = file.with_extension("new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut written = options.open(&new)?;
    written.write_all(&text)?;
    // A device can lose power right after this.
    written.sync_all()?;
    std::fs::rename(new, file)
}

/// Formats bytes as colon-separated lowercase hex, e.g. a MAC address or EUI-64.
pub fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Formats bytes as plain lowercase hex, such as a digest.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Reads `N` bytes at `offset`. Offsets come from packets, so nothing here may overflow.
pub fn bytes<const N: usize>(buf: &[u8], offset: usize) -> Option<[u8; N]> {
    buf.get(offset..offset.checked_add(N)?)?.try_into().ok()
}

/// Reads a big-endian `u16` at `offset`.
pub fn be16(buf: &[u8], offset: usize) -> Option<u16> {
    bytes(buf, offset).map(u16::from_be_bytes)
}

/// Reads a little-endian `u16` at `offset`.
pub fn le16(buf: &[u8], offset: usize) -> Option<u16> {
    bytes(buf, offset).map(u16::from_le_bytes)
}

/// Reads a big-endian `u32` at `offset`.
pub fn be32(buf: &[u8], offset: usize) -> Option<u32> {
    bytes(buf, offset).map(u32::from_be_bytes)
}

/// Reads an IPv4 address at `offset`.
pub fn ipv4(buf: &[u8], offset: usize) -> Option<Ipv4Addr> {
    bytes::<4>(buf, offset).map(Ipv4Addr::from)
}

/// The subnet mask of a prefix length; anything past /32 counts as /32.
pub fn netmask(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32u32.saturating_sub(u32::from(prefix)))
        .unwrap_or(0)
}

/// Cuts `text` to at most `max` bytes, on a character boundary, marking the cut.
pub fn truncate(mut text: String, max: usize) -> String {
    if text.len() > max {
        let end = (0..=max)
            .rev()
            .find(|&i| text.is_char_boundary(i))
            .unwrap_or(0);
        text.truncate(end);
        text.push('…');
    }
    text
}

/// Reads a NUL-terminated (or NUL-padded) ASCII string from a fixed-size field.
pub fn c_string(buf: &[u8], offset: usize, len: usize) -> String {
    let field = buf
        .get(offset..offset.saturating_add(len).min(buf.len()))
        .unwrap_or_default();
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).trim().to_string()
}

/// The text of the first `<tag>` in an XML document.
pub fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let start = xml.find(&format!("<{tag}>"))? + tag.len() + 2;
    let end = start + xml[start..].find(&format!("</{tag}>"))?;
    Some(unescape(xml[start..end].trim()))
}

/// Resolves the character entities common in XML and HTML text.
pub fn unescape(text: &str) -> String {
    [
        ("&lt;", "<"),
        ("&gt;", ">"),
        ("&quot;", "\""),
        ("&apos;", "'"),
        ("&#39;", "'"),
        ("&nbsp;", " "),
        ("&amp;", "&"),
    ]
    .iter()
    .fold(text.to_string(), |text, (entity, character)| {
        text.replace(entity, character)
    })
}

/// Human readable "time since" label, e.g. `4s`, `2m`, `1h`.
pub fn ago(elapsed: Duration) -> String {
    let s = elapsed.as_secs();
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m", s / 60),
        _ => format!("{}h", s / 3600),
    }
}

/// Formats a number with thousands separators, e.g. `1,234,567`.
pub fn count(n: u64) -> String {
    let digits = n.to_string();
    let mut text = String::with_capacity(digits.len() * 4 / 3);
    for (i, digit) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            text.push(',');
        }
        text.push(digit);
    }
    text
}

/// Formats a number of bytes using SI units.
pub fn size(bytes: u64) -> String {
    match bytes as f64 {
        b if b >= 1e9 => format!("{:.2} GB", b / 1e9),
        b if b >= 1e6 => format!("{:.1} MB", b / 1e6),
        b if b >= 1e3 => format!("{:.1} kB", b / 1e3),
        b => format!("{b:.0} B"),
    }
}

/// Formats a bit rate using SI units.
pub fn bitrate(bits_per_sec: f64) -> String {
    match bits_per_sec {
        b if b >= 1e9 => format!("{:.2} Gb/s", b / 1e9),
        b if b >= 1e6 => format!("{:.2} Mb/s", b / 1e6),
        b if b >= 1e3 => format!("{:.1} kb/s", b / 1e3),
        b => format!("{b:.0} b/s"),
    }
}

/// Formats an uptime given in hundredths of a second (SNMP TimeTicks).
pub fn timeticks(ticks: u64) -> String {
    let secs = ticks / 100;
    let (d, h, m) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60);
    format!("{d}d {h:02}h {m:02}m")
}

/// Joins an iterator of displayable items with `", "`.
pub fn join<I, T>(items: I) -> String
where
    I: IntoIterator<Item = T>,
    T: std::fmt::Display,
{
    items
        .into_iter()
        .map(|i| i.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_values() {
        assert_eq!(hex_colon(&[0, 0x1d, 0xc1]), "00:1d:c1");
        assert_eq!(c_string(b"abc\0\0def", 0, 8), "abc");
        assert_eq!(ago(Duration::from_secs(125)), "2m");
        assert_eq!(bitrate(1_500_000.0), "1.50 Mb/s");
        assert_eq!((count(26), count(612_000)), ("26".into(), "612,000".into()));
        assert_eq!(
            (size(300), size(612_000_000)),
            ("300 B".into(), "612.0 MB".into())
        );
        assert_eq!(timeticks(8_640_000 + 360_000), "1d 01h 00m");
    }

    #[test]
    fn reads_never_run_past_the_buffer() {
        assert_eq!(be16(&[1, 2, 3], 1), Some(0x0203));
        assert_eq!(be16(&[1, 2, 3], 2), None);
        assert_eq!(be32(&[0; 4], usize::MAX), None);
        assert_eq!(c_string(b"abc", 1, usize::MAX), "bc");
    }

    #[test]
    fn masks_and_truncates() {
        assert_eq!(netmask(24), 0xffff_ff00);
        assert_eq!(
            (netmask(0), netmask(32), netmask(40)),
            (0, u32::MAX, u32::MAX)
        );
        assert_eq!(truncate("häää".into(), 4), "hä…");
        assert_eq!(truncate("short".into(), 5), "short");
    }
}
