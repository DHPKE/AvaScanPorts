//! Streams the user saved to have their addresses checked during every scan.

use crate::records::SavedStream;
use crate::tools::stream::{self, Sample};
use crate::tools::{Kind, ToolConfig};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

const CHECK_INTERVAL: Duration = Duration::from_secs(30);
const MAX_SAVED: usize = 64;

/// The saved streams, and the file that keeps them.
#[derive(Default)]
pub struct SavedStreams(Mutex<Store>);

#[derive(Default)]
struct Store {
    file: Option<PathBuf>,
    streams: Vec<SavedStream>,
}

/// A saved stream in the file.
#[derive(Serialize, Deserialize)]
struct Entry {
    kind: Kind,
    address: String,
}

impl SavedStreams {
    /// Reads the streams saved in `file`, which later changes go to.
    pub fn load(&self, file: PathBuf) -> io::Result<()> {
        let entries: Vec<Entry> = match std::fs::read(&file) {
            Ok(text) => serde_json::from_slice(&text)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        let streams = entries.into_iter().take(MAX_SAVED);
        let streams = streams.filter_map(|e| SavedStream::new(e.kind, e.address));
        *self.lock() = Store {
            streams: streams.collect(),
            file: Some(file),
        };
        Ok(())
    }

    /// Saves the stream a check is set to.
    pub fn add(&self, config: &ToolConfig) -> Result<(), String> {
        let address = stream::address_to_save(config).map_err(|e| e.to_string())?;
        let stream = SavedStream::new(config.kind, address)
            .ok_or("Streams of this protocol cannot be saved")?;
        let mut store = self.lock();
        if store
            .streams
            .iter()
            .any(|s| s.is(stream.protocol, &stream.address))
        {
            return Err("This stream is saved already".into());
        }
        if store.streams.len() == MAX_SAVED {
            return Err(format!("At most {MAX_SAVED} streams can be saved"));
        }
        store.change(|streams| streams.push(stream))
    }

    pub fn remove(&self, protocol: &str, address: &str) -> Result<(), String> {
        self.lock()
            .change(|streams| streams.retain(|s| !s.is(protocol, address)))
    }

    pub fn list(&self) -> Vec<SavedStream> {
        self.lock().streams.clone()
    }

    /// The streams whose next check is due.
    pub fn due(&self) -> Vec<SavedStream> {
        let mut streams = self.list();
        streams.retain(|s| {
            let last = s.checked.as_ref();
            last.is_none_or(|(at, _)| at.elapsed() > CHECK_INTERVAL)
        });
        streams
    }

    /// Checks a stream. Returns whether it is online if that changed.
    pub fn check(&self, stream: &SavedStream) -> Option<bool> {
        let result = stream::sample(stream.kind, &stream.address).map_err(|e| e.to_string());
        let online = result.is_ok();
        let mut store = self.lock();
        // Unless it was removed meanwhile.
        let mut streams = store.streams.iter_mut();
        let stream = streams.find(|s| s.is(stream.protocol, &stream.address))?;
        (stream.record(result) != Some(online)).then_some(online)
    }

    fn lock(&self) -> MutexGuard<'_, Store> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Store {
    /// Changes the list, unless the file cannot be written.
    fn change(&mut self, change: impl FnOnce(&mut Vec<SavedStream>)) -> Result<(), String> {
        let mut streams = self.streams.clone();
        change(&mut streams);
        if let Some(file) = &self.file {
            write(file, &streams).map_err(|e| format!("Cannot write {}: {e}", file.display()))?;
        }
        self.streams = streams;
        Ok(())
    }
}

/// Replaces the file as a whole, so a crash never leaves half of it.
fn write(file: &PathBuf, streams: &[SavedStream]) -> io::Result<()> {
    let entries = streams.iter().map(|s| Entry {
        kind: s.kind,
        address: s.address.clone(),
    });
    let text = serde_json::to_vec_pretty(&entries.collect::<Vec<_>>())?;
    if let Some(folder) = file.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let new = file.with_extension("new");
    std::fs::write(&new, text)?;
    std::fs::rename(new, file)
}

impl SavedStream {
    fn new(kind: Kind, address: String) -> Option<Self> {
        Some(Self {
            kind,
            protocol: stream::protocol_of(kind)?,
            address,
            checked: None,
            last_online: None,
        })
    }

    fn is(&self, protocol: &str, address: &str) -> bool {
        self.protocol == protocol && self.address == address
    }

    /// Takes in the result of a check; returns whether the stream was online before.
    fn record(&mut self, result: Result<Sample, String>) -> Option<bool> {
        let now = Instant::now();
        if result.is_ok() {
            self.last_online = Some(now);
        }
        let before = self.checked.replace((now, result));
        before.map(|(_, result)| result.is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(kind: Kind, address: &str) -> ToolConfig {
        ToolConfig {
            host: address.into(),
            ..ToolConfig::new(kind, 0)
        }
    }

    #[test]
    fn keeps_streams_in_the_file() {
        let folder = std::env::temp_dir().join(format!("avascan-saved-{}", std::process::id()));
        let file = folder.join("streams.json");
        let saved = SavedStreams::default();
        saved.load(file.clone()).unwrap();
        let address = "rtsp://10.0.0.5/cam1";
        saved.add(&config(Kind::RtspClient, address)).unwrap();
        assert!(saved.add(&config(Kind::RtspClient, address)).is_err());
        let hls = "http://10.0.0.5/cam1/index.m3u8";
        saved.add(&config(Kind::HlsClient, hls)).unwrap();
        saved.remove("RTSP", address).unwrap();

        let again = SavedStreams::default();
        again.load(file).unwrap();
        std::fs::remove_dir_all(folder).unwrap();
        let kept: Vec<_> = again
            .due()
            .into_iter()
            .map(|s| (s.protocol, s.address))
            .collect();
        assert_eq!(kept, [("HLS", hls.to_string())]);
    }

    #[test]
    fn never_keeps_secrets() {
        let saved = SavedStreams::default();
        for (kind, address) in [
            (Kind::RtspClient, "rtsp://me:pw@10.0.0.5/cam1"),
            (
                Kind::SrtClient,
                "srt://10.0.0.5:8890?streamid=read:cam1:me:pw",
            ),
            (Kind::OmtClient, "omt://10.0.0.5:6400"),
        ] {
            assert!(saved.add(&config(kind, address)).is_err(), "{address}");
        }
        let with_key = ToolConfig {
            stream_key: "secret".into(),
            ..config(Kind::RtmpClient, "rtmp://10.0.0.5/live")
        };
        assert!(saved.add(&with_key).is_err());
        let with_id = ToolConfig {
            stream_key: "read:live/encoder".into(),
            ..config(Kind::SrtClient, "srt://10.0.0.5:8890")
        };
        saved.add(&with_id).unwrap();
        let address = &saved.list()[0].address;
        assert_eq!(address, "srt://10.0.0.5:8890?streamid=read:live/encoder");
    }
}
