//! Continues the scan that was running when the device restarted.

use avascan_core::{read_json, write_json, Engine, ScanOptions};
use serde::{Deserialize, Serialize};
use std::io;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

/// How often to try while the network interface has no address yet.
const RETRY: Duration = Duration::from_secs(5);

/// The scan to start.
#[derive(Clone, Serialize, Deserialize)]
struct Scan {
    interface: String,
    options: ScanOptions,
}

/// The scan the user wants to run, and the file that keeps it.
pub struct Resume {
    file: PathBuf,
    /// The scan still to be continued, until it runs or the user decides otherwise.
    pending: Mutex<Option<Scan>>,
}

impl Resume {
    pub fn new(file: PathBuf) -> Self {
        let pending = read_json(&file).unwrap_or_else(|e| {
            eprintln!("Cannot read {}: {e}", file.display());
            None
        });
        Self {
            file,
            pending: Mutex::new(pending),
        }
    }

    /// Starts the scan of the last run, as soon as its interface is there.
    /// Returns once it runs or is no longer wanted.
    pub fn run(&self, engine: &Engine) {
        loop {
            {
                let mut pending = self.lock();
                let Some(scan) = pending.clone() else { return };
                if engine.start(&scan.interface, scan.options).is_ok() {
                    *pending = None;
                    return;
                }
            }
            std::thread::sleep(RETRY);
        }
    }

    /// Starts the scan the user chose, and again after a restart.
    pub fn start(
        &self,
        engine: &Engine,
        interface: String,
        options: ScanOptions,
    ) -> Result<(), String> {
        let mut pending = self.lock();
        engine.start(&interface, options.clone())?;
        *pending = None;
        let scan = Scan { interface, options };
        self.report(write_json(&self.file, &scan));
        Ok(())
    }

    /// Stops the scan, also for the next run.
    pub fn stop(&self, engine: &Engine) {
        let mut pending = self.lock();
        *pending = None;
        engine.stop();
        self.report(match std::fs::remove_file(&self.file) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        });
    }

    /// A scan runs without its file too; it just will not survive a restart.
    fn report(&self, result: io::Result<()>) {
        if let Err(e) = result {
            eprintln!("Cannot change {}: {e}", self.file.display());
        }
    }

    fn lock(&self) -> MutexGuard<'_, Option<Scan>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn continues_only_a_scan_that_was_not_stopped() {
        let folder = std::env::temp_dir().join(format!("avascan-resume-{}", std::process::id()));
        let file = folder.join("scan.json");
        let engine = Engine::new();
        let scan = Scan {
            interface: "nope0".into(),
            options: ScanOptions::default(),
        };
        write_json(&file, &scan).unwrap();
        let resume = Resume::new(file.clone());
        assert_eq!(resume.lock().as_ref().unwrap().interface, "nope0");

        // An interface that is not there leaves the scan of the last run waiting.
        let options = ScanOptions::default();
        assert!(resume.start(&engine, "nope1".into(), options).is_err());
        assert!(resume.lock().is_some());
        resume.stop(&engine);
        resume.run(&engine);
        assert!(!file.exists() && Resume::new(file).lock().is_none());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
