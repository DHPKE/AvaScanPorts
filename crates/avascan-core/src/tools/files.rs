//! Keeps the HTTP and TFTP servers inside the folder they serve: whatever a
//! device asks for, it never gets a file from anywhere else.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

/// The path `name` refers to inside `folder` (the folder itself for an empty name).
///
/// `None` when the name leaves the folder: with `..`, an absolute path or a
/// drive, through a symbolic link that points outside, or by naming a Windows
/// device or alternate data stream.
pub fn inside(folder: &Path, name: &str) -> Option<PathBuf> {
    let relative = Path::new(name.trim_start_matches(['/', '\\']));
    let plain = relative
        .components()
        .all(|c| matches!(c, Component::Normal(part) if !is_special(part)));
    if !plain {
        return None;
    }
    let path = folder.join(relative);
    // A file that does not exist yet is judged by the directory it would go into.
    let existing = if path.exists() {
        path.as_path()
    } else {
        path.parent()?
    };
    let (root, target) = (folder.canonicalize().ok()?, existing.canonicalize().ok()?);
    target.starts_with(root).then_some(path)
}

/// Names Windows does not treat as ordinary files: devices such as `NUL` or
/// `COM1.txt`, streams (`file:stream`), and names ending in a dot or space,
/// which it silently maps onto other files.
fn is_special(part: &OsStr) -> bool {
    if !cfg!(windows) {
        return false;
    }
    let Some(name) = part.to_str() else {
        return true;
    };
    let stem = name.split('.').next().unwrap_or_default().trim_end();
    is_device(stem) || name.contains(':') || name.ends_with(['.', ' '])
}

/// A Windows device name: `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`.
fn is_device(stem: &str) -> bool {
    let stem = stem.to_ascii_uppercase();
    let port = |prefix: &str| {
        stem.strip_prefix(prefix)
            .is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
    };
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || port("COM") || port("LPT")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_paths_inside_the_folder() {
        let folder = std::env::temp_dir().join(format!("avascan-files-{}", std::process::id()));
        std::fs::create_dir_all(folder.join("fw")).unwrap();
        std::fs::write(folder.join("fw/image.bin"), b"x").unwrap();

        assert_eq!(
            inside(&folder, "/fw/image.bin"),
            Some(folder.join("fw/image.bin"))
        );
        assert_eq!(inside(&folder, "new.bin"), Some(folder.join("new.bin")));
        assert_eq!(inside(&folder, ""), Some(folder.join("")));
        assert!(inside(&folder, "../etc/passwd").is_none());
        assert!(inside(&folder, "fw/../../secret").is_none());
        assert!(inside(&folder, "missing/new.bin").is_none());

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(std::env::temp_dir(), folder.join("out")).unwrap();
            assert!(inside(&folder, "out").is_none());
            assert!(inside(&folder, "out/anything").is_none());
        }
        std::fs::remove_dir_all(folder).unwrap();
    }

    #[test]
    fn recognises_windows_devices() {
        assert!(["nul", "CON", "com1", "LPT9"].into_iter().all(is_device));
        assert!(!["null", "com", "com10", "console", "lpt0"]
            .into_iter()
            .any(is_device));
    }
}
