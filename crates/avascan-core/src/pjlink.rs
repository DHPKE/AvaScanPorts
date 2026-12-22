//! PJLink: asking projectors and displays for their state, and controlling them.

use md5::{Digest, Md5};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// TCP port projectors listen on.
pub const PORT: u16 = 4352;
/// Longest a projector may take to accept a connection or answer a command.
const TIMEOUT: Duration = Duration::from_secs(3);
/// Longest line read from a projector; the protocol allows 136 bytes.
const MAX_LINE: usize = 1024;

/// A connection to a projector. Projectors close idle connections, and many
/// serve only one at a time, so keep one no longer than needed.
pub struct Session {
    stream: TcpStream,
    /// Bytes received past the last line.
    pending: Vec<u8>,
    login: Login,
}

enum Login {
    /// Commands are accepted as they are.
    Done,
    /// The next command must start with this digest.
    Digest(String),
    /// The projector wants a password and none was given.
    PasswordRequired,
}

impl Session {
    pub fn open(addr: &SocketAddr, password: &str) -> io::Result<Self> {
        let stream = TcpStream::connect_timeout(addr, TIMEOUT)?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let mut session = Self {
            stream,
            pending: Vec::new(),
            login: Login::Done,
        };
        let greeting = session.read_line()?;
        let mut words = greeting.split_whitespace();
        session.login = match (words.next(), words.next(), words.next()) {
            (Some("PJLINK"), Some("0"), _) => Login::Done,
            (Some("PJLINK"), Some("1"), Some(_)) if password.is_empty() => Login::PasswordRequired,
            (Some("PJLINK"), Some("1"), Some(seed)) => Login::Digest(digest(seed, password)),
            _ => return Err(io::Error::other("Not a PJLink projector")),
        };
        Ok(session)
    }

    /// Sends a command such as `%1POWR ?` and returns the value it is answered with.
    pub fn ask(&mut self, command: &str) -> io::Result<String> {
        let digest = match std::mem::replace(&mut self.login, Login::Done) {
            Login::Done => String::new(),
            Login::Digest(digest) => digest,
            Login::PasswordRequired => {
                self.login = Login::PasswordRequired;
                return Err(denied("The projector requires a password"));
            }
        };
        self.stream
            .write_all(format!("{digest}{command}\r").as_bytes())?;
        loop {
            let line = self.read_line()?;
            if line.eq_ignore_ascii_case("PJLINK ERRA") {
                return Err(denied("The projector refused the password"));
            }
            // Skip answers to anything else, such as a command that timed out.
            if let Some(value) = answer(&line, command) {
                return Ok(value.to_string());
            }
        }
    }

    fn read_line(&mut self) -> io::Result<String> {
        let deadline = Instant::now() + TIMEOUT;
        let mut chunk = [0u8; 256];
        loop {
            if let Some(end) = self.pending.iter().position(|&b| b == b'\r') {
                let line: Vec<u8> = self.pending.drain(..=end).collect();
                return Ok(String::from_utf8_lossy(&line).trim().to_string());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || self.pending.len() > MAX_LINE {
                return Err(silent());
            }
            self.stream.set_read_timeout(Some(left))?;
            match self.stream.read(&mut chunk) {
                Ok(0) => return Err(io::Error::other("The projector closed the connection")),
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                // Platforms differ in how they report a read that timed out.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
                {
                    return Err(silent());
                }
                Err(e) => return Err(e),
            }
        }
    }
}

fn silent() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "The projector did not answer")
}

fn denied(reason: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

/// Proves knowledge of the password without sending it.
fn digest(seed: &str, password: &str) -> String {
    Md5::digest(format!("{seed}{password}"))
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The value in `line` when it answers `command`: `%1POWR=1` answers `%1POWR ?`.
fn answer<'a>(line: &'a str, command: &str) -> Option<&'a str> {
    let (name, value) = line.split_once('=')?;
    let asked = command.split_whitespace().next()?;
    name.eq_ignore_ascii_case(asked).then_some(value)
}

/// What an error code in an answer means.
pub fn error(value: &str) -> Option<&'static str> {
    Some(match value {
        "ERR1" => "Not supported",
        "ERR2" => "Out of range",
        "ERR3" => "Not available now",
        "ERR4" => "Projector failure",
        _ => return None,
    })
}

/// Puts the value a command was answered with into words.
pub fn describe(command: &str, value: &str) -> String {
    if let Some(error) = error(value) {
        return error.to_string();
    }
    match command.get(2..6).unwrap_or_default() {
        "POWR" => match value {
            "0" => "Standby",
            "1" => "On",
            "2" => "Cooling down",
            "3" => "Warming up",
            other => other,
        }
        .to_string(),
        "AVMT" => match value {
            "11" => "Picture muted",
            "21" => "Sound muted",
            "31" => "Picture and sound muted",
            "10" | "20" | "30" => "Not muted",
            other => other,
        }
        .to_string(),
        "INPT" => input(value),
        "LAMP" => lamps(value),
        "ERST" => faults(value),
        _ => value.to_string(),
    }
}

/// An input: a digit for its type, then its number.
fn input(value: &str) -> String {
    let mut chars = value.chars();
    let kind = match chars.next() {
        Some('1') => "RGB",
        Some('2') => "Video",
        Some('3') => "Digital",
        Some('4') => "Storage",
        Some('5') => "Network",
        Some('6') => "Internal",
        _ => return value.to_string(),
    };
    format!("{kind} {}", chars.as_str())
}

/// Pairs of the hours a lamp was lit and whether it is lit now.
fn lamps(value: &str) -> String {
    let words: Vec<&str> = value.split_whitespace().collect();
    let hours = words.chunks(2).map(|lamp| format!("{} h", lamp[0]));
    crate::util::join(hours)
}

/// One digit per part: 0 for fine, 1 for a warning, 2 for an error.
fn faults(value: &str) -> String {
    const PARTS: [&str; 6] = ["Fan", "Lamp", "Temperature", "Cover", "Filter", "Other"];
    let faults: Vec<String> = PARTS
        .iter()
        .zip(value.chars())
        .filter_map(|(part, state)| match state {
            '1' => Some(format!("{part} warning")),
            '2' => Some(format!("{part} error")),
            _ => None,
        })
        .collect();
    if faults.is_empty() {
        "None".to_string()
    } else {
        faults.join(", ")
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    /// A projector serving one connection after the other, with an optional password.
    pub fn projector(password: &'static str) -> SocketAddr {
        const SEED: &str = "498e4a67";
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream.unwrap();
                let mut lines = BufReader::new(stream.try_clone().unwrap()).split(b'\r');
                let mut login = String::new();
                if password.is_empty() {
                    stream.write_all(b"PJLINK 0\r").unwrap();
                } else {
                    write!(stream, "PJLINK 1 {SEED}\r").unwrap();
                    login = digest(SEED, password);
                }
                while let Some(Ok(line)) = lines.next() {
                    let line = String::from_utf8(line).unwrap();
                    let Some(command) = line.strip_prefix(&login) else {
                        stream.write_all(b"PJLINK ERRA\r").unwrap();
                        break;
                    };
                    login.clear();
                    let value = match command {
                        "%1POWR ?" => "1",
                        "%1NAME ?" => "Screen left",
                        "%1CLSS ?" => "1",
                        "%1LAMP ?" => "1200 1 80 0",
                        "%1POWR 0" => "OK",
                        _ => "ERR1",
                    };
                    write!(stream, "{}={value}\r", &command[..6]).unwrap();
                }
            }
        });
        addr
    }

    #[test]
    fn asks_open_and_protected_projectors() {
        let mut open = Session::open(&projector(""), "").unwrap();
        assert_eq!(open.ask("%1NAME ?").unwrap(), "Screen left");

        let protected = projector("secret");
        let mut session = Session::open(&protected, "secret").unwrap();
        assert_eq!(session.ask("%1POWR ?").unwrap(), "1");
        assert_eq!(session.ask("%1POWR 0").unwrap(), "OK");
        drop(session);
        for password in ["", "wrong"] {
            let mut session = Session::open(&protected, password).unwrap();
            let error = session.ask("%1POWR ?").unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        }
    }

    #[test]
    fn matches_the_digest_of_the_specification() {
        assert_eq!(
            digest("498e4a67", "JBMIAProjectorLink"),
            "5d8409bc1c3fa39749434aa3a5c38682"
        );
    }

    #[test]
    fn describes_values() {
        assert_eq!(describe("%1POWR ?", "3"), "Warming up");
        assert_eq!(describe("%1INPT ?", "31"), "Digital 1");
        assert_eq!(describe("%1LAMP ?", "1200 1 80 0"), "1200 h, 80 h");
        assert_eq!(describe("%1ERST ?", "000000"), "None");
        assert_eq!(describe("%1ERST ?", "010020"), "Lamp warning, Filter error");
        assert_eq!(describe("%1INPT ?", "ERR3"), "Not available now");
        assert_eq!(describe("é", "1"), "1");
    }
}
