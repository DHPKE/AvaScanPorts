//! Syslog receiver (RFC 3164 and RFC 5424 over UDP).

use super::{log, udp, Runner, ToolConfig};
use std::io;

const SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
];
const FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news", "uucp", "cron", "authpriv",
    "ftp", "ntp", "audit", "alert", "clock", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

pub fn receiver(config: &ToolConfig) -> io::Result<Runner> {
    let socket = udp::open(config.port)?;
    Ok(Box::new(move |ctx| {
        let mut buf = [0u8; 65536];
        while ctx.running() {
            while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                ctx.peer_seen(&peer);
                ctx.decoded(&peer, describe(&buf[..n]));
            }
            ctx.idle();
        }
    }))
}

/// "severity.facility: message", from the `<PRI>` prefix when present.
fn describe(data: &[u8]) -> String {
    let text = log::render(data);
    let parsed = text.strip_prefix('<').and_then(|rest| {
        let (pri, message) = rest.split_once('>')?;
        let pri: usize = pri.parse().ok()?;
        let facility = FACILITIES.get(pri / 8)?;
        Some(format!(
            "{}.{facility}: {}",
            SEVERITIES[pri % 8],
            message.trim_end_matches("\\n")
        ))
    });
    parsed.unwrap_or(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_severity_and_facility() {
        assert_eq!(
            describe(b"<134>switch1: port 3 up\n"),
            "info.local0: switch1: port 3 up"
        );
        assert_eq!(describe(b"no priority"), "no priority");
    }
}
