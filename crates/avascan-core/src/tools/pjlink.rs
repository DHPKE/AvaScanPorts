//! A PJLink client for controlling projectors and displays.

use super::{udp, Runner, ToolConfig};
use crate::pjlink::{self, Session};
use std::io;

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let peer = udp::resolve(&config.host, config.port)?;
    // Fails right away when nothing there speaks PJLink or the password is wrong.
    Session::open(&peer, &config.password)?.ask("%1POWR ?")?;
    let password = config.password.clone();
    Ok(Box::new(move |ctx| {
        ctx.peer_seen(&peer);
        while ctx.running() {
            while let Some(message) = ctx.next_message() {
                let text = String::from_utf8_lossy(&message.data);
                let command = text.trim();
                if !is_command(command) {
                    ctx.error("Commands look like %1POWR ? or %1POWR 1");
                    continue;
                }
                ctx.sent_text(&peer, command.to_string());
                // One connection per command: projectors drop idle ones, and
                // may keep others out while one is open.
                let answer =
                    Session::open(&peer, &password).and_then(|mut session| session.ask(command));
                match answer {
                    Ok(value) => ctx.decoded(&peer, describe(command, &value)),
                    Err(e) => ctx.error_at(&peer, e.to_string()),
                }
            }
            ctx.idle();
        }
    }))
}

/// Whether `text` is one command, as in `%1POWR ?`: class, name and parameter.
fn is_command(text: &str) -> bool {
    text.starts_with('%') && text.get(6..7) == Some(" ") && !text.contains(char::is_control)
}

/// The answer in words, with what the projector sent when that differs.
fn describe(command: &str, value: &str) -> String {
    let words = pjlink::describe(command, value);
    if words == value {
        words
    } else {
        format!("{words} ({value})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pjlink::tests::projector;
    use crate::tools::tests::{send_to, texts};
    use crate::tools::{Kind, Tools};
    use std::time::Duration;

    #[test]
    fn controls_a_protected_projector() {
        let addr = projector("secret");
        let config = |password: &str| ToolConfig {
            host: addr.ip().to_string(),
            password: password.into(),
            ..ToolConfig::new(Kind::PjlinkClient, addr.port())
        };
        let tools = Tools::default();
        assert!(tools.start(config("wrong")).is_err());
        tools.start(config("secret")).unwrap();
        for command in ["%1POWR ?", "%1POWR 0", "power off"] {
            send_to(&tools, Kind::PjlinkClient, "", command);
        }
        std::thread::sleep(Duration::from_millis(500));
        assert_eq!(texts(&tools, Kind::PjlinkClient, "in"), ["On (1)", "OK"]);
        assert_eq!(texts(&tools, Kind::PjlinkClient, "error").len(), 1);
        // The password never leaves the tool.
        let status = serde_json::to_string(&tools.status()).unwrap();
        assert!(!status.contains("secret"), "{status}");
    }
}
