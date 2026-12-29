//! Asks SDVoE control servers for their devices over the SDVoE API. Only
//! commands that read are sent.

use super::{ports, probes, Ctx};
use crate::ingest;
use crate::names::NameSource;
use crate::protocols::sdvoe::{self, Role};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream};
use std::time::{Duration, Instant};

/// The name of the service on the ports of the API.
pub const API: &str = "SDVoE API";
/// API versions to ask for, as servers can refuse those they do not support.
const VERSIONS: [&str; 2] = ["3.0.0.0", "2.0.0.0"];
/// Longest wait for one reply, and for the result of one command.
const REPLY_DEADLINE: Duration = Duration::from_secs(3);
const RESULT_DEADLINE: Duration = Duration::from_secs(20);
const MAX_REPLY: usize = 8 * 1024 * 1024;

/// A connection to a server that speaks the API.
pub struct Session {
    stream: TcpStream,
    received: Vec<u8>,
    /// The server accepted one of the versions, so it takes commands.
    ready: bool,
}

impl Session {
    /// Connects and introduces itself. `None` if nothing speaks the API there.
    pub fn open(ip: Ipv4Addr, port: u16) -> Option<Self> {
        let mut session = Self {
            stream: ports::connect(ip, port).ok()?,
            received: Vec::new(),
            ready: false,
        };
        for version in VERSIONS {
            let reply = session.ask(&format!("require blueriver_api {version}"))?;
            session.ready = reply["status"] == "SUCCESS";
            if session.ready {
                break;
            }
        }
        Some(session)
    }

    /// Sends a command and waits for its reply, passing over notifications.
    fn ask(&mut self, command: &str) -> Option<Value> {
        self.stream
            .write_all(format!("{command}\r\n").as_bytes())
            .ok()?;
        let deadline = Instant::now() + REPLY_DEADLINE;
        let mut chunk = vec![0; 64 * 1024];
        while Instant::now() < deadline && self.received.len() < MAX_REPLY {
            while let Some(reply) = sdvoe::take_reply(&mut self.received) {
                if matches!(
                    reply["status"].as_str(),
                    Some("SUCCESS" | "ERROR" | "PROCESSING")
                ) {
                    return Some(reply);
                }
            }
            let len = self.stream.read(&mut chunk).ok().filter(|&len| len > 0)?;
            self.received.extend_from_slice(&chunk[..len]);
        }
        None
    }

    /// The result of a command, which the server may take a while to work out.
    fn result(&mut self, command: &str) -> Option<Value> {
        let deadline = Instant::now() + RESULT_DEADLINE;
        let mut reply = self.ask(command)?;
        while reply["status"] == "PROCESSING" && Instant::now() < deadline {
            let request = reply["request_id"].as_u64()?;
            std::thread::sleep(Duration::from_millis(500));
            reply = self.ask(&format!("request {request}"))?;
        }
        (reply["status"] == "SUCCESS").then(|| reply["result"].take())
    }
}

/// Records a control server and its devices, unless too many queries are already running.
pub fn list_devices_in_background(ctx: &Ctx, ip: Ipv4Addr, port: u16) {
    probes::in_background(ctx, "sdvoe", move |ctx| list_devices(ctx, ip, port));
}

fn list_devices(ctx: &Ctx, ip: Ipv4Addr, port: u16) {
    let Some(mut session) = Session::open(ip, port) else {
        return;
    };
    let result = match session.ready {
        true => session.result("get all settings"),
        false => None,
    };
    let mut state = ctx.inventory.lock();
    if let Some(server) = ingest::sdvoe_device(&mut state, Some(ip), None, API) {
        server.role = Role::Server;
    }
    let Some(result) = result else {
        state.log(
            "Warning",
            format!("SDVoE server at {ip}:{port} does not list its devices"),
        );
        return;
    };
    for found in sdvoe::devices(&result) {
        let Some(device) = ingest::sdvoe_device(&mut state, None, Some(found.mac), API) else {
            return;
        };
        device.role = found.role;
        device.chipset = found.chipset;
        device.firmware = found.firmware;
        device.active = Some(found.active);
        device.streams = found.streams;
        if !found.name.is_empty() {
            device.name.clone_from(&found.name);
        }
        if let Some(ip) = device.ip {
            state.learn_name(ip, NameSource::Sdvoe, &found.name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;

    /// Serves one client that asks for a version, a list, and then its result.
    fn serve(listener: TcpListener) {
        let (mut stream, _) = listener.accept().unwrap();
        let mut lines = BufReader::new(stream.try_clone().unwrap()).lines();
        let mut answer = |command: &str, reply: &str| {
            assert_eq!(lines.next().unwrap().unwrap(), command);
            stream.write_all(reply.as_bytes()).unwrap();
        };
        let greeting = r#"{"status":"API_INITIALIZED"}{"status":"ERROR","error":{}}"#;
        answer("require blueriver_api 3.0.0.0", greeting);
        answer("require blueriver_api 2.0.0.0", r#"{"status":"SUCCESS"}"#);
        answer(
            "get all settings",
            r#"{"status":"PROCESSING","request_id":7}"#,
        );
        answer(
            "request 7",
            "{\"status\":\"SUCCESS\",\r\n\"result\":{\"devices\":[]}}",
        );
    }

    #[test]
    fn waits_for_the_result() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || serve(listener));
        let mut session = Session::open(Ipv4Addr::LOCALHOST, port).unwrap();
        assert!(session.ready);
        let result = session.result("get all settings").unwrap();
        assert!(result["devices"].is_array());
        server.join().unwrap();
    }
}
