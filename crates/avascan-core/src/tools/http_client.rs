//! An HTTP client for testing the web APIs of devices.

use super::{log, udp, Ctx, Message, Runner, ToolConfig};
use base64::prelude::{Engine, BASE64_STANDARD};
use std::io;
use std::time::{Duration, Instant};
use ureq::http::{Request, Response};
use ureq::Body;

const TIMEOUT: Duration = Duration::from_secs(10);
/// Bytes of an answer read and logged.
const MAX_BODY: u64 = 1 << 20;

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let peer = udp::resolve(&config.host, config.port)?;
    let base = format!("http://{}:{}", config.host, config.port);
    let login = (!config.username.is_empty()).then(|| {
        let login = format!("{}:{}", config.username, config.password);
        format!("Basic {}", BASE64_STANDARD.encode(login))
    });
    // Answers are shown as they are: errors and redirects included.
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .build()
        .into();
    Ok(Box::new(move |ctx| {
        ctx.peer_seen(&peer);
        while ctx.running() {
            while let Some(message) = ctx.next_message() {
                let started = Instant::now();
                let answer = request(&base, login.as_deref(), &message).and_then(|request| {
                    ctx.sent_text(&peer, describe_request(&request));
                    agent.run(request).map_err(|e| e.to_string())
                });
                match answer {
                    Ok(answer) => show(&ctx, &peer, answer, started),
                    Err(e) => ctx.error_at(&peer, e),
                }
            }
            ctx.idle();
        }
    }))
}

/// Builds a request from its path in `address` and `<method> <body>` in `data`.
fn request(base: &str, login: Option<&str>, message: &Message) -> Result<Request<Vec<u8>>, String> {
    let text = String::from_utf8_lossy(&message.data);
    let (method, body) = text.split_once(' ').unwrap_or((&text, ""));
    let path = message.address.trim_start_matches('/');
    let mut request = Request::builder()
        .method(method)
        .uri(format!("{base}/{path}"))
        .header("User-Agent", "AvaScan");
    if let Some(login) = login {
        request = request.header("Authorization", login);
    }
    if !body.is_empty() {
        let is_json = serde_json::from_str::<serde_json::Value>(body).is_ok();
        let kind = if is_json {
            "application/json"
        } else {
            "text/plain; charset=utf-8"
        };
        request = request.header("Content-Type", kind);
    }
    request
        .body(body.as_bytes().to_vec())
        .map_err(|e| e.to_string())
}

fn describe_request(request: &Request<Vec<u8>>) -> String {
    let path = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let body = log::render(request.body());
    format!("{} {path} {body}", request.method())
        .trim_end()
        .to_string()
}

/// Logs the status line of an answer, where a redirect leads, and the body.
fn show(ctx: &Ctx, peer: &impl std::fmt::Display, mut answer: Response<Body>, started: Instant) {
    let header = |name: &str| answer.headers().get(name).and_then(|v| v.to_str().ok());
    let details = [
        header("Content-Type").map(str::to_string),
        header("Location").map(|to| format!("to {to}")),
        Some(format!("{} ms", started.elapsed().as_millis())),
    ];
    ctx.decoded(
        peer,
        format!(
            "HTTP {} ({})",
            answer.status(),
            crate::util::join(details.into_iter().flatten())
        ),
    );
    let body = answer.body_mut().with_config().limit(MAX_BODY);
    match body.read_to_vec() {
        Ok(body) if body.is_empty() => {}
        Ok(body) => ctx.received(peer, &body),
        Err(e) => ctx.error_at(peer, e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::tests::{free_port, send_to, texts};
    use crate::tools::{Kind, Tools};

    #[test]
    fn asks_the_test_server() {
        let port = free_port();
        let tools = Tools::default();
        tools
            .start(ToolConfig::new(Kind::HttpServer, port))
            .unwrap();
        tools
            .start(ToolConfig {
                host: "127.0.0.1".into(),
                username: "user".into(),
                ..ToolConfig::new(Kind::HttpClient, port)
            })
            .unwrap();
        send_to(&tools, Kind::HttpClient, "/api?x=1", r#"PUT {"on": true}"#);
        std::thread::sleep(Duration::from_millis(500));
        let requests = texts(&tools, Kind::HttpServer, "in");
        assert_eq!(requests, [r#"PUT /api?x=1 {"on": true}"#]);
        let answers = texts(&tools, Kind::HttpClient, "in");
        assert!(answers[0].starts_with("HTTP 200 OK"), "{answers:?}");
        assert!(answers[1].contains("AvaScan test server"), "{answers:?}");
    }
}
