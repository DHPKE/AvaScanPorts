//! A small web server: serves a folder (or a built-in page) and logs every
//! request with its body, so devices posting data can be inspected.

use super::{files, log, Ctx, Runner, ToolConfig};
use std::io::{self, Read};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Request, Response, Server};

const POLL: Duration = Duration::from_millis(100);
/// Requests answered at once; further ones are told the server is busy.
const MAX_REQUESTS: usize = 16;
/// Bytes of a request body read and logged.
const MAX_BODY: u64 = 1 << 20;
const HTML: &str = "text/html; charset=utf-8";

const PAGE: &str = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>AvaScan</title>\
<style>body{font:15px system-ui;background:#1c1c1e;color:#eee;margin:3em}</style></head>\
<body><h1>AvaScan test server</h1><p>This page is served by AvaScan. \
Requests and their bodies appear in its log.</p></body></html>";

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let folder = (!config.folder.is_empty()).then(|| PathBuf::from(&config.folder));
    if let Some(folder) = folder.as_ref().filter(|f| !f.is_dir()) {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("Folder not found: {}", folder.display()),
        ));
    }
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    let server = Server::from_listener(listener, None).map_err(io::Error::other)?;
    Ok(Box::new(move |ctx| {
        // Each request is answered on its own thread, so a client that sends
        // its body slowly holds up neither the others nor stopping the server.
        let shared = Arc::new((ctx, folder, AtomicUsize::new(0)));
        while shared.0.running() {
            match server.recv_timeout(POLL) {
                Ok(Some(request)) => answer(&shared, request),
                Ok(None) => {}
                Err(e) => shared.0.error(e.to_string()),
            }
        }
    }))
}

/// The tool's context, the folder it serves and the number of requests in hand.
type Shared = Arc<(Ctx, Option<PathBuf>, AtomicUsize)>;

fn answer(shared: &Shared, request: Request) {
    let (ctx, _, busy) = &**shared;
    if busy.fetch_add(1, Ordering::Relaxed) >= MAX_REQUESTS {
        busy.fetch_sub(1, Ordering::Relaxed);
        let _ = request.respond(Response::from_string("Busy").with_status_code(503));
        return;
    }
    let worker = shared.clone();
    let spawned = std::thread::Builder::new()
        .name("avascan-http".into())
        .spawn(move || {
            let (ctx, folder, busy) = &*worker;
            respond(ctx, folder.as_deref(), request);
            busy.fetch_sub(1, Ordering::Relaxed);
        });
    if let Err(e) = spawned {
        busy.fetch_sub(1, Ordering::Relaxed);
        ctx.error(e.to_string());
    }
}

fn respond(ctx: &Ctx, folder: Option<&Path>, mut request: Request) {
    let peer = request
        .remote_addr()
        .map_or_else(String::new, ToString::to_string);
    let mut body = Vec::new();
    let _ = request.as_reader().take(MAX_BODY).read_to_end(&mut body);
    let line = format!("{} {}", request.method(), request.url());
    if body.is_empty() {
        ctx.decoded(&peer, line);
    } else {
        ctx.decoded(&peer, format!("{line} {}", log::render(&body)));
    }

    let file = folder.and_then(|f| resolve(f, request.url()));
    let result = match file.and_then(|path| Some((std::fs::File::open(&path).ok()?, path))) {
        Some((file, path)) => {
            request.respond(Response::from_file(file).with_header(header(content_type(&path))))
        }
        None if folder.is_some() => {
            request.respond(Response::from_string("Not found").with_status_code(404))
        }
        None => request.respond(Response::from_string(PAGE).with_header(header(HTML))),
    };
    if let Err(e) = result {
        ctx.error_at(&peer, e.to_string());
    }
}

/// The file a URL names inside `folder`, never outside it; `index.html` for folders.
fn resolve(folder: &Path, url: &str) -> Option<PathBuf> {
    let full = files::inside(folder, url.split(['?', '#']).next()?)?;
    let full = if full.is_dir() {
        full.join("index.html")
    } else {
        full
    };
    full.is_file().then_some(full)
}

/// The media type of a file, going by its extension.
fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => HTML,
        "css" => "text/css",
        "js" => "text/javascript",
        "json" => "application/json",
        "txt" | "log" => "text/plain; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "svg" => "image/svg+xml",
        _ => "application/octet-stream",
    }
}

fn header(content_type: &'static str) -> Header {
    Header::from_bytes("Content-Type", content_type).expect("media types are plain ASCII")
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stays_inside_the_folder() {
        let folder = std::env::temp_dir();
        assert!(resolve(&folder, "/../etc/passwd").is_none());
        assert!(resolve(&folder, "/missing-file-avascan").is_none());
    }
}
