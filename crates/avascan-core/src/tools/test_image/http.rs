//! The little of HTTP that handing out a stream takes: one request and its
//! answer per connection.

use crate::tools::stream::{failed, Connection};
use crate::tools::Ctx;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpStream;

const MAX_HEAD: u64 = 16 * 1024;
const MAX_BODY: u64 = 64 * 1024;

pub struct Request {
    pub method: String,
    /// Without parameters.
    pub path: String,
    pub body: String,
}

/// Reads the request of a new connection and sends what `answer` makes of it.
pub fn respond(
    ctx: &Ctx,
    stream: TcpStream,
    answer: impl FnOnce(&Request) -> io::Result<Answer>,
) -> io::Result<()> {
    let connection = Connection::new(stream, ctx)?;
    let mut writer = connection.writer()?;
    let request = read(connection)?;
    answer(&request)?.write(&mut writer)
}

fn read(connection: Connection) -> io::Result<Request> {
    let mut input = BufReader::new(connection).take(MAX_HEAD);
    let mut line = String::new();
    input.read_line(&mut line)?;
    let mut words = line.split_whitespace().map(str::to_string);
    let (Some(method), Some(url)) = (words.next(), words.next()) else {
        return Err(failed("This is not an HTTP request"));
    };
    let mut length = 0;
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Err(failed("The HTTP request is too long"));
        }
        let line = line.trim();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("Content-Length") {
                length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = String::new();
    input.set_limit(length.min(MAX_BODY));
    input.read_to_string(&mut body)?;
    let path = url.split('?').next().unwrap_or_default().to_string();
    Ok(Request { method, path, body })
}

#[derive(Default)]
pub struct Answer {
    pub status: &'static str,
    pub content_type: &'static str,
    /// Where a session that a request opened can be closed.
    pub location: Option<String>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn ok(content_type: &'static str, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: "200 OK",
            content_type,
            location: None,
            body: body.into(),
        }
    }

    pub fn error(status: &'static str, why: &str) -> Self {
        Self {
            status,
            ..Self::ok("text/plain; charset=utf-8", why)
        }
    }

    /// Players on web pages from elsewhere may read all of it.
    fn write(&self, output: &mut TcpStream) -> io::Result<()> {
        let mut head = format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-cache\r\n\
             Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Headers: *\r\n\
             Access-Control-Allow-Methods: GET, POST, DELETE\r\n\
             Access-Control-Expose-Headers: Location\r\nConnection: close\r\n",
            self.status,
            self.content_type,
            self.body.len()
        );
        if let Some(location) = &self.location {
            head += &format!("Location: {location}\r\n");
        }
        output.write_all(&[head.as_bytes(), b"\r\n", &self.body].concat())
    }
}
