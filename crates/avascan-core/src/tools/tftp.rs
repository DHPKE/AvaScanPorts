//! TFTP server (RFC 1350 with the blksize and tsize options) for firmware
//! updates: devices read files from, or write files to, a chosen folder.
//! Existing files are never overwritten.

use super::{files, udp, Ctx, Runner, ToolConfig};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const RRQ: u16 = 1;
const WRQ: u16 = 2;
const DATA: u16 = 3;
const ACK: u16 = 4;
const ERROR: u16 = 5;
const OACK: u16 = 6;
const DEFAULT_BLOCK: usize = 512;
const MAX_BLOCK: usize = 65_464;
const RETRY_AFTER: Duration = Duration::from_secs(1);
const RETRIES: u32 = 5;
/// Transfers running at once; requests beyond this are refused.
const MAX_TRANSFERS: usize = 16;
/// Largest file a device may upload, so a transfer cannot fill the disk.
const MAX_UPLOAD: u64 = 1 << 30;

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let folder = PathBuf::from(&config.folder);
    if config.folder.is_empty() || !folder.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Choose the folder to serve",
        ));
    }
    let socket = udp::open(config.port)?;
    Ok(Box::new(move |ctx| {
        let mut buf = [0u8; 1024];
        let active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            while ctx.running() {
                while let Ok((n, peer)) = socket.recv_from(&mut buf) {
                    let Some(request) = Request::parse(&buf[..n]) else {
                        continue;
                    };
                    if active.fetch_add(1, Ordering::Relaxed) >= MAX_TRANSFERS {
                        active.fetch_sub(1, Ordering::Relaxed);
                        continue; // The device asks again once a transfer has finished.
                    }
                    ctx.peer_seen(&peer);
                    let (ctx, folder, active) = (&ctx, &folder, &active);
                    scope.spawn(move || {
                        transfer(ctx, folder, peer, &request);
                        active.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                ctx.idle();
            }
        });
    }))
}

/// A read or write request with its options.
struct Request {
    write: bool,
    file: String,
    block: Option<usize>,
    size: Option<u64>,
}

impl Request {
    fn parse(buf: &[u8]) -> Option<Self> {
        let opcode = crate::util::be16(buf, 0)?;
        if opcode != RRQ && opcode != WRQ {
            return None;
        }
        let mut fields = buf[2..]
            .split(|&b| b == 0)
            .map(|f| String::from_utf8_lossy(f).into_owned());
        let file = fields.next()?;
        let _mode = fields.next()?;
        let mut request = Request {
            write: opcode == WRQ,
            file,
            block: None,
            size: None,
        };
        while let (Some(name), Some(value)) = (fields.next(), fields.next()) {
            match name.to_ascii_lowercase().as_str() {
                "blksize" => {
                    request.block = value.parse::<usize>().ok().map(|b| b.clamp(8, MAX_BLOCK))
                }
                "tsize" => request.size = value.parse().ok(),
                _ => {}
            }
        }
        Some(request)
    }
}

/// Runs one transfer on its own socket, as TFTP requires.
fn transfer(ctx: &Ctx, folder: &Path, peer: SocketAddr, request: &Request) {
    let result = UdpSocket::bind("0.0.0.0:0")
        .and_then(|socket| socket.connect(peer).map(|()| socket))
        .and_then(|socket| {
            socket.set_read_timeout(Some(RETRY_AFTER))?;
            let named = Some(request.file.as_str()).filter(|name| !name.is_empty());
            let Some(path) = named.and_then(|name| files::inside(folder, name)) else {
                send_error(&socket, 2, "Access violation");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "path outside the folder",
                ));
            };
            let link = Link {
                socket: &socket,
                running: &|| ctx.running(),
            };
            let started = Instant::now();
            let bytes = if request.write {
                receive_file(&link, &path, request)
            } else {
                send_file(&link, &path, request)
            }?;
            let seconds = started.elapsed().as_secs_f64().max(0.001);
            Ok((bytes, seconds))
        });
    let verb = if request.write { "Received" } else { "Sent" };
    match result {
        Ok((bytes, seconds)) => ctx.decoded(
            &peer,
            format!(
                "{verb} {} ({bytes} bytes, {:.0} kB/s)",
                request.file,
                bytes as f64 / seconds / 1e3
            ),
        ),
        Err(e) => ctx.error_at(&peer, format!("{} failed: {e}", request.file)),
    }
}

/// The socket of one transfer, and whether the server is still running.
struct Link<'a> {
    socket: &'a UdpSocket,
    running: &'a dyn Fn() -> bool,
}

fn send_file(link: &Link, path: &Path, request: &Request) -> io::Result<u64> {
    let socket = link.socket;
    // Only regular files: a pipe or device would block or never end.
    let mut file = File::open(path)
        .and_then(|file| match file.metadata()?.is_file() {
            true => Ok(file),
            false => Err(io::Error::new(io::ErrorKind::NotFound, "not a file")),
        })
        .inspect_err(|_| send_error(socket, 1, "File not found"))?;
    let size = file.metadata()?.len();
    if let Some(oack) = options_ack(request, Some(size)) {
        link.exchange(&oack, |reply| is_packet(reply, ACK, 0))?;
    }
    let block = request.block.unwrap_or(DEFAULT_BLOCK);
    let mut data = vec![0u8; block];
    let mut number: u16 = 0;
    let mut sent = 0u64;
    loop {
        let n = read_full(&mut file, &mut data)?;
        number = number.wrapping_add(1);
        let packet = [&DATA.to_be_bytes()[..], &number.to_be_bytes(), &data[..n]].concat();
        link.exchange(&packet, |reply| is_packet(reply, ACK, number))?;
        sent += n as u64;
        if n < block {
            return Ok(sent);
        }
    }
}

fn receive_file(link: &Link, path: &Path, request: &Request) -> io::Result<u64> {
    let socket = link.socket;
    if request.size.is_some_and(|size| size > MAX_UPLOAD) {
        send_error(socket, 3, "File too large");
        return Err(io::Error::other("the file is larger than 1 GB"));
    }
    let mut file =
        File::create_new(path).inspect_err(|_| send_error(socket, 6, "File already exists"))?;
    // Half a file is of no use to anyone: remove it if the transfer fails.
    receive_into(link, &mut file, request).inspect_err(|_| {
        let _ = std::fs::remove_file(path);
    })
}

fn receive_into(link: &Link, file: &mut File, request: &Request) -> io::Result<u64> {
    let block = request.block.unwrap_or(DEFAULT_BLOCK);
    // The first block answers the options acknowledgement, or else ACK 0.
    let mut reply = options_ack(request, request.size).unwrap_or_else(|| ack(0));
    let mut buf = vec![0u8; block + 4];
    let mut received = 0u64;
    let mut number: u16 = 1;
    loop {
        let n = link.receive(&mut buf, &reply, |packet| is_packet(packet, DATA, number))?;
        let data = &buf[4..n];
        received += data.len() as u64;
        if received > MAX_UPLOAD {
            send_error(link.socket, 3, "File too large");
            return Err(io::Error::other("the file is larger than 1 GB"));
        }
        file.write_all(data)?;
        reply = ack(number);
        if data.len() < block {
            link.socket.send(&reply)?;
            return Ok(received);
        }
        number = number.wrapping_add(1);
    }
}

/// The OACK confirming the request's options, if it had any.
fn options_ack(request: &Request, size: Option<u64>) -> Option<Vec<u8>> {
    if request.block.is_none() && request.size.is_none() {
        return None;
    }
    let mut oack = OACK.to_be_bytes().to_vec();
    if let Some(block) = request.block {
        oack.extend_from_slice(format!("blksize\0{block}\0").as_bytes());
    }
    if let Some(size) = size.filter(|_| request.size.is_some()) {
        oack.extend_from_slice(format!("tsize\0{size}\0").as_bytes());
    }
    Some(oack)
}

fn ack(number: u16) -> Vec<u8> {
    [ACK.to_be_bytes(), number.to_be_bytes()].concat()
}

impl Link<'_> {
    /// Sends `packet` until `accept` likes the answer.
    fn exchange(&self, packet: &[u8], accept: impl Fn(&[u8]) -> bool) -> io::Result<()> {
        let mut buf = [0u8; 516];
        self.receive(&mut buf, packet, accept).map(drop)
    }

    /// Sends `last`, then waits for a packet `accept` likes, sending again after each timeout.
    fn receive(
        &self,
        buf: &mut [u8],
        last: &[u8],
        accept: impl Fn(&[u8]) -> bool,
    ) -> io::Result<usize> {
        for _ in 0..RETRIES {
            if !(self.running)() {
                send_error(self.socket, 0, "Server stopped");
                return Err(io::Error::other("the server was stopped"));
            }
            self.socket.send(last)?;
            let deadline = Instant::now() + RETRY_AFTER;
            while Instant::now() < deadline {
                match self.socket.recv(buf) {
                    Ok(n) if crate::util::be16(&buf[..n], 0) == Some(ERROR) => {
                        return Err(io::Error::other("the device cancelled"));
                    }
                    Ok(n) if accept(&buf[..n]) => return Ok(n),
                    Ok(_) => {}
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Err(io::Error::new(io::ErrorKind::TimedOut, "no answer"))
    }
}

fn is_packet(buf: &[u8], opcode: u16, number: u16) -> bool {
    crate::util::be16(buf, 0) == Some(opcode) && crate::util::be16(buf, 2) == Some(number)
}

fn send_error(socket: &UdpSocket, code: u16, message: &str) {
    let packet = [
        &ERROR.to_be_bytes()[..],
        &code.to_be_bytes(),
        message.as_bytes(),
        &[0],
    ]
    .concat();
    let _ = socket.send(&packet);
}

/// Fills `buf` as far as the file allows.
fn read_full(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..])? {
            0 => break,
            n => filled += n,
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_requests_with_options() {
        let raw = b"\x00\x01fw/image.bin\0octet\0blksize\x001428\0tsize\x000\0";
        let request = Request::parse(raw).unwrap();
        assert!(!request.write);
        assert_eq!(request.file, "fw/image.bin");
        assert_eq!((request.block, request.size), (Some(1428), Some(0)));
    }

    #[test]
    fn serves_a_file_to_a_client() {
        let folder = std::env::temp_dir().join(format!("avascan-tftp-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let content: Vec<u8> = (0..1300u32).map(|i| i as u8).collect();
        std::fs::write(folder.join("fw.bin"), &content).unwrap();

        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server.connect(client.local_addr().unwrap()).unwrap();
        server.set_read_timeout(Some(RETRY_AFTER)).unwrap();
        let request = Request::parse(b"\x00\x01fw.bin\0octet\0").unwrap();
        let path = folder.join("fw.bin");
        let sender = std::thread::spawn(move || {
            let link = Link {
                socket: &server,
                running: &|| true,
            };
            send_file(&link, &path, &request)
        });

        let mut received = Vec::new();
        let mut buf = [0u8; 600];
        loop {
            let (n, from) = client.recv_from(&mut buf).unwrap();
            received.extend_from_slice(&buf[4..n]);
            client.send_to(&[0, 4, buf[2], buf[3]], from).unwrap();
            if n - 4 < DEFAULT_BLOCK {
                break;
            }
        }
        assert_eq!(sender.join().unwrap().unwrap(), 1300);
        assert_eq!(received, content);
        std::fs::remove_dir_all(folder).unwrap();
    }
}
