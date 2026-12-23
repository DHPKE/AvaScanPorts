//! Modbus TCP server and client.
//!
//! Both take the same commands in the send bar: `read hr 0 10`, `write coil 5 on`,
//! `write hr 100 1 2 3`, or a function code: `fc16 100 [1, 2, 3]`. A client may
//! start with a unit id: `2 read ir 0 4`. The server applies them to its own
//! tables; the client sends them.

use super::{tcp, Ctx, Runner, ToolConfig};
use std::collections::HashMap;
use std::fmt;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, TcpStream};

const USAGE: &str =
    "Use: read <coil|di|ir|hr> <address> [count], write <coil|hr> <address> <values…>, \
     or fc<1–6|15|16> <address> <count|values…>";
const TABLE_SIZE: usize = 1 << 16;
/// Bytes read from one connection before the others get their turn.
const READ_BUDGET: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Area {
    Coils,
    DiscreteInputs,
    InputRegisters,
    HoldingRegisters,
}

impl Area {
    fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "c" | "coil" | "coils" => Some(Self::Coils),
            "di" | "discrete" | "input" | "inputs" => Some(Self::DiscreteInputs),
            "ir" | "input-register" | "input-registers" => Some(Self::InputRegisters),
            "hr" | "holding" | "register" | "registers" => Some(Self::HoldingRegisters),
            _ => None,
        }
    }

    fn from_read_function(function: u8) -> Option<Self> {
        [
            Self::Coils,
            Self::DiscreteInputs,
            Self::HoldingRegisters,
            Self::InputRegisters,
        ]
        .into_iter()
        .find(|a| a.read_function() == function)
    }

    fn read_function(self) -> u8 {
        match self {
            Self::Coils => 1,
            Self::DiscreteInputs => 2,
            Self::HoldingRegisters => 3,
            Self::InputRegisters => 4,
        }
    }

    /// The area and kind of request of a function code.
    fn of_function(function: u8) -> Option<(Self, Op)> {
        match function {
            1..=4 => Self::from_read_function(function).map(|area| (area, Op::Read)),
            5 => Some((Self::Coils, Op::Write(Some(false)))),
            6 => Some((Self::HoldingRegisters, Op::Write(Some(false)))),
            15 => Some((Self::Coils, Op::Write(Some(true)))),
            16 => Some((Self::HoldingRegisters, Op::Write(Some(true)))),
            _ => None,
        }
    }

    fn is_bits(self) -> bool {
        matches!(self, Self::Coils | Self::DiscreteInputs)
    }

    /// Most values one request may read.
    fn max_count(self) -> u16 {
        if self.is_bits() {
            2000
        } else {
            125
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

impl fmt::Display for Area {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str(match self {
            Self::Coils => "Coils",
            Self::DiscreteInputs => "Discrete inputs",
            Self::InputRegisters => "Input registers",
            Self::HoldingRegisters => "Holding registers",
        })
    }
}

/// What a typed command asks for. A write may name the single (FC5, FC6) or
/// multiple (FC15, FC16) form; without one, it takes the form that fits its values.
#[derive(Debug, Clone, Copy)]
enum Op {
    Read,
    Write(Option<bool>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Read {
        area: Area,
        address: u16,
        count: u16,
    },
    Write {
        area: Area,
        address: u16,
        values: Vec<u16>,
        /// Sent as FC15 or FC16 rather than FC5 or FC6.
        multiple: bool,
    },
}

impl Command {
    /// Parses a typed command, with the unit id it starts with (1 if none).
    /// Values may be separated by spaces or commas, and wrapped in brackets.
    fn parse(text: &str) -> Result<(u8, Self), String> {
        let text = text.replace([',', '[', ']'], " ");
        let mut words = text.split_whitespace().peekable();
        let unit = match words.peek().and_then(|w| w.parse().ok()) {
            Some(unit) => {
                words.next();
                unit
            }
            None => 1,
        };
        let verb = words.next().ok_or(USAGE)?.to_ascii_lowercase();
        let mut area = || words.next().and_then(Area::parse).ok_or(USAGE);
        let (area, op) = match verb.as_str() {
            "read" => (area()?, Op::Read),
            "write" => (area()?, Op::Write(None)),
            _ => verb
                .strip_prefix("fc")
                .and_then(|code| code.parse().ok())
                .and_then(Area::of_function)
                .ok_or(USAGE)?,
        };
        let address = number(words.next().ok_or(USAGE)?)?;
        let command = match op {
            Op::Read => {
                let count = words.next().map(number).transpose()?.unwrap_or(1);
                if count == 0 || count > area.max_count() {
                    return Err(format!("Read 1 to {} values at a time", area.max_count()));
                }
                Self::Read {
                    area,
                    address,
                    count,
                }
            }
            Op::Write(multiple) => {
                let values = words
                    .map(|w| value(w, area))
                    .collect::<Result<Vec<_>, _>>()?;
                if values.is_empty() {
                    return Err(USAGE.into());
                }
                if multiple == Some(false) && values.len() > 1 {
                    return Err("FC5 and FC6 write one value: use FC15 or FC16 for more".into());
                }
                Self::Write {
                    area,
                    address,
                    multiple: multiple.unwrap_or(values.len() > 1),
                    values,
                }
            }
        };
        if command.end() > TABLE_SIZE {
            return Err("The range runs past address 65535".into());
        }
        Ok((unit, command))
    }

    /// Decodes a request PDU.
    fn from_request(pdu: &[u8]) -> Result<Self, Exception> {
        let word = |i: usize| -> Result<u16, Exception> {
            pdu.get(1 + 2 * i..3 + 2 * i)
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
                .ok_or(Exception::ILLEGAL_VALUE)
        };
        let function = *pdu.first().ok_or(Exception::ILLEGAL_FUNCTION)?;
        let address = word(0)?;
        let command = match function {
            1..=4 => {
                let area = Area::from_read_function(function).ok_or(Exception::ILLEGAL_FUNCTION)?;
                let count = word(1)?;
                if count == 0 || count > area.max_count() {
                    return Err(Exception::ILLEGAL_VALUE);
                }
                Self::Read {
                    area,
                    address,
                    count,
                }
            }
            5 => {
                let value = match word(1)? {
                    0xff00 => 1,
                    0 => 0,
                    _ => return Err(Exception::ILLEGAL_VALUE),
                };
                Self::Write {
                    area: Area::Coils,
                    address,
                    values: vec![value],
                    multiple: false,
                }
            }
            6 => Self::Write {
                area: Area::HoldingRegisters,
                address,
                values: vec![word(1)?],
                multiple: false,
            },
            15 | 16 => {
                let count = usize::from(word(1)?);
                let data = pdu.get(6..).ok_or(Exception::ILLEGAL_VALUE)?;
                let (area, values) = if function == 15 {
                    (Area::Coils, unpack_bits(data, count))
                } else {
                    (
                        Area::HoldingRegisters,
                        data.as_chunks()
                            .0
                            .iter()
                            .take(count)
                            .map(|&pair| u16::from_be_bytes(pair))
                            .collect(),
                    )
                };
                if count == 0 || values.len() != count {
                    return Err(Exception::ILLEGAL_VALUE);
                }
                Self::Write {
                    area,
                    address,
                    values,
                    multiple: true,
                }
            }
            _ => return Err(Exception::ILLEGAL_FUNCTION),
        };
        if command.end() > TABLE_SIZE {
            return Err(Exception::ILLEGAL_ADDRESS);
        }
        Ok(command)
    }

    /// The function code of the request.
    fn function(&self) -> Result<u8, String> {
        match self {
            Self::Read { area, .. } => Ok(area.read_function()),
            Self::Write { area, multiple, .. } => match (area, multiple) {
                (Area::Coils, false) => Ok(5),
                (Area::HoldingRegisters, false) => Ok(6),
                (Area::Coils, true) => Ok(15),
                (Area::HoldingRegisters, true) => Ok(16),
                _ => Err("Only coils and holding registers can be written".into()),
            },
        }
    }

    /// Encodes the request PDU a client sends.
    fn request(&self) -> Result<Vec<u8>, String> {
        let function = self.function()?;
        let mut pdu = vec![function];
        match self {
            Self::Read { address, count, .. } => {
                pdu.extend(address.to_be_bytes());
                pdu.extend(count.to_be_bytes());
            }
            Self::Write {
                address, values, ..
            } if function == 5 => {
                pdu.extend(address.to_be_bytes());
                pdu.extend(if values[0] != 0 { [0xff, 0] } else { [0, 0] });
            }
            Self::Write {
                address, values, ..
            } if function == 6 => {
                pdu.extend(address.to_be_bytes());
                pdu.extend(values[0].to_be_bytes());
            }
            Self::Write {
                area,
                address,
                values,
                ..
            } => {
                let data = if *area == Area::Coils {
                    pack_bits(values)
                } else {
                    values.iter().flat_map(|v| v.to_be_bytes()).collect()
                };
                pdu.extend(address.to_be_bytes());
                pdu.extend((values.len() as u16).to_be_bytes());
                pdu.push(u8::try_from(data.len()).map_err(|_| "Too many values for one request")?);
                pdu.extend(data);
            }
        }
        Ok(pdu)
    }

    /// Describes the server's response to this request.
    fn describe_response(&self, pdu: &[u8]) -> Result<String, String> {
        if let [function, code, ..] = pdu {
            if function & 0x80 != 0 {
                return Err(Exception(*code).to_string());
            }
        }
        match (self, pdu) {
            (
                Self::Read {
                    area,
                    address,
                    count,
                },
                [_, _, data @ ..],
            ) => {
                let values = if area.is_bits() {
                    unpack_bits(data, usize::from(*count))
                } else {
                    data.as_chunks()
                        .0
                        .iter()
                        .map(|&pair| u16::from_be_bytes(pair))
                        .collect()
                };
                Ok(listing(*area, *address, &values))
            }
            (Self::Write { .. }, [_, ..]) => Ok("Written".into()),
            _ => Err("Malformed response".into()),
        }
    }

    /// One past the last address the command touches.
    fn end(&self) -> usize {
        match self {
            Self::Read { address, count, .. } => usize::from(*address) + usize::from(*count),
            Self::Write {
                address, values, ..
            } => usize::from(*address) + values.len(),
        }
    }
}

impl fmt::Display for Command {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Self::Read {
                area,
                address,
                count,
            } => write!(
                f,
                "Read {} {}",
                lowercase(*area),
                range(*address, usize::from(*count))
            ),
            Self::Write {
                area,
                address,
                values,
                ..
            } => {
                write!(
                    f,
                    "Write {} {} = {}",
                    lowercase(*area),
                    range(*address, values.len()),
                    join(values)
                )
            }
        }
    }
}

/// A Modbus exception code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Exception(u8);

impl Exception {
    const ILLEGAL_FUNCTION: Self = Self(1);
    const ILLEGAL_ADDRESS: Self = Self(2);
    const ILLEGAL_VALUE: Self = Self(3);
}

impl fmt::Display for Exception {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let name = match self.0 {
            1 => "Illegal function",
            2 => "Illegal data address",
            3 => "Illegal data value",
            4 => "Server device failure",
            6 => "Server device busy",
            10 => "Gateway path unavailable",
            11 => "Gateway target did not respond",
            _ => "Exception",
        };
        write!(f, "{name} (code {})", self.0)
    }
}

/// The server's coils, inputs and registers, every address from 0 to 65535.
struct Tables([Vec<u16>; 4]);

impl Default for Tables {
    fn default() -> Self {
        Self(std::array::from_fn(|_| vec![0; TABLE_SIZE]))
    }
}

impl Tables {
    fn values(&self, area: Area, address: u16, count: u16) -> &[u16] {
        let start = usize::from(address);
        &self.0[area.index()][start..start + usize::from(count)]
    }

    /// Runs a command; a read returns its values.
    fn apply(&mut self, command: &Command) -> &[u16] {
        match command {
            Command::Read {
                area,
                address,
                count,
            } => self.values(*area, *address, *count),
            Command::Write {
                area,
                address,
                values,
                ..
            } => {
                let start = usize::from(*address);
                let bits = area.is_bits();
                let table = &mut self.0[area.index()][start..start + values.len()];
                for (slot, value) in table.iter_mut().zip(values) {
                    *slot = if bits { u16::from(*value != 0) } else { *value };
                }
                &[]
            }
        }
    }

    /// Answers a request PDU, returning the response and the decoded request.
    fn serve(&mut self, pdu: &[u8]) -> (Vec<u8>, Result<Command, Exception>) {
        let function = pdu.first().copied().unwrap_or(0);
        let command = Command::from_request(pdu);
        let response = match &command {
            Ok(command @ Command::Read { area, .. }) => {
                let values = self.apply(command);
                let data = if area.is_bits() {
                    pack_bits(values)
                } else {
                    values.iter().flat_map(|v| v.to_be_bytes()).collect()
                };
                [vec![function, data.len() as u8], data].concat()
            }
            Ok(command) => {
                self.apply(command);
                // Single writes echo the request; multiple writes echo address and count.
                pdu[..5].to_vec()
            }
            Err(e) => vec![function | 0x80, e.0],
        };
        (response, command)
    }
}

/// A Modbus TCP frame: the MBAP header's transaction and unit, and the PDU.
struct Frame {
    transaction: u16,
    unit: u8,
    pdu: Vec<u8>,
}

impl Frame {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(7 + self.pdu.len());
        out.extend(self.transaction.to_be_bytes());
        out.extend([0, 0]); // protocol id: Modbus
        out.extend((self.pdu.len() as u16 + 1).to_be_bytes());
        out.push(self.unit);
        out.extend(&self.pdu);
        out
    }

    /// Takes every complete frame off the front of `buffer`.
    fn take_all(buffer: &mut Vec<u8>) -> Vec<Self> {
        let mut frames = Vec::new();
        let mut used = 0;
        while let Some(header) = buffer.get(used..used + 6) {
            let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
            if !(2..=254).contains(&length) {
                used = buffer.len(); // Not Modbus: drop it rather than wait forever.
                break;
            }
            let Some(frame) = buffer.get(used..used + 6 + length) else {
                break;
            };
            frames.push(Self {
                transaction: u16::from_be_bytes([frame[0], frame[1]]),
                unit: frame[6],
                pdu: frame[7..].to_vec(),
            });
            used += frame.len();
        }
        buffer.drain(..used);
        frames
    }
}

/// A TCP connection with the bytes received but not yet framed.
struct Connection {
    peer: SocketAddr,
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl Connection {
    fn new(peer: SocketAddr, stream: TcpStream) -> Self {
        Self {
            peer,
            stream,
            buffer: Vec::new(),
        }
    }

    /// The complete frames that arrived, or `None` once the peer is gone.
    fn receive(&mut self, ctx: &Ctx) -> Option<Vec<Frame>> {
        let mut chunk = [0u8; 4096];
        // A peer that never stops sending gets its turn again on the next round.
        while self.buffer.len() < READ_BUDGET {
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    ctx.peer_left(&self.peer);
                    return None;
                }
                Ok(n) => self.buffer.extend(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    ctx.error_at(&self.peer, e.to_string());
                    ctx.peer_left(&self.peer);
                    return None;
                }
            }
        }
        Some(Frame::take_all(&mut self.buffer))
    }

    fn send(&mut self, ctx: &Ctx, frame: &Frame) {
        if let Err(e) = tcp::write_all(&mut self.stream, &frame.encode()) {
            ctx.error_at(&self.peer, e.to_string());
        }
    }
}

pub fn server(config: &ToolConfig) -> io::Result<Runner> {
    let listener = TcpListener::bind(("0.0.0.0", config.port))?;
    listener.set_nonblocking(true)?;
    Ok(Box::new(move |ctx| {
        let mut tables = Tables::default();
        let mut connections = Vec::new();
        while ctx.running() {
            while let Some((stream, peer)) = tcp::accept(&listener, connections.len()) {
                ctx.peer_joined(&peer);
                connections.push(Connection::new(peer, stream));
            }
            connections.retain_mut(|connection| {
                let Some(frames) = connection.receive(&ctx) else {
                    return false;
                };
                for request in frames {
                    let (pdu, command) = tables.serve(&request.pdu);
                    let peer = connection.peer;
                    match &command {
                        Ok(command) => {
                            ctx.decoded(
                                &peer,
                                format!("FC{} {command} (unit {})", request.pdu[0], request.unit),
                            );
                            if let Command::Read {
                                area,
                                address,
                                count,
                            } = command
                            {
                                ctx.sent_text(
                                    &peer,
                                    listing(
                                        *area,
                                        *address,
                                        tables.values(*area, *address, *count),
                                    ),
                                );
                            }
                        }
                        Err(e) => ctx.error_at(
                            &peer,
                            format!("Function {}: {e}", request.pdu.first().unwrap_or(&0)),
                        ),
                    }
                    connection.send(&ctx, &Frame { pdu, ..request });
                }
                true
            });
            while let Some(message) = ctx.next_message() {
                match Command::parse(&String::from_utf8_lossy(&message.data)) {
                    Ok((_, command)) => {
                        let values = tables.apply(&command);
                        ctx.info(match command {
                            Command::Read { area, address, .. } => listing(area, address, values),
                            Command::Write { .. } => command.to_string(),
                        });
                    }
                    Err(e) => ctx.error(e),
                }
            }
            ctx.idle();
        }
    }))
}

pub fn client(config: &ToolConfig) -> io::Result<Runner> {
    let stream = tcp::connect(&config.host, config.port)?;
    let peer = stream.peer_addr()?;
    Ok(Box::new(move |ctx| {
        ctx.peer_joined(&peer);
        let mut connection = Connection::new(peer, stream);
        let mut pending: HashMap<u16, Command> = HashMap::new();
        let mut transaction = 0u16;
        while ctx.running() {
            let Some(frames) = connection.receive(&ctx) else {
                break;
            };
            for response in frames {
                match pending
                    .remove(&response.transaction)
                    .map(|c| c.describe_response(&response.pdu))
                {
                    Some(Ok(text)) => ctx.decoded(&peer, text),
                    Some(Err(e)) => ctx.error_at(&peer, e),
                    None => ctx.error_at(
                        &peer,
                        format!("Unexpected response {}", response.transaction),
                    ),
                }
            }
            while let Some(message) = ctx.next_message() {
                let parsed = Command::parse(&String::from_utf8_lossy(&message.data))
                    .and_then(|(unit, command)| Ok((unit, command.request()?, command)));
                match parsed {
                    Ok((unit, pdu, command)) => {
                        transaction = transaction.wrapping_add(1);
                        let function = pdu[0];
                        connection.send(
                            &ctx,
                            &Frame {
                                transaction,
                                unit,
                                pdu,
                            },
                        );
                        ctx.sent_text(&peer, format!("FC{function} {command} (unit {unit})"));
                        pending.insert(transaction, command);
                    }
                    Err(e) => ctx.error(e),
                }
            }
            ctx.idle();
        }
    }))
}

fn number(word: &str) -> Result<u16, String> {
    let parsed = match word.strip_prefix("0x") {
        Some(hex) => u16::from_str_radix(hex, 16).ok(),
        None => word
            .parse::<u16>()
            .ok()
            .or_else(|| word.parse::<i16>().ok().map(|v| v as u16)),
    };
    parsed.ok_or_else(|| format!("Not a 16-bit number: {word}"))
}

fn value(word: &str, area: Area) -> Result<u16, String> {
    if !area.is_bits() {
        return number(word);
    }
    match word.to_ascii_lowercase().as_str() {
        "1" | "on" | "true" => Ok(1),
        "0" | "off" | "false" => Ok(0),
        _ => Err(format!("A coil is on or off, not {word}")),
    }
}

fn pack_bits(values: &[u16]) -> Vec<u8> {
    values
        .chunks(8)
        .map(|byte| {
            byte.iter()
                .enumerate()
                .fold(0, |acc, (i, v)| acc | (u8::from(*v != 0) << i))
        })
        .collect()
}

fn unpack_bits(data: &[u8], count: usize) -> Vec<u16> {
    data.iter()
        .flat_map(|byte| (0..8).map(move |i| u16::from(byte >> i & 1)))
        .take(count)
        .collect()
}

fn listing(area: Area, address: u16, values: &[u16]) -> String {
    format!("{area} {}: {}", range(address, values.len()), join(values))
}

fn range(address: u16, count: usize) -> String {
    match count {
        1 => address.to_string(),
        _ => format!("{address}–{}", usize::from(address) + count - 1),
    }
}

fn join(values: &[u16]) -> String {
    values
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

fn lowercase(area: Area) -> String {
    area.to_string().to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands() {
        assert_eq!(
            Command::parse("2 read hr 100 3").unwrap(),
            (
                2,
                Command::Read {
                    area: Area::HoldingRegisters,
                    address: 100,
                    count: 3
                }
            )
        );
        assert_eq!(
            Command::parse("write coil 0x10 on off").unwrap(),
            (
                1,
                Command::Write {
                    area: Area::Coils,
                    address: 16,
                    values: vec![1, 0],
                    multiple: true
                }
            )
        );
        assert_eq!(
            Command::parse("write hr 1 -1").unwrap().1,
            Command::Write {
                area: Area::HoldingRegisters,
                address: 1,
                values: vec![0xffff],
                multiple: false
            }
        );
        assert!(Command::parse("read hr 65535 2").is_err());
        assert!(Command::parse("read hr 0 126").is_err());
        assert!(Command::parse("write ir 0 1").unwrap().1.request().is_err());
    }

    #[test]
    fn function_codes_pick_the_request() {
        let function = |text| Command::parse(text).unwrap().1.request().unwrap()[0];
        assert_eq!(function("fc3 0 10"), 3);
        assert_eq!(function("fc5 4 on"), 5);
        assert_eq!(function("fc6 4 -2"), 6);
        assert_eq!(function("write hr 4 1"), 6);
        assert_eq!(function("write hr 4 1 2"), 16);
        assert_eq!(
            Command::parse("2 fc16 100 [1, 2,3]").unwrap(),
            (
                2,
                Command::Write {
                    area: Area::HoldingRegisters,
                    address: 100,
                    values: vec![1, 2, 3],
                    multiple: true
                }
            )
        );
        assert_eq!(function("fc16 4 7"), 16);
        assert_eq!(function("fc15 0 on"), 15);
        assert!(Command::parse("fc6 0 1 2").is_err());
        assert!(Command::parse("fc7 0 1").is_err());
    }

    #[test]
    fn server_answers_client_requests() {
        let mut tables = Tables::default();
        for text in [
            "write hr 10 7 8 9",
            "write coil 3 on",
            "write coil 8 on on",
            "fc16 20 5",
            "fc15 30 1",
        ] {
            let (_, command) = Command::parse(text).unwrap();
            let (response, served) = tables.serve(&command.request().unwrap());
            assert_eq!(served.unwrap(), command);
            assert_eq!(command.describe_response(&response).unwrap(), "Written");
        }
        let (_, read) = Command::parse("read hr 9 3").unwrap();
        let (response, _) = tables.serve(&read.request().unwrap());
        assert_eq!(
            read.describe_response(&response).unwrap(),
            "Holding registers 9–11: 0 7 8"
        );
        let (_, read) = Command::parse("read coil 0 10").unwrap();
        let (response, _) = tables.serve(&read.request().unwrap());
        assert_eq!(
            read.describe_response(&response).unwrap(),
            "Coils 0–9: 0 0 0 1 0 0 0 0 1 1"
        );
    }

    #[test]
    fn server_rejects_bad_requests() {
        let mut tables = Tables::default();
        assert_eq!(tables.serve(&[0x2b, 0x0e, 1, 0]).0, [0xab, 1]);
        assert_eq!(tables.serve(&[3, 0xff, 0xff, 0, 2]).0, [0x83, 2]);
        let (_, read) = Command::parse("read hr 0").unwrap();
        assert_eq!(
            read.describe_response(&[0x83, 2]).unwrap_err(),
            "Illegal data address (code 2)"
        );
    }

    #[test]
    fn frames_round_trip() {
        let frame = Frame {
            transaction: 7,
            unit: 3,
            pdu: vec![3, 0, 0, 0, 1],
        };
        let mut buffer = frame.encode();
        buffer.extend([0, 8]); // the start of the next frame
        let taken = Frame::take_all(&mut buffer);
        assert_eq!(taken.len(), 1);
        assert_eq!(
            (taken[0].transaction, taken[0].unit, &taken[0].pdu),
            (7, 3, &frame.pdu)
        );
        assert_eq!(buffer, [0, 8]);
        assert!(Frame::take_all(&mut buffer).is_empty());

        let mut garbage = vec![0xff; 64];
        assert!(Frame::take_all(&mut garbage).is_empty());
        assert!(garbage.is_empty());
    }
}
