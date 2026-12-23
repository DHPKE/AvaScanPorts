//! Names the owners of sockets on Linux. The processes of other users keep
//! their sockets to themselves, but the kernel tells everyone which control
//! group opened a socket, and systemd runs each service in one named after it.

use crate::util::bytes;
use netstat2::SocketInfo;
use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::DirEntryExt;
use std::path::Path;

/// Where control groups are, on their own and next to the older version 1.
const CGROUP_ROOTS: [&str; 2] = ["/sys/fs/cgroup", "/sys/fs/cgroup/unified"];

// From linux/netlink.h, linux/sock_diag.h and linux/inet_diag.h.
const AF_NETLINK: i32 = 16;
const NETLINK_SOCK_DIAG: i32 = 4;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLM_F_REQUEST_DUMP: u16 = 0x301;
const INET_DIAG_CGROUP_ID: u16 = 21;
const HEADER: usize = 16;
const REQUEST: usize = HEADER + 56;
/// Where the inode is in an answer, and where its attributes start.
const INODE: usize = HEADER + 68;
const ATTRIBUTES: usize = HEADER + 72;

const FAMILIES: [i32; 2] = [2, 10]; // IPv4, IPv6
const PROTOCOLS: [(u8, u32); 2] = [(6, 1 << 10), (17, u32::MAX)]; // TCP that listens, all UDP

pub struct Owners {
    /// Socket inode → the service that opened it.
    services: HashMap<u32, String>,
    /// User ID → name.
    users: HashMap<u32, String>,
}

impl Owners {
    pub fn new() -> Self {
        let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
        Self {
            services: services(),
            users: passwd.lines().filter_map(user).collect(),
        }
    }

    /// The service a socket belongs to, else its program, else its user.
    pub fn name(&self, socket: &SocketInfo) -> String {
        let program = || {
            let pid = socket.associated_pids.first()?;
            let name = fs::read_to_string(format!("/proc/{pid}/comm")).ok()?;
            Some(name.trim().to_string())
        };
        let user = || {
            Some(format!(
                "a program of user {}",
                self.users.get(&socket.uid)?
            ))
        };
        let service = self.services.get(&socket.inode).cloned();
        service.or_else(program).or_else(user).unwrap_or_default()
    }
}

/// The ID and name in a line of `/etc/passwd`.
fn user(line: &str) -> Option<(u32, String)> {
    let mut fields = line.split(':');
    let name = fields.next()?.to_string();
    Some((fields.nth(1)?.parse().ok()?, name))
}

/// The service behind each socket. Empty where the kernel does not tell.
fn services() -> HashMap<u32, String> {
    let mut names = HashMap::new();
    for root in CGROUP_ROOTS.map(Path::new) {
        if root.join("cgroup.controllers").exists() {
            name_groups(root, None, &mut names);
        }
    }
    let mut services = HashMap::new();
    for family in FAMILIES {
        for (protocol, states) in PROTOCOLS {
            let sockets = control_groups(family as u8, protocol, states).unwrap_or_default();
            services.extend(
                sockets
                    .into_iter()
                    .filter_map(|(inode, group)| Some((inode, names.get(&group)?.clone()))),
            );
        }
    }
    services
}

/// Maps the ID of every control group below `folder` to the service it is part of.
fn name_groups(folder: &Path, service: Option<&str>, names: &mut HashMap<u32, String>) {
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let service = service_of(&name).or(service);
        if let Some(service) = service {
            // Sockets carry the whole ID; its low half is the inode on every device.
            names.insert(entry.ino() as u32, service.into());
        }
        name_groups(&entry.path(), service, names);
    }
}

/// The service a control group is named after. `user@1000.service` only holds
/// the services of a user.
fn service_of(group: &str) -> Option<&str> {
    group
        .strip_suffix(".service")
        .filter(|name| !name.starts_with("user@"))
}

/// Asks the kernel for the inode and control group of every socket.
fn control_groups(family: u8, protocol: u8, states: u32) -> io::Result<Vec<(u32, u32)>> {
    let mut socket = Socket::new(
        Domain::from(AF_NETLINK),
        Type::DGRAM,
        Some(Protocol::from(NETLINK_SOCK_DIAG)),
    )?;
    let mut request = [0; REQUEST];
    request[..4].copy_from_slice(&(REQUEST as u32).to_ne_bytes());
    request[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    request[6..8].copy_from_slice(&NLM_F_REQUEST_DUMP.to_ne_bytes());
    request[HEADER..HEADER + 2].copy_from_slice(&[family, protocol]);
    request[HEADER + 4..HEADER + 8].copy_from_slice(&states.to_ne_bytes());
    socket.write_all(&request)?;

    let mut found = Vec::new();
    let mut buf = [0; 32 * 1024];
    loop {
        let len = socket.read(&mut buf)?;
        let mut rest = &buf[..len];
        while let Some((kind, message)) = next_item(&mut rest, 4) {
            // Anything else ends the list: it is complete, or an error.
            if kind != SOCK_DIAG_BY_FAMILY {
                return Ok(found);
            }
            found.extend(inode_and_group(message));
        }
    }
}

/// The inode of the socket an answer describes and the low half of the ID of
/// its control group.
fn inode_and_group(message: &[u8]) -> Option<(u32, u32)> {
    let inode = u32::from_ne_bytes(bytes(message, INODE)?);
    let mut attributes = message.get(ATTRIBUTES..)?;
    while let Some((kind, attribute)) = next_item(&mut attributes, 2) {
        if kind == INET_DIAG_CGROUP_ID {
            return Some((inode, u64::from_ne_bytes(bytes(attribute, 4)?) as u32));
        }
    }
    None
}

/// Takes the next message or attribute off `rest`: its type and all its bytes.
/// Both start with their length, in `length_size` bytes, and then the type.
fn next_item<'a>(rest: &mut &'a [u8], length_size: usize) -> Option<(u16, &'a [u8])> {
    let length = match length_size {
        2 => u16::from_ne_bytes(bytes(rest, 0)?).into(),
        _ => u32::from_ne_bytes(bytes(rest, 0)?) as usize,
    };
    let kind = u16::from_ne_bytes(bytes(rest, length_size)?);
    let item = rest.get(..length).filter(|item| !item.is_empty())?;
    *rest = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    Some((kind, item))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_users_and_services() {
        let line = "avascan:x:997:996::/var/lib/avascan:/usr/sbin/nologin";
        assert_eq!(user(line), Some((997, "avascan".into())));
        assert_eq!(user("broken"), None);
        assert_eq!(service_of("ssh.service"), Some("ssh"));
        assert_eq!(service_of("user@1000.service"), None);
        assert_eq!(service_of("session-3.scope"), None);
    }

    #[test]
    fn asks_the_kernel_for_every_socket() {
        use std::os::unix::fs::MetadataExt;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let link = format!(
            "/proc/self/fd/{}",
            std::os::fd::AsRawFd::as_raw_fd(&listener)
        );
        let inode = fs::metadata(link).unwrap().ino() as u32;
        let (protocol, states) = PROTOCOLS[0];
        let sockets = control_groups(2, protocol, states).unwrap();
        // Kernels without control groups for sockets list none at all.
        assert!(sockets.is_empty() || sockets.iter().any(|(found, _)| *found == inode));
    }

    #[test]
    fn stops_at_broken_answers() {
        assert!(next_item(&mut [0u8; 16].as_slice(), 4).is_none());
        assert!(next_item(&mut [200u8, 0, 0, 0, 20, 0].as_slice(), 4).is_none());
        assert!(inode_and_group(&[0; 80]).is_none());
    }
}
