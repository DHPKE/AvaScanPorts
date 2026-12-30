//! Names the programs that own sockets on macOS. Without administrator rights
//! the system only tells about the sockets of the user's own programs.

use netstat2::SocketInfo;

/// Room for the longest name the system gives, twice `MAXCOMLEN`, and its end.
const NAME_LEN: usize = 33;

pub struct Owners;

impl Owners {
    pub fn new() -> Self {
        Self
    }

    /// The program a socket belongs to, else its process ID.
    pub fn name(&self, socket: &SocketInfo) -> String {
        let pid = socket.associated_pids.first().copied();
        pid.map(|pid| program(pid).unwrap_or_else(|| super::process(pid)))
            .unwrap_or_default()
    }
}

fn program(pid: u32) -> Option<String> {
    let mut name = [0u8; NAME_LEN];
    // SAFETY: the system writes at most the given length into `name`.
    let len = unsafe {
        libc::proc_name(
            pid.try_into().ok()?,
            name.as_mut_ptr().cast(),
            NAME_LEN as u32,
        )
    };
    let name = name.get(..len.try_into().ok()?)?;
    (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned())
}
