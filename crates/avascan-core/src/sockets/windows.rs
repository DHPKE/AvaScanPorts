//! Names the programs that own sockets on Windows, from the list of running
//! processes, which needs no administrator rights.

use netstat2::SocketInfo;
use std::collections::HashMap;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};

pub struct Owners {
    /// Process ID → program.
    programs: HashMap<u32, String>,
}

impl Owners {
    pub fn new() -> Self {
        Self {
            programs: programs(),
        }
    }

    /// The program a socket belongs to, else its process ID.
    pub fn name(&self, socket: &SocketInfo) -> String {
        let Some(pid) = socket.associated_pids.first() else {
            return String::new();
        };
        let program = self.programs.get(pid).cloned();
        program.unwrap_or_else(|| super::process(*pid))
    }
}

/// Every running process. Empty if the system does not tell.
fn programs() -> HashMap<u32, String> {
    let mut programs = HashMap::new();
    // SAFETY: the snapshot is closed once and not used after that. `entry` is
    // plain data, valid when zeroed, and states its size as the calls require.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return programs;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry);
        while more != 0 {
            programs.insert(entry.th32ProcessID, program(&entry.szExeFile));
            more = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    programs
}

/// The name of an executable file without its extension.
fn program(file: &[u16]) -> String {
    let end = file.iter().position(|&c| c == 0).unwrap_or(file.len());
    let name = String::from_utf16_lossy(&file[..end]);
    match name.to_ascii_lowercase().strip_suffix(".exe") {
        Some(stem) => name[..stem.len()].to_string(),
        None => name,
    }
}
