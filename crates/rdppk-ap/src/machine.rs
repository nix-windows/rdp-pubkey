//! The machine as the check sees it: the clock, the computer name, the key files, and the log

use std::fmt;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use windows_sys::Win32::System::SystemInformation::{ComputerNameNetBIOS, GetComputerNameExW};

pub const DATA_DIR: &str = r"C:\ProgramData\rdp-pubkey";
/// the most of an authorized_keys file read
const KEYS_MAX: u64 = 1 << 16;

fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// a line in `DATA_DIR\rdp-pubkey.log`, best effort
pub fn log(args: fmt::Arguments) {
    let line = format!("{} {args}\r\n", rdppk::utc_timestamp(unix_now()));
    if let Ok(mut f) = OpenOptions::new().append(true).create(true).open(format!(r"{DATA_DIR}\rdp-pubkey.log")) {
        let _ = f.write_all(line.as_bytes());
    }
}

/// a trace line, only while `DATA_DIR\debug` exists (checked once per process): every call LSA
/// and CredSSP make into the security-context side, for debugging interop
pub fn trace(args: fmt::Arguments) {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *ON.get_or_init(|| std::path::Path::new(&format!(r"{DATA_DIR}\debug")).exists()) {
        log(args);
    }
}

/// the NetBIOS computer name
pub fn computer_name() -> Option<String> {
    let mut buf = [0u16; 64];
    let mut n = buf.len() as u32;
    // SAFETY: buf has room for n characters
    if unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut n) } == 0 {
        return None;
    }
    String::from_utf16(buf.get(..n as usize)?).ok()
}

/// the start of a file, up to `KEYS_MAX` bytes
fn read_file(path: &str) -> Option<Vec<u8>> {
    let f = std::fs::File::open(path).ok()?;
    let mut v = Vec::new();
    f.take(KEYS_MAX).read_to_end(&mut v).ok()?;
    Some(v)
}

pub struct Windows;

impl rdppk::Machine for Windows {
    fn now(&self) -> u64 {
        unix_now()
    }

    fn computer_name(&self) -> Option<String> {
        computer_name()
    }

    /// our own per-user file, written by whoever configures the machine, else the user's own, as
    /// sshd reads it. `user` is SAM's spelling of a local account, so it names no other directory;
    /// refuse anything that could anyway
    fn authorized_keys(&self, user: &str) -> Option<(Vec<u8>, String)> {
        if user.is_empty() || user.contains(['\\', '/', ':', '\0']) || user == "." || user == ".." {
            return None;
        }
        [
            format!(r"{DATA_DIR}\authorized_keys\{user}"),
            format!(r"C:\Users\{user}\.ssh\authorized_keys"),
        ]
        .into_iter()
        .find_map(|p| Some((read_file(&p)?, p)))
    }
}
