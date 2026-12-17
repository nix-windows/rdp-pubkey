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

/// Whether SYSTEM or the Administrators group owns the file
fn owned_by_admins(path: &str) -> bool {
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{IsWellKnownSid, WinBuiltinAdministratorsSid, WinLocalSystemSid, OWNER_SECURITY_INFORMATION, PSID};
    let w: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd = std::ptr::null_mut();
    // SAFETY: w is NUL-terminated; owner points into sd, freed below
    unsafe {
        if GetNamedSecurityInfoW(w.as_ptr(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd) != 0 {
            return false;
        }
        let ok = IsWellKnownSid(owner, WinLocalSystemSid) != 0 || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        windows_sys::Win32::Foundation::LocalFree(sd as _);
        ok
    }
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
        // ProgramData lets any user create files: ours count only if SYSTEM or the administrators
        // own them, as whatever configures the machine (WFVM, install.ps1) writes them
        let ours = format!(r"{DATA_DIR}\authorized_keys\{user}");
        if let Some(k) = read_file(&ours) {
            if owned_by_admins(&ours) {
                return Some((k, ours));
            }
            log(format_args!("{ours}: not owned by SYSTEM or Administrators, ignored"));
        }
        let theirs = format!(r"C:\Users\{user}\.ssh\authorized_keys");
        Some((read_file(&theirs)?, theirs))
    }
}
