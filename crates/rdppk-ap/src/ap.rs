//! The authentication package: LogonUserEx2, and the entry point LSASS calls

use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::ptr;
use std::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use std::sync::LazyLock;

use windows_sys::Win32::Foundation::{LUID, NTSTATUS};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserGetInfo, NERR_Success, UF_ACCOUNTDISABLE, UF_LOCKOUT, USER_INFO_1,
};
use windows_sys::Win32::Security::AllocateLocallyUniqueId;
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaTokenInformationV2, MsV1_0InteractiveProfile, LSA_DISPATCH_TABLE, LSA_SECPKG_FUNCTION_TABLE,
    LSA_STRING, LSA_TOKEN_INFORMATION_TYPE, LSA_UNICODE_STRING, MSV1_0_INTERACTIVE_PROFILE,
    SECPKG_FUNCTION_TABLE, SECPKG_INTERFACE_VERSION_6, SECPKG_PRIMARY_CRED,
    SECPKG_SUPPLEMENTAL_CRED_ARRAY, SECURITY_LOGON_TYPE,
};
use windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime;

use rdppk::logon::{parse, BadLogon, PACKAGE_NAME};
use rdppk::{Checker, Refusal};

use crate::machine::{computer_name, Windows};
use crate::token::Sids;
use crate::{guard, log, sp, status};

/// LSA's functions, from SpInitialize
static LSA: AtomicPtr<LSA_SECPKG_FUNCTION_TABLE> = AtomicPtr::new(ptr::null_mut());
pub static PACKAGE_ID: AtomicU32 = AtomicU32::new(0);
/// the nonces seen, for as long as LSASS runs
static CHECKER: Checker = Checker::new();

pub fn set_lsa(t: *const LSA_SECPKG_FUNCTION_TABLE) {
    LSA.store(t as *mut _, Ordering::Release);
}

/// LSA's function table. Set before any logon (SpInitialize comes first)
pub(crate) fn lsa() -> Option<&'static LSA_SECPKG_FUNCTION_TABLE> {
    // SAFETY: LSA's table lives as long as the process
    unsafe { LSA.load(Ordering::Acquire).as_ref() }
}

pub(crate) fn lsa_alloc(n: usize) -> *mut u8 {
    match (lsa().and_then(|l| l.AllocateLsaHeap), u32::try_from(n)) {
        // SAFETY: LSA's allocator
        (Some(f), Ok(n)) => unsafe { f(n) as *mut u8 },
        _ => ptr::null_mut(),
    }
}

pub(crate) fn lsa_free(p: *mut c_void) {
    if let Some(f) = lsa().and_then(|l| l.FreeLsaHeap) {
        // SAFETY: p came from AllocateLsaHeap
        unsafe { f(p) }
    }
}

/// a UNICODE_STRING and its characters in one block of LSA's heap
pub(crate) fn lsa_ustring(s: &[u16]) -> *mut LSA_UNICODE_STRING {
    let n = s.len() * 2;
    let hdr = size_of::<LSA_UNICODE_STRING>();
    let u = lsa_alloc(hdr + n + 2) as *mut LSA_UNICODE_STRING;
    if u.is_null() {
        return u;
    }
    // SAFETY: a fresh block of hdr + n + 2 bytes
    unsafe {
        let buf = (u as *mut u8).add(hdr) as *mut u16;
        ptr::copy_nonoverlapping(s.as_ptr(), buf, s.len());
        *buf.add(s.len()) = 0;
        (*u).Buffer = buf;
        (*u).Length = n as u16;
        (*u).MaximumLength = n as u16 + 2;
    }
    u
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// The account: local, with its flags and its name as SAM spells it
pub(crate) fn local_account(user: &[u16]) -> Option<(Vec<u16>, u32)> {
    let z: Vec<u16> = user.iter().copied().chain([0]).collect();
    let mut buf: *mut u8 = ptr::null_mut();
    // SAFETY: z is NUL-terminated; buf is freed below
    if unsafe { NetUserGetInfo(ptr::null(), z.as_ptr(), 1, &mut buf) } != NERR_Success {
        return None;
    }
    // SAFETY: level 1 gives a USER_INFO_1 whose name is NUL-terminated
    let r = unsafe {
        let ui = &*(buf as *const USER_INFO_1);
        let mut name = Vec::new();
        let mut p = ui.usri1_name;
        while !p.is_null() && *p != 0 && name.len() < 256 {
            name.push(*p);
            p = p.add(1);
        }
        (name, ui.usri1_flags)
    };
    // SAFETY: from NetUserGetInfo
    unsafe { NetApiBufferFree(buf as _) };
    Some(r)
}

/// what Winlogon expects back from an interactive logon: MSV1_0's profile, no password expiry
unsafe fn profile(req: *const *const c_void, out: *mut *mut c_void, out_len: *mut u32) -> NTSTATUS {
    let Some(l) = lsa() else { return status::INTERNAL_ERROR };
    let (Some(alloc), Some(copy), Some(free)) = (l.AllocateClientBuffer, l.CopyToClientBuffer, l.FreeClientBuffer) else {
        return status::INTERNAL_ERROR;
    };
    let mut p: MSV1_0_INTERACTIVE_PROFILE = zeroed();
    p.MessageType = MsV1_0InteractiveProfile;
    let mut ft = zeroed(); GetSystemTimeAsFileTime(&mut ft);
    let now = (u64::from(ft.dwHighDateTime) << 32 | u64::from(ft.dwLowDateTime)) as i64;
    p.LogonTime = now;
    p.PasswordLastSet = now;
    p.LogoffTime = i64::MAX;
    p.KickOffTime = i64::MAX;
    p.PasswordMustChange = i64::MAX;
    let size = size_of::<MSV1_0_INTERACTIVE_PROFILE>() as u32;
    let mut client: *mut c_void = ptr::null_mut();
    let st = alloc(req, size, &mut client);
    if st != 0 {
        return st;
    }
    let st = copy(req, size, client, &p as *const _ as *const c_void);
    if st != 0 {
        free(req, client);
        return st;
    }
    *out = client;
    *out_len = size;
    status::SUCCESS
}

#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn logon_user_ex2(
    req: *const *const c_void,
    logon_type: SECURITY_LOGON_TYPE,
    buf: *const c_void,
    client_base: *const c_void,
    size: u32,
    profile_buf: *mut *mut c_void,
    profile_len: *mut u32,
    logon_id: *mut LUID,
    sub: *mut NTSTATUS,
    info_type: *mut LSA_TOKEN_INFORMATION_TYPE,
    info: *mut *mut c_void,
    account: *mut *mut LSA_UNICODE_STRING,
    authority: *mut *mut LSA_UNICODE_STRING,
    machine: *mut *mut LSA_UNICODE_STRING,
    primary: *mut SECPKG_PRIMARY_CRED,
    supplemental: *mut *mut SECPKG_SUPPLEMENTAL_CRED_ARRAY,
) -> NTSTATUS {
    *sub = status::SUCCESS;
    *profile_buf = ptr::null_mut();
    *profile_len = 0;
    *info = ptr::null_mut();
    *account = ptr::null_mut();
    *authority = ptr::null_mut();
    if !machine.is_null() {
        *machine = ptr::null_mut();
    }
    if !supplemental.is_null() {
        *supplemental = ptr::null_mut();
    }
    if buf.is_null() {
        return status::INVALID_PARAMETER;
    }
    // SAFETY: LSA hands us its copy of the submission, `size` bytes
    let submission = std::slice::from_raw_parts(buf as *const u8, size as usize);
    guard("LogonUserEx2", || {
        let logon = match parse(submission, client_base as u64) {
            Ok(l) => l,
            Err(BadLogon::NotOurs | BadLogon::Invalid) => return status::INVALID_PARAMETER,
        };
        let shown = String::from_utf16_lossy(&logon.user);

        // the account: local, enabled, not locked out; its name as SAM spells it
        let Some((user, flags)) = local_account(&logon.user) else {
            log(format_args!("{shown}: no such local account"));
            return status::LOGON_FAILURE;
        };
        if flags & UF_ACCOUNTDISABLE != 0 {
            *sub = status::ACCOUNT_DISABLED;
            return status::ACCOUNT_RESTRICTION;
        }
        if flags & UF_LOCKOUT != 0 {
            return status::ACCOUNT_LOCKED_OUT;
        }
        let name = String::from_utf16_lossy(&user);
        if logon.token.starts_with(TICKET_PREFIX) {
            match redeem_ticket(logon.token) {
                Some(u) if u.eq_ignore_ascii_case(&name) => log(format_args!("{name}: authenticated by NEGOEX")),
                _ => {
                    log(format_args!("{name}: unknown ticket"));
                    *sub = status::WRONG_PASSWORD;
                    return status::LOGON_FAILURE;
                }
            }
        } else {
        match CHECKER.check(&Windows, &name, logon.token) {
            Ok((line, from)) => log(format_args!("{name}: accepted, key on line {} of {from}", line + 1)),
            Err(r) => {
                match r {
                    Refusal::Malformed => log(format_args!("{name}: malformed token")),
                    Refusal::Skew(s) => log(format_args!("{name}: token {s}s old")),
                    Refusal::NoComputerName => log(format_args!("{name}: no computer name")),
                    Refusal::TooLong => log(format_args!("{name}: message too long")),
                    Refusal::NoKeys => log(format_args!("{name}: no authorized keys")),
                    Refusal::BadSignature => log(format_args!("{name}: signature does not verify")),
                    Refusal::Replayed => log(format_args!("{name}: replayed token")),
                }
                *sub = status::WRONG_PASSWORD;
                return status::LOGON_FAILURE;
            }
        }
        }

        let computer = wide(&computer_name().unwrap_or_default());
        let Some(sids) = Sids::of(&computer, &user, logon_type) else {
            log(format_args!("{name}: cannot find the account's SIDs ({})", std::io::Error::last_os_error()));
            return status::NO_SUCH_USER;
        };
        let Some(t) = sids.token_information(lsa_alloc) else {
            return status::NO_MEMORY;
        };
        if AllocateLocallyUniqueId(logon_id) == 0 {
            lsa_free(t as _);
            return status::NO_MEMORY;
        }
        let Some(create) = lsa().and_then(|l| l.CreateLogonSession) else {
            lsa_free(t as _);
            return status::INTERNAL_ERROR;
        };
        let st = create(logon_id);
        if st != 0 {
            lsa_free(t as _);
            return st;
        }
        let st = profile(req, profile_buf, profile_len);
        if st != 0 {
            if let Some(delete) = lsa().and_then(|l| l.DeleteLogonSession) {
                delete(logon_id);
            }
            lsa_free(t as _);
            return st;
        }
        *info_type = LsaTokenInformationV2;
        *info = t as _;
        *account = lsa_ustring(&user);
        *authority = lsa_ustring(&computer);
        if !machine.is_null() {
            *machine = lsa_ustring(&computer);
        }
        if !primary.is_null() {
            *primary = zeroed();
            (*primary).LogonId = *logon_id;
        }
        log(format_args!("{name}: logged on (type {})", logon_type.0));
        status::SUCCESS
    })
}

unsafe extern "system" fn initialize_package(
    id: u32,
    dispatch: *const LSA_DISPATCH_TABLE,
    _db: *const LSA_STRING,
    _conf: *const LSA_STRING,
    name: *mut *mut LSA_STRING,
) -> NTSTATUS {
    PACKAGE_ID.store(id, Ordering::Relaxed);
    let Some(alloc) = dispatch.as_ref().and_then(|d| d.AllocateLsaHeap) else {
        return status::INTERNAL_ERROR;
    };
    let hdr = size_of::<LSA_STRING>();
    let n = alloc((hdr + PACKAGE_NAME.len() + 1) as u32) as *mut LSA_STRING;
    if n.is_null() {
        return status::NO_MEMORY;
    }
    let buf = (n as *mut u8).add(hdr);
    ptr::copy_nonoverlapping(PACKAGE_NAME.as_ptr(), buf, PACKAGE_NAME.len());
    *buf.add(PACKAGE_NAME.len()) = 0;
    (*n).Buffer = buf;
    (*n).Length = PACKAGE_NAME.len() as u16;
    (*n).MaximumLength = PACKAGE_NAME.len() as u16 + 1;
    *name = n;
    status::SUCCESS
}

unsafe extern "system" fn call_package(
    _req: *const *const c_void,
    _in: *const c_void,
    _client_base: *const c_void,
    _in_len: u32,
    out: *mut *mut c_void,
    out_len: *mut u32,
    st: *mut i32,
) -> NTSTATUS {
    *out = ptr::null_mut();
    *out_len = 0;
    *st = status::NOT_IMPLEMENTED;
    status::NOT_IMPLEMENTED
}

unsafe extern "system" fn logon_terminated(_logon_id: *const LUID) {}

/// The table LSASS reads. Built once, then only read
struct Table(SECPKG_FUNCTION_TABLE);
// SAFETY: function pointers only, never written after construction
unsafe impl Sync for Table {}
unsafe impl Send for Table {}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    // SAFETY: all-None is a valid SECPKG_FUNCTION_TABLE (fields are Option<fn>)
    let mut t: SECPKG_FUNCTION_TABLE = unsafe { zeroed() };
    t.InitializePackage = Some(initialize_package);
    t.LogonUserEx2 = Some(logon_user_ex2);
    t.CallPackage = Some(call_package);
    t.CallPackageUntrusted = Some(call_package);
    t.CallPackagePassthrough = Some(call_package);
    t.LogonTerminated = Some(logon_terminated);
    sp::fill(&mut t);
    Table(t)
});

/// # Safety
/// Called by LSASS, with valid out-pointers
#[no_mangle]
pub unsafe extern "system" fn SpLsaModeInitialize(
    _lsa_version: u32,
    version: *mut u32,
    tables: *mut *const SECPKG_FUNCTION_TABLE,
    count: *mut u32,
) -> NTSTATUS {
    // version 6: the table has QueryMetaData and ExchangeMetaData, for NEGOEX
    *version = SECPKG_INTERFACE_VERSION_6;
    *tables = &TABLE.0;
    *count = 1;
    status::SUCCESS
}

// ---- tickets: how the NEGOEX context (ctx.rs), having authenticated a user itself, logs them
// on through LSA like any other logon (names, audit, the token), by LsaLogonUser to this very
// package with a one-time ticket only this process knows ----

/// the token's prefix for a ticket
pub const TICKET_PREFIX: &[u8] = b"rdppk-ticket:";

/// tickets issued, not yet used: the ticket (hex) and the user, with when it was issued
static TICKETS: std::sync::Mutex<Vec<(Vec<u8>, String, std::time::Instant)>> = std::sync::Mutex::new(Vec::new());

/// A ticket for `user`, good once, for a minute
pub fn issue_ticket(user: &str, random: &[u8; 32]) -> Vec<u8> {
    let mut t = TICKET_PREFIX.to_vec();
    t.extend(random.iter().flat_map(|b| format!("{b:02x}").into_bytes()));
    let mut v = TICKETS.lock().unwrap_or_else(|e| e.into_inner());
    v.retain(|(_, _, at)| at.elapsed().as_secs() < 60);
    v.push((t.clone(), user.to_owned(), std::time::Instant::now()));
    t
}

/// The user a ticket was issued for, consuming it
fn redeem_ticket(token: &[u8]) -> Option<String> {
    let mut v = TICKETS.lock().unwrap_or_else(|e| e.into_inner());
    let i = v.iter().position(|(t, _, at)| t == token && at.elapsed().as_secs() < 60)?;
    Some(v.swap_remove(i).1)
}
