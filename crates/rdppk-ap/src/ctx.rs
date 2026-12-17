//! The security-context side, in LSASS: rdppk as a NEGOEX mechanism a server accepts (CredSSP with
//! NLA on reaches it through Negotiate → NEGOEX). `rdppk::negoex::Server` runs the exchange; here
//! are the handles, the buffers LSA passes, the keys NEGOEX asks for, and, once the client is
//! authenticated, a logon session and token for the user, handed to the caller's process with
//! the message-protection keys (the user-mode half, `user.rs`, takes them from there).
//!
//! Only accepting is implemented: the client side is FreeRDP's.

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::zeroed;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID, NTSTATUS};
use windows_sys::Win32::NetworkManagement::NetManagement::{UF_ACCOUNTDISABLE, UF_LOCKOUT};
use windows_sys::Win32::Security::Authentication::Identity::{
    LsaDeregisterLogonProcess, LsaFreeReturnBuffer, LsaLogonUser, LsaLookupAuthenticationPackage,
    LsaRegisterLogonProcess, SecBuffer, SecBufferDesc, SecPkgContext_NegoKeys, SecPkgContext_Sizes,
    LSA_STRING, SECURITY_LOGON_TYPE, ASC_REQ_ALLOCATE_MEMORY, ASC_RET_ALLOCATED_MEMORY,
    ASC_RET_CONFIDENTIALITY, ASC_RET_INTEGRITY, ASC_RET_MUTUAL_AUTH, ASC_RET_REPLAY_DETECT,
    ASC_RET_SEQUENCE_DETECT, SECBUFFER_TOKEN, SECPKG_ATTR_NEGO_KEYS, SECPKG_ATTR_SIZES,
    SECPKG_CRED_INBOUND,
};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
use windows_sys::Win32::Security::{AllocateLocallyUniqueId, QUOTA_LIMITS, TOKEN_SOURCE};

use rdppk::negoex::{self, Keys, Server, RANDOM_LEN, TRAILER};

use crate::ap::{issue_ticket, local_account, lsa, lsa_alloc, wide};
use crate::machine::{computer_name, Windows};

use crate::{guard, log, status};

/// the inbound credential handle: there is only one kind
const SERVER_CRED: usize = 0x5250_0001;

const SEC_I_CONTINUE_NEEDED: NTSTATUS = 0x0009_0312;
const SEC_E_INVALID_TOKEN: NTSTATUS = 0x8009_0308u32 as i32;
const SEC_E_LOGON_DENIED: NTSTATUS = 0x8009_030Cu32 as i32;
const SEC_E_INVALID_HANDLE: NTSTATUS = 0x8009_0301u32 as i32;
const SEC_E_BUFFER_TOO_SMALL: NTSTATUS = 0x8009_0321u32 as i32;

/// RFC 3961 aes256-cts-hmac-sha1-96, the enctype of the key NEGOEX checksums with
const ETYPE_AES256: u32 = 18;

/// The format of the context handed to the caller's process (SpInitUserModeContext):
/// version 1, the client-to-server and server-to-client keys, the token handle there (u64 LE),
/// then the user as COMPUTER\\user in UTF-16LE. PACKED_LEN is the fixed part
pub const PACKED_LEN: usize = 1 + 32 + 32 + 8;

struct Ctx {
    server: Server,
    /// the token, in LSASS, once the client is authenticated
    token: HANDLE,
}

// SAFETY: a HANDLE is a process-wide value; the map is behind a mutex
unsafe impl Send for Ctx {}

static CONTEXTS: LazyLock<Mutex<HashMap<usize, Ctx>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static NEXT: AtomicUsize = AtomicUsize::new(0x5250_1000);

fn contexts() -> std::sync::MutexGuard<'static, HashMap<usize, Ctx>> {
    CONTEXTS.lock().unwrap_or_else(|e| e.into_inner())
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut b = [0u8; N];
    // SAFETY: b has N bytes
    let st = unsafe { BCryptGenRandom(ptr::null_mut(), b.as_mut_ptr(), N as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    (st == 0).then_some(b)
}

/// The machine, for the exchange: the keys of a local account, under SAM's spelling of its name
struct Lookup;

impl negoex::Lookup for Lookup {
    fn computer_name(&self) -> Option<String> {
        computer_name()
    }
    fn authorized_keys(&self, user: &str) -> Option<Vec<u8>> {
        let (name, _) = local_account(&wide(user))?;
        rdppk::Machine::authorized_keys(&Windows, &String::from_utf16_lossy(&name)).map(|(k, _)| k)
    }
}

// ---- credentials ----

pub unsafe extern "system" fn acquire_credentials_handle(
    _principal: *const windows_sys::Win32::Security::Authentication::Identity::LSA_UNICODE_STRING,
    use_: u32,
    _logon_id: *const LUID,
    _auth_data: *const c_void,
    _get_key: *const c_void,
    _get_key_arg: *const c_void,
    cred: *mut usize,
    expiry: *mut i64,
) -> NTSTATUS {
    crate::trace(format_args!("negoex: AcquireCredentialsHandle (use {use_:#x})"));
    if use_ & SECPKG_CRED_INBOUND == 0 {
        return status::SEC_E_UNSUPPORTED_FUNCTION;
    }
    *cred = SERVER_CRED;
    if !expiry.is_null() {
        *expiry = i64::MAX;
    }
    status::SUCCESS
}

pub unsafe extern "system" fn free_credentials_handle(_cred: usize) -> NTSTATUS {
    status::SUCCESS
}

// ---- NEGOEX's metadata: nothing to say, but NEGOEX wants something ----

const METADATA: &[u8] = b"rdppk-nx1";

pub unsafe extern "system" fn query_meta_data(
    _cred: usize,
    _target: *const windows_sys::Win32::Security::Authentication::Identity::LSA_UNICODE_STRING,
    _req: u32,
    len: *mut u32,
    data: *mut *mut u8,
    ctx: *mut usize,
) -> NTSTATUS {
    crate::trace(format_args!("negoex: QueryMetaData (cred {_cred:#x}, ctx {:#x})", *ctx));
    let b = lsa_alloc(METADATA.len());
    if b.is_null() {
        return status::NO_MEMORY;
    }
    ptr::copy_nonoverlapping(METADATA.as_ptr(), b, METADATA.len());
    *data = b;
    *len = METADATA.len() as u32;
    status::SUCCESS
}

pub unsafe extern "system" fn exchange_meta_data(
    _cred: usize,
    _target: *const windows_sys::Win32::Security::Authentication::Identity::LSA_UNICODE_STRING,
    _req: u32,
    _len: u32,
    _data: *const u8,
    _ctx: *mut usize,
) -> NTSTATUS {
    crate::trace(format_args!("negoex: ExchangeMetaData (cred {_cred:#x}, {_len} bytes)"));
    status::SUCCESS
}

// ---- accepting ----

unsafe fn token_buffer(d: *const SecBufferDesc) -> Option<&'static mut SecBuffer> {
    let d = d.as_ref()?;
    if d.pBuffers.is_null() {
        return None;
    }
    std::slice::from_raw_parts_mut(d.pBuffers, d.cBuffers as usize)
        .iter_mut()
        .find(|b| b.BufferType & 0x0fff_ffff == SECBUFFER_TOKEN)
}

/// Writes `data` to the output token buffer, allocating it if asked to (or if it is too small)
unsafe fn put_output(out: *mut SecBufferDesc, req: u32, data: &[u8], attrs: &mut u32) -> NTSTATUS {
    let Some(o) = token_buffer(out) else {
        return if data.is_empty() { status::SUCCESS } else { SEC_E_BUFFER_TOO_SMALL };
    };
    if data.is_empty() {
        o.cbBuffer = 0;
        return status::SUCCESS;
    }
    if req & ASC_REQ_ALLOCATE_MEMORY != 0 || o.pvBuffer.is_null() || (o.cbBuffer as usize) < data.len() {
        let b = lsa_alloc(data.len());
        if b.is_null() {
            return status::NO_MEMORY;
        }
        o.pvBuffer = b as *mut c_void;
        *attrs |= ASC_RET_ALLOCATED_MEMORY;
    }
    ptr::copy_nonoverlapping(data.as_ptr(), o.pvBuffer as *mut u8, data.len());
    o.cbBuffer = data.len() as u32;
    status::SUCCESS
}

/// A network logon for a local account the exchange authenticated: LsaLogonUser to this package
/// with a one-time ticket (`ap.rs`), so LSA makes the logon session and token as for any logon,
/// names, audit and all. The token, in LSASS
unsafe fn network_token(user: &str) -> Result<HANDLE, NTSTATUS> {
    let (name, flags) = local_account(&wide(user)).ok_or(status::LOGON_FAILURE)?;
    if flags & (UF_ACCOUNTDISABLE | UF_LOCKOUT) != 0 {
        return Err(status::ACCOUNT_RESTRICTION);
    }
    let rnd = random::<32>().ok_or(status::INTERNAL_ERROR)?;
    let ticket = issue_ticket(&String::from_utf16_lossy(&name), &rnd);
    let lsa_string = |s: &'static [u8]| LSA_STRING {
        Length: (s.len() - 1) as u16,
        MaximumLength: s.len() as u16,
        Buffer: s.as_ptr() as *mut u8,
    };
    let mut h: HANDLE = ptr::null_mut();
    let mut mode = 0u32;
    let st = LsaRegisterLogonProcess(&lsa_string(b"rdppk-negoex\0"), &mut h, &mut mode);
    if st != 0 {
        return Err(st);
    }
    let r = (|| {
        let mut pkg = 0u32;
        let st = LsaLookupAuthenticationPackage(h, &lsa_string(b"rdppk\0"), &mut pkg);
        if st != 0 {
            return Err(st);
        }
        let mut buf = rdppk::logon::pack(&name, &ticket, None);
        let abs = rdppk::logon::pack(&name, &ticket, Some(buf.as_ptr() as u64));
        buf.copy_from_slice(&abs);
        let mut source: TOKEN_SOURCE = zeroed();
        for (d, s) in source.SourceName.iter_mut().zip(b"rdppk\0\0\0") {
            *d = *s as _;
        }
        AllocateLocallyUniqueId(&mut source.SourceIdentifier);
        let mut profile: *mut c_void = ptr::null_mut();
        let mut plen = 0u32;
        let mut luid: LUID = zeroed();
        let mut token: HANDLE = ptr::null_mut();
        let mut quotas: QUOTA_LIMITS = zeroed();
        let mut sub = 0i32;
        let st = LsaLogonUser(
            h,
            &lsa_string(b"rdppk-negoex\0"),
            SECURITY_LOGON_TYPE(3),
            pkg,
            buf.as_ptr() as _,
            buf.len() as u32,
            ptr::null(),
            &source,
            &mut profile,
            &mut plen,
            &mut luid,
            &mut token,
            &mut quotas,
            &mut sub,
        );
        if !profile.is_null() {
            LsaFreeReturnBuffer(profile);
        }
        if st != 0 { Err(st) } else { Ok(token) }
    })();
    LsaDeregisterLogonProcess(h);
    r
}

/// The context handed to the caller's process: the protection keys, and the token duplicated
/// into it
unsafe fn packed_context(keys: &Keys, token: HANDLE, user: &str, data: *mut SecBuffer) -> NTSTATUS {
    let name: Vec<u8> = format!("{}\\{user}", computer_name().unwrap_or_default())
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let len = PACKED_LEN + name.len();
    let Some(dup) = lsa().and_then(|l| l.DuplicateHandle) else {
        return status::INTERNAL_ERROR;
    };
    let mut theirs: HANDLE = ptr::null_mut();
    let st = dup(token, &mut theirs);
    if st != 0 {
        return st;
    }
    let b = lsa_alloc(len);
    if b.is_null() {
        return status::NO_MEMORY;
    }
    let mut p = Vec::with_capacity(len);
    p.push(1u8);
    p.extend_from_slice(&keys.client_to_server);
    p.extend_from_slice(&keys.server_to_client);
    p.extend_from_slice(&(theirs as u64).to_le_bytes());
    p.extend_from_slice(&name);
    ptr::copy_nonoverlapping(p.as_ptr(), b, len);
    p.iter_mut().for_each(|x| *x = 0);
    (*data).BufferType = SECBUFFER_TOKEN;
    (*data).cbBuffer = len as u32;
    (*data).pvBuffer = b as *mut c_void;
    status::SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub unsafe extern "system" fn accept_lsa_mode_context(
    cred: usize,
    ctx: usize,
    input: *const SecBufferDesc,
    req: u32,
    _rep: u32,
    new_ctx: *mut usize,
    output: *mut SecBufferDesc,
    attrs: *mut u32,
    expiry: *mut i64,
    mapped: *mut bool,
    data: *mut SecBuffer,
) -> NTSTATUS {
    crate::trace(format_args!("negoex: AcceptLsaModeContext (cred {cred:#x}, ctx {ctx:#x})"));
    *mapped = false;
    *attrs = 0;
    if !expiry.is_null() {
        *expiry = i64::MAX;
    }
    let Some(i) = token_buffer(input) else { return SEC_E_INVALID_TOKEN };
    if i.pvBuffer.is_null() || i.cbBuffer == 0 {
        return SEC_E_INVALID_TOKEN;
    }
    // SAFETY: LSA's copy of the client's token
    let msg = std::slice::from_raw_parts(i.pvBuffer as *const u8, i.cbBuffer as usize).to_vec();
    guard("AcceptLsaModeContext", || {
        let Some(rnd) = random::<{ 2 * RANDOM_LEN }>() else { return status::INTERNAL_ERROR };
        let mut map = contexts();
        let handle = if ctx == 0 {
            let h = NEXT.fetch_add(1, Ordering::Relaxed);
            map.insert(h, Ctx { server: Server::new(), token: ptr::null_mut() });
            h
        } else {
            ctx
        };
        let Some(c) = map.get_mut(&handle) else { return SEC_E_INVALID_HANDLE };
        *new_ctx = handle;
        let reply = match c.server.step(&msg, &rnd, &Lookup) {
            Ok(r) => r,
            Err(e) => {
                log(format_args!("negoex: refused ({e:?})"));
                return SEC_E_LOGON_DENIED;
            }
        };
        let mut a = 0u32;
        if let Some(reply) = reply {
            let st = put_output(output, req, &reply, &mut a);
            *attrs = a;
            return if st == 0 { SEC_I_CONTINUE_NEEDED } else { st };
        }
        let Server::Done { user, keys, key_line } = &c.server else { return status::INTERNAL_ERROR };
        let token = match network_token(user) {
            Ok(t) => t,
            Err(st) => {
                log(format_args!("negoex: {user}: authenticated, but no token (0x{st:08x})"));
                return SEC_E_LOGON_DENIED;
            }
        };
        c.token = token;
        log(format_args!("negoex: {user}: accepted, key on line {}", key_line + 1));
        // the credential CredSSP will delegate (TSRemoteGuardCreds): good once, for this user
        issue_ticket(user, &keys.logon);
        let st = packed_context(keys, token, user, data);
        if st != 0 {
            return st;
        }
        *mapped = true;
        let st = put_output(output, req, &[], &mut a);
        *attrs = a
            | ASC_RET_MUTUAL_AUTH
            | ASC_RET_CONFIDENTIALITY
            | ASC_RET_INTEGRITY
            | ASC_RET_REPLAY_DETECT
            | ASC_RET_SEQUENCE_DETECT;
        st
    })
}

pub unsafe extern "system" fn delete_context(ctx: usize) -> NTSTATUS {
    crate::trace(format_args!("negoex: DeleteContext {ctx:#x}"));
    match contexts().remove(&ctx) {
        Some(c) => {
            if !c.token.is_null() {
                CloseHandle(c.token);
            }
            status::SUCCESS
        }
        None => SEC_E_INVALID_HANDLE,
    }
}

/// NEGOEX asks for its key (NEGO_KEYS); CredSSP's sizes are answered here too
pub unsafe extern "system" fn query_context_attributes(ctx: usize, attr: u32, buf: *mut c_void) -> NTSTATUS {
    crate::trace(format_args!("negoex: QueryContextAttributes (ctx {ctx:#x}, attr {attr})"));
    match attr {
        SECPKG_ATTR_NEGO_KEYS => {
            let map = contexts();
            let k = &mut *(buf as *mut SecPkgContext_NegoKeys);
            let keys = match map.get(&ctx) {
                Some(Ctx { server: Server::Done { keys, .. }, .. }) => keys,
                // NegoExtender asks after every step: no keys yet
                Some(_) => {
                    *k = zeroed();
                    return status::SUCCESS;
                }
                None => return SEC_E_INVALID_HANDLE,
            };
            let (a, b) = (lsa_alloc(32), lsa_alloc(32));
            if a.is_null() || b.is_null() {
                return status::NO_MEMORY;
            }
            ptr::copy_nonoverlapping(keys.negoex.as_ptr(), a, 32);
            ptr::copy_nonoverlapping(keys.negoex.as_ptr(), b, 32);
            k.KeyType = ETYPE_AES256;
            k.KeyLength = 32;
            k.KeyValue = a;
            k.VerifyKeyType = ETYPE_AES256;
            k.VerifyKeyLength = 32;
            k.VerifyKeyValue = b;
            status::SUCCESS
        }
        SECPKG_ATTR_SIZES => {
            let s = &mut *(buf as *mut SecPkgContext_Sizes);
            *s = sizes();
            status::SUCCESS
        }
        _ => {
            crate::trace(format_args!("negoex: QueryContextAttributes attr {attr} unsupported"));
            status::SEC_E_UNSUPPORTED_FUNCTION
        }
    }
}

pub fn sizes() -> SecPkgContext_Sizes {
    SecPkgContext_Sizes {
        cbMaxToken: 4096,
        cbMaxSignature: TRAILER as u32,
        cbBlockSize: 1,
        cbSecurityTrailer: TRAILER as u32,
    }
}


