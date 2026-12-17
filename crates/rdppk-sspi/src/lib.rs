//! librdppk_sspi.so: an SSPI module for FreeRDP (`/sspi-module:<path>`), so that NLA (CredSSP)
//! authenticates with an SSH key: whatever package CredSSP asks for ("Negotiate"), this answers
//! with SPNEGO offering NEGOEX with the rdppk mechanism only, which Windows' Negotiate hands to
//! `rdppk-ap` in LSASS. The proof is signed by ssh-agent (`RDPPK_KEY`, a public key file, picks
//! the key). CredSSP's EncryptMessage/DecryptMessage use the keys the exchange agreed on.
//!
//! The table is winpr's `SecurityFunctionTableA` (an ANSI build, as on Linux).

#![cfg(unix)]

pub mod agent;
pub mod conv;
pub mod rfc3961;
pub mod wire;

use std::ffi::{c_char, c_void};
use std::ptr;
use std::sync::{LazyLock, Mutex};

use conv::Conversation;
use rdppk::negoex::{open, seal, Keys, TRAILER};

type Status = i32;
const SEC_E_OK: Status = 0;
const SEC_I_CONTINUE_NEEDED: Status = 0x0009_0312;
const SEC_E_INSUFFICIENT_MEMORY: Status = 0x8009_0300u32 as i32;
const SEC_E_INVALID_HANDLE: Status = 0x8009_0301u32 as i32;
const SEC_E_UNSUPPORTED_FUNCTION: Status = 0x8009_0302u32 as i32;
const SEC_E_INVALID_TOKEN: Status = 0x8009_0308u32 as i32;
const SEC_E_LOGON_DENIED: Status = 0x8009_030Cu32 as i32;
const SEC_E_MESSAGE_ALTERED: Status = 0x8009_030Fu32 as i32;
const SEC_E_NO_CREDENTIALS: Status = 0x8009_030Eu32 as i32;
const SEC_E_BUFFER_TOO_SMALL: Status = 0x8009_0321u32 as i32;

const SECBUFFER_DATA: u32 = 1;
const SECBUFFER_TOKEN: u32 = 2;
const SECPKG_ATTR_SIZES: u32 = 0;
/// winpr's SECPKG_ATTR_WINPR_REMOTE_GUARD_CREDENTIAL (the nix-windows FreeRDP fork): the logon
/// credential CredSSP delegates as TSRemoteGuardCreds, a package name and its buffer
const SECPKG_ATTR_REMOTE_GUARD_CREDENTIAL: u32 = 1202;
const ISC_REQ_ALLOCATE_MEMORY: u32 = 0x100;
const ISC_RET_ALLOCATED_MEMORY: u32 = 0x100;
const ISC_RET_MUTUAL_AUTH: u32 = 0x2;
const ISC_RET_CONFIDENTIALITY: u32 = 0x10;
const ISC_RET_INTEGRITY: u32 = 0x10000;
const SEC_WINNT_AUTH_IDENTITY_VERSION: u32 = 0x200;

const MAX_TOKEN: u32 = 12000;

#[repr(C)]
pub struct SecHandle {
    lower: usize,
    upper: usize,
}
#[repr(C)]
pub struct SecBuffer {
    cb: u32,
    kind: u32,
    pv: *mut c_void,
}
#[repr(C)]
pub struct SecBufferDesc {
    version: u32,
    count: u32,
    buffers: *mut SecBuffer,
}
#[repr(C)]
pub struct SecPkgInfoA {
    caps: u32,
    version: u16,
    rpcid: u16,
    max_token: u32,
    name: *const c_char,
    comment: *const c_char,
}
#[repr(C)]
struct SecPkgContextSizes {
    max_token: u32,
    max_signature: u32,
    block_size: u32,
    security_trailer: u32,
}
/// what SECPKG_ATTR_REMOTE_GUARD_CREDENTIAL fills in; both buffers freed with FreeContextBuffer
#[repr(C)]
struct RemoteGuardCredential {
    package_name_len: u32,
    package_name: *mut u8,
    cred_buffer_len: u32,
    cred_buffer: *mut u8,
}

#[repr(C)]
struct IdentityExW {
    version: u32,
    length: u32,
    user: *const u16,
    user_length: u32,
    domain: *const u16,
    domain_length: u32,
    password: *const u16,
    password_length: u32,
    flags: u32,
    package_list: *const u16,
    package_list_length: u32,
}
#[repr(C)]
struct IdentityW {
    user: *const u16,
    user_length: u32,
    domain: *const u16,
    domain_length: u32,
    password: *const u16,
    password_length: u32,
    flags: u32,
}

/// handles' dwUpper, to tell ours apart
const CRED_MAGIC: usize = 0x5250_434b_0001;
const CTX_MAGIC: usize = 0x5250_434b_0002;

struct Cred {
    user: String,
}

enum Ctx {
    Pending(Box<Conversation>),
    // the keys, and our own counts of messages each way (the caller's sequence numbers need not
    // agree with the other side's)
    Done(Keys, u32, u32, String),
}

static CTXS: LazyLock<Mutex<std::collections::HashMap<usize, Ctx>>> = LazyLock::new(Default::default);
static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(1);

fn log(s: &str) {
    if std::env::var_os("RDPPK_DEBUG").is_some() {
        eprintln!("rdppk-sspi: {s}");
    }
}

// buffers handed to the caller, freed by FreeContextBuffer: a length header before the bytes
fn alloc(n: usize) -> *mut u8 {
    let b = vec![0u8; n + 16].into_boxed_slice();
    let p = Box::into_raw(b) as *mut u8;
    // SAFETY: n + 16 bytes
    unsafe {
        (p as *mut usize).write_unaligned(n + 16);
        p.add(16)
    }
}
unsafe fn free(p: *mut u8) {
    let base = p.sub(16);
    let n = (base as *const usize).read_unaligned();
    drop(Box::from_raw(std::slice::from_raw_parts_mut(base, n)));
}

static NAME: &[u8] = b"Negotiate\0";
static COMMENT: &[u8] = b"rdp-pubkey: NEGOEX with an SSH key\0";

unsafe extern "C" fn query_security_package_info(_name: *const c_char, info: *mut *mut SecPkgInfoA) -> Status {
    let p = alloc(std::mem::size_of::<SecPkgInfoA>()) as *mut SecPkgInfoA;
    p.write(SecPkgInfoA {
        caps: 0x0000_0002 | 0x0000_0008 | 0x0000_0010 | 0x0000_0800 | 0x0002_0000, // integrity, privacy, connection, negotiable, mutual auth
        version: 1,
        rpcid: 9,
        max_token: MAX_TOKEN,
        name: NAME.as_ptr() as _,
        comment: COMMENT.as_ptr() as _,
    });
    *info = p;
    SEC_E_OK
}

unsafe extern "C" fn free_context_buffer(p: *mut c_void) -> Status {
    if !p.is_null() {
        free(p as *mut u8);
    }
    SEC_E_OK
}

unsafe fn utf16(p: *const u16, n: u32) -> String {
    if p.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n as usize))
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn acquire_credentials_handle(
    _principal: *const c_char,
    _package: *const c_char,
    _use: u32,
    _logon_id: *mut c_void,
    auth: *mut c_void,
    _get_key: *mut c_void,
    _arg: *mut c_void,
    cred: *mut SecHandle,
    expiry: *mut u64,
) -> Status {
    // the user: from the identity CredSSP passes (winpr's V2 starts with the EX structure)
    let user = if auth.is_null() {
        String::new()
    } else if *(auth as *const u32) == SEC_WINNT_AUTH_IDENTITY_VERSION {
        let id = &*(auth as *const IdentityExW);
        utf16(id.user, id.user_length)
    } else {
        let id = &*(auth as *const IdentityW);
        utf16(id.user, id.user_length)
    };
    let user = std::env::var("RDPPK_USER").unwrap_or(user);
    if user.is_empty() {
        return SEC_E_NO_CREDENTIALS;
    }
    log(&format!("credentials for {user}"));
    (*cred).lower = Box::into_raw(Box::new(Cred { user })) as usize;
    (*cred).upper = CRED_MAGIC;
    if !expiry.is_null() {
        *expiry = i64::MAX as u64;
    }
    SEC_E_OK
}

unsafe extern "C" fn free_credentials_handle(cred: *mut SecHandle) -> Status {
    let Some(c) = cred.as_mut() else { return SEC_E_INVALID_HANDLE };
    if c.upper != CRED_MAGIC || c.lower == 0 {
        return SEC_E_INVALID_HANDLE;
    }
    drop(Box::from_raw(c.lower as *mut Cred));
    c.lower = 0;
    SEC_E_OK
}

unsafe fn buffers<'a>(d: *const SecBufferDesc) -> &'a mut [SecBuffer] {
    match d.as_ref() {
        Some(d) if !d.buffers.is_null() => std::slice::from_raw_parts_mut(d.buffers, d.count as usize),
        _ => &mut [],
    }
}

unsafe fn bytes<'a>(b: &SecBuffer) -> &'a mut [u8] {
    if b.pv.is_null() {
        &mut []
    } else {
        std::slice::from_raw_parts_mut(b.pv as *mut u8, b.cb as usize)
    }
}

fn kind(b: &SecBuffer) -> u32 {
    b.kind & 0x0fff_ffff
}

#[allow(clippy::too_many_arguments)]
unsafe extern "C" fn initialize_security_context(
    cred: *mut SecHandle,
    ctx: *mut SecHandle,
    _target: *const c_char,
    req: u32,
    _reserved1: u32,
    _rep: u32,
    input: *mut SecBufferDesc,
    _reserved2: u32,
    new_ctx: *mut SecHandle,
    output: *mut SecBufferDesc,
    attrs: *mut u32,
    expiry: *mut u64,
) -> Status {
    let Some(cred) = cred.as_ref().filter(|c| c.upper == CRED_MAGIC && c.lower != 0) else {
        return SEC_E_INVALID_HANDLE;
    };
    let user = (*(cred.lower as *const Cred)).user.clone();
    let mut map = CTXS.lock().unwrap_or_else(|e| e.into_inner());
    let id = match ctx.as_ref() {
        Some(c) if c.upper == CTX_MAGIC => c.lower,
        _ => {
            let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            map.insert(id, Ctx::Pending(Box::new(Conversation::new(&user, Box::new(agent::sign)))));
            id
        }
    };
    if let Some(n) = new_ctx.as_mut() {
        n.lower = id;
        n.upper = CTX_MAGIC;
    }
    if !expiry.is_null() {
        *expiry = i64::MAX as u64;
    }
    let Some(Ctx::Pending(conv)) = map.get_mut(&id) else { return SEC_E_INVALID_HANDLE };
    let input: Vec<u8> = buffers(input).iter().find(|b| kind(b) == SECBUFFER_TOKEN).map(|b| bytes(b).to_vec()).unwrap_or_default();
    let (out, done) = match conv.step(&input) {
        Ok(r) => r,
        Err(e) => {
            log(&e);
            eprintln!("rdppk-sspi: {e}");
            return SEC_E_LOGON_DENIED;
        }
    };
    let mut a = ISC_RET_MUTUAL_AUTH | ISC_RET_CONFIDENTIALITY | ISC_RET_INTEGRITY;
    if let Some(o) = buffers(output).iter_mut().find(|b| kind(b) == SECBUFFER_TOKEN) {
        if req & ISC_REQ_ALLOCATE_MEMORY != 0 {
            o.pv = alloc(out.len()) as *mut c_void;
            a |= ISC_RET_ALLOCATED_MEMORY;
        } else if (o.cb as usize) < out.len() || o.pv.is_null() {
            return SEC_E_BUFFER_TOO_SMALL;
        }
        ptr::copy_nonoverlapping(out.as_ptr(), o.pv as *mut u8, out.len());
        o.cb = out.len() as u32;
    } else if !out.is_empty() {
        return SEC_E_BUFFER_TOO_SMALL;
    }
    if !attrs.is_null() {
        *attrs = a;
    }
    log(&format!("token out: {} bytes, done: {done}", out.len()));
    if done {
        let keys = conv.keys.clone().expect("keys when done");
        map.insert(id, Ctx::Done(keys, 0, 0, user.clone()));
        SEC_E_OK
    } else {
        SEC_I_CONTINUE_NEEDED
    }
}

unsafe extern "C" fn delete_security_context(ctx: *mut SecHandle) -> Status {
    let Some(c) = ctx.as_ref().filter(|c| c.upper == CTX_MAGIC) else { return SEC_E_INVALID_HANDLE };
    CTXS.lock().unwrap_or_else(|e| e.into_inner()).remove(&c.lower);
    SEC_E_OK
}

unsafe extern "C" fn query_context_attributes(ctx: *mut SecHandle, attr: u32, buf: *mut c_void) -> Status {
    if attr == SECPKG_ATTR_REMOTE_GUARD_CREDENTIAL {
        return remote_guard_credential(ctx, buf);
    }
    if attr != SECPKG_ATTR_SIZES {
        return SEC_E_UNSUPPORTED_FUNCTION;
    }
    *(buf as *mut SecPkgContextSizes) = SecPkgContextSizes {
        max_token: MAX_TOKEN,
        max_signature: TRAILER as u32,
        block_size: 1,
        security_trailer: TRAILER as u32,
    };
    SEC_E_OK
}

/// The credential to delegate: package "rdppk", an RDPPK_LOGON (offsets) for the user with the
/// ticket both sides derived from the exchange
unsafe fn remote_guard_credential(ctx: *mut SecHandle, buf: *mut c_void) -> Status {
    let Some(c) = ctx.as_ref().filter(|c| c.upper == CTX_MAGIC) else { return SEC_E_INVALID_HANDLE };
    let map = CTXS.lock().unwrap_or_else(|e| e.into_inner());
    let Some(Ctx::Done(keys, _, _, user)) = map.get(&c.lower) else { return SEC_E_INVALID_HANDLE };
    let name: Vec<u8> = rdppk::logon::PACKAGE_NAME.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let user: Vec<u16> = user.encode_utf16().collect();
    let logon = rdppk::logon::pack(&user, &rdppk::logon::ticket(&keys.logon), None);
    let copy = |b: &[u8]| {
        let p = alloc(b.len());
        ptr::copy_nonoverlapping(b.as_ptr(), p, b.len());
        p
    };
    *(buf as *mut RemoteGuardCredential) = RemoteGuardCredential {
        package_name_len: name.len() as u32,
        package_name: copy(&name),
        cred_buffer_len: logon.len() as u32,
        cred_buffer: copy(&logon),
    };
    log("remote guard credential given");
    SEC_E_OK
}

/// the keys and the next sequence number one way (sending, or receiving), counted
fn keys_of(ctx: *mut SecHandle, sending: bool) -> Option<(Keys, u32)> {
    // SAFETY: a handle pointer from the caller
    let c = unsafe { ctx.as_ref() }.filter(|c| c.upper == CTX_MAGIC)?;
    match CTXS.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&c.lower)? {
        Ctx::Done(k, sent, received, _) => {
            let n = if sending { sent } else { received };
            let seq = *n;
            *n += 1;
            Some((k.clone(), seq))
        }
        Ctx::Pending(_) => None,
    }
}

/// the initiator seals with the client-to-server key (direction 0)
unsafe extern "C" fn encrypt_message(ctx: *mut SecHandle, _qop: u32, msg: *mut SecBufferDesc, seq: u32) -> Status {
    log(&format!("EncryptMessage seq {seq} buffers {:?}", buffers(msg).iter().map(|b| (b.kind, b.cb)).collect::<Vec<_>>()));
    let Some((k, seq)) = keys_of(ctx, true) else { return SEC_E_INVALID_HANDLE };
    let bufs = buffers(msg);
    let Some(di) = bufs.iter().position(|b| kind(b) == SECBUFFER_DATA) else { return SEC_E_INVALID_TOKEN };
    let Some(ti) = bufs.iter().position(|b| kind(b) == SECBUFFER_TOKEN) else { return SEC_E_INVALID_TOKEN };
    if (bufs[ti].cb as usize) < TRAILER || bufs[ti].pv.is_null() {
        return SEC_E_BUFFER_TOO_SMALL;
    }
    let tag = seal(&k.client_to_server, 0, seq, bytes(&bufs[di]));
    bytes(&bufs[ti])[..TRAILER].copy_from_slice(&tag);
    bufs[ti].cb = TRAILER as u32;
    SEC_E_OK
}

unsafe extern "C" fn decrypt_message(ctx: *mut SecHandle, msg: *mut SecBufferDesc, seq: u32, qop: *mut u32) -> Status {
    log(&format!("DecryptMessage seq {seq} buffers {:?}", buffers(msg).iter().map(|b| (b.kind, b.cb)).collect::<Vec<_>>()));
    if !qop.is_null() {
        *qop = 0;
    }
    let Some((k, seq)) = keys_of(ctx, false) else { return SEC_E_INVALID_HANDLE };
    let bufs = buffers(msg);
    let Some(di) = bufs.iter().position(|b| kind(b) == SECBUFFER_DATA) else { return SEC_E_INVALID_TOKEN };
    let Some(ti) = bufs.iter().position(|b| kind(b) == SECBUFFER_TOKEN) else { return SEC_E_INVALID_TOKEN };
    let tag = bytes(&bufs[ti]).to_vec();
    match open(&k.server_to_client, 1, seq, bytes(&bufs[di]), &tag) {
        Ok(()) => SEC_E_OK,
        Err(_) => SEC_E_MESSAGE_ALTERED,
    }
}

unsafe extern "C" fn set_attributes(_h: *mut SecHandle, _attr: u32, _buf: *mut c_void, _n: u32) -> Status {
    SEC_E_OK
}

unsafe extern "C" fn unsupported() -> Status {
    SEC_E_UNSUPPORTED_FUNCTION
}

/// winpr's SecurityFunctionTableA
#[repr(C)]
pub struct Table {
    version: u32,
    f: [*const c_void; 28],
}
// SAFETY: function pointers, never written
unsafe impl Sync for Table {}
unsafe impl Send for Table {}

macro_rules! f {
    ($e:expr) => {
        $e as *const c_void
    };
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    let u = f!(unsupported as unsafe extern "C" fn() -> Status);
    Table {
        version: 4,
        f: [
            u,                                    // EnumerateSecurityPackagesA
            u,                                    // QueryCredentialsAttributesA
            f!(acquire_credentials_handle as unsafe extern "C" fn(_, _, _, _, _, _, _, _, _) -> _),
            f!(free_credentials_handle as unsafe extern "C" fn(_) -> _),
            ptr::null(),                          // Reserved2
            f!(initialize_security_context as unsafe extern "C" fn(_, _, _, _, _, _, _, _, _, _, _, _) -> _),
            u,                                    // AcceptSecurityContext
            u,                                    // CompleteAuthToken
            f!(delete_security_context as unsafe extern "C" fn(_) -> _),
            u,                                    // ApplyControlToken
            f!(query_context_attributes as unsafe extern "C" fn(_, _, _) -> _),
            u,                                    // ImpersonateSecurityContext
            u,                                    // RevertSecurityContext
            u,                                    // MakeSignature
            u,                                    // VerifySignature
            f!(free_context_buffer as unsafe extern "C" fn(_) -> _),
            f!(query_security_package_info as unsafe extern "C" fn(_, _) -> _),
            ptr::null(),                          // Reserved3
            ptr::null(),                          // Reserved4
            u,                                    // ExportSecurityContext
            u,                                    // ImportSecurityContextA
            u,                                    // AddCredentialsA
            ptr::null(),                          // Reserved8
            u,                                    // QuerySecurityContextToken
            f!(encrypt_message as unsafe extern "C" fn(_, _, _, _) -> _),
            f!(decrypt_message as unsafe extern "C" fn(_, _, _, _) -> _),
            f!(set_attributes as unsafe extern "C" fn(_, _, _, _) -> _), // SetContextAttributesA
            f!(set_attributes as unsafe extern "C" fn(_, _, _, _) -> _), // SetCredentialsAttributesA
        ],
    }
});

const _: () = assert!(std::mem::size_of::<SecBuffer>() == 16);

/// # Safety
/// Called by FreeRDP's CredSSP
#[no_mangle]
pub unsafe extern "C" fn InitSecurityInterfaceA() -> *const Table {
    &*TABLE
}

/// the W entry, for a UNICODE build: the same table (names are not used)
#[no_mangle]
pub unsafe extern "C" fn InitSecurityInterfaceW() -> *const Table {
    &*TABLE
}

#[allow(dead_code)]
const UNUSED: Status = SEC_E_INSUFFICIENT_MEMORY;
