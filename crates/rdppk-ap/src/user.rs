//! The user-mode half: what runs in the process that accepted a context (for RDP, CredSSP's), once
//! LSASS hands it over (`ctx.rs`'s packed context): message protection with the exchange's keys,
//! and the user's token.
//!
//! Only the accepting side exists, so this side seals with the server-to-client key and opens
//! with the client-to-server one. Protection is ChaCha20-Poly1305, the 16-byte tag in the
//! SECBUFFER_TOKEN (or ahead of the data, for a SECBUFFER_STREAM).

use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::{LazyLock, Mutex};

use windows_sys::Win32::Foundation::{CloseHandle, DuplicateHandle, DUPLICATE_SAME_ACCESS, HANDLE, NTSTATUS};
use windows_sys::Win32::Security::Authentication::Identity::{
    SecBuffer, SecBufferDesc, SecPkgContext_Sizes, SECBUFFER_DATA, SECBUFFER_PADDING, SECBUFFER_STREAM, SECBUFFER_TOKEN,
    SecPkgContext_AccessToken, SecPkgContext_NamesW, SECPKG_ATTR_NAMES, SecPkgContext_PackageInfoW, SecPkgInfoW, SECPKG_ATTR_ACCESS_TOKEN, SECPKG_ATTR_PACKAGE_INFO, SECPKG_ATTR_SIZES, SECPKG_DLL_FUNCTIONS, SECPKG_INTERFACE_VERSION, SECPKG_USER_FUNCTION_TABLE,
};
use windows_sys::Win32::System::Threading::GetCurrentProcess;

use rdppk::negoex::{open, seal, TRAILER};

use crate::ctx::{sizes, PACKED_LEN};
use crate::status;

const SEC_E_INVALID_HANDLE: NTSTATUS = 0x8009_0301u32 as i32;
const SEC_E_INVALID_TOKEN: NTSTATUS = 0x8009_0308u32 as i32;
const SEC_E_MESSAGE_ALTERED: NTSTATUS = 0x8009_030Fu32 as i32;

/// directions, as `rdppk::negoex::seal` numbers them
const C2S: u8 = 0;
const S2C: u8 = 1;

struct UCtx {
    c2s: [u8; 32],
    s2c: [u8; 32],
    token: HANDLE,
    /// COMPUTER\\user
    name: Vec<u16>,
    // our own counts of messages each way: callers' sequence numbers do not agree (Windows'
    // CredSSP passes 0 for every message it opens)
    sent: u32,
    received: u32,
}
// SAFETY: plain data and a process-wide handle, behind a mutex
unsafe impl Send for UCtx {}

static CONTEXTS: LazyLock<Mutex<HashMap<usize, UCtx>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
static DLL: AtomicPtr<SECPKG_DLL_FUNCTIONS> = AtomicPtr::new(ptr::null_mut());

fn contexts() -> std::sync::MutexGuard<'static, HashMap<usize, UCtx>> {
    CONTEXTS.lock().unwrap_or_else(|e| e.into_inner())
}

unsafe extern "system" fn instance_init(
    _version: u32,
    functions: *const SECPKG_DLL_FUNCTIONS,
    _user: *mut *mut c_void,
) -> NTSTATUS {
    DLL.store(functions as *mut _, Ordering::Release);
    status::SUCCESS
}

unsafe extern "system" fn init_user_mode_context(ctx: usize, packed: *const SecBuffer) -> NTSTATUS {
    crate::trace(format_args!("negoex: InitUserModeContext ctx {ctx:#x}"));
    let Some(p) = packed.as_ref() else { return SEC_E_INVALID_TOKEN };
    let len = p.cbBuffer as usize;
    if p.pvBuffer.is_null() || len < PACKED_LEN || (len - PACKED_LEN) % 2 != 0 || len > PACKED_LEN + 1024 {
        return SEC_E_INVALID_TOKEN;
    }
    let b = std::slice::from_raw_parts(p.pvBuffer as *const u8, len);
    if b[0] != 1 {
        return SEC_E_INVALID_TOKEN;
    }
    let mut c = UCtx { c2s: [0; 32], s2c: [0; 32], token: ptr::null_mut(), name: Vec::new(), sent: 0, received: 0 };
    c.c2s.copy_from_slice(&b[1..33]);
    c.s2c.copy_from_slice(&b[33..65]);
    c.token = u64::from_le_bytes(b[65..73].try_into().expect("8")) as HANDLE;
    c.name = b[PACKED_LEN..].chunks(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect();
    // the packed context is ours to free, with LSA's allocator
    std::slice::from_raw_parts_mut(p.pvBuffer as *mut u8, len).fill(0);
    if let Some(free) = DLL.load(Ordering::Acquire).as_ref().and_then(|d| d.FreeHeap) {
        free(p.pvBuffer);
    }
    contexts().insert(ctx, c);
    status::SUCCESS
}

unsafe fn buffers<'a>(d: *const SecBufferDesc) -> &'a mut [SecBuffer] {
    match d.as_ref() {
        Some(d) if !d.pBuffers.is_null() => std::slice::from_raw_parts_mut(d.pBuffers, d.cBuffers as usize),
        _ => &mut [],
    }
}

fn kind(b: &SecBuffer) -> u32 {
    b.BufferType & 0x0fff_ffff
}

unsafe fn bytes<'a>(b: &SecBuffer) -> &'a mut [u8] {
    if b.pvBuffer.is_null() {
        &mut []
    } else {
        std::slice::from_raw_parts_mut(b.pvBuffer as *mut u8, b.cbBuffer as usize)
    }
}

unsafe extern "system" fn seal_message(ctx: usize, _qop: u32, msgs: *const SecBufferDesc, seq: u32) -> NTSTATUS {
    crate::trace(format_args!("negoex: SealMessage ctx {ctx:#x} seq {seq} buffers {:?}", buffers(msgs).iter().map(|b| (b.BufferType, b.cbBuffer)).collect::<Vec<_>>()));
    let mut map = contexts();
    let Some(c) = map.get_mut(&ctx) else { return SEC_E_INVALID_HANDLE };
    let seq = c.sent;
    c.sent += 1;
    let bufs = buffers(msgs);
    let Some(di) = bufs.iter().position(|b| kind(b) == SECBUFFER_DATA) else { return SEC_E_INVALID_TOKEN };
    let Some(ti) = bufs.iter().position(|b| kind(b) == SECBUFFER_TOKEN) else { return SEC_E_INVALID_TOKEN };
    if (bufs[ti].cbBuffer as usize) < TRAILER || bufs[ti].pvBuffer.is_null() {
        return SEC_E_INVALID_TOKEN;
    }
    let tag = seal(&c.s2c, S2C, seq, bytes(&bufs[di]));
    bytes(&bufs[ti])[..TRAILER].copy_from_slice(&tag);
    bufs[ti].cbBuffer = TRAILER as u32;
    // a stream cipher: no padding (CredSSP sends whatever length a SECBUFFER_PADDING is left with)
    for b in bufs.iter_mut().filter(|b| kind(b) == SECBUFFER_PADDING) {
        b.cbBuffer = 0;
    }
    status::SUCCESS
}

unsafe extern "system" fn unseal_message(ctx: usize, msgs: *const SecBufferDesc, seq: u32, qop: *mut u32) -> NTSTATUS {
    crate::trace(format_args!("negoex: UnsealMessage ctx {ctx:#x} seq {seq} buffers {:?}", buffers(msgs).iter().map(|b| (b.BufferType, b.cbBuffer)).collect::<Vec<_>>()));
    if !qop.is_null() {
        *qop = 0;
    }
    let mut map = contexts();
    let Some(c) = map.get_mut(&ctx) else { return SEC_E_INVALID_HANDLE };
    let seq = c.received;
    c.received += 1;
    let bufs = buffers(msgs);
    // a stream: tag, then the ciphertext; the data buffer is pointed at the plaintext
    if let Some(si) = bufs.iter().position(|b| kind(b) == SECBUFFER_STREAM) {
        let s = bytes(&bufs[si]);
        if s.len() < TRAILER {
            return SEC_E_INVALID_TOKEN;
        }
        let (tag, data) = s.split_at_mut(TRAILER);
        if open(&c.c2s, C2S, seq, data, tag).is_err() {
            crate::trace(format_args!("negoex: UnsealMessage: altered (our seq {seq})"));
            return SEC_E_MESSAGE_ALTERED;
        }
        crate::trace(format_args!("negoex: UnsealMessage: {} bytes (our seq {seq})", data.len()));
        let (p, n) = (data.as_mut_ptr(), data.len());
        if let Some(d) = bufs.iter_mut().find(|b| kind(b) == SECBUFFER_DATA) {
            d.pvBuffer = p as *mut c_void;
            d.cbBuffer = n as u32;
        }
        return status::SUCCESS;
    }
    let Some(di) = bufs.iter().position(|b| kind(b) == SECBUFFER_DATA) else { return SEC_E_INVALID_TOKEN };
    let Some(ti) = bufs.iter().position(|b| kind(b) == SECBUFFER_TOKEN) else { return SEC_E_INVALID_TOKEN };
    let tag = bytes(&bufs[ti]).to_vec();
    if open(&c.c2s, C2S, seq, bytes(&bufs[di]), &tag).is_err() {
        return SEC_E_MESSAGE_ALTERED;
    }
    status::SUCCESS
}

unsafe extern "system" fn make_signature(_ctx: usize, _qop: u32, _msgs: *const SecBufferDesc, _seq: u32) -> NTSTATUS {
    crate::trace(format_args!("negoex: MakeSignature"));
    status::SEC_E_UNSUPPORTED_FUNCTION
}

unsafe extern "system" fn verify_signature(_ctx: usize, _msgs: *const SecBufferDesc, _seq: u32, _qop: *mut u32) -> NTSTATUS {
    crate::trace(format_args!("negoex: VerifySignature"));
    status::SEC_E_UNSUPPORTED_FUNCTION
}

/// the user's token; the caller gets its own handle
unsafe extern "system" fn get_context_token(ctx: usize, token: *mut HANDLE) -> NTSTATUS {
    crate::trace(format_args!("negoex: GetContextToken ctx {ctx:#x}"));
    let map = contexts();
    let Some(c) = map.get(&ctx) else { return SEC_E_INVALID_HANDLE };
    let me = GetCurrentProcess();
    if DuplicateHandle(me, c.token, me, token, 0, 0, DUPLICATE_SAME_ACCESS) == 0 {
        return status::INTERNAL_ERROR;
    }
    status::SUCCESS
}

unsafe extern "system" fn query_context_attributes(ctx: usize, attr: u32, buf: *mut c_void) -> NTSTATUS {
    crate::trace(format_args!("negoex: user-mode QueryContextAttributes ctx {ctx:#x} attr {attr}"));
    if !contexts().contains_key(&ctx) {
        return SEC_E_INVALID_HANDLE;
    }
    match attr {
        SECPKG_ATTR_SIZES => {
            *(buf as *mut SecPkgContext_Sizes) = sizes();
            status::SUCCESS
        }
        // the user's name, COMPUTER\\user, from the context's allocator
        SECPKG_ATTR_NAMES => {
            let map = contexts();
            let Some(c) = map.get(&ctx) else { return SEC_E_INVALID_HANDLE };
            let Some(alloc) = DLL.load(Ordering::Acquire).as_ref().and_then(|d| d.AllocateHeap) else {
                return status::INTERNAL_ERROR;
            };
            let p = alloc((2 * (c.name.len() + 1)) as u32) as *mut u16;
            if p.is_null() {
                return status::NO_MEMORY;
            }
            ptr::copy_nonoverlapping(c.name.as_ptr(), p, c.name.len());
            *p.add(c.name.len()) = 0;
            (*(buf as *mut SecPkgContext_NamesW)).sUserName = p;
            status::SUCCESS
        }
        // the token itself, still the context's
        SECPKG_ATTR_ACCESS_TOKEN => {
            let map = contexts();
            let Some(c) = map.get(&ctx) else { return SEC_E_INVALID_HANDLE };
            (*(buf as *mut SecPkgContext_AccessToken)).AccessToken = c.token as *mut c_void;
            status::SUCCESS
        }
        // the package (CredSSP asks, after the token): one block from LSA's allocator, the caller
        // frees it with FreeContextBuffer
        SECPKG_ATTR_PACKAGE_INFO => {
            let Some(alloc) = DLL.load(Ordering::Acquire).as_ref().and_then(|d| d.AllocateHeap) else {
                return status::INTERNAL_ERROR;
            };
            let name: Vec<u16> = "rdppk\0".encode_utf16().collect();
            let comment: Vec<u16> = "SSH public key logon\0".encode_utf16().collect();
            let hdr = std::mem::size_of::<SecPkgInfoW>();
            let p = alloc((hdr + 2 * (name.len() + comment.len())) as u32) as *mut u8;
            if p.is_null() {
                return status::NO_MEMORY;
            }
            let n = p.add(hdr) as *mut u16;
            let c = n.add(name.len());
            ptr::copy_nonoverlapping(name.as_ptr(), n, name.len());
            ptr::copy_nonoverlapping(comment.as_ptr(), c, comment.len());
            let info = p as *mut SecPkgInfoW;
            *info = SecPkgInfoW {
                fCapabilities: crate::sp::CAPABILITIES,
                wVersion: 1,
                wRPCID: 0xffff,
                cbMaxToken: 4096,
                Name: n,
                Comment: c,
            };
            (*(buf as *mut SecPkgContext_PackageInfoW)).PackageInfo = info;
            status::SUCCESS
        }
        _ => status::SEC_E_UNSUPPORTED_FUNCTION,
    }
}

unsafe extern "system" fn delete_user_mode_context(ctx: usize) -> NTSTATUS {
    crate::trace(format_args!("negoex: DeleteUserModeContext ctx {ctx:#x}"));
    match contexts().remove(&ctx) {
        Some(mut c) => {
            c.c2s.fill(0);
            c.s2c.fill(0);
            if !c.token.is_null() {
                CloseHandle(c.token);
            }
            status::SUCCESS
        }
        None => SEC_E_INVALID_HANDLE,
    }
}

struct Table(SECPKG_USER_FUNCTION_TABLE);
// SAFETY: function pointers only, never written after construction
unsafe impl Sync for Table {}
unsafe impl Send for Table {}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    // SAFETY: all-None is a valid table
    let mut t: SECPKG_USER_FUNCTION_TABLE = unsafe { std::mem::zeroed() };
    t.InstanceInit = Some(instance_init);
    t.InitUserModeContext = Some(init_user_mode_context);
    t.MakeSignature = Some(make_signature);
    t.VerifySignature = Some(verify_signature);
    t.SealMessage = Some(seal_message);
    t.UnsealMessage = Some(unseal_message);
    t.GetContextToken = Some(get_context_token);
    t.QueryContextAttributesA = Some(query_context_attributes);
    t.DeleteUserModeContext = Some(delete_user_mode_context);
    Table(t)
});

/// # Safety
/// Called by the SSPI client library, with valid out-pointers
#[no_mangle]
pub unsafe extern "system" fn SpUserModeInitialize(
    _lsa_version: u32,
    version: *mut u32,
    tables: *mut *mut SECPKG_USER_FUNCTION_TABLE,
    count: *mut u32,
) -> NTSTATUS {
    *version = SECPKG_INTERFACE_VERSION;
    *tables = &TABLE.0 as *const _ as *mut _;
    *count = 1;
    status::SUCCESS
}
