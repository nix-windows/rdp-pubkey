//! The security package side: what LSA asks of every SSP, and the security-context entry points.
//!
//! The context functions (AcquireCredentialsHandle, Init/AcceptLsaModeContext, ...) are what
//! CredSSP would call, through Negotiate and NEGOEX (QueryMetaData, ExchangeMetaData, with
//! SECPKG_INTERFACE_VERSION_2 or later and SECPKG_FLAG_NEGOTIABLE2), to check the same token with
//! NLA on. Until that path exists they refuse; each has its own typed stub here so that one can be
//! replaced without touching the rest.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::{LUID, NTSTATUS};
use windows_sys::Win32::Security::Authentication::Identity::{
    SecBuffer, SecBufferDesc, SecPkgInfoA, SecPkgInfoW, LSA_SECPKG_FUNCTION_TABLE,
    LSA_UNICODE_STRING, SECPKG_EXTENDED_INFORMATION, SECPKG_EXTENDED_INFORMATION_CLASS,
    SECPKG_FLAG_ACCEPT_WIN32_NAME, SECPKG_FLAG_CONNECTION, SECPKG_FLAG_INTEGRITY, SECPKG_FLAG_LOGON,
    SECPKG_FLAG_MUTUAL_AUTH, SECPKG_FLAG_NEGOTIABLE2, SECPKG_FLAG_PRIVACY, SECPKG_FUNCTION_TABLE,
    SECPKG_NEGO2_INFO, SecpkgNego2Info, SECPKG_ID_NONE, SECPKG_PARAMETERS,
    SECPKG_PRIMARY_CRED, SECPKG_SUPPLEMENTAL_CRED, SECURITY_LOGON_TYPE, SECURITY_USER_DATA,
};

use crate::ap::{lsa_alloc, set_lsa, PACKAGE_ID};
use crate::ctx;
use crate::status;

const NAME: &[u16] = &utf16::<6>("rdppk");
const COMMENT: &[u16] = &utf16::<21>("SSH public key logon");

/// a NUL-terminated UTF-16 copy of an ASCII literal, N its length plus one
const fn utf16<const N: usize>(s: &str) -> [u16; N] {
    let b = s.as_bytes();
    assert!(b.len() + 1 == N);
    let mut out = [0u16; N];
    let mut i = 0;
    while i < b.len() {
        out[i] = b[i] as u16;
        i += 1;
    }
    out
}

unsafe extern "system" fn initialize(
    id: usize,
    _params: *const SECPKG_PARAMETERS,
    table: *const LSA_SECPKG_FUNCTION_TABLE,
) -> NTSTATUS {
    PACKAGE_ID.store(id as u32, std::sync::atomic::Ordering::Relaxed);
    set_lsa(table);
    status::SUCCESS
}

unsafe extern "system" fn shutdown() -> NTSTATUS {
    status::SUCCESS
}

// windows-sys types SpGetInfoFn with SecPkgInfoA; LSA calls it with the W structure
pub const CAPABILITIES: u32 = SECPKG_FLAG_LOGON
    | SECPKG_FLAG_NEGOTIABLE2
    | SECPKG_FLAG_CONNECTION
    | SECPKG_FLAG_INTEGRITY
    | SECPKG_FLAG_PRIVACY
    | SECPKG_FLAG_MUTUAL_AUTH
    | SECPKG_FLAG_ACCEPT_WIN32_NAME;

unsafe extern "system" fn get_info(info: *mut SecPkgInfoA) -> NTSTATUS {
    let info = info as *mut SecPkgInfoW;
    // a NEGOEX mechanism (Negotiate offers it inside NEGOEX only) that protects messages, as
    // CredSSP needs
    (*info).fCapabilities = CAPABILITIES;
    (*info).wVersion = 1;
    (*info).wRPCID = SECPKG_ID_NONE as u16;
    (*info).cbMaxToken = 4096;
    (*info).Name = NAME.as_ptr() as *mut u16;
    (*info).Comment = COMMENT.as_ptr() as *mut u16;
    status::SUCCESS
}

unsafe extern "system" fn accept_credentials(
    _type: SECURITY_LOGON_TYPE,
    _account: *const LSA_UNICODE_STRING,
    _primary: *const SECPKG_PRIMARY_CRED,
    _supplemental: *const SECPKG_SUPPLEMENTAL_CRED,
) -> NTSTATUS {
    status::SUCCESS
}

// ---- the security-context entry points: accepting is in ctx.rs, the rest refuse ----

const NO: NTSTATUS = status::SEC_E_UNSUPPORTED_FUNCTION;

unsafe extern "system" fn query_credentials_attributes(_cred: usize, _attr: u32, _buf: *mut c_void) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported query_credentials_attributes"));
    NO
}
unsafe extern "system" fn save_credentials(_cred: usize, _creds: *const SecBuffer) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported save_credentials"));
    NO
}
unsafe extern "system" fn get_credentials(_cred: usize, _creds: *mut SecBuffer) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported get_credentials"));
    NO
}
unsafe extern "system" fn delete_credentials(_cred: usize, _key: *const SecBuffer) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported delete_credentials"));
    NO
}
#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn init_lsa_mode_context(
    _cred: usize,
    _ctx: usize,
    _target: *const LSA_UNICODE_STRING,
    _req: u32,
    _rep: u32,
    _input: *const SecBufferDesc,
    _new_ctx: *mut usize,
    _output: *mut SecBufferDesc,
    _attrs: *mut u32,
    _expiry: *mut i64,
    _mapped: *mut bool,
    _data: *mut SecBuffer,
) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported init_lsa_mode_context"));
    NO
}
unsafe extern "system" fn apply_control_token(_ctx: usize, _token: *const SecBufferDesc) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported apply_control_token"));
    NO
}
unsafe extern "system" fn get_user_info(_logon_id: *const LUID, _flags: u32, _data: *mut *mut SECURITY_USER_DATA) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported get_user_info"));
    NO
}
/// our NEGOEX auth scheme, {5d6e3f0a-8b1c-4e7a-9f2d-0c1b2a3d4e5f}, as its bytes
pub const AUTH_SCHEME: [u8; 16] =
    [0x0a, 0x3f, 0x6e, 0x5d, 0x1c, 0x8b, 0x7a, 0x4e, 0x9f, 0x2d, 0x0c, 0x1b, 0x2a, 0x3d, 0x4e, 0x5f];

/// NEGOEX asks for our auth scheme (SecpkgNego2Info)
unsafe extern "system" fn get_extended_information(
    class: SECPKG_EXTENDED_INFORMATION_CLASS,
    info: *mut *mut SECPKG_EXTENDED_INFORMATION,
) -> NTSTATUS {
    if class != SecpkgNego2Info {
        return NO;
    }
    let i = lsa_alloc(std::mem::size_of::<SECPKG_EXTENDED_INFORMATION>()) as *mut SECPKG_EXTENDED_INFORMATION;
    if i.is_null() {
        return status::NO_MEMORY;
    }
    *i = std::mem::zeroed();
    (*i).Class = SecpkgNego2Info;
    (*i).Info.Nego2Info = SECPKG_NEGO2_INFO { AuthScheme: AUTH_SCHEME, PackageFlags: 0 };
    *info = i;
    status::SUCCESS
}
unsafe extern "system" fn set_extended_information(
    _class: SECPKG_EXTENDED_INFORMATION_CLASS,
    _info: *const SECPKG_EXTENDED_INFORMATION,
) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported set_extended_information"));
    NO
}
/// Negotiate tells us things (a context deleted, 33); nothing to do
unsafe extern "system" fn set_context_attributes(_ctx: usize, _attr: u32, _buf: *const c_void, _size: u32) -> NTSTATUS {
    status::SUCCESS
}
unsafe extern "system" fn set_credentials_attributes(_cred: usize, _attr: u32, _buf: *const c_void, _size: u32) -> NTSTATUS {
    crate::trace(format_args!("negoex: unsupported set_credentials_attributes"));
    NO
}

/// the security package's part of the table
pub fn fill(t: &mut SECPKG_FUNCTION_TABLE) {
    t.Initialize = Some(initialize);
    t.Shutdown = Some(shutdown);
    t.GetInfo = Some(get_info);
    t.AcceptCredentials = Some(accept_credentials);
    t.AcquireCredentialsHandleA = Some(ctx::acquire_credentials_handle);
    t.QueryCredentialsAttributesA = Some(query_credentials_attributes);
    t.FreeCredentialsHandle = Some(ctx::free_credentials_handle);
    t.SaveCredentials = Some(save_credentials);
    t.GetCredentials = Some(get_credentials);
    t.DeleteCredentials = Some(delete_credentials);
    t.InitLsaModeContext = Some(init_lsa_mode_context);
    t.AcceptLsaModeContext = Some(ctx::accept_lsa_mode_context);
    t.DeleteContext = Some(ctx::delete_context);
    t.ApplyControlToken = Some(apply_control_token);
    t.GetUserInfo = Some(get_user_info);
    t.GetExtendedInformation = Some(get_extended_information);
    t.QueryContextAttributesA = Some(ctx::query_context_attributes);
    t.QueryMetaData = Some(ctx::query_meta_data);
    t.ExchangeMetaData = Some(ctx::exchange_meta_data);
    t.SetExtendedInformation = Some(set_extended_information);
    t.SetContextAttributesA = Some(set_context_attributes);
    t.SetCredentialsAttributesA = Some(set_credentials_attributes);
}
