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
    SECPKG_FLAG_LOGON, SECPKG_FUNCTION_TABLE, SECPKG_ID_NONE, SECPKG_PARAMETERS,
    SECPKG_PRIMARY_CRED, SECPKG_SUPPLEMENTAL_CRED, SECURITY_LOGON_TYPE, SECURITY_USER_DATA,
};

use crate::ap::{set_lsa, PACKAGE_ID};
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
unsafe extern "system" fn get_info(info: *mut SecPkgInfoA) -> NTSTATUS {
    let info = info as *mut SecPkgInfoW;
    (*info).fCapabilities = SECPKG_FLAG_LOGON;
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

// ---- the security-context entry points, unsupported until the CredSSP path exists ----

const NO: NTSTATUS = status::SEC_E_UNSUPPORTED_FUNCTION;

unsafe extern "system" fn acquire_credentials_handle(
    _principal: *const LSA_UNICODE_STRING,
    _use: u32,
    _logon_id: *const LUID,
    _auth_data: *const c_void,
    _get_key: *const c_void,
    _get_key_arg: *const c_void,
    _cred: *mut usize,
    _expiry: *mut i64,
) -> NTSTATUS {
    NO
}
unsafe extern "system" fn query_credentials_attributes(_cred: usize, _attr: u32, _buf: *mut c_void) -> NTSTATUS {
    NO
}
unsafe extern "system" fn free_credentials_handle(_cred: usize) -> NTSTATUS {
    NO
}
unsafe extern "system" fn save_credentials(_cred: usize, _creds: *const SecBuffer) -> NTSTATUS {
    NO
}
unsafe extern "system" fn get_credentials(_cred: usize, _creds: *mut SecBuffer) -> NTSTATUS {
    NO
}
unsafe extern "system" fn delete_credentials(_cred: usize, _key: *const SecBuffer) -> NTSTATUS {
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
    NO
}
#[allow(clippy::too_many_arguments)]
unsafe extern "system" fn accept_lsa_mode_context(
    _cred: usize,
    _ctx: usize,
    _input: *const SecBufferDesc,
    _req: u32,
    _rep: u32,
    _new_ctx: *mut usize,
    _output: *mut SecBufferDesc,
    _attrs: *mut u32,
    _expiry: *mut i64,
    _mapped: *mut bool,
    _data: *mut SecBuffer,
) -> NTSTATUS {
    NO
}
unsafe extern "system" fn delete_context(_ctx: usize) -> NTSTATUS {
    NO
}
unsafe extern "system" fn apply_control_token(_ctx: usize, _token: *const SecBufferDesc) -> NTSTATUS {
    NO
}
unsafe extern "system" fn get_user_info(_logon_id: *const LUID, _flags: u32, _data: *mut *mut SECURITY_USER_DATA) -> NTSTATUS {
    NO
}
unsafe extern "system" fn get_extended_information(
    _class: SECPKG_EXTENDED_INFORMATION_CLASS,
    _info: *mut *mut SECPKG_EXTENDED_INFORMATION,
) -> NTSTATUS {
    NO
}
unsafe extern "system" fn query_context_attributes(_ctx: usize, _attr: u32, _buf: *mut c_void) -> NTSTATUS {
    NO
}
unsafe extern "system" fn set_extended_information(
    _class: SECPKG_EXTENDED_INFORMATION_CLASS,
    _info: *const SECPKG_EXTENDED_INFORMATION,
) -> NTSTATUS {
    NO
}
unsafe extern "system" fn set_context_attributes(_ctx: usize, _attr: u32, _buf: *const c_void, _size: u32) -> NTSTATUS {
    NO
}
unsafe extern "system" fn set_credentials_attributes(_cred: usize, _attr: u32, _buf: *const c_void, _size: u32) -> NTSTATUS {
    NO
}

/// the security package's part of the table
pub fn fill(t: &mut SECPKG_FUNCTION_TABLE) {
    t.Initialize = Some(initialize);
    t.Shutdown = Some(shutdown);
    t.GetInfo = Some(get_info);
    t.AcceptCredentials = Some(accept_credentials);
    t.AcquireCredentialsHandleA = Some(acquire_credentials_handle);
    t.QueryCredentialsAttributesA = Some(query_credentials_attributes);
    t.FreeCredentialsHandle = Some(free_credentials_handle);
    t.SaveCredentials = Some(save_credentials);
    t.GetCredentials = Some(get_credentials);
    t.DeleteCredentials = Some(delete_credentials);
    t.InitLsaModeContext = Some(init_lsa_mode_context);
    t.AcceptLsaModeContext = Some(accept_lsa_mode_context);
    t.DeleteContext = Some(delete_context);
    t.ApplyControlToken = Some(apply_control_token);
    t.GetUserInfo = Some(get_user_info);
    t.GetExtendedInformation = Some(get_extended_information);
    t.QueryContextAttributesA = Some(query_context_attributes);
    t.SetExtendedInformation = Some(set_extended_information);
    t.SetContextAttributesA = Some(set_context_attributes);
    t.SetCredentialsAttributesA = Some(set_credentials_attributes);
}
