//! rdppk-cp.dll: the logon UI side. A credential provider filter catches the credentials an RDP
//! client sent (with Network Level Authentication off, LogonUI gets them as a serialized
//! KERB_INTERACTIVE_UNLOCK_LOGON) and, when the password is an rdp-pubkey token, sends them to
//! our credential provider instead of the password one. That provider logs on automatically,
//! handing Winlogon a logon for our authentication package (rdppk-ap.dll) to check in LSASS.
//! Nothing is verified here: LogonUI is not where the decision belongs.
//!
//! The serialization is parsed by safe code (`rdppk::logon::kerb`); what is unsafe here is COM.
#![cfg(windows)]
#![allow(non_snake_case)]

use std::ffi::c_void;
use std::io::Write;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Mutex;

use rdppk::logon::{kerb, pack, PACKAGE_NAME};
use rdppk::TOKEN_PREFIX;
use windows::core::{implement, Interface, Ref, BOOL, GUID, HRESULT, PCWSTR, PSTR, PWSTR};
use windows::Win32::Foundation::{
    CLASS_E_CLASSNOTAVAILABLE, CLASS_E_NOAGGREGATION, E_FAIL, E_INVALIDARG, E_NOTIMPL,
    E_OUTOFMEMORY, E_POINTER, HANDLE, NTSTATUS, S_FALSE, S_OK,
};
use windows::Win32::Graphics::Gdi::HBITMAP;
use windows::Win32::Security::Authentication::Identity::{
    LsaConnectUntrusted, LsaDeregisterLogonProcess, LsaLookupAuthenticationPackage, LSA_STRING,
};
use windows::Win32::Security::Credentials::{
    CredIsProtectedW, CredUnprotectW, CredUnprotected, CRED_PROTECTION_TYPE,
};
use windows::Win32::System::Com::{CoTaskMemAlloc, CoTaskMemFree, IClassFactory, IClassFactory_Impl};
use windows::Win32::UI::Shell::*;

/// {26a0083d-045e-4b56-88b5-cf7300ce35af}
const CLSID_PROVIDER: GUID = GUID::from_u128(0x26a0083d_045e_4b56_88b5_cf7300ce35af);
/// {0726893a-6567-4ded-8201-0ad454309f0c}
const CLSID_FILTER: GUID = GUID::from_u128(0x0726893a_6567_4ded_8201_0ad454309f0c);

type Result<T> = windows::core::Result<T>;

/// objects alive and server locks, for DllCanUnloadNow
static REFS: AtomicI32 = AtomicI32::new(0);

/// held by every object, so DllCanUnloadNow knows
struct Counted;
impl Counted {
    fn new() -> Self {
        REFS.fetch_add(1, Ordering::SeqCst);
        Counted
    }
}
impl Drop for Counted {
    fn drop(&mut self) {
        REFS.fetch_sub(1, Ordering::SeqCst);
    }
}

fn log(args: std::fmt::Arguments) {
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(r"C:\ProgramData\rdp-pubkey\cp.log")
    {
        let _ = f.write_all(format!("{args}\r\n").as_bytes());
    }
}

// ---- unpacking what RDP gave LogonUI ----

/// The user and token RDP brought
#[derive(Clone)]
struct RemoteCred {
    user: Vec<u16>,
    token: Vec<u8>,
}

fn wipe<T: Default>(v: &mut [T]) {
    for x in v {
        // SAFETY: a valid &mut; volatile so the wipe is not optimised away
        unsafe { std::ptr::write_volatile(x, T::default()) };
    }
}

impl Drop for RemoteCred {
    fn drop(&mut self) {
        wipe(&mut self.token);
    }
}

/// RDP's credentials may come protected (CredProtect) for this logon session
fn unprotect(pw: &[u16]) -> Vec<u16> {
    let mut z: Vec<u16> = pw.iter().copied().chain([0]).collect();
    let mut t = CRED_PROTECTION_TYPE::default();
    let mut out = pw.to_vec();
    // SAFETY: z is NUL-terminated; plain has room for n characters
    unsafe {
        if CredIsProtectedW(PCWSTR(z.as_ptr()), &mut t).is_ok() && t != CredUnprotected {
            let mut plain = vec![0u16; 512];
            let mut n = plain.len() as u32;
            if CredUnprotectW(false, &z, Some(PWSTR(plain.as_mut_ptr())), &mut n).is_ok() {
                let len = plain.iter().position(|&c| c == 0).unwrap_or(plain.len());
                out = plain[..len].to_vec();
            }
            wipe(&mut plain);
        }
    }
    wipe(&mut z);
    out
}

/// a serialization whose password is an rdp-pubkey token
fn parse_remote(cs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Option<RemoteCred> {
    // SAFETY: LogonUI's serialization, cbSerialization bytes at rgbSerialization
    let bytes = unsafe {
        let cs = cs.as_ref()?;
        if cs.rgbSerialization.is_null() {
            return None;
        }
        std::slice::from_raw_parts(cs.rgbSerialization, cs.cbSerialization as usize)
    };
    let mut r = kerb::parse(bytes)?;
    let mut pw = unprotect(&r.password);
    wipe(&mut r.password);
    let token = String::from_utf16(&pw).ok().map(String::into_bytes);
    wipe(&mut pw);
    let token = token?;
    (token.len() < 512 && token.starts_with(TOKEN_PREFIX.as_bytes()))
        .then(|| RemoteCred { user: std::mem::take(&mut r.user), token })
}

fn dup(s: &str) -> Result<PWSTR> {
    let z: Vec<u16> = s.encode_utf16().chain([0]).collect();
    // SAFETY: z is NUL-terminated
    unsafe { SHStrDupW(PCWSTR(z.as_ptr())) }
}

/// optional status out-parameters: none
unsafe fn no_status(status: *mut PWSTR, icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON) {
    if !status.is_null() {
        *status = PWSTR::null();
    }
    if !icon.is_null() {
        *icon = CPSI_NONE;
    }
}

// ---- the credential ----

const FIELD_LABEL: u32 = 0;
const FIELD_COUNT: u32 = 1;
const LABEL: &str = "SSH key";

#[implement(ICredentialProviderCredential)]
struct Credential {
    rc: RemoteCred,
    cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
    _c: Counted,
}

impl ICredentialProviderCredential_Impl for Credential_Impl {
    fn Advise(&self, _e: Ref<ICredentialProviderCredentialEvents>) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    /// log on at once
    fn SetSelected(&self) -> Result<BOOL> {
        Ok(true.into())
    }
    fn SetDeselected(&self) -> Result<()> {
        Ok(())
    }
    fn GetFieldState(
        &self,
        id: u32,
        s: *mut CREDENTIAL_PROVIDER_FIELD_STATE,
        is: *mut CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE,
    ) -> Result<()> {
        if id >= FIELD_COUNT || s.is_null() || is.is_null() {
            return Err(E_INVALIDARG.into());
        }
        // SAFETY: checked out-pointers
        unsafe {
            *s = CPFS_DISPLAY_IN_BOTH;
            *is = CPFIS_NONE;
        }
        Ok(())
    }
    fn GetStringValue(&self, id: u32) -> Result<PWSTR> {
        if id != FIELD_LABEL {
            return Err(E_INVALIDARG.into());
        }
        dup(LABEL)
    }
    fn GetBitmapValue(&self, _: u32) -> Result<HBITMAP> {
        Err(E_NOTIMPL.into())
    }
    fn GetCheckboxValue(&self, _: u32, _: *mut BOOL, _: *mut PWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetSubmitButtonValue(&self, _: u32) -> Result<u32> {
        Err(E_NOTIMPL.into())
    }
    fn GetComboBoxValueCount(&self, _: u32, _: *mut u32, _: *mut u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn GetComboBoxValueAt(&self, _: u32, _: u32) -> Result<PWSTR> {
        Err(E_NOTIMPL.into())
    }
    fn SetStringValue(&self, _: u32, _: &PCWSTR) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn SetCheckboxValue(&self, _: u32, _: BOOL) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn SetComboBoxSelectedValue(&self, _: u32, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }
    fn CommandLinkClicked(&self, _: u32) -> Result<()> {
        Err(E_NOTIMPL.into())
    }

    fn GetSerialization(
        &self,
        resp: *mut CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE,
        cs: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        if resp.is_null() || cs.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: LogonUI's out-pointers, checked or optional; LSA calls on locals
        unsafe {
            no_status(status, icon);
            let mut lsa = HANDLE::default();
            if LsaConnectUntrusted(&mut lsa).is_err() {
                return Err(E_FAIL.into());
            }
            let name = LSA_STRING {
                Length: PACKAGE_NAME.len() as u16,
                MaximumLength: PACKAGE_NAME.len() as u16,
                Buffer: PSTR(PACKAGE_NAME.as_ptr() as *mut u8),
            };
            let mut pkg = 0u32;
            let st: NTSTATUS = LsaLookupAuthenticationPackage(lsa, &name, &mut pkg);
            let _ = LsaDeregisterLogonProcess(lsa);
            if st.is_err() {
                return Err(HRESULT::from_nt(st.0).into());
            }
            // offsets: Winlogon passes the buffer on to another process
            let mut buf = pack(&self.rc.user, &self.rc.token, None);
            let p = CoTaskMemAlloc(buf.len()) as *mut u8;
            if p.is_null() {
                wipe(&mut buf);
                return Err(E_OUTOFMEMORY.into());
            }
            std::ptr::copy_nonoverlapping(buf.as_ptr(), p, buf.len());
            (*cs).ulAuthenticationPackage = pkg;
            (*cs).clsidCredentialProvider = CLSID_PROVIDER;
            (*cs).rgbSerialization = p;
            (*cs).cbSerialization = buf.len() as u32;
            *resp = CPGSR_RETURN_CREDENTIAL_FINISHED;
            wipe(&mut buf);
        }
        log(format_args!(
            "rdppk-cp: serialized a logon for {} (scenario {})",
            String::from_utf16_lossy(&self.rc.user),
            self.cpus.0
        ));
        Ok(())
    }

    fn ReportResult(
        &self,
        st: NTSTATUS,
        sub: NTSTATUS,
        status: *mut PWSTR,
        icon: *mut CREDENTIAL_PROVIDER_STATUS_ICON,
    ) -> Result<()> {
        log(format_args!(
            "rdppk-cp: logon of {}: 0x{:08x}/0x{:08x}",
            String::from_utf16_lossy(&self.rc.user),
            st.0 as u32,
            sub.0 as u32
        ));
        // SAFETY: optional out-pointers
        unsafe { no_status(status, icon) };
        Ok(())
    }
}

// ---- the provider ----

#[implement(ICredentialProvider)]
struct Provider {
    state: Mutex<(CREDENTIAL_PROVIDER_USAGE_SCENARIO, Option<RemoteCred>)>,
    _c: Counted,
}

impl Provider {
    fn new() -> Self {
        Provider { state: Mutex::new((CPUS_INVALID, None)), _c: Counted::new() }
    }
}

impl ICredentialProvider_Impl for Provider_Impl {
    fn SetUsageScenario(&self, cpus: CREDENTIAL_PROVIDER_USAGE_SCENARIO, _flags: u32) -> Result<()> {
        if cpus != CPUS_LOGON && cpus != CPUS_UNLOCK_WORKSTATION {
            return Err(E_NOTIMPL.into());
        }
        self.state.lock().map_err(|_| E_FAIL)?.0 = cpus;
        Ok(())
    }
    fn SetSerialization(&self, cs: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION) -> Result<()> {
        // SAFETY: LogonUI's serialization, or null
        if unsafe { cs.as_ref() }.map(|c| c.clsidCredentialProvider) != Some(CLSID_PROVIDER) {
            return Err(E_INVALIDARG.into());
        }
        let rc = parse_remote(cs);
        let ours = rc.is_some();
        log(format_args!(
            "rdppk-cp: SetSerialization: {}",
            if ours { "an rdp-pubkey token" } else { "not ours" }
        ));
        self.state.lock().map_err(|_| E_FAIL)?.1 = rc;
        if ours {
            Ok(())
        } else {
            Err(E_INVALIDARG.into())
        }
    }
    fn Advise(&self, _e: Ref<ICredentialProviderEvents>, _ctx: usize) -> Result<()> {
        Ok(())
    }
    fn UnAdvise(&self) -> Result<()> {
        Ok(())
    }
    fn GetFieldDescriptorCount(&self) -> Result<u32> {
        Ok(FIELD_COUNT)
    }
    fn GetFieldDescriptorAt(&self, i: u32) -> Result<*mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR> {
        if i >= FIELD_COUNT {
            return Err(E_INVALIDARG.into());
        }
        // SAFETY: a fresh CoTaskMem block of the descriptor's size, which LogonUI frees
        unsafe {
            let d = CoTaskMemAlloc(std::mem::size_of::<CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR>())
                as *mut CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR;
            if d.is_null() {
                return Err(E_OUTOFMEMORY.into());
            }
            let label = match dup(LABEL) {
                Ok(l) => l,
                Err(e) => {
                    CoTaskMemFree(Some(d as *const c_void));
                    return Err(e);
                }
            };
            d.write(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR {
                dwFieldID: FIELD_LABEL,
                cpft: CPFT_LARGE_TEXT,
                pszLabel: label,
                guidFieldType: GUID::zeroed(),
            });
            Ok(d)
        }
    }
    /// a tile only for a remote logon that brought a token, and then logging on at once
    fn GetCredentialCount(&self, count: *mut u32, def: *mut u32, auto: *mut BOOL) -> Result<()> {
        if count.is_null() || def.is_null() || auto.is_null() {
            return Err(E_POINTER.into());
        }
        let have = self.state.lock().map_err(|_| E_FAIL)?.1.is_some();
        // SAFETY: checked out-pointers
        unsafe {
            *count = u32::from(have);
            *def = if have { 0 } else { CREDENTIAL_PROVIDER_NO_DEFAULT };
            *auto = have.into();
        }
        Ok(())
    }
    fn GetCredentialAt(&self, i: u32) -> Result<ICredentialProviderCredential> {
        let s = self.state.lock().map_err(|_| E_FAIL)?;
        match (&s.1, i) {
            (Some(rc), 0) => Ok(Credential { rc: rc.clone(), cpus: s.0, _c: Counted::new() }.into()),
            _ => Err(E_INVALIDARG.into()),
        }
    }
}

// ---- the filter ----

#[implement(ICredentialProviderFilter)]
struct TokenFilter {
    _c: Counted,
}

impl ICredentialProviderFilter_Impl for TokenFilter_Impl {
    /// every provider stays
    fn Filter(
        &self,
        _: CREDENTIAL_PROVIDER_USAGE_SCENARIO,
        _: u32,
        _: *const GUID,
        _: *mut BOOL,
        _: u32,
    ) -> Result<()> {
        Ok(())
    }
    /// RDP's credentials go to our provider when the password is a token
    fn UpdateRemoteCredential(
        &self,
        cs_in: *const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
        cs_out: *mut CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION,
    ) -> Result<()> {
        let ours = parse_remote(cs_in).is_some();
        // SAFETY: LogonUI's serializations; the copy is a fresh CoTaskMem block it frees
        unsafe {
            let Some(i) = cs_in.as_ref() else {
                return Err(E_POINTER.into());
            };
            log(format_args!(
                "rdppk-cp: UpdateRemoteCredential ({} bytes, package {}): {}",
                i.cbSerialization,
                i.ulAuthenticationPackage,
                if ours { "an rdp-pubkey token" } else { "not ours" }
            ));
            if !ours {
                return Err(E_NOTIMPL.into());
            }
            if cs_out.is_null() {
                return Err(E_POINTER.into());
            }
            let n = i.cbSerialization as usize;
            let p = CoTaskMemAlloc(n) as *mut u8;
            if p.is_null() {
                return Err(E_OUTOFMEMORY.into());
            }
            std::ptr::copy_nonoverlapping(i.rgbSerialization, p, n);
            (*cs_out).ulAuthenticationPackage = i.ulAuthenticationPackage;
            (*cs_out).clsidCredentialProvider = CLSID_PROVIDER;
            (*cs_out).cbSerialization = i.cbSerialization;
            (*cs_out).rgbSerialization = p;
        }
        Ok(())
    }
}

// ---- COM ----

#[implement(IClassFactory)]
struct Factory {
    clsid: GUID,
}

impl IClassFactory_Impl for Factory_Impl {
    fn CreateInstance(&self, outer: Ref<windows::core::IUnknown>, riid: *const GUID, ppv: *mut *mut c_void) -> Result<()> {
        if ppv.is_null() || riid.is_null() {
            return Err(E_POINTER.into());
        }
        // SAFETY: checked out-pointer
        unsafe { *ppv = std::ptr::null_mut() };
        if outer.is_some() {
            return Err(CLASS_E_NOAGGREGATION.into());
        }
        let unknown: windows::core::IUnknown = if self.clsid == CLSID_PROVIDER {
            ICredentialProvider::from(Provider::new()).cast()?
        } else {
            ICredentialProviderFilter::from(TokenFilter { _c: Counted::new() }).cast()?
        };
        // SAFETY: riid and ppv checked
        unsafe { unknown.query(riid, ppv).ok() }
    }
    fn LockServer(&self, lock: BOOL) -> Result<()> {
        if lock.as_bool() {
            REFS.fetch_add(1, Ordering::SeqCst);
        } else {
            REFS.fetch_sub(1, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// # Safety
/// Called by COM
#[no_mangle]
pub unsafe extern "system" fn DllCanUnloadNow() -> HRESULT {
    if REFS.load(Ordering::SeqCst) > 0 {
        S_FALSE
    } else {
        S_OK
    }
}

/// # Safety
/// Called by COM, with valid pointers
#[no_mangle]
pub unsafe extern "system" fn DllGetClassObject(clsid: *const GUID, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
    if clsid.is_null() || riid.is_null() || ppv.is_null() {
        return E_POINTER;
    }
    *ppv = std::ptr::null_mut();
    let clsid = *clsid;
    if clsid != CLSID_PROVIDER && clsid != CLSID_FILTER {
        return CLASS_E_CLASSNOTAVAILABLE;
    }
    let f: IClassFactory = Factory { clsid }.into();
    f.query(riid, ppv)
}
