//! rdppk-lsatest <user> <token> [<logon type> [rel]]: submits an rdp-pubkey logon to the `rdppk`
//! package (rdppk-ap), the way the credential provider has Winlogon do, and prints the result and
//! the token's user and groups. Run as SYSTEM (LsaRegisterLogonProcess needs SeTcbPrivilege).
//! Logon type: 2 interactive, 3 network, 10 remote interactive (the default). "rel" packs the
//! strings as offsets from the buffer's start, as a credential provider's serialization does.

#[cfg(not(windows))]
fn main() {
    eprintln!("rdppk-lsatest runs on Windows only");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    std::process::exit(windows::main());
}

#[cfg(windows)]
mod windows {
    use std::ffi::c_void;
    use std::mem::zeroed;
    use std::ptr;

    use rdppk::logon::{pack, PACKAGE_NAME};
    use windows_sys::Win32::Foundation::{HANDLE, LUID};
    use windows_sys::Win32::Security::Authentication::Identity::{
        LsaLogonUser, LsaLookupAuthenticationPackage, LsaRegisterLogonProcess, LSA_STRING,
        SECURITY_LOGON_TYPE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        AllocateLocallyUniqueId, GetTokenInformation, LookupAccountSidW, TokenGroups, TokenUser,
        PSID, QUOTA_LIMITS, SID_AND_ATTRIBUTES, TOKEN_GROUPS, TOKEN_SOURCE, TOKEN_USER,
    };

    /// s is NUL-terminated
    fn lsa_string(s: &'static [u8]) -> LSA_STRING {
        LSA_STRING {
            Length: (s.len() - 1) as u16,
            MaximumLength: s.len() as u16,
            Buffer: s.as_ptr() as *mut u8,
        }
    }

    fn wstr(p: *const u16) -> String {
        if p.is_null() {
            return "?".into();
        }
        // SAFETY: a NUL-terminated string from Windows
        unsafe {
            let n = (0..).take_while(|&i| *p.add(i) != 0).count();
            String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
        }
    }

    fn sid_string(sid: PSID) -> String {
        let mut s = ptr::null_mut();
        // SAFETY: a SID from the token; s is leaked, as befits a test tool
        if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 {
            return "?".into();
        }
        wstr(s)
    }

    fn sid_name(sid: PSID) -> String {
        let (mut nm, mut dm) = ([0u16; 256], [0u16; 256]);
        let (mut a, mut b, mut used) = (256u32, 256u32, 0);
        // SAFETY: buffers of the sizes given
        let ok = unsafe {
            LookupAccountSidW(ptr::null(), sid, nm.as_mut_ptr(), &mut a, dm.as_mut_ptr(), &mut b, &mut used)
        };
        if ok == 0 {
            "?".into()
        } else {
            wstr(nm.as_ptr())
        }
    }

    pub fn main() -> i32 {
        let args: Vec<String> = std::env::args().collect();
        if args.len() < 3 {
            eprintln!("usage: {} <user> <token> [<logon type> [rel]]", args[0]);
            return 2;
        }
        let user: Vec<u16> = args[1].encode_utf16().collect();
        let token = args[2].as_bytes();
        let logon_type = SECURITY_LOGON_TYPE(args.get(3).and_then(|t| t.parse().ok()).unwrap_or(10));
        let rel = args.get(4).is_some_and(|s| s == "rel");

        // SAFETY: Win32/LSA calls with locals as out-parameters
        unsafe {
            let mut lsa: HANDLE = ptr::null_mut();
            let mut mode = 0u32;
            let st = LsaRegisterLogonProcess(&lsa_string(b"rdp-pubkey-test\0"), &mut lsa, &mut mode);
            if st != 0 {
                println!("LsaRegisterLogonProcess: 0x{:08x}", st as u32);
                return 1;
            }
            let name: &'static [u8] = [PACKAGE_NAME.as_bytes(), b"\0"].concat().leak();
            let mut pkg = 0u32;
            let st = LsaLookupAuthenticationPackage(lsa, &lsa_string(name), &mut pkg);
            if st != 0 {
                println!("LsaLookupAuthenticationPackage: 0x{:08x}", st as u32);
                return 1;
            }

            // with pointers the buffer holds its own address: pack again at where it is
            let mut buf = pack(&user, token, None);
            if !rel {
                let abs = pack(&user, token, Some(buf.as_ptr() as u64));
                buf.copy_from_slice(&abs);
            }

            let mut src: TOKEN_SOURCE = zeroed();
            for (d, s) in src.SourceName.iter_mut().zip(b"rdppk") {
                *d = *s as i8;
            }
            AllocateLocallyUniqueId(&mut src.SourceIdentifier);
            let mut profile: *mut c_void = ptr::null_mut();
            let mut plen = 0u32;
            let mut logon: LUID = zeroed();
            let mut tok: HANDLE = ptr::null_mut();
            let mut quotas: QUOTA_LIMITS = zeroed();
            let mut sub = 0i32;
            let st = LsaLogonUser(
                lsa,
                &lsa_string(b"rdppk\0"),
                logon_type,
                pkg,
                buf.as_ptr() as _,
                buf.len() as u32,
                ptr::null(),
                &src,
                &mut profile,
                &mut plen,
                &mut logon,
                &mut tok,
                &mut quotas,
                &mut sub,
            );
            println!(
                "LsaLogonUser(type {}, {}): 0x{:08x}, substatus 0x{:08x}",
                logon_type.0,
                if rel { "offsets" } else { "pointers" },
                st as u32,
                sub as u32
            );
            if st != 0 {
                return 1;
            }

            let mut tb = vec![0u64; 1024];
            let size = (tb.len() * 8) as u32;
            let mut n = 0u32;
            if GetTokenInformation(tok, TokenUser, tb.as_mut_ptr() as _, size, &mut n) != 0 {
                println!("user {}", sid_string((*(tb.as_ptr() as *const TOKEN_USER)).User.Sid));
            }
            if GetTokenInformation(tok, TokenGroups, tb.as_mut_ptr() as _, size, &mut n) != 0 {
                let g = tb.as_ptr() as *const TOKEN_GROUPS;
                let entries = ptr::addr_of!((*g).Groups) as *const SID_AND_ATTRIBUTES;
                for i in 0..(*g).GroupCount as usize {
                    let sid = (*entries.add(i)).Sid;
                    println!("group {} {}", sid_string(sid), sid_name(sid));
                }
            }
        }
        0
    }
}
