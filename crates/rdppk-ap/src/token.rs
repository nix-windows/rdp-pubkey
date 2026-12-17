//! The token LSA makes for a logon: the user's SID, their local groups, and the well-known SIDs a
//! local logon of the type has, as an LSA_TOKEN_INFORMATION_V2

use std::mem::{offset_of, size_of};
use std::ptr;

use windows_sys::Win32::NetworkManagement::NetManagement::{
    NetApiBufferFree, NetUserGetLocalGroups, LG_INCLUDE_INDIRECT, LOCALGROUP_USERS_INFO_0,
    MAX_PREFERRED_LENGTH, NERR_Success,
};
use windows_sys::Win32::Security::Authentication::Identity::{
    LSA_TOKEN_INFORMATION_V1, SECURITY_LOGON_TYPE,
};
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount,
    IsWellKnownSid, LookupAccountNameW, WinAuthenticatedUserSid, WinBuiltinAdministratorsSid,
    WinInteractiveSid, WinLocalAccountAndAdministratorSid, WinLocalAccountSid, WinNetworkSid,
    WinRemoteLogonIdSid, WinThisOrganizationSid, WinWorldSid, PSID, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_GROUPS, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::System::SystemServices::{
    DOMAIN_GROUP_RID_USERS, SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_MANDATORY,
};

// SECURITY_LOGON_TYPE values
const NETWORK: SECURITY_LOGON_TYPE = SECURITY_LOGON_TYPE(3);
const REMOTE_INTERACTIVE: SECURITY_LOGON_TYPE = SECURITY_LOGON_TYPE(10);

const MAX_GROUPS: usize = 64;
const SID_MAX: usize = SECURITY_MAX_SID_SIZE as usize;

/// A SID in a buffer of the largest size a SID can have
#[derive(Clone)]
pub struct Sid([u8; SID_MAX]);

impl Sid {
    fn zero() -> Self {
        Sid([0; SID_MAX])
    }
    fn ptr(&self) -> PSID {
        self.0.as_ptr() as PSID
    }
    fn len(&self) -> usize {
        // SAFETY: only valid SIDs are kept (filled by LookupAccountNameW, CreateWellKnownSid, CopySid)
        unsafe { GetLengthSid(self.ptr()) as usize }
    }

    fn lookup(name: &[u16]) -> Option<Sid> {
        let name: Vec<u16> = name.iter().copied().chain([0]).collect();
        let mut sid = Sid::zero();
        let mut sl = SID_MAX as u32;
        let mut dom = [0u16; 256];
        let mut dl = dom.len() as u32;
        let mut used: SID_NAME_USE = 0;
        // SAFETY: the buffers have the sizes given; name is NUL-terminated
        let ok = unsafe {
            LookupAccountNameW(
                ptr::null(),
                name.as_ptr(),
                sid.0.as_mut_ptr() as PSID,
                &mut sl,
                dom.as_mut_ptr(),
                &mut dl,
                &mut used,
            )
        };
        (ok != 0).then_some(sid)
    }

    fn well_known(t: WELL_KNOWN_SID_TYPE) -> Option<Sid> {
        let mut sid = Sid::zero();
        let mut n = SID_MAX as u32;
        // SAFETY: sid has room for n bytes
        let ok = unsafe { CreateWellKnownSid(t, ptr::null_mut(), sid.0.as_mut_ptr() as PSID, &mut n) };
        (ok != 0).then_some(sid)
    }

    fn is_well_known(&self, t: WELL_KNOWN_SID_TYPE) -> bool {
        // SAFETY: a valid SID
        unsafe { IsWellKnownSid(self.ptr(), t) != 0 }
    }

    /// the SID with its last sub-authority (the RID) replaced
    fn with_rid(&self, rid: u32) -> Sid {
        let mut s = self.clone();
        let p = s.0.as_mut_ptr() as PSID;
        // SAFETY: a valid SID, with at least one sub-authority (an account's)
        unsafe {
            let n = *GetSidSubAuthorityCount(p);
            if n > 0 {
                *GetSidSubAuthority(p, u32::from(n) - 1) = rid;
            }
        }
        s
    }
}

/// The SIDs of the user and their groups, and the well-known ones a local logon has
pub struct Sids {
    pub user: Sid,
    primary: Sid,
    groups: Vec<Sid>,
}

fn wstr_from_ptr(p: *const u16) -> Vec<u16> {
    let mut v = Vec::new();
    if p.is_null() {
        return v;
    }
    // SAFETY: p is a NUL-terminated string from NetUserGetLocalGroups
    unsafe {
        let mut i = 0;
        while *p.add(i) != 0 {
            v.push(*p.add(i));
            i += 1;
        }
    }
    v
}

/// the local groups of `user`, directly or through other groups; None if they cannot be had
fn local_groups(user: &[u16]) -> Option<Vec<Vec<u16>>> {
    let user: Vec<u16> = user.iter().copied().chain([0]).collect();
    let mut buf: *mut u8 = ptr::null_mut();
    let (mut n, mut total) = (0u32, 0u32);
    // SAFETY: out-pointers to locals; buf is freed below
    let st = unsafe {
        NetUserGetLocalGroups(
            ptr::null(),
            user.as_ptr(),
            0,
            LG_INCLUDE_INDIRECT,
            &mut buf,
            MAX_PREFERRED_LENGTH,
            &mut n,
            &mut total,
        )
    };
    if st != NERR_Success {
        return None;
    }
    let entries = buf as *const LOCALGROUP_USERS_INFO_0;
    // SAFETY: on success buf holds n entries
    let names = (0..n as usize).map(|i| wstr_from_ptr(unsafe { (*entries.add(i)).lgrui0_name })).collect();
    // SAFETY: allocated by NetUserGetLocalGroups
    unsafe { NetApiBufferFree(buf as _) };
    Some(names)
}

impl Sids {
    pub fn of(computer: &[u16], user: &[u16], logon_type: SECURITY_LOGON_TYPE) -> Option<Sids> {
        let qualified: Vec<u16> = computer.iter().chain(&[b'\\' as u16]).chain(user).copied().collect();
        let user_sid = Sid::lookup(&qualified)?;
        // primary group: the machine's None (RID 513), next to the user's own RID
        let primary = user_sid.with_rid(DOMAIN_GROUP_RID_USERS as u32);
        let mut groups = vec![primary.clone()];
        let add = |groups: &mut Vec<Sid>, s: Option<Sid>| {
            if let Some(s) = s {
                if groups.len() < MAX_GROUPS {
                    groups.push(s);
                }
            }
        };
        if let Some(names) = local_groups(user) {
            let mut admin = false;
            for name in names {
                if let Some(s) = Sid::lookup(&name) {
                    admin |= s.is_well_known(WinBuiltinAdministratorsSid);
                    add(&mut groups, Some(s));
                }
            }
            add(&mut groups, Sid::well_known(WinLocalAccountSid));
            if admin {
                add(&mut groups, Sid::well_known(WinLocalAccountAndAdministratorSid));
            }
        }
        for t in [WinWorldSid, WinAuthenticatedUserSid, WinThisOrganizationSid] {
            add(&mut groups, Sid::well_known(t));
        }
        // interactive, remote interactive, cached interactive, unlock
        if matches!(logon_type.0, 2 | 10 | 11 | 7) {
            add(&mut groups, Sid::well_known(WinInteractiveSid));
        }
        if logon_type.0 == REMOTE_INTERACTIVE.0 {
            add(&mut groups, Sid::well_known(WinRemoteLogonIdSid));
        }
        if logon_type.0 == NETWORK.0 {
            add(&mut groups, Sid::well_known(WinNetworkSid));
        }
        Some(Sids { user: user_sid, primary, groups })
    }

    /// LSA_TOKEN_INFORMATION_V2 (the same as V1) in one block from `alloc` (LSA's heap; LSA frees
    /// it): the structure, then TOKEN_GROUPS, then the SIDs, each 8-aligned. Privileges: LSA adds
    /// the account's from policy. Owner and DACL: the defaults
    pub fn token_information(&self, alloc: impl FnOnce(usize) -> *mut u8) -> Option<*mut LSA_TOKEN_INFORMATION_V1> {
        let ng = self.groups.len();
        let groups_at = size_of::<LSA_TOKEN_INFORMATION_V1>().next_multiple_of(8);
        let groups_size = offset_of!(TOKEN_GROUPS, Groups) + ng.max(1) * size_of::<SID_AND_ATTRIBUTES>();
        let sids_at = (groups_at + groups_size).next_multiple_of(8);
        let all: Vec<&Sid> = [&self.user, &self.primary].into_iter().chain(&self.groups).collect();
        let size = sids_at + all.iter().map(|s| s.len().next_multiple_of(8)).sum::<usize>();
        let base = alloc(size);
        if base.is_null() {
            return None;
        }
        // SAFETY: base is a fresh block of `size` bytes, 8-aligned (LSA's heap is), and every
        // write below falls inside it by the layout computed above
        unsafe {
            ptr::write_bytes(base, 0, size);
            let mut at = sids_at;
            let mut put = |s: &Sid| -> PSID {
                let p = base.add(at);
                let l = s.len();
                CopySid(l as u32, p as PSID, s.ptr());
                at += l.next_multiple_of(8);
                p as PSID
            };
            let t = base as *mut LSA_TOKEN_INFORMATION_V1;
            let g = base.add(groups_at) as *mut TOKEN_GROUPS;
            (*t).ExpirationTime = i64::MAX;
            (*t).User.User.Sid = put(&self.user);
            (*t).PrimaryGroup.PrimaryGroup = put(&self.primary);
            (*g).GroupCount = ng as u32;
            let entries = ptr::addr_of_mut!((*g).Groups) as *mut SID_AND_ATTRIBUTES;
            for (i, s) in self.groups.iter().enumerate() {
                let e = entries.add(i);
                (*e).Sid = put(s);
                (*e).Attributes = (SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED) as u32;
            }
            (*t).Groups = g;
            Some(t)
        }
    }
}
