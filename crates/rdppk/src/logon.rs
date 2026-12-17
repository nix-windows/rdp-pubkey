//! What is submitted to the `rdppk` authentication package (LsaLogonUser, or a credential
//! provider's serialization): the user and the token in one buffer, laid out as the C struct
//!
//! ```c
//! typedef struct {
//!   ULONG MessageType;        /* RDPPK_LOGON_TOKEN */
//!   UNICODE_STRING UserName;  /* USHORT Length, MaximumLength; PWSTR Buffer */
//!   STRING Token;             /* USHORT Length, MaximumLength; PCHAR Buffer */
//! } RDPPK_LOGON;
//! ```
//!
//! followed by the strings. A string's Buffer is an offset from the buffer's start (as a
//! credential provider's serialization has it: Winlogon passes it on from another process) or a
//! pointer in the caller's copy. The package takes either. 64-bit Windows only.

const _: () = assert!(usize::BITS == 64, "the logon buffer's layout is the 64-bit one");

pub const PACKAGE_NAME: &str = "rdppk";
pub const LOGON_TOKEN: u32 = 1;

/// A one-time ticket, the token of a logon `rdppk-ap` itself vouches for: one made in LSASS for a
/// NEGOEX-authenticated user, or from the NEGOEX keys (`negoex::Keys::logon`) for the credential
/// CredSSP delegates
pub const TICKET_PREFIX: &[u8] = b"rdppk-ticket:";

pub fn ticket(secret: &[u8; 32]) -> Vec<u8> {
    let mut t = TICKET_PREFIX.to_vec();
    t.extend(secret.iter().flat_map(|b| format!("{b:02x}").into_bytes()));
    t
}
/// sizeof(RDPPK_LOGON)
pub const HEADER: usize = 40;
const USER_LEN: usize = 8;
const USER_BUF: usize = 16;
const TOKEN_LEN: usize = 24;
const TOKEN_BUF: usize = 32;

/// A parsed logon buffer: the user name (UTF-16) and the token
#[derive(Debug, PartialEq, Eq)]
pub struct Logon<'a> {
    pub user: Vec<u16>,
    pub token: &'a [u8],
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

/// a string in the buffer: `ptr` an offset from its start, or a pointer into the client's copy
/// of it, which starts at `client_base`
fn submitted(buf: &[u8], client_base: u64, ptr: u64, len: u16) -> Option<&[u8]> {
    let size = buf.len() as u64;
    let off = if ptr > size { ptr.wrapping_sub(client_base) } else { ptr };
    let end = off.checked_add(u64::from(len))?;
    if off > size || end > size {
        return None;
    }
    Some(&buf[off as usize..end as usize])
}

#[derive(Debug, PartialEq, Eq)]
pub enum BadLogon {
    /// not an RDPPK_LOGON at all
    NotOurs,
    /// ours, but its strings do not fit
    Invalid,
}

/// The user and token of a submitted buffer. `client_base` is where the client's copy started
pub fn parse(buf: &[u8], client_base: u64) -> Result<Logon<'_>, BadLogon> {
    if buf.len() < HEADER || u32::from_le_bytes(buf[0..4].try_into().unwrap()) != LOGON_TOKEN {
        return Err(BadLogon::NotOurs);
    }
    let ulen = u16_at(buf, USER_LEN);
    let tlen = u16_at(buf, TOKEN_LEN);
    let user = submitted(buf, client_base, u64_at(buf, USER_BUF), ulen);
    let token = submitted(buf, client_base, u64_at(buf, TOKEN_BUF), tlen);
    let (Some(user), Some(token)) = (user, token) else {
        return Err(BadLogon::Invalid);
    };
    if user.is_empty() || user.len() % 2 != 0 || user.len() > 2 * 255 {
        return Err(BadLogon::Invalid);
    }
    let user = user.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Ok(Logon { user, token })
}

/// The buffer for `user` and `token`. With `base` None, string Buffers are offsets from its
/// start; else pointers, the buffer to be placed at address `base`
pub fn pack(user: &[u16], token: &[u8], base: Option<u64>) -> Vec<u8> {
    let ul = user.len() * 2;
    let mut b = vec![0u8; HEADER];
    b[0..4].copy_from_slice(&LOGON_TOKEN.to_le_bytes());
    let base = base.unwrap_or(0);
    let put = |b: &mut Vec<u8>, len_at: usize, buf_at: usize, n: usize| {
        let n16 = n as u16;
        b[len_at..len_at + 2].copy_from_slice(&n16.to_le_bytes());
        b[len_at + 2..len_at + 4].copy_from_slice(&n16.to_le_bytes());
        let at = base + b.len() as u64;
        b[buf_at..buf_at + 8].copy_from_slice(&at.to_le_bytes());
    };
    put(&mut b, USER_LEN, USER_BUF, ul);
    b.extend(user.iter().flat_map(|c| c.to_le_bytes()));
    put(&mut b, TOKEN_LEN, TOKEN_BUF, token.len());
    b.extend_from_slice(token);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn round_trip() {
        let rel = pack(&w("alice"), b"sshsig1:x", None);
        assert_eq!(parse(&rel, 0), Ok(Logon { user: w("alice"), token: b"sshsig1:x" }));
        let base = 0x7ff0_0000_1000;
        let abs = pack(&w("alice"), b"sshsig1:x", Some(base));
        assert_eq!(parse(&abs, base), Ok(Logon { user: w("alice"), token: b"sshsig1:x" }));
        assert_eq!(parse(&abs, base - 0x1000).unwrap_err(), BadLogon::Invalid);
    }

    #[test]
    fn hostile() {
        assert_eq!(parse(&[1, 0, 0, 0], 0), Err(BadLogon::NotOurs));
        let mut b = pack(&w("alice"), b"t", None);
        b[TOKEN_LEN] = 0xff;
        assert_eq!(parse(&b, 0), Err(BadLogon::Invalid));
        let mut b = pack(&w("alice"), b"t", None);
        b[USER_BUF..USER_BUF + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse(&b, 1), Err(BadLogon::Invalid));
        let mut b = pack(&w("alice"), b"t", None);
        b[USER_LEN] = 3;
        assert_eq!(parse(&b, 0), Err(BadLogon::Invalid));
        let b = pack(&[], b"t", None);
        assert_eq!(parse(&b, 0), Err(BadLogon::Invalid));
    }
}

/// What an RDP client's credentials come to LogonUI as (NLA off): a serialized
/// KERB_INTERACTIVE_UNLOCK_LOGON, or a plain KERB_INTERACTIVE_LOGON (its first member), whose
/// UNICODE_STRING Buffers are offsets from the start
pub mod kerb {
    const INTERACTIVE_LOGON: u32 = 2;
    const WORKSTATION_UNLOCK_LOGON: u32 = 7;
    /// sizeof(KERB_INTERACTIVE_LOGON)
    const SIZE: usize = 56;

    #[derive(Debug, PartialEq, Eq)]
    pub struct Remote {
        pub domain: Vec<u16>,
        pub user: Vec<u16>,
        pub password: Vec<u16>,
    }

    /// a packed UNICODE_STRING at `at`, of fewer than `cap` characters
    fn string(b: &[u8], at: usize, cap: usize) -> Option<Vec<u16>> {
        let len = usize::from(u16::from_le_bytes([b[at], b[at + 1]]));
        let off = usize::try_from(u64::from_le_bytes(b[at + 8..at + 16].try_into().ok()?)).ok()?;
        if len % 2 != 0 || len / 2 >= cap {
            return None;
        }
        let s = b.get(off..off.checked_add(len)?)?;
        Some(s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect())
    }

    pub fn parse(b: &[u8]) -> Option<Remote> {
        if b.len() < SIZE {
            return None;
        }
        let t = u32::from_le_bytes(b[0..4].try_into().ok()?);
        if t != INTERACTIVE_LOGON && t != WORKSTATION_UNLOCK_LOGON {
            return None;
        }
        Some(Remote { domain: string(b, 8, 256)?, user: string(b, 24, 256)?, password: string(b, 40, 512)? })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn packed(t: u32, strs: [&str; 3]) -> Vec<u8> {
            let mut b = vec![0u8; SIZE];
            b[0..4].copy_from_slice(&t.to_le_bytes());
            for (i, s) in strs.iter().enumerate() {
                let w: Vec<u8> = s.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
                let at = 8 + 16 * i;
                b[at..at + 2].copy_from_slice(&(w.len() as u16).to_le_bytes());
                b[at + 2..at + 4].copy_from_slice(&(w.len() as u16).to_le_bytes());
                let off = b.len() as u64;
                b[at + 8..at + 16].copy_from_slice(&off.to_le_bytes());
                b.extend(w);
            }
            b
        }

        #[test]
        fn parses() {
            let r = parse(&packed(2, ["D", "alice", "pw"])).unwrap();
            assert_eq!(String::from_utf16(&r.user).unwrap(), "alice");
            assert_eq!(String::from_utf16(&r.password).unwrap(), "pw");
            assert!(parse(&packed(3, ["D", "alice", "pw"])).is_none());
            let mut b = packed(7, ["D", "alice", "pw"]);
            b[40] = 200;
            assert!(parse(&b).is_none());
            assert!(parse(&b[..30]).is_none());
        }
    }
}
