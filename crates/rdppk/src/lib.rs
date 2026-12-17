//! rdp-pubkey's decision, free of I/O and of Windows: whether a token is an SSH signature (the
//! `ssh-keygen -Y sign` kind, SSHSIG) over the logon message by one of the keys in an
//! `authorized_keys` text, recent, and not seen before. `rdppk-ap` (in LSASS) feeds it the user,
//! the computer name, the clock and the key files. All of it parses untrusted input from before
//! any authentication, so it is safe Rust only.
#![forbid(unsafe_code)]

pub mod logon;
pub mod negoex;
pub mod sshsig;
mod wire;

use std::sync::Mutex;

pub use sshsig::{message, verify_authorized, Token, MAX_SKEW, NAMESPACE, NONCE_LEN, TOKEN_PREFIX};

/// Why a token was refused, for the log
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    /// how old, in seconds (negative: from the future)
    Skew(i64),
    NoComputerName,
    TooLong,
    NoKeys,
    BadSignature,
    Replayed,
}

/// Nonces of logons accepted in the last `2 * MAX_SKEW` seconds, as many as `SEEN_MAX`
pub const SEEN_MAX: usize = 1024;

struct Seen {
    entries: Vec<(u64, [u8; NONCE_LEN])>,
    next: usize,
}

/// The state a checker keeps between logons: the nonces seen. One per process (LSASS)
pub struct Checker {
    seen: Mutex<Seen>,
}

impl Default for Checker {
    fn default() -> Self {
        Self::new()
    }
}

/// What the caller looks up on the machine for a check
pub trait Machine {
    /// unix seconds
    fn now(&self) -> u64;
    /// the computer name, as the client names it in the message
    fn computer_name(&self) -> Option<String>;
    /// the user's authorized_keys text and where it came from (for the log), or None
    fn authorized_keys(&self, user: &str) -> Option<(Vec<u8>, String)>;
}

impl Checker {
    pub const fn new() -> Self {
        Checker { seen: Mutex::new(Seen { entries: Vec::new(), next: 0 }) }
    }

    fn replayed(seen: &Seen, nonce: &[u8; NONCE_LEN], now: u64) -> bool {
        seen.entries.iter().any(|(t, n)| t.saturating_add(2 * MAX_SKEW) >= now && n == nonce)
    }

    /// Whether `token` shows `user` (the account name as SAM has it) holds one of their keys.
    /// Ok: the line (from 0) of the key and where the keys came from
    pub fn check(
        &self,
        m: &dyn Machine,
        user: &str,
        token: &[u8],
    ) -> Result<(usize, String), Refusal> {
        // one check at a time: the replay cache is read and written together
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let tok = Token::decode(token).ok_or(Refusal::Malformed)?;
        let now = m.now();
        let skew = now as i64 - tok.time as i64;
        if !(-(MAX_SKEW as i64)..=MAX_SKEW as i64).contains(&skew) {
            return Err(Refusal::Skew(skew));
        }
        let host = m.computer_name().ok_or(Refusal::NoComputerName)?;
        let msg = message(user, &host, &tok).ok_or(Refusal::TooLong)?;
        let (keys, from) = m.authorized_keys(user).ok_or(Refusal::NoKeys)?;
        let line = verify_authorized(&keys, &msg, &tok).ok_or(Refusal::BadSignature)?;
        if Self::replayed(&seen, &tok.nonce, now) {
            return Err(Refusal::Replayed);
        }
        let entry = (now, tok.nonce);
        let i = seen.next;
        if seen.entries.len() < SEEN_MAX {
            seen.entries.push(entry);
        } else {
            seen.entries[i] = entry;
        }
        seen.next = (i + 1) % SEEN_MAX;
        Ok((line, from))
    }
}

/// `YYYY-MM-DDTHH:MM:SSZ` for unix seconds, for log lines
pub fn utc_timestamp(t: u64) -> String {
    let days = (t / 86400) as i64;
    let s = t % 86400;
    // civil from days, after Howard Hinnant
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(mo <= 2);
    format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp() {
        assert_eq!(utc_timestamp(0), "1970-01-01T00:00:00Z");
        assert_eq!(utc_timestamp(1_798_761_599), "2026-12-31T23:59:59Z");
        assert_eq!(utc_timestamp(951_782_400), "2000-02-29T00:00:00Z");
    }
}
