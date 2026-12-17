//! rdppk-ap.dll: an LSA security package (SSP/AP) named "rdppk", loaded into LSASS. As an
//! authentication package it logs on a local account given an rdp-pubkey token (an SSH
//! signature, checked by the `rdppk` crate) instead of a password: it makes the logon session
//! and describes the token, which LSA then creates with the account's privileges and logon
//! rights from policy.
//!
//! Only LogonUserEx2 is real for now. The security-context entry points (what CredSSP would
//! negotiate through Negotiate/NEGOEX, for NLA) are stubs in `sp.rs`; they are the planned second
//! way in to the same check.
//!
//! Everything that reads the untrusted submission is safe Rust (`rdppk::logon::parse`, the
//! check); the unsafe code here is the LSA and Win32 calls and the structures LSA takes back.
#![cfg(windows)]

mod ap;
mod machine;
mod ctx;
mod sp;
mod user;
mod token;

use std::panic::{catch_unwind, AssertUnwindSafe};

use windows_sys::Win32::Foundation::NTSTATUS;

pub(crate) use machine::{log, trace};

pub(crate) mod status {
    use windows_sys::Win32::Foundation::NTSTATUS;
    pub const SUCCESS: NTSTATUS = 0;
    pub const NOT_IMPLEMENTED: NTSTATUS = 0xC0000002u32 as i32;
    pub const INVALID_PARAMETER: NTSTATUS = 0xC000000Du32 as i32;
    pub const NO_MEMORY: NTSTATUS = 0xC0000017u32 as i32;
    pub const NO_SUCH_USER: NTSTATUS = 0xC0000064u32 as i32;
    pub const WRONG_PASSWORD: NTSTATUS = 0xC000006Au32 as i32;
    pub const LOGON_FAILURE: NTSTATUS = 0xC000006Du32 as i32;
    pub const ACCOUNT_RESTRICTION: NTSTATUS = 0xC000006Eu32 as i32;
    pub const ACCOUNT_DISABLED: NTSTATUS = 0xC0000072u32 as i32;
    pub const INTERNAL_ERROR: NTSTATUS = 0xC00000E5u32 as i32;
    pub const ACCOUNT_LOCKED_OUT: NTSTATUS = 0xC0000234u32 as i32;
    pub const SEC_E_UNSUPPORTED_FUNCTION: NTSTATUS = 0x80090302u32 as i32;
}

/// Runs an entry point's body: a panic, were it to unwind, becomes STATUS_INTERNAL_ERROR rather
/// than unwinding into LSASS. (Built with `panic = "abort"` a panic ends LSASS, as a crash in C
/// would; the code avoids panicking on anything a client controls.)
pub(crate) fn guard(name: &str, f: impl FnOnce() -> NTSTATUS) -> NTSTATUS {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(st) => st,
        Err(_) => {
            log(format_args!("{name}: internal error"));
            status::INTERNAL_ERROR
        }
    }
}
