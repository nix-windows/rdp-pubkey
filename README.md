# rdp-pubkey

> [!WARNING]
>
> This is totally vibe-coded, security-critical software, so **obviously** you should not use this for anything remotely important!
>
> @Ericson2314 is using it for throw-away windows VMs because there is nothing important on those machines anyways.
> It is also fun to see just how reproducibly customizable Windows is, once you have Nix involved.

RDP logon to Windows with an SSH public key: the key in your `authorized_keys`, used through
ssh-agent or a security key, with no Windows password. **A prototype.**

## How it works

1. The client signs a one-time message with the SSH key (`ssh-keygen -Y sign`, namespace
   `rdp-pubkey`): the user name, the Windows machine's computer name, the time and a random
   nonce. The token, `sshsig1:<base64url>`, is the signature with the time and nonce, short
   enough (about 150 characters for ed25519, 175 for ECDSA) to go where RDP carries a password.
   RSA signatures are too long for that.
2. FreeRDP sends the token as the password, with Network Level Authentication off.
3. On the logon screen, a credential provider filter (`rdppk-cp.dll`, in LogonUI) sees that the
   RDP client's password is a token and routes it to the credential provider in the same DLL,
   which logs on at once with a logon buffer for the `rdppk` package. Nothing is checked there.
4. `rdppk-ap.dll`, an LSA security package (SSP/AP) in LSASS, checks the token: the signature
   against the user's keys (`C:\ProgramData\rdp-pubkey\authorized_keys\<user>`, else
   `C:\Users\<user>\.ssh\authorized_keys`), the time within two minutes, the nonce not seen before,
   the account local, enabled and not locked out. Then it makes the logon session and describes
   the token (the user's SID and local groups); LSA adds privileges and logon rights from policy,
   and, for an administrator, the UAC split token. Winlogon starts the session.

Key types: ed25519, ECDSA (nistp256/384/521), and their security-key forms (`sk-ssh-ed25519`,
`sk-ecdsa-sha2-nistp256`, user presence required).

It is Rust. The parsing and the decision (`crates/rdppk`) are safe code with pure-Rust crypto
(`ed25519-dalek`, RustCrypto's ECDSA and SHA-2); unsafe code is confined to the LSA, Win32 and
COM glue in `crates/rdppk-ap` and `crates/rdppk-cp`.

## Security

- LSA protection (`RunAsPPL`) must be off: LSASS loads only Microsoft-signed packages with it on.
  Our code runs in LSASS unsigned; a bug there can crash LSASS (and so reboot the machine).
- NLA off means anyone who can reach the RDP port gets a logon screen, and our credential
  provider and package see whatever they submit, before any authentication. Restrict who can
  reach the port (a firewall or security group allowlist) until the NLA path exists.
- The token is a bearer credential for two minutes, single use on the machine (nonces are
  remembered in LSASS memory, lost on reboot, so a token could be replayed across a reboot within
  its two minutes). It is bound to the user and the computer name, not to the TLS connection.
- `authorized_keys` options (`from=`, `restrict`, ...) are not honoured: any listed key may log
  on.
- The session has no network credentials (no password, no Kerberos tickets), as with SSH's S4U
  logons.

## Planned: with NLA

The `rdppk` package is an SSP/AP so the same check can serve CredSSP, with NLA on: CredSSP's
authentication step would have to negotiate our package (through SPNEGO/NEGOEX), and its
delegated credential (`TSRemoteGuardCreds`, a package name plus an opaque buffer) carry our logon.
Both are undocumented for third-party packages; FreeRDP implements neither for anything but
Kerberos/NTLM. See the notes in the commit history.

## Building

A cargo workspace. `cargo test -p rdppk` runs the decision's tests anywhere. The Windows side is a
[repkgs](https://github.com/obsidiansystems/repkgs) `cargo` package (`x86_64-pc-windows-gnullvm`),
built natively on Windows, its crates vendored from `Cargo.lock`:

```
nix-build <repkgs> -A rdp-pubkey --arg packages '{ rdp-pubkey = <this repo>/nix; }'
```

`windows/install.ps1` installs it by hand (WFVM will do it declaratively), then reboot.
`rdppk-lsatest.exe <user> <token> [<logon type> [rel]]`, run as SYSTEM, submits a logon directly.

The client side is `client/`: `rdp-pubkey-token` (Python, `ssh-keygen`) and
`rdp-pubkey-connect` (FreeRDP).

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this work, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or conditions.
