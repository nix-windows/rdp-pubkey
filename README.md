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

## With NLA

With Network Level Authentication on, the SSH key authenticates inside CredSSP, before any
session exists:

1. FreeRDP loads `librdppk_sspi.so` (`crates/rdppk-sspi`) as its SSPI module
   (`/sspi-module:`). For CredSSP's "Negotiate" it speaks SPNEGO offering NEGOEX only, with
   the `rdppk` mechanism.
2. Windows' Negotiate hands that to `rdppk-ap` in LSASS (a NEGOEX mechanism: an auth scheme
   GUID, `QueryMetaData`/`ExchangeMetaData`, `AcceptLsaModeContext`, `NEGO_KEYS`). The
   exchange (`rdppk::negoex`): a hello with the user and an X25519 key, a challenge with the
   server's, and a proof, an SSHSIG by the user's key (through ssh-agent) over both and the
   computer name, checked against `authorized_keys`. Both sides derive NEGOEX's key and a key
   per direction; NEGOEX's VERIFY messages check the transcript.
3. `rdppk-ap` logs the user on (a network logon, through LSA) and its user-mode half protects
   CredSSP's messages (ChaCha20-Poly1305) in the process that accepted.
4. The session: with Restricted Admin mode (`+restricted-admin`), Windows logs the session on
   from the NLA-authenticated context itself (event 4624: logon type 10, RestrictedAdminMode
   yes) and no credential is delegated at all; the password FreeRDP asks for is never used. This
   is for members of Administrators only (Restricted Admin's rule). For other users the
   delegated password is an rdp-pubkey token, which the credential provider and `rdppk-ap` log the
   session on with, as without NLA. (Remote Credential Guard, which would carry a credential of
   our own, Windows offers only on domain members.)

```
RDPPK_KEY=~/.ssh/id_ed25519.pub xfreerdp /v:<host> /u:<user> /p:unused +restricted-admin \
  /sec:nla /sspi-module:<path>/librdppk_sspi.so
```

`RDPPK_KEY` picks the agent's key (default: its first non-RSA key); `RDPPK_DEBUG=1` traces the
client. On the server, an empty file `C:\ProgramData\rdp-pubkey\debug` makes `rdppk-ap` trace
every security-context call to its log.

## Building

A cargo workspace. `cargo test -p rdppk` runs the decision's tests anywhere. The Windows side is a
[repkgs](https://github.com/obsidiansystems/repkgs) `cargo` package (`x86_64-pc-windows-gnullvm`),
built natively on Windows, its crates vendored from `Cargo.lock`:

```
nix-build <repkgs> -A rdp-pubkey --arg packages '{ rdp-pubkey = <this repo>/nix; }'
```

`windows/install.ps1` installs it by hand, then reboot. On a
[WFVM](https://github.com/obsidiansystems/wfvm) machine (branch `repkgs`), `rdp-pubkey.enable = true`
does it declaratively, with repkgs' own `rdp-pubkey` package and the users' SSH keys.
`rdppk-lsatest.exe <user> <token> [<logon type> [rel]]`, run as SYSTEM, submits a logon directly.

The client side is `client/`: `rdp-pubkey-connect` (FreeRDP); its
`rdp-pubkey-token`, which signs through ssh-agent, is a binary of `crates/rdppk-sspi`.

## License

Licensed under either of the [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state otherwise, any
contribution intentionally submitted for inclusion in this work, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or conditions.
