//! Signing with ssh-agent ($SSH_AUTH_SOCK): the SSHSIG over the rdppk proof message, as
//! `ssh-keygen -Y sign -n rdp-pubkey` makes it, so security keys and agent-held keys work.

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use sha2::{Digest, Sha512};

const REQUEST_IDENTITIES: u8 = 11;
const IDENTITIES_ANSWER: u8 = 12;
const SIGN_REQUEST: u8 = 13;
const SIGN_RESPONSE: u8 = 14;

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn get_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let s = b.get(4..4 + n)?;
    *b = &b[4 + n..];
    Some(s)
}

/// SSHSIG's signed data over `msg`, namespace rdp-pubkey, sha512
pub fn signed_data(msg: &[u8]) -> Vec<u8> {
    let mut sd = b"SSHSIG".to_vec();
    put_string(&mut sd, rdppk::NAMESPACE.as_bytes());
    put_string(&mut sd, b"");
    put_string(&mut sd, b"sha512");
    put_string(&mut sd, &Sha512::digest(msg));
    sd
}

fn call(s: &mut UnixStream, kind: u8, body: &[u8]) -> Result<(u8, Vec<u8>), String> {
    let mut m = ((body.len() + 1) as u32).to_be_bytes().to_vec();
    m.push(kind);
    m.extend_from_slice(body);
    s.write_all(&m).map_err(|e| format!("ssh-agent: {e}"))?;
    let mut l = [0u8; 4];
    s.read_exact(&mut l).map_err(|e| format!("ssh-agent: {e}"))?;
    let n = u32::from_be_bytes(l) as usize;
    if n == 0 || n > 256 * 1024 {
        return Err("ssh-agent: bad reply".into());
    }
    let mut r = vec![0u8; n];
    s.read_exact(&mut r).map_err(|e| format!("ssh-agent: {e}"))?;
    Ok((r[0], r[1..].to_vec()))
}

/// The key blobs the agent holds (with their comments)
fn identities(s: &mut UnixStream) -> Result<Vec<(Vec<u8>, String)>, String> {
    let (k, body) = call(s, REQUEST_IDENTITIES, &[])?;
    if k != IDENTITIES_ANSWER {
        return Err("ssh-agent: no identities".into());
    }
    let mut b = &body[..];
    let n = u32::from_be_bytes(b.get(..4).ok_or("short")?.try_into().map_err(|_| "short")?);
    b = &b[4..];
    (0..n)
        .map(|_| {
            let blob = get_string(&mut b).ok_or("ssh-agent: bad identities")?.to_vec();
            let comment = String::from_utf8_lossy(get_string(&mut b).ok_or("ssh-agent: bad identities")?).into();
            Ok((blob, comment))
        })
        .collect()
}

/// Which key: RDPPK_KEY names a public key file (its blob is matched), else the agent's first key
/// that is not RSA (whose signatures rdppk does not take)
fn choose(ids: &[(Vec<u8>, String)]) -> Result<Vec<u8>, String> {
    if let Ok(path) = std::env::var("RDPPK_KEY") {
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
        let b64 = text.split_whitespace().nth(1).ok_or(format!("{path}: not a public key"))?;
        let want = b64decode(b64).ok_or(format!("{path}: bad base64"))?;
        return ids
            .iter()
            .find(|(b, _)| *b == want)
            .map(|(b, _)| b.clone())
            .ok_or(format!("{path}: not in ssh-agent"));
    }
    ids.iter()
        .find(|(b, _)| {
            let mut s = &b[..];
            get_string(&mut s).is_some_and(|t| t != b"ssh-rsa")
        })
        .map(|(b, _)| b.clone())
        .ok_or_else(|| "ssh-agent: no ed25519 or ecdsa key".into())
}

fn b64decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => return None,
        } as u32;
        acc = (acc << 6 | v) & 0xffffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The SSH signature blob (string algorithm, string signature, ...) over SSHSIG's signed data
/// for `msg`
pub fn sign(msg: &[u8]) -> Result<Vec<u8>, String> {
    let sock = std::env::var("SSH_AUTH_SOCK").map_err(|_| "SSH_AUTH_SOCK is not set".to_string())?;
    let mut s = UnixStream::connect(&sock).map_err(|e| format!("{sock}: {e}"))?;
    let key = choose(&identities(&mut s)?)?;
    let mut body = Vec::new();
    put_string(&mut body, &key);
    put_string(&mut body, &signed_data(msg));
    body.extend_from_slice(&0u32.to_be_bytes());
    let (k, r) = call(&mut s, SIGN_REQUEST, &body)?;
    if k != SIGN_RESPONSE {
        return Err("ssh-agent refused to sign".into());
    }
    let mut b = &r[..];
    Ok(get_string(&mut b).ok_or("ssh-agent: bad signature")?.to_vec())
}
