//! Checking an SSH signature (`ssh-keygen -Y sign`, SSHSIG) over an rdp-pubkey logon message
//! against the keys in an authorized_keys file.
//!
//! Key types: ssh-ed25519, ecdsa-sha2-nistp256/384/521, and the security-key forms
//! sk-ssh-ed25519@openssh.com and sk-ecdsa-sha2-nistp256@openssh.com (user presence required).
//! RSA is not accepted: its signatures are too long for where RDP carries a password anyway.

use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::wire::{b64decode, put_string, Reader};

pub const NAMESPACE: &str = "rdp-pubkey";
pub const TOKEN_PREFIX: &str = "sshsig1:";
pub const NONCE_LEN: usize = 16;
/// how far the client's clock may be from ours, in seconds
pub const MAX_SKEW: u64 = 120;
/// the most a token decodes to
const TOKEN_MAX: usize = 1024;

/// A decoded `sshsig1:<base64url>` token: version 1, the client's time (unix seconds, big
/// endian), a nonce, and the SSH signature blob (string alg, string sig, ...)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    pub time: u64,
    pub nonce: [u8; NONCE_LEN],
    pub sig: Vec<u8>,
}

impl Token {
    pub fn decode(text: &[u8]) -> Option<Token> {
        let b64 = text.strip_prefix(TOKEN_PREFIX.as_bytes())?;
        let raw = b64decode(b64, TOKEN_MAX)?;
        // version, time, nonce, then at least a signature's two strings
        if raw.len() < 1 + 8 + NONCE_LEN + 8 || raw[0] != 1 {
            return None;
        }
        let time = u64::from_be_bytes(raw[1..9].try_into().ok()?);
        let nonce = raw[9..9 + NONCE_LEN].try_into().ok()?;
        Some(Token { time, nonce, sig: raw[9 + NONCE_LEN..].to_vec() })
    }
}

/// The message the client signs: the user and host names (ASCII lowercased), the time and the
/// nonce in hex. None if it would be longer than the C version allowed (1024 bytes)
pub fn message(user: &str, host: &str, tok: &Token) -> Option<Vec<u8>> {
    let nonce: String = tok.nonce.iter().map(|b| format!("{b:02x}")).collect();
    let m = format!(
        "rdp-pubkey-v1\n{}\n{}\n{}\n{}",
        user.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        tok.time,
        nonce
    );
    (m.len() <= 1024).then(|| m.into_bytes())
}

/// SSHSIG's signed data: "SSHSIG", namespace, reserved, hash algorithm, H(message)
fn signed_data(hashalg: &str, msg: &[u8]) -> Vec<u8> {
    let h: Vec<u8> = match hashalg {
        "sha512" => Sha512::digest(msg).to_vec(),
        _ => Sha256::digest(msg).to_vec(),
    };
    let mut out = b"SSHSIG".to_vec();
    put_string(&mut out, NAMESPACE.as_bytes());
    put_string(&mut out, b"");
    put_string(&mut out, hashalg.as_bytes());
    put_string(&mut out, &h);
    out
}

fn ed25519_verify(pk: &[u8], sig: &[u8], data: &[u8]) -> bool {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    let (Ok(pk), Ok(sig)) = (<[u8; 32]>::try_from(pk), <[u8; 64]>::try_from(sig)) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&pk) else {
        return false;
    };
    key.verify(data, &Signature::from_bytes(&sig)).is_ok()
}

/// An SSH mpint (big endian, maybe a leading zero) as exactly `n` bytes
fn fixed(mpint: &[u8], n: usize) -> Option<Vec<u8>> {
    let start = mpint.iter().position(|&b| b != 0).unwrap_or(mpint.len());
    let v = &mpint[start..];
    if v.len() > n {
        return None;
    }
    let mut out = vec![0; n - v.len()];
    out.extend_from_slice(v);
    Some(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    fn named(name: &[u8]) -> Option<Curve> {
        match name {
            b"nistp256" => Some(Curve::P256),
            b"nistp384" => Some(Curve::P384),
            b"nistp521" => Some(Curve::P521),
            _ => None,
        }
    }

    /// the hash SSH uses with the curve
    fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Curve::P256 => Sha256::digest(data).to_vec(),
            Curve::P384 => Sha384::digest(data).to_vec(),
            Curve::P521 => Sha512::digest(data).to_vec(),
        }
    }
}

/// q: the SEC1 point; sigrs: the signature body (string r, string s); digest: the prehash
fn ecdsa_verify(curve: Curve, q: &[u8], sigrs: &[u8], digest: &[u8]) -> bool {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let mut b = Reader(sigrs);
    let (Some(r), Some(s)) = (b.string(), b.string()) else {
        return false;
    };
    if !b.is_empty() {
        return false;
    }
    let n = match curve {
        Curve::P256 => 32,
        Curve::P384 => 48,
        Curve::P521 => 66,
    };
    let (Some(r), Some(s)) = (fixed(r, n), fixed(s, n)) else {
        return false;
    };
    let rs = [r, s].concat();
    macro_rules! verify {
        ($m:ident) => {{
            let (Ok(key), Ok(sig)) = (
                $m::ecdsa::VerifyingKey::from_sec1_bytes(q),
                $m::ecdsa::Signature::from_slice(&rs),
            ) else {
                return false;
            };
            key.verify_prehash(digest, &sig).is_ok()
        }};
    }
    match curve {
        Curve::P256 => verify!(p256),
        Curve::P384 => verify!(p384),
        Curve::P521 => verify!(p521),
    }
}

/// Security keys sign sha256(application) || flags || counter || sha256(data); user presence
/// (flags bit 0) is required, as sshd requires it by default. `rest` is what follows the
/// signature body: flags and counter, and nothing else
fn sk_message(app: &[u8], mut rest: Reader, data: &[u8]) -> Option<Vec<u8>> {
    let flags = rest.u8()?;
    let counter = rest.u32()?;
    if !rest.is_empty() || flags & 0x01 == 0 {
        return None;
    }
    let mut m = Sha256::digest(app).to_vec();
    m.push(flags);
    m.extend_from_slice(&counter.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(data));
    Some(m)
}

/// pub: the public key blob; sig: the signature blob; data: what was signed
fn verify_blob(public: &[u8], sig: &[u8], data: &[u8]) -> bool {
    verify_blob_opt(public, sig, data).unwrap_or(false)
}

fn verify_blob_opt(public: &[u8], sig: &[u8], data: &[u8]) -> Option<bool> {
    let mut pk = Reader(public);
    let mut sg = Reader(sig);
    let ktype = pk.string()?;
    let stype = sg.string()?;
    let sbody = sg.string()?;
    if stype != ktype {
        return Some(false);
    }
    Some(match ktype {
        b"ssh-ed25519" => {
            let key = pk.string()?;
            sg.is_empty() && ed25519_verify(key, sbody, data)
        }
        b"sk-ssh-ed25519@openssh.com" => {
            let key = pk.string()?;
            let app = pk.string()?;
            let m = sk_message(app, sg, data)?;
            ed25519_verify(key, sbody, &m)
        }
        b"sk-ecdsa-sha2-nistp256@openssh.com" => {
            if pk.string()? != b"nistp256" {
                return Some(false);
            }
            let q = pk.string()?;
            let app = pk.string()?;
            let m = sk_message(app, sg, data)?;
            ecdsa_verify(Curve::P256, q, sbody, &Sha256::digest(&m))
        }
        t if t.starts_with(b"ecdsa-sha2-") => {
            let curve = Curve::named(pk.string()?)?;
            // the key type names the curve too, and they must agree
            if &t[11..] != match curve {
                Curve::P256 => &b"nistp256"[..],
                Curve::P384 => b"nistp384",
                Curve::P521 => b"nistp521",
            } {
                return Some(false);
            }
            let q = pk.string()?;
            sg.is_empty() && ecdsa_verify(curve, q, sbody, &curve.digest(data))
        }
        _ => false,
    })
}

const KEY_TYPES: &[&[u8]] = &[
    b"ssh-ed25519",
    b"sk-ssh-ed25519@openssh.com",
    b"ecdsa-sha2-nistp256",
    b"ecdsa-sha2-nistp384",
    b"ecdsa-sha2-nistp521",
    b"sk-ecdsa-sha2-nistp256@openssh.com",
];

fn is_blank(c: u8) -> bool {
    c == b' ' || c == b'\t'
}

/// The key blob of an authorized_keys line: the base64 after the first word naming a key type;
/// options (with quoted spaces) may precede it. Options are not honoured: a key with options is
/// still accepted. None for comments, blank lines and lines without a key we know
fn line_key(line: &[u8]) -> Option<Vec<u8>> {
    let mut w = 0;
    while w < line.len() {
        while w < line.len() && (is_blank(line[w]) || line[w] == b'\r') {
            w += 1;
        }
        if w < line.len() && line[w] == b'#' {
            return None;
        }
        let mut we = w;
        let mut quoted = false;
        while we < line.len() && (quoted || !is_blank(line[we])) {
            if line[we] == b'"' {
                quoted = !quoted;
            }
            we += 1;
        }
        if we > w && KEY_TYPES.contains(&&line[w..we]) {
            let mut b = we;
            while b < line.len() && is_blank(line[b]) {
                b += 1;
            }
            let mut be = b;
            while be < line.len() && !is_blank(line[be]) && line[be] != b'\r' {
                be += 1;
            }
            return b64decode(&line[b..be], 2048).filter(|k| !k.is_empty());
        }
        w = we;
    }
    None
}

/// Checks the token's signature over msg against each key in the authorized_keys text. The
/// index (from 0) of the line that verified, or None
pub fn verify_authorized(keys: &[u8], msg: &[u8], tok: &Token) -> Option<usize> {
    let sd512 = signed_data("sha512", msg);
    let sd256 = signed_data("sha256", msg);
    keys.split(|&c| c == b'\n').enumerate().find_map(|(i, line)| {
        let key = line_key(line)?;
        // ssh-keygen -Y sign hashes with sha512 unless told otherwise
        (verify_blob(&key, &tok.sig, &sd512) || verify_blob(&key, &tok.sig, &sd256)).then_some(i)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_format() {
        let tok = Token { time: 1700000000, nonce: [0xab; NONCE_LEN], sig: vec![] };
        assert_eq!(
            message("Alice", "WIN-X", &tok).unwrap(),
            b"rdp-pubkey-v1\nalice\nwin-x\n1700000000\nabababababababababababababababab"
        );
    }

    #[test]
    fn decode_rejects() {
        assert!(Token::decode(b"sshsig2:AQ").is_none());
        assert!(Token::decode(b"sshsig1:AQ").is_none());
        assert!(Token::decode(b"sshsig1:").is_none());
        assert!(Token::decode(&[b"sshsig1:".as_slice(), &[b'A'; 2000]].concat()).is_none());
    }

    #[test]
    fn options_and_comments() {
        assert!(line_key(b"# ssh-ed25519 AAAA").is_none());
        assert!(line_key(b"").is_none());
        assert_eq!(line_key(b"ssh-ed25519 aGk= c").unwrap(), b"hi");
        assert_eq!(
            line_key(b"command=\"a b\",no-pty ssh-ed25519 aGk= c\r").unwrap(),
            b"hi"
        );
        assert_eq!(line_key(b"  ssh-ed25519\taGk=\r").unwrap(), b"hi");
        assert!(line_key(b"ssh-rsa aGk=").is_none());
    }
}
