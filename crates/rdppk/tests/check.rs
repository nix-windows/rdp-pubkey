//! The decision, against tokens ssh-keygen made (fixtures/, see make-fixtures) and security-key
//! signatures made here, with the clock, computer name and key files faked.

use rdppk::{Checker, Machine, Refusal, MAX_SKEW};
use sha2::{Digest, Sha256, Sha512};

const T: u64 = 1800000000;
const KEYS: &[u8] = include_bytes!("fixtures/authorized_keys");
const TOKENS: &str = include_str!("fixtures/tokens");

struct Fake {
    now: u64,
    host: &'static str,
    keys: Option<Vec<u8>>,
}

impl Machine for Fake {
    fn now(&self) -> u64 {
        self.now
    }
    fn computer_name(&self) -> Option<String> {
        Some(self.host.into())
    }
    fn authorized_keys(&self, _user: &str) -> Option<(Vec<u8>, String)> {
        self.keys.clone().map(|k| (k, "fixtures".into()))
    }
}

fn machine() -> Fake {
    Fake { now: T + 5, host: "WIN-TEST", keys: Some(KEYS.to_vec()) }
}

fn token(name: &str) -> &'static str {
    TOKENS
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix(' '))
        .unwrap()
}

#[test]
fn ssh_keygen_tokens() {
    let c = Checker::new();
    for (name, line) in [("ed25519", 1), ("ecdsa256", 2), ("ecdsa384", 4), ("ecdsa521", 5)] {
        let r = c.check(&machine(), "Alice", token(name).as_bytes());
        assert_eq!(r.map(|(l, _)| l), Ok(line), "{name}");
    }
}

#[test]
fn refusals() {
    let c = Checker::new();
    let t = token("ed25519").as_bytes();
    let other = Fake { host: "WIN-OTHER", ..machine() };
    assert_eq!(c.check(&other, "Alice", t), Err(Refusal::BadSignature));
    assert_eq!(c.check(&machine(), "bob", t), Err(Refusal::BadSignature));
    let unknown = Fake { keys: Some(KEYS.split(|&b| b == b'\n').nth(2).unwrap().to_vec()), ..machine() };
    assert_eq!(c.check(&unknown, "Alice", t), Err(Refusal::BadSignature));
    let none = Fake { keys: None, ..machine() };
    assert_eq!(c.check(&none, "Alice", t), Err(Refusal::NoKeys));
    let late = Fake { now: T + MAX_SKEW + 1, ..machine() };
    assert_eq!(c.check(&late, "Alice", t), Err(Refusal::Skew(MAX_SKEW as i64 + 1)));
    let early = Fake { now: T - MAX_SKEW - 1, ..machine() };
    assert_eq!(c.check(&early, "Alice", t), Err(Refusal::Skew(-(MAX_SKEW as i64) - 1)));
    assert!(c.check(&machine(), "alice", t).is_ok());
    assert_eq!(c.check(&machine(), "Alice", t), Err(Refusal::Replayed));
    assert_eq!(c.check(&machine(), "Alice", b"sshsig1:AAAA"), Err(Refusal::Malformed));
    assert_eq!(c.check(&machine(), "Alice", b"hunter2"), Err(Refusal::Malformed));
    // a flipped bit anywhere in the signature
    let mut raw = token("ecdsa256").as_bytes().to_vec();
    let at = raw.len() - 3;
    raw[at] = if raw[at] == b'A' { b'B' } else { b'A' };
    assert_eq!(c.check(&machine(), "Alice", &raw), Err(Refusal::BadSignature));
}

fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn b64(b: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..=c.len() {
            s.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
        }
    }
    s
}

/// what a security key signs: sha256(app) || flags || counter || sha256(data)
fn sk_signed(app: &[u8], flags: u8, counter: u32, data: &[u8]) -> Vec<u8> {
    let mut m = Sha256::digest(app).to_vec();
    m.push(flags);
    m.extend_from_slice(&counter.to_be_bytes());
    m.extend_from_slice(&Sha256::digest(data));
    m
}

fn sshsig_data(msg: &[u8]) -> Vec<u8> {
    let mut d = b"SSHSIG".to_vec();
    string(&mut d, b"rdp-pubkey");
    string(&mut d, b"");
    string(&mut d, b"sha512");
    string(&mut d, &Sha512::digest(msg));
    d
}

/// a token and authorized_keys line for a security key, signed with `sign` over the message
fn sk_token(ktype: &str, public: &[u8], flags: u8, sign: impl Fn(&[u8]) -> Vec<u8>) -> (String, String) {
    let nonce = [7u8; 16];
    let nhex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let msg = format!("rdp-pubkey-v1\nalice\nwin-test\n{T}\n{nhex}");
    let m = sk_signed(b"ssh:", flags, 42, &sshsig_data(msg.as_bytes()));
    let mut sig = vec![];
    string(&mut sig, ktype.as_bytes());
    string(&mut sig, &sign(&m));
    sig.push(flags);
    sig.extend_from_slice(&42u32.to_be_bytes());
    let mut raw = vec![1];
    raw.extend_from_slice(&T.to_be_bytes());
    raw.extend_from_slice(&nonce);
    raw.extend_from_slice(&sig);
    let tok = format!("sshsig1:{}", b64(&raw).replace('+', "-").replace('/', "_"));
    (tok, format!("{ktype} {} sk", b64(public)))
}

#[test]
fn security_keys() {
    use ed25519_dalek::Signer;
    let ed = ed25519_dalek::SigningKey::from_bytes(&[9; 32]);
    let mut edpub = vec![];
    string(&mut edpub, b"sk-ssh-ed25519@openssh.com");
    string(&mut edpub, ed.verifying_key().as_bytes());
    string(&mut edpub, b"ssh:");

    let ec = p256::ecdsa::SigningKey::from_slice(&[5; 32]).unwrap();
    let mut ecpub = vec![];
    string(&mut ecpub, b"sk-ecdsa-sha2-nistp256@openssh.com");
    string(&mut ecpub, b"nistp256");
    string(&mut ecpub, ec.verifying_key().to_encoded_point(false).as_bytes());
    string(&mut ecpub, b"ssh:");
    let ec_sign = |m: &[u8]| {
        let s: p256::ecdsa::Signature = ec.sign(m);
        let (r, s) = s.split_bytes();
        let mut b = vec![];
        // mpints: a leading zero when the top bit is set
        for v in [r, s] {
            let mut v = v.to_vec();
            if v[0] & 0x80 != 0 {
                v.insert(0, 0);
            }
            string(&mut b, &v);
        }
        b
    };

    for (ktype, public, sign) in [
        ("sk-ssh-ed25519@openssh.com", &edpub, &(|m: &[u8]| ed.sign(m).to_bytes().to_vec()) as &dyn Fn(&[u8]) -> Vec<u8>),
        ("sk-ecdsa-sha2-nistp256@openssh.com", &ecpub, &ec_sign),
    ] {
        let (tok, line) = sk_token(ktype, public, 0x01, sign);
        let m = Fake { keys: Some(line.clone().into_bytes()), ..machine() };
        assert_eq!(Checker::new().check(&m, "Alice", tok.as_bytes()).map(|r| r.0), Ok(0), "{ktype}");
        // without user presence
        let (tok, _) = sk_token(ktype, public, 0x00, sign);
        assert_eq!(Checker::new().check(&m, "Alice", tok.as_bytes()), Err(Refusal::BadSignature), "{ktype} no UP");
    }
}
