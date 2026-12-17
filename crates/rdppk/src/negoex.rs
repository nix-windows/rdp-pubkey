//! The rdppk mechanism as NEGOEX carries it (with NLA on, CredSSP → SPNEGO → NEGOEX → us): a
//! three-message exchange that authenticates the client by its SSH key and agrees on keys.
//!
//! ```text
//! client → server  Hello      "rdppk-nx1", string user, client X25519 public key, client nonce
//! server → client  Challenge  server X25519 public key, server nonce, string computer name
//! client → server  Proof      string SSH signature blob
//! ```
//!
//! The proof is an SSHSIG (namespace `rdp-pubkey`, as for tokens) over
//! `rdp-pubkey-negoex-v1\n<user>\n<computer name>\n<hex sha256(hello || challenge)>`: it binds
//! the user, the machine, both nonces and both ephemeral keys, so it is fresh without clocks and
//! a man in the middle who swaps the key exchange cannot use it. The server checks it against
//! the user's authorized_keys.
//!
//! Keys: HKDF-SHA256 of the X25519 shared secret, salted with the transcript hash, gives a
//! 32-byte NEGOEX key (for its VERIFY checksums; RFC 3961 aes256-cts-hmac-sha1-96) and a key per
//! direction for message protection (CredSSP's EncryptMessage/DecryptMessage).
//!
//! Pure and I/O-free: randomness and the authorized_keys text come from the caller.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::sshsig::{verify_authorized, Token, NONCE_LEN};
use crate::wire::{put_string, Reader};

const MAGIC: &[u8] = b"rdppk-nx1";
pub const RANDOM_LEN: usize = 32;
/// the longest user or computer name accepted, in bytes
const NAME_MAX: usize = 256;
/// the longest signature blob accepted
const SIG_MAX: usize = 1024;

/// The keys both sides end with
#[derive(Clone, PartialEq, Eq)]
pub struct Keys {
    /// NEGOEX's key (SECPKG_ATTR_NEGO_KEYS), for aes256-cts-hmac-sha1-96 (etype 18)
    pub negoex: [u8; 32],
    pub client_to_server: [u8; 32],
    pub server_to_client: [u8; 32],
    /// a one-time logon ticket both sides know: the credential CredSSP delegates after the
    /// exchange (TSRemoteGuardCreds), which the server redeems once for the authenticated user
    pub logon: [u8; 32],
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(..)")
    }
}

fn derive(shared: &[u8; 32], transcript: &[u8; 32]) -> Keys {
    let hk = Hkdf::<Sha256>::new(Some(transcript), shared);
    let mut k = Keys { negoex: [0; 32], client_to_server: [0; 32], server_to_client: [0; 32], logon: [0; 32] };
    // the info strings are fixed and the lengths small: expand cannot fail
    hk.expand(b"rdppk negoex", &mut k.negoex).expect("hkdf");
    hk.expand(b"rdppk c2s", &mut k.client_to_server).expect("hkdf");
    hk.expand(b"rdppk s2c", &mut k.server_to_client).expect("hkdf");
    hk.expand(b"rdppk logon", &mut k.logon).expect("hkdf");
    k
}

fn transcript_hash(hello: &[u8], challenge: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(hello);
    h.update(challenge);
    h.finalize().into()
}

/// What the client signs with its SSH key (through ssh-agent: `ssh-keygen -Y sign -n
/// rdp-pubkey`)
pub fn proof_message(user: &str, host: &str, hello: &[u8], challenge: &[u8]) -> Vec<u8> {
    let h: String = transcript_hash(hello, challenge).iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "rdp-pubkey-negoex-v1\n{}\n{}\n{}",
        user.to_ascii_lowercase(),
        host.to_ascii_lowercase(),
        h
    )
    .into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Malformed,
    /// no authorized_keys for the user
    NoKeys,
    BadSignature,
    /// a message out of turn
    State,
}

// ---- the server ----

/// What the server needs from the machine
pub trait Lookup {
    fn computer_name(&self) -> Option<String>;
    fn authorized_keys(&self, user: &str) -> Option<Vec<u8>>;
}

pub enum Server {
    Start,
    Challenged { user: String, host: String, hello: Vec<u8>, challenge: Vec<u8>, shared: [u8; 32] },
    Done { user: String, keys: Keys, key_line: usize },
    Failed,
}

impl Server {
    pub fn new() -> Self {
        Server::Start
    }

    /// Takes the client's message; returns the reply to send, if any. `random` is fresh
    /// randomness (2 * RANDOM_LEN bytes) for the server's ephemeral key and nonce
    pub fn step(
        &mut self,
        input: &[u8],
        random: &[u8; 2 * RANDOM_LEN],
        m: &dyn Lookup,
    ) -> Result<Option<Vec<u8>>, Error> {
        let state = std::mem::replace(self, Server::Failed);
        match state {
            Server::Start => {
                let (user, client_pub) = parse_hello(input).ok_or(Error::Malformed)?;
                let host = m.computer_name().ok_or(Error::Malformed)?;
                let secret_bytes: [u8; 32] = random[..32].try_into().expect("32");
                let secret = StaticSecret::from(secret_bytes);
                let ours = PublicKey::from(&secret);
                let shared = secret.diffie_hellman(&PublicKey::from(client_pub));
                if !shared.was_contributory() {
                    return Err(Error::Malformed);
                }
                let mut challenge = Vec::with_capacity(96);
                challenge.extend_from_slice(ours.as_bytes());
                challenge.extend_from_slice(&random[32..]);
                put_string(&mut challenge, host.as_bytes());
                *self = Server::Challenged {
                    user,
                    host,
                    hello: input.to_vec(),
                    challenge: challenge.clone(),
                    shared: *shared.as_bytes(),
                };
                Ok(Some(challenge))
            }
            Server::Challenged { user, host, hello, challenge, shared } => {
                let sig = parse_proof(input).ok_or(Error::Malformed)?;
                let keys_text = m.authorized_keys(&user).ok_or(Error::NoKeys)?;
                let msg = proof_message(&user, &host, &hello, &challenge);
                let tok = Token { time: 0, nonce: [0; NONCE_LEN], sig };
                let key_line =
                    verify_authorized(&keys_text, &msg, &tok).ok_or(Error::BadSignature)?;
                let keys = derive(&shared, &transcript_hash(&hello, &challenge));
                *self = Server::Done { user, keys, key_line };
                Ok(None)
            }
            Server::Done { .. } | Server::Failed => Err(Error::State),
        }
    }
}

impl Default for Server {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_hello(input: &[u8]) -> Option<(String, [u8; 32])> {
    let mut r = Reader(input);
    if r.string()? != MAGIC {
        return None;
    }
    let user = r.string()?;
    if user.is_empty() || user.len() > NAME_MAX {
        return None;
    }
    let user = std::str::from_utf8(user).ok()?.to_owned();
    let client_pub: [u8; 32] = r.bytes(32)?.try_into().ok()?;
    let _nonce = r.bytes(RANDOM_LEN)?;
    r.0.is_empty().then_some((user, client_pub))
}

fn parse_proof(input: &[u8]) -> Option<Vec<u8>> {
    let mut r = Reader(input);
    let sig = r.string()?;
    (r.0.is_empty() && !sig.is_empty() && sig.len() <= SIG_MAX).then(|| sig.to_vec())
}

// ---- the client ----

pub struct Client {
    user: String,
    secret: StaticSecret,
    hello: Vec<u8>,
}

/// After the challenge: what to sign, and how to finish
pub struct Signing {
    pub message: Vec<u8>,
    keys: Keys,
}

impl Client {
    /// The hello to send. `random`: 2 * RANDOM_LEN fresh bytes
    pub fn start(user: &str, random: &[u8; 2 * RANDOM_LEN]) -> (Client, Vec<u8>) {
        let secret_bytes: [u8; 32] = random[..32].try_into().expect("32");
        let secret = StaticSecret::from(secret_bytes);
        let mut hello = Vec::new();
        put_string(&mut hello, MAGIC);
        put_string(&mut hello, user.as_bytes());
        hello.extend_from_slice(PublicKey::from(&secret).as_bytes());
        hello.extend_from_slice(&random[32..]);
        (Client { user: user.to_owned(), secret, hello: hello.clone() }, hello)
    }

    /// Takes the challenge; returns what the SSH key must sign
    pub fn challenge(self, challenge: &[u8]) -> Result<Signing, Error> {
        let mut r = Reader(challenge);
        let server_pub: [u8; 32] = r.bytes(32).ok_or(Error::Malformed)?.try_into().map_err(|_| Error::Malformed)?;
        r.bytes(RANDOM_LEN).ok_or(Error::Malformed)?;
        let host = r.string().ok_or(Error::Malformed)?;
        if !r.0.is_empty() || host.len() > NAME_MAX {
            return Err(Error::Malformed);
        }
        let host = std::str::from_utf8(host).map_err(|_| Error::Malformed)?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(server_pub));
        if !shared.was_contributory() {
            return Err(Error::Malformed);
        }
        Ok(Signing {
            message: proof_message(&self.user, host, &self.hello, challenge),
            keys: derive(shared.as_bytes(), &transcript_hash(&self.hello, challenge)),
        })
    }
}

impl Signing {
    /// The proof to send, given the SSH signature blob over `message`, and the keys
    pub fn finish(self, sig: &[u8]) -> (Vec<u8>, Keys) {
        let mut proof = Vec::new();
        put_string(&mut proof, sig);
        (proof, self.keys)
    }
}

// ---- message protection (what CredSSP's EncryptMessage/DecryptMessage become) ----

/// the bytes protection adds: a ChaCha20-Poly1305 tag, in the SECBUFFER_TOKEN
pub const TRAILER: usize = 16;

fn nonce(seq: u32, dir: u8) -> chacha20poly1305::Nonce {
    let mut n = [0u8; 12];
    n[0] = dir;
    n[8..].copy_from_slice(&seq.to_be_bytes());
    n.into()
}

/// Encrypts `data` in place with one direction's key; returns the tag. `dir` separates the two
/// directions' nonces besides their keys (0 client to server, 1 server to client)
pub fn seal(key: &[u8; 32], dir: u8, seq: u32, data: &mut [u8]) -> [u8; TRAILER] {
    use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit};
    let c = ChaCha20Poly1305::new(key.into());
    // encrypt_in_place_detached fails only on messages over 256 GiB
    c.encrypt_in_place_detached(&nonce(seq, dir), b"", data).expect("seal").into()
}

/// Decrypts `data` in place, if the tag verifies
pub fn open(key: &[u8; 32], dir: u8, seq: u32, data: &mut [u8], tag: &[u8]) -> Result<(), Error> {
    use chacha20poly1305::{aead::AeadInPlace, ChaCha20Poly1305, KeyInit, Tag};
    if tag.len() != TRAILER {
        return Err(Error::Malformed);
    }
    let c = ChaCha20Poly1305::new(key.into());
    let tag: [u8; TRAILER] = tag.try_into().map_err(|_| Error::Malformed)?;
    c.decrypt_in_place_detached(&nonce(seq, dir), b"", data, &Tag::from(tag))
        .map_err(|_| Error::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::b64encode_std;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::Sha512;

    struct M(Vec<u8>);
    impl Lookup for M {
        fn computer_name(&self) -> Option<String> {
            Some("WIN-X".into())
        }
        fn authorized_keys(&self, _: &str) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }

    fn pubkey_line(k: &SigningKey) -> Vec<u8> {
        let mut blob = Vec::new();
        put_string(&mut blob, b"ssh-ed25519");
        put_string(&mut blob, k.verifying_key().as_bytes());
        format!("ssh-ed25519 {} test\n", b64encode_std(&blob)).into_bytes()
    }

    /// what ssh-keygen -Y sign makes of msg, as the signature blob
    fn sshsig(k: &SigningKey, msg: &[u8]) -> Vec<u8> {
        let mut sd = b"SSHSIG".to_vec();
        put_string(&mut sd, b"rdp-pubkey");
        put_string(&mut sd, b"");
        put_string(&mut sd, b"sha512");
        put_string(&mut sd, &Sha512::digest(msg));
        let mut sig = Vec::new();
        put_string(&mut sig, b"ssh-ed25519");
        put_string(&mut sig, &k.sign(&sd).to_bytes());
        sig
    }

    fn run(signer: &SigningKey, authorized: &SigningKey) -> (Result<Option<Vec<u8>>, Error>, Server, Keys) {
        let m = M(pubkey_line(authorized));
        let (client, hello) = Client::start("Alice", &[7; 64]);
        let mut server = Server::new();
        let challenge = server.step(&hello, &[9; 64], &m).unwrap().unwrap();
        let signing = client.challenge(&challenge).unwrap();
        let sig = sshsig(signer, &signing.message);
        let (proof, keys) = signing.finish(&sig);
        let r = server.step(&proof, &[0; 64], &m);
        (r, server, keys)
    }

    #[test]
    fn agrees() {
        let k = SigningKey::from_bytes(&[1; 32]);
        let (r, server, keys) = run(&k, &k);
        assert_eq!(r, Ok(None));
        match server {
            Server::Done { user, keys: sk, key_line } => {
                assert_eq!(user, "Alice");
                assert_eq!(key_line, 0);
                assert!(sk == keys);
            }
            _ => panic!("not done"),
        }
    }

    #[test]
    fn wrong_key() {
        let (r, _, _) = run(&SigningKey::from_bytes(&[1; 32]), &SigningKey::from_bytes(&[2; 32]));
        assert_eq!(r, Err(Error::BadSignature));
    }

    #[test]
    fn proof_for_another_exchange() {
        let k = SigningKey::from_bytes(&[1; 32]);
        let m = M(pubkey_line(&k));
        // a proof from one exchange does not finish another: the challenge differs
        let (client, hello) = Client::start("Alice", &[7; 64]);
        let mut s1 = Server::new();
        let c1 = s1.step(&hello, &[9; 64], &m).unwrap().unwrap();
        let signing = client.challenge(&c1).unwrap();
        let sig = sshsig(&k, &signing.message);
        let (proof, _) = signing.finish(&sig);
        let mut s2 = Server::new();
        s2.step(&hello, &[10; 64], &m).unwrap();
        assert_eq!(s2.step(&proof, &[0; 64], &m), Err(Error::BadSignature));
        assert_eq!(s1.step(&proof, &[0; 64], &m), Ok(None));
    }

    #[test]
    fn protection() {
        let k = [3u8; 32];
        let mut m = b"hello".to_vec();
        let tag = seal(&k, 0, 7, &mut m);
        assert_ne!(m, b"hello");
        let mut wrong = m.clone();
        assert!(open(&k, 1, 7, &mut wrong, &tag).is_err());
        let mut wrong = m.clone();
        assert!(open(&k, 0, 8, &mut wrong, &tag).is_err());
        open(&k, 0, 7, &mut m, &tag).unwrap();
        assert_eq!(m, b"hello");
    }

    #[test]
    fn malformed() {
        let m = M(vec![]);
        assert_eq!(Server::new().step(b"junk", &[0; 64], &m), Err(Error::Malformed));
        let (_, mut hello) = Client::start("Alice", &[7; 64]);
        hello.push(0);
        assert_eq!(Server::new().step(&hello, &[0; 64], &m), Err(Error::Malformed));
        // a zero client key: no contribution
        let mut h = Vec::new();
        put_string(&mut h, MAGIC);
        put_string(&mut h, b"Alice");
        h.extend_from_slice(&[0; 64]);
        assert_eq!(Server::new().step(&h, &[9; 64], &M(vec![])), Err(Error::Malformed));
    }
}
