//! The initiator's conversation: SPNEGO around NEGOEX around the rdppk mechanism.
//!
//! ```text
//! → NegTokenInit [NEGOEX]: INITIATOR_NEGO, INITIATOR_META_DATA, AP_REQUEST(hello)
//! ← NegTokenResp: ACCEPTOR_NEGO, ACCEPTOR_META_DATA, CHALLENGE(challenge)
//! → NegTokenResp: AP_REQUEST(proof)
//! ← NegTokenResp: VERIFY(acceptor checksum)
//! → NegTokenResp: VERIFY(initiator checksum)
//! ← NegTokenResp accept-completed
//! ```
//!
//! This is what Windows Server 2025's NegoExtender does with it: one sequence number for both
//! directions; the acceptor checksums with key usage 23, the initiator with 25; and it takes the
//! initiator's VERIFY only once it has the key, after the proof.

use rdppk::negoex::{Client, Keys, RANDOM_LEN};

use crate::rfc3961::checksum;
use crate::wire::{self, *};

/// rdppk's NEGOEX auth scheme, {5d6e3f0a-8b1c-4e7a-9f2d-0c1b2a3d4e5f} (as `rdppk-ap` has it)
pub const AUTH_SCHEME: [u8; 16] =
    [0x0a, 0x3f, 0x6e, 0x5d, 0x1c, 0x8b, 0x7a, 0x4e, 0x9f, 0x2d, 0x0c, 0x1b, 0x2a, 0x3d, 0x4e, 0x5f];
const METADATA: &[u8] = b"rdppk-nx1";

pub type Signer = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;

enum State {
    Start,
    Hello(Client),
    Proved,
    Verified,
    Done,
    Failed,
}

pub struct Conversation {
    user: String,
    conv: [u8; 16],
    seq: u32,
    transcript: Vec<u8>,
    state: State,
    signer: Signer,
    pub keys: Option<Keys>,
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("randomness");
    b
}

impl Conversation {
    pub fn new(user: &str, signer: Signer) -> Self {
        Conversation {
            user: user.to_owned(),
            conv: random(),
            seq: 0,
            transcript: Vec::new(),
            state: State::Start,
            signer,
            keys: None,
        }
    }

    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    fn send(&mut self, out: &mut Vec<u8>, m: Vec<u8>) {
        self.seq += 1;
        self.transcript.extend_from_slice(&m);
        out.extend(m);
    }

    /// the acceptor's NEGOEX messages: into the transcript, a VERIFY checked against it first.
    /// Returns the CHALLENGE's data, if any, and whether a VERIFY was checked
    fn receive(&mut self, token: &[u8]) -> Result<(Option<Vec<u8>>, bool), String> {
        let msgs = wire::split(token).ok_or("malformed NEGOEX token")?;
        let (mut challenge, mut verified) = (None, false);
        for m in msgs {
            if std::env::var_os("RDPPK_DEBUG").is_some() {
                eprintln!("rdppk-sspi: received NEGOEX type {} seq {} ({} bytes)", m.kind, m.seq, m.raw.len());
            }
            if m.conv != self.conv {
                return Err("NEGOEX conversation id mismatch".into());
            }
            match m.kind {
                CHALLENGE if m.scheme() == Some(&AUTH_SCHEME[..]) => {
                    challenge = Some(m.exchange_data().ok_or("malformed CHALLENGE")?.to_vec());
                }
                VERIFY if m.scheme() == Some(&AUTH_SCHEME[..]) => {
                    let keys = self.keys.as_ref().ok_or("VERIFY before the keys")?;
                    let (kind, value) = m.checksum().ok_or("malformed VERIFY")?;
                    let want = checksum(&keys.negoex, USAGE_ACCEPTOR, &self.transcript);
                    if kind != CKSUM_AES256 || value != want {
                        return Err("the acceptor's VERIFY checksum is wrong".into());
                    }
                    verified = true;
                }
                ALERT => return Err("NEGOEX alert from the acceptor".into()),
                _ => {}
            }
            // one sequence for the conversation, both directions
            self.seq = m.seq.wrapping_add(1);
            self.transcript.extend_from_slice(m.raw);
        }
        Ok((challenge, verified))
    }

    /// One InitializeSecurityContext: the acceptor's token (empty at first) in, ours out, and
    /// whether the context is complete
    pub fn step(&mut self, input: &[u8]) -> Result<(Vec<u8>, bool), String> {
        let r = self.step_inner(input);
        if r.is_err() {
            self.state = State::Failed;
        }
        r
    }

    fn step_inner(&mut self, input: &[u8]) -> Result<(Vec<u8>, bool), String> {
        match std::mem::replace(&mut self.state, State::Failed) {
            State::Start => {
                let mut out = Vec::new();
                let (client, hello) = Client::start(&self.user, &random::<{ 2 * RANDOM_LEN }>());
                let (seq, conv) = (self.seq, self.conv);
                self.send(&mut out, wire::nego(seq, &conv, &random(), &AUTH_SCHEME));
                self.send(&mut out, exchange(INITIATOR_META_DATA, seq + 1, &conv, &AUTH_SCHEME, METADATA));
                self.send(&mut out, exchange(AP_REQUEST, seq + 2, &conv, &AUTH_SCHEME, &hello));
                self.state = State::Hello(client);
                Ok((neg_token_init(&out), false))
            }
            State::Hello(client) => {
                let resp = parse_neg_token_resp(input).ok_or("malformed SPNEGO reply")?;
                if resp.state == Some(REJECT) {
                    return Err("the acceptor rejected NEGOEX".into());
                }
                let (challenge, _) = self.receive(&resp.token)?;
                let challenge = challenge.ok_or("no CHALLENGE from the acceptor")?;
                let signing = client.challenge(&challenge).map_err(|e| format!("challenge: {e:?}"))?;
                let sig = (self.signer)(&signing.message)?;
                let (proof, keys) = signing.finish(&sig);
                self.keys = Some(keys);
                let mut out = Vec::new();
                let (seq, conv) = (self.seq, self.conv);
                self.send(&mut out, exchange(AP_REQUEST, seq, &conv, &AUTH_SCHEME, &proof));
                // no VERIFY yet: Windows takes the initiator's only once it has the key itself, after
                // its AcceptLsaModeContext of the proof, so it goes with the next message
                self.state = State::Proved;
                Ok((neg_token_resp(&out, None), false))
            }
            State::Proved => {
                let resp = parse_neg_token_resp(input).ok_or("malformed SPNEGO reply")?;
                if resp.state == Some(REJECT) {
                    return Err("the acceptor rejected the proof".into());
                }
                let (_, verified) = self.receive(&resp.token)?;
                if !verified {
                    return Err("no VERIFY from the acceptor".into());
                }
                // our VERIFY, now that the acceptor has the key
                let mut out = Vec::new();
                let (seq, conv) = (self.seq, self.conv);
                let ck = checksum(&self.keys.as_ref().expect("keys").negoex, USAGE_INITIATOR, &self.transcript);
                self.send(&mut out, wire::verify(seq, &conv, &AUTH_SCHEME, &ck));
                if resp.state == Some(ACCEPT_COMPLETED) {
                    self.state = State::Done;
                    let token = if out.is_empty() { out } else { neg_token_resp(&out, None) };
                    return Ok((token, true));
                }
                self.state = State::Verified;
                Ok((neg_token_resp(&out, None), false))
            }
            State::Verified => {
                let resp = parse_neg_token_resp(input).ok_or("malformed SPNEGO reply")?;
                if resp.state != Some(ACCEPT_COMPLETED) {
                    return Err(format!("SPNEGO state {:?} after our VERIFY", resp.state));
                }
                self.receive(&resp.token)?;
                self.state = State::Done;
                Ok((Vec::new(), true))
            }
            State::Done | State::Failed => Err("context already finished".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_token_is_negtokeninit_with_three_messages() {
        let mut c = Conversation::new("alice", Box::new(|_| Ok(vec![])));
        let (t, done) = c.step(&[]).unwrap();
        assert!(!done);
        assert_eq!(t[0], 0x60);
        // the mechToken is the tail: NEGO (112) + META_DATA (64 + 9) + AP_REQUEST
        let msgs = wire::split(&c.transcript).unwrap();
        assert_eq!(msgs.iter().map(|m| m.kind).collect::<Vec<_>>(), [INITIATOR_NEGO, INITIATOR_META_DATA, AP_REQUEST]);
        assert!(t.ends_with(&c.transcript));
    }
}

/// A whole conversation against an acceptor written here from the protocol (the framing as
/// Windows does it, `rdppk::negoex::Server` for the mechanism), with a real ed25519 signature
#[cfg(test)]
mod acceptor {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn string(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&(s.len() as u32).to_be_bytes());
        out.extend_from_slice(s);
    }

    fn b64(input: &[u8]) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        input
            .chunks(3)
            .flat_map(|c| {
                let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
                (0..4).map(move |i| if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' })
            })
            .collect()
    }

    struct M(Vec<u8>);
    impl rdppk::negoex::Lookup for M {
        fn computer_name(&self) -> Option<String> {
            Some("WIN-X".into())
        }
        fn authorized_keys(&self, _: &str) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }

    fn resp(state: u8, token: &[u8]) -> Vec<u8> {
        let mut seq = wire::tlv(0xa0, &wire::tlv(0x0a, &[state]));
        seq.extend(wire::tlv(0xa2, &wire::tlv(0x04, token)));
        wire::tlv(0xa1, &wire::tlv(0x30, &seq))
    }

    /// the acceptor: (whether the client got in, the client's keys == the acceptor's)
    fn run(signer_key: SigningKey, authorized: &SigningKey, tamper: bool) -> Result<bool, String> {
        let mut blob = Vec::new();
        string(&mut blob, b"ssh-ed25519");
        string(&mut blob, authorized.verifying_key().as_bytes());
        let m = M(format!("ssh-ed25519 {}\n", b64(&blob)).into_bytes());
        let signer: super::Signer = Box::new(move |msg: &[u8]| {
            let mut sig = Vec::new();
            string(&mut sig, b"ssh-ed25519");
            string(&mut sig, &signer_key.sign(&crate::agent::signed_data(msg)).to_bytes());
            Ok(sig)
        });
        let mut client = Conversation::new("alice", signer);
        let mut server = rdppk::negoex::Server::new();
        let mut transcript = Vec::new();

        let (t1, _) = client.step(&[])?;
        // the NEGOEX messages: the mechToken ends the NegTokenInit
        let msgs = wire::split(&t1[t1.len() - client.transcript.len()..]).ok_or("split")?;
        let conv = msgs[0].conv;
        let hello = msgs.iter().find(|m| m.kind == AP_REQUEST).and_then(|m| m.exchange_data()).ok_or("hello")?.to_vec();
        msgs.iter().for_each(|m| transcript.extend_from_slice(m.raw));
        let challenge = server.step(&hello, &[9; 64], &m).map_err(|e| format!("{e:?}"))?.ok_or("no challenge")?;
        let mut out = exchange(ACCEPTOR_META_DATA, 3, &conv, &AUTH_SCHEME, b"md");
        out.extend(exchange(CHALLENGE, 4, &conv, &AUTH_SCHEME, &challenge));
        transcript.extend_from_slice(&out);

        let (t2, _) = client.step(&resp(ACCEPT_INCOMPLETE, &out))?;
        let r = parse_neg_token_resp(&t2).ok_or("resp")?;
        let msgs = wire::split(&r.token).ok_or("split")?;
        assert_eq!(msgs.iter().map(|m| m.kind).collect::<Vec<_>>(), [AP_REQUEST]);
        assert_eq!(msgs[0].seq, 5);
        let proof = msgs[0].exchange_data().ok_or("proof")?.to_vec();
        transcript.extend_from_slice(msgs[0].raw);
        if server.step(&proof, &[0; 64], &m).is_err() {
            return Ok(false);
        }
        let rdppk::negoex::Server::Done { keys, .. } = &server else { return Err("not done".into()) };
        let mut ck = crate::rfc3961::checksum(&keys.negoex, USAGE_ACCEPTOR, &transcript);
        if tamper {
            ck[0] ^= 1;
        }
        let v = wire::verify(6, &conv, &AUTH_SCHEME, &ck);
        transcript.extend_from_slice(&v);

        let (t3, done) = client.step(&resp(ACCEPT_INCOMPLETE, &v))?;
        assert!(!done);
        let r = parse_neg_token_resp(&t3).ok_or("resp")?;
        let msgs = wire::split(&r.token).ok_or("split")?;
        let (kind, value) = msgs[0].checksum().ok_or("checksum")?;
        assert_eq!((msgs[0].kind, msgs[0].seq, kind), (VERIFY, 7, CKSUM_AES256));
        assert_eq!(value, crate::rfc3961::checksum(&keys.negoex, USAGE_INITIATOR, &transcript));

        let (t4, done) = client.step(&resp(ACCEPT_COMPLETED, &[]))?;
        assert!(done && t4.is_empty());
        assert!(client.keys.as_ref() == Some(keys));
        Ok(true)
    }

    #[test]
    fn whole_conversation() {
        let k = SigningKey::from_bytes(&[1; 32]);
        assert_eq!(run(k.clone(), &k, false), Ok(true));
    }

    #[test]
    fn wrong_key_is_refused() {
        assert_eq!(run(SigningKey::from_bytes(&[1; 32]), &SigningKey::from_bytes(&[2; 32]), false), Ok(false));
    }

    #[test]
    fn bad_acceptor_verify_is_refused() {
        let k = SigningKey::from_bytes(&[1; 32]);
        assert!(run(k.clone(), &k, true).unwrap_err().contains("VERIFY checksum"));
    }
}
