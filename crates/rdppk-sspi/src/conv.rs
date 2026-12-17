//! The initiator's conversation: SPNEGO around NEGOEX around the rdppk mechanism.
//!
//! ```text
//! → NegTokenInit [NEGOEX]: INITIATOR_NEGO, INITIATOR_META_DATA, AP_REQUEST(hello)
//! ← NegTokenResp: ACCEPTOR_NEGO, ACCEPTOR_META_DATA, CHALLENGE(challenge)
//! → NegTokenResp: AP_REQUEST(proof), VERIFY(initiator checksum)
//! ← NegTokenResp accept-completed: VERIFY(acceptor checksum)
//! ```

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
                    if let Some(d) = std::env::var_os("RDPPK_DUMP") {
                        let d = std::path::PathBuf::from(d);
                        let _ = std::fs::write(d.join("key"), keys.negoex);
                        let _ = std::fs::write(d.join("transcript"), &self.transcript);
                        let _ = std::fs::write(d.join("verify"), m.raw);
                    }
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
                // Windows takes the initiator's VERIFY only once it has the key itself, after its
                // AcceptLsaModeContext of the proof: so it goes with the next message, not this one
                if std::env::var_os("RDPPK_EARLY_VERIFY").is_some() {
                    let ck = checksum(&self.keys.as_ref().expect("keys").negoex, USAGE_INITIATOR, &self.transcript);
                    self.send(&mut out, wire::verify(seq + 1, &conv, &AUTH_SCHEME, &ck));
                }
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
                if std::env::var_os("RDPPK_EARLY_VERIFY").is_none() {
                    let (seq, conv) = (self.seq, self.conv);
                    let ck = checksum(&self.keys.as_ref().expect("keys").negoex, USAGE_INITIATOR, &self.transcript);
                    self.send(&mut out, wire::verify(seq, &conv, &AUTH_SCHEME, &ck));
                }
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
