//! SPNEGO (RFC 4178, DER) and NEGOEX (MS-NEGOEX) framing, the initiator's side.

/// 1.3.6.1.5.5.2
const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
/// 1.3.6.1.4.1.311.2.2.30
pub const NEGOEX_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e];

// ---- DER ----

fn len(n: usize, out: &mut Vec<u8>) {
    if n < 0x80 {
        out.push(n as u8);
    } else {
        let b = (n as u32).to_be_bytes();
        let skip = b.iter().take_while(|&&x| x == 0).count();
        out.push(0x80 | (4 - skip) as u8);
        out.extend_from_slice(&b[skip..]);
    }
}

pub(crate) fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    len(content.len(), &mut v);
    v.extend_from_slice(content);
    v
}

/// one TLV off the front: (tag, content, rest)
fn read(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, b) = b.split_first()?;
    let (&l, mut b) = b.split_first()?;
    let n = if l < 0x80 {
        l as usize
    } else {
        let k = (l & 0x7f) as usize;
        if k == 0 || k > 4 || b.len() < k {
            return None;
        }
        let n = b[..k].iter().fold(0usize, |a, &x| a << 8 | x as usize);
        b = &b[k..];
        n
    };
    if n > b.len() {
        return None;
    }
    Some((tag, &b[..n], &b[n..]))
}

/// The first token: NegTokenInit offering NEGOEX only, with its first message
pub fn neg_token_init(mech_token: &[u8]) -> Vec<u8> {
    let mech_types = tlv(0x30, &tlv(0x06, NEGOEX_OID));
    let mut init = tlv(0xa0, &mech_types);
    init.extend(tlv(0xa2, &tlv(0x04, mech_token)));
    let mut inner = tlv(0x06, SPNEGO_OID);
    inner.extend(tlv(0xa0, &tlv(0x30, &init)));
    tlv(0x60, &inner)
}

/// A later token: NegTokenResp with the mechanism's message (and a MIC, if any)
pub fn neg_token_resp(mech_token: &[u8], mic: Option<&[u8]>) -> Vec<u8> {
    let mut seq = Vec::new();
    if !mech_token.is_empty() {
        seq.extend(tlv(0xa2, &tlv(0x04, mech_token)));
    }
    if let Some(m) = mic {
        seq.extend(tlv(0xa3, &tlv(0x04, m)));
    }
    tlv(0xa1, &tlv(0x30, &seq))
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct NegTokenResp {
    pub state: Option<u8>,
    pub mech: Option<Vec<u8>>,
    pub token: Vec<u8>,
    pub mic: Option<Vec<u8>>,
}

pub const ACCEPT_COMPLETED: u8 = 0;
pub const ACCEPT_INCOMPLETE: u8 = 1;
pub const REJECT: u8 = 2;

pub fn parse_neg_token_resp(b: &[u8]) -> Option<NegTokenResp> {
    let (tag, body, _) = read(b)?;
    if tag != 0xa1 {
        return None;
    }
    let (tag, mut seq, _) = read(body)?;
    if tag != 0x30 {
        return None;
    }
    let mut r = NegTokenResp::default();
    while !seq.is_empty() {
        let (tag, field, rest) = read(seq)?;
        seq = rest;
        let (_, inner, _) = read(field)?;
        match tag {
            0xa0 => r.state = inner.first().copied(),
            0xa1 => r.mech = Some(inner.to_vec()),
            0xa2 => r.token = inner.to_vec(),
            0xa3 => r.mic = Some(inner.to_vec()),
            _ => {}
        }
    }
    Some(r)
}

/// The DER of the mechTypes list the initiator sent, what a mechListMIC covers
pub fn mech_types_der() -> Vec<u8> {
    tlv(0x30, &tlv(0x06, NEGOEX_OID))
}

// ---- NEGOEX ----

pub const SIGNATURE: u64 = 0x535458454f47454e; // "NEGOEXTS"
pub const HEADER_LEN: usize = 40;

pub const INITIATOR_NEGO: u32 = 0;
pub const ACCEPTOR_NEGO: u32 = 1;
pub const INITIATOR_META_DATA: u32 = 2;
pub const ACCEPTOR_META_DATA: u32 = 3;
pub const CHALLENGE: u32 = 4;
pub const AP_REQUEST: u32 = 5;
pub const VERIFY: u32 = 6;
pub const ALERT: u32 = 7;

/// key usages for VERIFY checksums: Windows' acceptor checksums with 23 (checked against MIT
/// krb5's krb5_c_make_checksum over a real transcript), so the initiator's is 25
pub const USAGE_INITIATOR: u32 = 25;
pub const USAGE_ACCEPTOR: u32 = 23;
/// hmac-sha1-96-aes256
pub const CKSUM_AES256: u32 = 16;

fn header(kind: u32, seq: u32, header_len: usize, total: usize, conv: &[u8; 16]) -> Vec<u8> {
    let mut h = Vec::with_capacity(total);
    h.extend_from_slice(&SIGNATURE.to_le_bytes());
    h.extend_from_slice(&kind.to_le_bytes());
    h.extend_from_slice(&seq.to_le_bytes());
    h.extend_from_slice(&(header_len as u32).to_le_bytes());
    h.extend_from_slice(&(total as u32).to_le_bytes());
    h.extend_from_slice(conv);
    h
}

pub fn nego(seq: u32, conv: &[u8; 16], random: &[u8; 32], scheme: &[u8; 16]) -> Vec<u8> {
    let hl = HEADER_LEN + 32 + 8 + 8 + 8;
    let mut m = header(INITIATOR_NEGO, seq, hl, hl + 16, conv);
    m.extend_from_slice(random);
    m.extend_from_slice(&0u64.to_le_bytes()); // protocol version 0
    m.extend_from_slice(&(hl as u32).to_le_bytes()); // auth schemes: offset
    m.extend_from_slice(&1u16.to_le_bytes()); // count
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes()); // extensions: none
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(&0u16.to_le_bytes());
    m.extend_from_slice(scheme);
    m
}

/// META_DATA, CHALLENGE or AP_REQUEST: a scheme and a byte vector
pub fn exchange(kind: u32, seq: u32, conv: &[u8; 16], scheme: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let hl = HEADER_LEN + 16 + 8;
    let mut m = header(kind, seq, hl, hl + data.len(), conv);
    m.extend_from_slice(scheme);
    m.extend_from_slice(&(hl as u32).to_le_bytes());
    m.extend_from_slice(&(data.len() as u32).to_le_bytes());
    m.extend_from_slice(data);
    m
}

pub fn verify(seq: u32, conv: &[u8; 16], scheme: &[u8; 16], checksum: &[u8]) -> Vec<u8> {
    // the checksum structure is padded to 24 bytes, as Windows sends it
    let hl = HEADER_LEN + 16 + 24;
    let mut m = header(VERIFY, seq, hl, hl + checksum.len(), conv);
    m.extend_from_slice(scheme);
    m.extend_from_slice(&20u32.to_le_bytes()); // checksum header length
    m.extend_from_slice(&1u32.to_le_bytes()); // scheme: RFC 3961
    m.extend_from_slice(&CKSUM_AES256.to_le_bytes());
    m.extend_from_slice(&(hl as u32).to_le_bytes());
    m.extend_from_slice(&(checksum.len() as u32).to_le_bytes());
    m.extend_from_slice(&0u32.to_le_bytes());
    m.extend_from_slice(checksum);
    m
}

/// One NEGOEX message as received
#[derive(Debug)]
pub struct Message<'a> {
    pub kind: u32,
    pub seq: u32,
    pub conv: [u8; 16],
    /// the whole message, for the transcript
    pub raw: &'a [u8],
}

impl<'a> Message<'a> {
    fn u32_at(&self, off: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.raw.get(off..off + 4)?.try_into().ok()?))
    }
    fn vector(&self, off: usize) -> Option<&'a [u8]> {
        let o = self.u32_at(off)? as usize;
        let n = self.u32_at(off + 4)? as usize;
        self.raw.get(o..o.checked_add(n)?)
    }
    /// the scheme of META_DATA, CHALLENGE, AP_REQUEST and VERIFY messages
    pub fn scheme(&self) -> Option<&'a [u8]> {
        self.raw.get(HEADER_LEN..HEADER_LEN + 16)
    }
    /// the byte vector of an exchange message
    pub fn exchange_data(&self) -> Option<&'a [u8]> {
        self.vector(HEADER_LEN + 16)
    }
    /// a VERIFY message's checksum type and value
    pub fn checksum(&self) -> Option<(u32, &'a [u8])> {
        let base = HEADER_LEN + 16;
        Some((self.u32_at(base + 8)?, self.vector(base + 12)?))
    }
}

/// The messages in a NEGOEX token, in order
pub fn split(mut b: &[u8]) -> Option<Vec<Message<'_>>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        if b.len() < HEADER_LEN || u64::from_le_bytes(b[..8].try_into().ok()?) != SIGNATURE {
            return None;
        }
        let total = u32::from_le_bytes(b[20..24].try_into().ok()?) as usize;
        if total < HEADER_LEN || total > b.len() {
            return None;
        }
        out.push(Message {
            kind: u32::from_le_bytes(b[8..12].try_into().ok()?),
            seq: u32::from_le_bytes(b[12..16].try_into().ok()?),
            conv: b[24..40].try_into().ok()?,
            raw: &b[..total],
        });
        b = &b[total..];
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_matches_windows() {
        // the head of what Windows' own client sent, with the probe's scheme
        let t = neg_token_init(&[0xaa; 0xbe]);
        assert_eq!(&t[..4], &[0x60, 0x81, 0xe2, 0x06]);
    }

    #[test]
    fn resp_round_trip() {
        let mut seq = tlv(0xa0, &tlv(0x0a, &[1]));
        seq.extend(tlv(0xa1, &tlv(0x06, NEGOEX_OID)));
        seq.extend(tlv(0xa2, &tlv(0x04, b"tok")));
        let r = parse_neg_token_resp(&tlv(0xa1, &tlv(0x30, &seq))).unwrap();
        assert_eq!(r.state, Some(ACCEPT_INCOMPLETE));
        assert_eq!(r.token, b"tok");
        assert_eq!(r.mech.as_deref(), Some(NEGOEX_OID));
        let back = parse_neg_token_resp(&neg_token_resp(b"x", Some(b"m"))).unwrap();
        assert_eq!((back.token, back.mic), (b"x".to_vec(), Some(b"m".to_vec())));
    }

    #[test]
    fn negoex_round_trip() {
        let conv = [5; 16];
        let mut t = nego(0, &conv, &[1; 32], &[2; 16]);
        assert_eq!(t.len(), 112);
        t.extend(exchange(AP_REQUEST, 1, &conv, &[2; 16], b"hello"));
        t.extend(verify(2, &conv, &[2; 16], &[3; 12]));
        let m = split(&t).unwrap();
        assert_eq!(m.iter().map(|m| m.kind).collect::<Vec<_>>(), [INITIATOR_NEGO, AP_REQUEST, VERIFY]);
        assert_eq!(m[1].exchange_data(), Some(&b"hello"[..]));
        assert_eq!(m[2].checksum(), Some((CKSUM_AES256, &[3u8; 12][..])));
        assert!(split(&t[..50]).is_none());
    }
}
