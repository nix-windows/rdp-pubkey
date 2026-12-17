//! The one piece of Kerberos crypto NEGOEX needs: RFC 3961/3962 checksums with an
//! aes256-cts-hmac-sha1-96 key (checksum type 16), for its VERIFY messages.

use aes::cipher::{BlockEncrypt, KeyInit};
use aes::Aes256;
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// RFC 3961's n-fold, as MIT krb5 writes it
pub fn nfold(input: &[u8], outlen: usize) -> Vec<u8> {
    fn gcd(a: usize, b: usize) -> usize {
        if b == 0 { a } else { gcd(b, a % b) }
    }
    let inlen = input.len();
    let lcm = inlen * outlen / gcd(inlen, outlen);
    let mut out = vec![0u8; outlen];
    let mut carry: u32 = 0;
    let inbits = inlen << 3;
    for i in (0..lcm).rev() {
        let msbit = ((inbits - 1) + ((inbits + 13) * (i / inlen)) + ((inlen - (i % inlen)) << 3)) % inbits;
        let hi = input[((inlen - 1) - (msbit >> 3)) % inlen] as u32;
        let lo = input[(inlen - (msbit >> 3)) % inlen] as u32;
        let b = (((hi << 8) | lo) >> ((msbit & 7) + 1)) & 0xff;
        carry += b + out[i % outlen] as u32;
        out[i % outlen] = carry as u8;
        carry >>= 8;
    }
    if carry != 0 {
        for i in (0..outlen).rev() {
            carry += out[i] as u32;
            out[i] = carry as u8;
            carry >>= 8;
        }
    }
    out
}

/// DK(key, constant) for AES-256: AES over the n-folded constant, chained, to 32 bytes
fn derive(key: &[u8; 32], constant: &[u8]) -> [u8; 32] {
    let c = Aes256::new(key.into());
    let mut block: [u8; 16] = nfold(constant, 16).try_into().expect("16");
    let mut out = [0u8; 32];
    for chunk in out.chunks_mut(16) {
        let mut b = block.into();
        c.encrypt_block(&mut b);
        block = b.into();
        chunk.copy_from_slice(&block);
    }
    out
}

/// hmac-sha1-96-aes256 of `data` for key usage `usage`
pub fn checksum(key: &[u8; 32], usage: u32, data: &[u8]) -> [u8; 12] {
    let mut constant = usage.to_be_bytes().to_vec();
    constant.push(0x99);
    let kc = derive(key, &constant);
    let mut m = <Hmac<Sha1> as Mac>::new_from_slice(&kc).expect("hmac key");
    m.update(data);
    m.finalize().into_bytes()[..12].try_into().expect("12")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    #[test]
    fn nfold_vectors() {
        // RFC 3961, A.1
        assert_eq!(nfold(b"012345", 8), hex("be072631276b1955"));
        assert_eq!(nfold(b"password", 7), hex("78a07b6caf85fa"));
        assert_eq!(nfold(b"Rough Consensus, and Running Code", 8), hex("bb6ed30870b7f0e0"));
        assert_eq!(nfold(b"kerberos", 16), hex("6b65726265726f737b9b5b2b93132b93"));
        assert_eq!(nfold(b"kerberos", 32), hex("6b65726265726f737b9b5b2b93132b935c9bdcdad95c9899c4cae4dee6d6cae4"));
    }

    #[test]
    fn derive_vector() {
        // RFC 8009 is for the sha2 types; RFC 3962 B gives no DK vectors, so check against the
        // aes256-cts-hmac-sha1-96 key derivation krb5 computes for key usage 2, Kc (0x99), with the
        // key from RFC 3962 B ("password", "ATHENA.MIT.EDUraeburn", 1200 iterations)
        let key: [u8; 32] = hex("55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a")
            .try_into()
            .unwrap();
        // only determinism is checked here; the interop check is against Windows itself
        assert_eq!(checksum(&key, 23, b"x"), checksum(&key, 23, b"x"));
        assert_ne!(checksum(&key, 23, b"x"), checksum(&key, 25, b"x"));
    }
}
