//! SSH wire format and base64, over untrusted bytes

/// A reader over SSH wire-format data: every getter checks the length it needs
#[derive(Clone, Copy)]
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn u8(&mut self) -> Option<u8> {
        let (&b, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(b)
    }

    pub fn u32(&mut self) -> Option<u32> {
        let (head, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*head))
    }

    pub fn string(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.u32()?).ok()?;
        if len > self.0.len() {
            return None;
        }
        let (s, rest) = self.0.split_at(len);
        self.0 = rest;
        Some(s)
    }

    pub fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.0.len() {
            return None;
        }
        let (s, rest) = self.0.split_at(n);
        self.0 = rest;
        Some(s)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn b64val(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    } as u32)
}

/// base64, both alphabets, padding optional (decoding stops at the first `=`), at most `cap`
/// bytes out
pub fn b64decode(input: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3 / 4).min(cap));
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in input {
        if c == b'=' {
            break;
        }
        acc = (acc << 6 | b64val(c)?) & 0xffffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            if out.len() >= cap {
                return None;
            }
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// base64, standard alphabet with padding (what authorized_keys holds); for tests
#[cfg(test)]
pub fn b64encode_std(input: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64() {
        assert_eq!(b64decode(b"aGVsbG8", 100).unwrap(), b"hello");
        assert_eq!(b64decode(b"aGVsbG8=", 100).unwrap(), b"hello");
        assert_eq!(b64decode(b"-_-_", 100).unwrap(), [0xfb, 0xff, 0xbf]);
        assert_eq!(b64decode(b"+/+/", 100).unwrap(), [0xfb, 0xff, 0xbf]);
        assert!(b64decode(b"aGVsbG8", 4).is_none());
        assert!(b64decode(b"a b", 100).is_none());
    }

    #[test]
    fn reader() {
        let mut r = Reader(&[0, 0, 0, 2, b'h', b'i', 7]);
        assert_eq!(r.string(), Some(&b"hi"[..]));
        assert_eq!(r.u8(), Some(7));
        assert!(r.is_empty());
        assert_eq!(r.u8(), None);
        assert_eq!(Reader(&[0, 0, 0, 9, 1]).string(), None);
        assert_eq!(Reader(&[0xff, 0xff, 0xff, 0xff]).string(), None);
    }
}
