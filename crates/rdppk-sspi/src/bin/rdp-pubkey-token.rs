//! Make a one-time rdp-pubkey logon token: an SSHSIG signature, by ssh-agent ($SSH_AUTH_SOCK, so
//! security keys too), over the user, the Windows machine's computer name, the time and a random
//! nonce. The token is what the RDP client sends as the password.
//!
//!     rdp-pubkey-token -u <user> -H <computer name> -k <public key file, the key in ssh-agent>
//!
//! (`-k` may name the private key: its `.pub` beside it is used.)

#[cfg(not(unix))]
fn main() {
    eprintln!("rdp-pubkey-token runs on Unix only (ssh-agent)");
    std::process::exit(2);
}

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    token::main()
}

#[cfg(unix)]
mod token {
    use std::process::ExitCode;
    use std::time::{SystemTime, UNIX_EPOCH};

    use rdppk::{Token, NONCE_LEN, TOKEN_PREFIX};
    use rdppk_sspi::agent;

    const USAGE: &str = "usage: rdp-pubkey-token -u <user> -H <computer name> -k <public key file>";

    /// base64url, unpadded
    fn b64url(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for c in b.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &x)| n | (x as u32) << (16 - 8 * i));
            for i in 0..=c.len() {
                out.push(A[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }

    /// The token for a signed `tok`: version 1, time, nonce, signature
    fn encode(tok: &Token) -> String {
        let mut raw = vec![1u8];
        raw.extend_from_slice(&tok.time.to_be_bytes());
        raw.extend_from_slice(&tok.nonce);
        raw.extend_from_slice(&tok.sig);
        format!("{TOKEN_PREFIX}{}", b64url(&raw))
    }

    fn run() -> Result<String, String> {
        let (mut user, mut host, mut key) = (None, None, None);
        let mut args = std::env::args().skip(1);
        while let Some(a) = args.next() {
            let slot = match a.as_str() {
                "-u" | "--user" => &mut user,
                "-H" | "--host" => &mut host,
                "-k" | "--key" => &mut key,
                _ => return Err(USAGE.into()),
            };
            *slot = Some(args.next().ok_or(USAGE)?);
        }
        let (user, host, key) = (user.ok_or(USAGE)?, host.ok_or(USAGE)?, key.ok_or(USAGE)?);
        let pubkey = format!("{key}.pub");
        let key = if std::path::Path::new(&pubkey).exists() {
            pubkey
        } else {
            key
        };
        // agent::sign picks the key by RDPPK_KEY
        std::env::set_var("RDPPK_KEY", &key);

        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?
            .as_secs();
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|e| format!("random: {e}"))?;
        let mut tok = Token {
            time,
            nonce,
            sig: vec![],
        };
        let msg = rdppk::message(&user, &host, &tok).ok_or("user or host name too long")?;
        tok.sig = agent::sign(&msg)?;
        let token = encode(&tok);
        if token.len() > 255 {
            return Err(format!(
            "token is {} characters, over RDP's 255 for a password; use an ed25519 or ecdsa key",
            token.len()
        ));
        }
        Ok(token)
    }

    pub fn main() -> ExitCode {
        match run() {
            Ok(t) => {
                println!("{t}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("rdp-pubkey-token: {e}");
                ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn roundtrip() {
            let tok = Token {
                time: 1700000000,
                nonce: [0xab; NONCE_LEN],
                sig: b"\0\0\0\x01x\0\0\0\x03abcde".to_vec(),
            };
            for n in 0..3 {
                let mut t = tok.clone();
                t.sig.truncate(t.sig.len() - n);
                assert_eq!(Token::decode(encode(&t).as_bytes()), Some(t));
            }
            assert_eq!(b64url(b"\xfb\xff"), "-_8");
        }
    }
}
