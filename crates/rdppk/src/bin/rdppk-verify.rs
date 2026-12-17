//! rdppk-verify <authorized_keys> <user> <host> <token>: the server side's check, without the
//! clock or the replay cache, for testing the token format against the client anywhere
use std::process::exit;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        eprintln!("usage: {} <authorized_keys> <user> <host> <token>", a[0]);
        exit(2);
    }
    let keys = std::fs::read(&a[1]).unwrap_or_else(|e| {
        eprintln!("{}: {e}", a[1]);
        exit(2)
    });
    let Some(tok) = rdppk::Token::decode(a[4].as_bytes()) else {
        eprintln!("bad token");
        exit(1)
    };
    let Some(msg) = rdppk::message(&a[2], &a[3], &tok) else {
        eprintln!("names too long");
        exit(1)
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let line = rdppk::verify_authorized(&keys, &msg, &tok);
    println!("skew {}s, line {}", now as i64 - tok.time as i64, line.map(|l| l as i64).unwrap_or(-1));
    exit(if line.is_some() { 0 } else { 1 })
}
