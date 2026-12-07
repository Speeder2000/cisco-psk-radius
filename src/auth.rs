// SPDX-License-Identifier: MIT
//! Web admin accounts: argon2id password hashes in the database, sessions in
//! memory, and a one-time setup code (printed in the container log) that
//! guards creating the first account.

use anyhow::{Result, anyhow};
use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;

use crate::store::now;

pub const SESSION_COOKIE: &str = "cisco_psk_session";
pub const SESSION_TTL_SECS: i64 = 12 * 3600;
pub const MIN_PASSWORD_LEN: usize = 10;

const MAX_FAILURES: u32 = 5;
const FAILURE_WINDOW_SECS: i64 = 300;

pub fn hash_password(password: &str) -> Result<String> {
    let salt: [u8; 16] = rand::random();
    let hash: PasswordHash = Argon2::default()
        .hash_password_with_salt(password.as_bytes(), &salt)
        .map_err(|e| anyhow!("hashing: {e}"))?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    PasswordHash::new(hash).is_ok_and(|h| {
        Argon2::default()
            .verify_password(password.as_bytes(), &h)
            .is_ok()
    })
}

pub fn check_new_password(p: &str) -> Result<(), String> {
    if p.chars().count() < MIN_PASSWORD_LEN {
        return Err(format!(
            "password must be at least {MIN_PASSWORD_LEN} characters"
        ));
    }
    if p.len() > 256 {
        return Err("password is too long".into());
    }
    Ok(())
}

pub fn valid_username(u: &str) -> bool {
    (1..=32).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-@".contains(&b))
}

pub struct Session {
    pub user: String,
    expires_at: i64,
}

#[derive(Default)]
pub struct Sessions {
    // Keyed by SHA-256 of the cookie value, so a memory dump does not reveal usable tokens.
    by_hash: HashMap<[u8; 32], Session>,
}

fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

impl Sessions {
    pub fn create(&mut self, user: &str) -> String {
        let t = now();
        self.by_hash.retain(|_, s| s.expires_at > t);
        let token = hex::encode(rand::random::<[u8; 32]>());
        self.by_hash.insert(
            token_hash(&token),
            Session {
                user: user.to_string(),
                expires_at: t + SESSION_TTL_SECS,
            },
        );
        token
    }

    /// The session's user, extending its lifetime (sliding expiry).
    pub fn touch(&mut self, token: &str) -> Option<String> {
        let t = now();
        let s = self.by_hash.get_mut(&token_hash(token))?;
        if s.expires_at <= t {
            self.by_hash.remove(&token_hash(token));
            return None;
        }
        s.expires_at = t + SESSION_TTL_SECS;
        Some(s.user.clone())
    }

    pub fn remove(&mut self, token: &str) {
        self.by_hash.remove(&token_hash(token));
    }

    /// Ends every session of `user` except `keep`.
    pub fn revoke_user(&mut self, user: &str, keep: Option<&str>) {
        let keep = keep.map(token_hash);
        self.by_hash
            .retain(|h, s| s.user != user || Some(*h) == keep);
    }
}

/// Failed logins per client address; blocks an address after repeated failures.
#[derive(Default)]
pub struct Throttle {
    failures: HashMap<IpAddr, (u32, i64)>,
}

impl Throttle {
    pub fn blocked(&mut self, ip: IpAddr) -> bool {
        let t = now();
        self.failures
            .retain(|_, (_, first)| t - *first < FAILURE_WINDOW_SECS);
        self.failures
            .get(&ip)
            .is_some_and(|(n, _)| *n >= MAX_FAILURES)
    }

    pub fn fail(&mut self, ip: IpAddr) {
        let t = now();
        let e = self.failures.entry(ip).or_insert((0, t));
        e.0 += 1;
    }

    pub fn clear(&mut self, ip: IpAddr) {
        self.failures.remove(&ip);
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A short code for first-time setup: 80 bits, shown as XXXX-XXXX-XXXX-XXXX.
pub fn new_setup_code() -> String {
    let raw: [u8; 16] = rand::random();
    let chars: Vec<char> = raw
        .iter()
        .map(|b| CROCKFORD[(b & 31) as usize] as char)
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// Uppercase, drop separators, and map look-alikes (O→0, I/L→1).
fn normalize_code(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, '-' | ' '))
        .map(|c| match c.to_ascii_uppercase() {
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        })
        .collect()
}

pub fn setup_code_matches(expected: &str, given: &str) -> bool {
    let (a, b) = (normalize_code(expected), normalize_code(given));
    a.len() == b.len() && subtle::ConstantTimeEq::ct_eq(a.as_bytes(), b.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_hashing() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("correct horse batterx", &h));
        assert!(!verify_password("x", "not a hash"));
        assert!(check_new_password("short").is_err());
        assert!(check_new_password("long enough!").is_ok());
    }

    #[test]
    fn sessions_and_throttle() {
        let mut s = Sessions::default();
        let a = s.create("admin");
        let b = s.create("admin");
        assert_eq!(s.touch(&a).as_deref(), Some("admin"));
        s.revoke_user("admin", Some(&a));
        assert!(s.touch(&b).is_none());
        assert!(s.touch(&a).is_some());
        s.remove(&a);
        assert!(s.touch(&a).is_none());

        let mut t = Throttle::default();
        let ip: IpAddr = "10.0.0.9".parse().unwrap();
        for _ in 0..MAX_FAILURES {
            assert!(!t.blocked(ip));
            t.fail(ip);
        }
        assert!(t.blocked(ip));
        t.clear(ip);
        assert!(!t.blocked(ip));
    }

    #[test]
    fn setup_code_compare() {
        let c = new_setup_code();
        assert!(setup_code_matches(&c, &c.to_lowercase()));
        assert!(!setup_code_matches(&c, "0000-0000-0000-0000"));
        assert!(setup_code_matches("0A1B-1111", "oa1b 1lI1"));
        assert_eq!(c.len(), 19);
    }
}
