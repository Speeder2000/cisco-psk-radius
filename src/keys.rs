// SPDX-License-Identifier: MIT
//! The master key and the keys derived from it.
//!
//! Both nodes share one 32-byte master key. From it, HKDF-SHA256 derives:
//! - the AES-256-GCM key that encrypts passphrases at rest and in snapshots,
//! - the bearer token a replica presents to fetch snapshots,
//! - the HMAC key that signs snapshots, so a replica only applies data the
//!   primary produced, even over an unverified TLS connection.

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, Payload};
use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::path::Path;

use crate::config::{Config, Role};

const AAD: &[u8] = b"cisco-psk-passphrase-v1";

pub struct Keys {
    master: [u8; 32],
    enc: Aes256Gcm,
    sync_token: String,
    sync_sign: [u8; 32],
}

pub fn generate_master_key() -> String {
    B64.encode(rand::random::<[u8; 32]>())
}

pub fn decode_master(s: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(s.trim())
        .context("master key is not valid base64")?;
    raw.try_into()
        .map_err(|v: Vec<u8>| anyhow!("master key must be 32 bytes, got {}", v.len()))
}

impl Keys {
    pub fn from_master(master: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(None, master);
        let mut enc = [0u8; 32];
        let mut token = [0u8; 32];
        let mut sign = [0u8; 32];
        hk.expand(b"cisco-psk/passphrase-encryption", &mut enc)
            .expect("HKDF length");
        hk.expand(b"cisco-psk/sync-auth", &mut token)
            .expect("HKDF length");
        hk.expand(b"cisco-psk/sync-signature", &mut sign)
            .expect("HKDF length");
        Self {
            master: *master,
            enc: Aes256Gcm::new(&enc.into()),
            sync_token: hex::encode(token),
            sync_sign: sign,
        }
    }

    /// Loads the master key from `<data>/master.key`.
    ///
    /// CISCO_PSK_MASTER_KEY, if set, is written to that file on first start (so the
    /// variable can then be removed from the container settings). A primary with
    /// neither generates a key. A replica without a key waits for one first (see keysetup.rs).
    pub fn load(cfg: &Config) -> Result<Self> {
        let path = master_key_path(cfg);
        let from_file = if path.exists() {
            let s = std::fs::read_to_string(&path)
                .with_context(|| format!("reading {}", path.display()))?;
            Some(decode_master(&s).with_context(|| path.display().to_string())?)
        } else {
            None
        };
        if let Some(k) = &cfg.master_key {
            let from_env = decode_master(k).context("CISCO_PSK_MASTER_KEY")?;
            match from_file {
                Some(f) if f != from_env => bail!(
                    "CISCO_PSK_MASTER_KEY differs from {}: remove the variable (the file is used) or delete the file",
                    path.display()
                ),
                Some(_) => tracing::warn!(
                    "CISCO_PSK_MASTER_KEY is stored in {}; remove the variable from the container settings",
                    path.display()
                ),
                None => {
                    write_private(&path, &B64.encode(from_env))?;
                    tracing::warn!(
                        "saved CISCO_PSK_MASTER_KEY to {}; remove the variable from the container settings",
                        path.display()
                    );
                }
            }
            return Ok(Self::from_master(&from_env));
        }
        if let Some(k) = from_file {
            return Ok(Self::from_master(&k));
        }
        if cfg.role == Role::Replica {
            bail!(
                "this replica has no master key: enter the primary's key in this node's web UI, or copy master.key into the data folder"
            );
        }
        let key = generate_master_key();
        write_private(&path, &key)?;
        tracing::warn!(path = %path.display(), "generated a new master key; back up the data folder");
        Ok(Self::from_master(&decode_master(&key)?))
    }

    pub fn master_b64(&self) -> String {
        B64.encode(self.master)
    }

    pub fn seal(&self, passphrase: &str) -> String {
        let nonce: [u8; 12] = rand::random();
        let ct = self
            .enc
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: passphrase.as_bytes(),
                    aad: AAD,
                },
            )
            .expect("AES-GCM encryption cannot fail for short inputs");
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        B64.encode(out)
    }

    pub fn open(&self, sealed: &str) -> Result<String> {
        let raw = B64
            .decode(sealed)
            .context("sealed passphrase is not base64")?;
        if raw.len() < 12 + 16 {
            bail!("sealed passphrase too short");
        }
        let (nonce, ct) = raw.split_at(12);
        let nonce: [u8; 12] = nonce.try_into().expect("split at 12");
        let pt = self
            .enc
            .decrypt(&nonce.into(), Payload { msg: ct, aad: AAD })
            .map_err(|_| anyhow!("cannot decrypt passphrase: wrong master key?"))?;
        String::from_utf8(pt).context("decrypted passphrase is not UTF-8")
    }

    pub fn sync_token(&self) -> &str {
        &self.sync_token
    }

    pub fn sign(&self, body: &[u8]) -> String {
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.sync_sign).expect("HMAC key");
        m.update(body);
        hex::encode(m.finalize().into_bytes())
    }

    pub fn verify(&self, body: &[u8], signature_hex: &str) -> bool {
        let Ok(sig) = hex::decode(signature_hex) else {
            return false;
        };
        let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&self.sync_sign).expect("HMAC key");
        m.update(body);
        m.verify_slice(&sig).is_ok()
    }
}

pub fn master_key_path(cfg: &Config) -> std::path::PathBuf {
    cfg.data_dir.join("master.key")
}

pub fn write_private(path: &Path, contents: &str) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    f.write_all(contents.as_bytes())?;
    f.write_all(b"\n")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_key_separation() {
        let a = Keys::from_master(&[1u8; 32]);
        let b = Keys::from_master(&[2u8; 32]);
        let sealed = a.seal("correct horse battery");
        assert_ne!(sealed, a.seal("correct horse battery"), "random nonce");
        assert_eq!(a.open(&sealed).unwrap(), "correct horse battery");
        assert!(b.open(&sealed).is_err());

        let sig = a.sign(b"body");
        assert!(a.verify(b"body", &sig));
        assert!(!a.verify(b"bodx", &sig));
        assert!(!b.verify(b"body", &sig));
        assert_ne!(a.sync_token(), b.sync_token());
    }

    #[test]
    fn master_key_format() {
        let k = generate_master_key();
        assert_eq!(decode_master(&k).unwrap().len(), 32);
        assert!(decode_master("dG9vIHNob3J0").is_err());
    }
}
