// SPDX-License-Identifier: MIT
//! Shared runtime state: the in-memory candidate set, recent auth events and sync status.
//!
//! The PMK depends only on (passphrase, SSID), so it is derived once when a PSK
//! is loaded and cached here. A request then costs one HMAC-SHA1 PRF block plus
//! one MIC per candidate (microseconds) instead of 4096 PBKDF2 rounds each.

use anyhow::Result;
use rayon::prelude::*;
use serde::Serialize;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};

use crate::auth::{Sessions, Throttle};
use crate::config::{Config, RadiusClient, Role, lookup_secret, parse_net};
use crate::keys::Keys;
use crate::store::{Store, now};
use crate::wpa::{Handshake, Pmk, derive_pmk};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "type", content = "value", rename_all = "lowercase")]
pub enum Segment {
    None,
    Vlan(String),
    Udn(String),
}

impl Segment {
    pub fn from_db(t: &str, v: &str) -> Self {
        match t {
            "vlan" => Segment::Vlan(v.to_string()),
            "udn" => Segment::Udn(v.to_string()),
            _ => Segment::None,
        }
    }
}

pub struct Candidate {
    pub psk_id: i64,
    pub label: String,
    pub passphrase: String,
    pub pmk: Pmk,
    pub segment: Segment,
    pub valid_from: i64,
    pub expire_at: Option<i64>,
}

impl Candidate {
    pub fn valid_at(&self, t: i64) -> bool {
        self.valid_from <= t && self.expire_at.is_none_or(|e| e > t)
    }
}

#[derive(Default)]
pub struct Candidates {
    pub by_ssid: HashMap<String, Vec<Arc<Candidate>>>,
    /// Controllers allowed to send RADIUS, with their decrypted shared secrets.
    pub clients: Vec<RadiusClient>,
    pub db_id: String,
    pub revision: i64,
    pub decrypt_errors: usize,
}

impl Candidates {
    pub fn count(&self) -> usize {
        self.by_ssid.values().map(Vec::len).sum()
    }

    /// The enabled, currently valid PSK of `ssid` that reproduces the client's MIC.
    pub fn find(&self, ssid: &str, hs: &Handshake, t: i64) -> Option<Arc<Candidate>> {
        let list = self.by_ssid.get(ssid)?;
        if list.len() < 32 {
            list.iter()
                .find(|c| c.valid_at(t) && hs.matches(&c.pmk))
                .cloned()
        } else {
            list.par_iter()
                .find_any(|c| c.valid_at(t) && hs.matches(&c.pmk))
                .cloned()
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AuthEvent {
    pub at: i64,
    pub nas: String,
    pub client_mac: String,
    pub ssid: String,
    pub result: &'static str,
    pub psk: Option<String>,
    pub segment: Option<Segment>,
    pub reason: String,
    pub micros: u64,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncStatus {
    pub last_attempt: Option<i64>,
    pub last_success: Option<i64>,
    pub last_change: Option<i64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ReplicaSeen {
    pub node: String,
    pub addr: String,
    pub at: i64,
    pub revision: i64,
}

pub struct Shared {
    pub cfg: Config,
    pub store: Store,
    pub keys: Keys,
    pub candidates: RwLock<Arc<Candidates>>,
    reload_lock: Mutex<()>,
    pub events: Mutex<VecDeque<AuthEvent>>,
    pub radius_up: AtomicBool,
    pub sync: Mutex<SyncStatus>,
    pub replicas: Mutex<HashMap<String, ReplicaSeen>>,
    pub started_at: i64,
    pub sessions: Mutex<Sessions>,
    pub throttle: Mutex<Throttle>,
    /// Present while no admin account exists (primary only).
    pub setup_code: Mutex<Option<String>>,
}

const MAX_EVENTS: usize = 500;

impl Shared {
    pub fn new(cfg: Config, store: Store, keys: Keys) -> Self {
        Self {
            cfg,
            store,
            keys,
            candidates: RwLock::new(Arc::new(Candidates::default())),
            reload_lock: Mutex::new(()),
            events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS)),
            radius_up: AtomicBool::new(false),
            sync: Mutex::new(SyncStatus::default()),
            replicas: Mutex::new(HashMap::new()),
            started_at: now(),
            sessions: Mutex::new(Sessions::default()),
            throttle: Mutex::new(Throttle::default()),
            setup_code: Mutex::new(None),
        }
    }

    /// The shared secret for a RADIUS source address, if it is an allowed controller.
    pub fn client_secret(&self, ip: std::net::IpAddr) -> Option<Vec<u8>> {
        lookup_secret(&self.candidates().clients, ip).map(<[u8]>::to_vec)
    }

    /// First-start work on a primary: imports controllers and the first admin from
    /// the optional EASYPSK_* variables, or prints a setup code for the web UI.
    pub fn bootstrap(&self) -> Result<()> {
        if self.cfg.role != Role::Primary {
            if self.cfg.bootstrap_admin_password.is_some() || !self.cfg.bootstrap_clients.is_empty()
            {
                tracing::warn!(
                    "EASYPSK_ADMIN_PASSWORD and EASYPSK_RADIUS_* are ignored on a replica: accounts and controllers come from the primary; remove them"
                );
            }
            return Ok(());
        }
        if !self.cfg.bootstrap_clients.is_empty() {
            if self.store.clients()?.is_empty() {
                for c in &self.cfg.bootstrap_clients {
                    let secret = String::from_utf8_lossy(&c.secret);
                    self.store.insert_client(
                        &c.net.to_string(),
                        &self.keys.seal(&secret),
                        "imported from EASYPSK_RADIUS_CLIENTS",
                    )?;
                }
                tracing::warn!(
                    count = self.cfg.bootstrap_clients.len(),
                    "imported controllers from EASYPSK_RADIUS_CLIENTS/SECRET into the database; manage them in the web UI and remove the variables"
                );
            } else {
                tracing::warn!(
                    "EASYPSK_RADIUS_CLIENTS/SECRET are ignored: controllers are managed in the web UI; remove the variables"
                );
            }
        }
        if self.store.admins()?.is_empty() {
            if let Some(pw) = &self.cfg.bootstrap_admin_password {
                crate::auth::check_new_password(pw).map_err(anyhow::Error::msg)?;
                self.store.create_first_admin(
                    &self.cfg.bootstrap_admin_user,
                    &crate::auth::hash_password(pw)?,
                )?;
                tracing::warn!(user = %self.cfg.bootstrap_admin_user, "created the web admin from EASYPSK_ADMIN_PASSWORD; remove the variable (change the password in the web UI)");
            } else {
                let code = crate::auth::new_setup_code();
                tracing::warn!("no web admin yet: open the web UI and enter setup code {code}");
                *self.setup_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
            }
        } else if self.cfg.bootstrap_admin_password.is_some() {
            tracing::warn!(
                "EASYPSK_ADMIN_PASSWORD is ignored: the admin account is in the database; remove the variable"
            );
        }
        if self.store.clients()?.is_empty() {
            tracing::warn!("no RADIUS controllers configured yet: add your WLC in the web UI");
        }
        Ok(())
    }

    pub fn candidates(&self) -> Arc<Candidates> {
        self.candidates
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Rebuilds the candidate set from the database. Blocking: PBKDF2 runs for
    /// passphrases not already cached, in parallel. Call via `spawn_blocking`.
    pub fn reload(&self) -> Result<()> {
        let _guard = self.reload_lock.lock().unwrap_or_else(|e| e.into_inner());
        let (db_id, revision) = self.store.version()?;
        let ssids: HashMap<i64, String> = self
            .store
            .ssids()?
            .into_iter()
            .map(|s| (s.id, s.name))
            .collect();
        let old = self.candidates();
        let mut cached: HashMap<(&str, &str), Pmk> = HashMap::new();
        for (ssid, list) in &old.by_ssid {
            for c in list {
                cached.insert((ssid.as_str(), c.passphrase.as_str()), c.pmk);
            }
        }

        let mut decrypt_errors = 0;
        let mut pending = Vec::new();
        for row in self.store.psks()?.into_iter().filter(|r| r.enabled) {
            let Some(ssid) = ssids.get(&row.ssid_id) else {
                continue;
            };
            match self.keys.open(&row.passphrase_enc) {
                Ok(pass) => pending.push((ssid.clone(), pass, row)),
                Err(e) => {
                    decrypt_errors += 1;
                    tracing::error!(psk_id = row.id, label = %row.label, "skipping PSK: {e:#}");
                }
            }
        }

        let derived: Vec<(String, Candidate)> = pending
            .into_par_iter()
            .map(|(ssid, pass, row)| {
                let pmk = cached
                    .get(&(ssid.as_str(), pass.as_str()))
                    .copied()
                    .unwrap_or_else(|| derive_pmk(&pass, ssid.as_bytes()));
                let c = Candidate {
                    psk_id: row.id,
                    label: row.label,
                    passphrase: pass,
                    pmk,
                    segment: Segment::from_db(&row.seg_type, &row.seg_value),
                    valid_from: row.valid_from,
                    expire_at: row.expire_at,
                };
                (ssid, c)
            })
            .collect();

        let mut by_ssid: HashMap<String, Vec<Arc<Candidate>>> = HashMap::new();
        for (ssid, c) in derived {
            by_ssid.entry(ssid).or_default().push(Arc::new(c));
        }
        let mut clients = Vec::new();
        for c in self.store.clients()? {
            match (parse_net(&c.cidr), self.keys.open(&c.secret_enc)) {
                (Ok(net), Ok(secret)) => clients.push(RadiusClient {
                    net,
                    secret: secret.into_bytes(),
                }),
                (Err(e), _) | (_, Err(e)) => {
                    decrypt_errors += 1;
                    tracing::error!(controller = %c.cidr, "skipping controller: {e:#}");
                }
            }
        }
        let next = Candidates {
            by_ssid,
            clients,
            db_id,
            revision,
            decrypt_errors,
        };
        tracing::info!(
            revision,
            psks = next.count(),
            controllers = next.clients.len(),
            "loaded PSKs"
        );
        *self.candidates.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(next);
        Ok(())
    }

    pub async fn reload_async(self: &Arc<Self>) -> Result<()> {
        let me = self.clone();
        tokio::task::spawn_blocking(move || me.reload()).await?
    }

    pub fn record(&self, e: AuthEvent) {
        let mut ev = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if ev.len() == MAX_EVENTS {
            ev.pop_back();
        }
        ev.push_front(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_window() {
        let c = Candidate {
            psk_id: 1,
            label: "x".into(),
            passphrase: "x".into(),
            pmk: [0; 32],
            segment: Segment::None,
            valid_from: 100,
            expire_at: Some(200),
        };
        assert!(!c.valid_at(99));
        assert!(c.valid_at(100));
        assert!(c.valid_at(199));
        assert!(!c.valid_at(200));
    }
}
