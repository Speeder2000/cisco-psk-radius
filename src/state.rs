// SPDX-License-Identifier: MIT
//! Shared runtime state: the in-memory candidate set, recent auth events and sync status.
//!
//! EasyPSK SSIDs are searched by handshake MIC; iPSK SSIDs by the client's MAC
//! address (its device entry, else the SSID's default PSK).
//!
//! The PMK depends only on (passphrase, SSID), so it is derived once when a PSK
//! is loaded and cached here. A request then costs one HMAC-SHA1 PRF block plus
//! one MIC per candidate (microseconds) instead of 4096 PBKDF2 rounds each.

use anyhow::Result;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use crate::auth::{Sessions, Throttle};
use crate::config::{Config, RadiusClient, Role, lookup_secret, parse_net};
use crate::keys::Keys;
use crate::store::{Store, now};
use crate::wpa::{Handshake, MacAddr, Pmk, derive_pmk};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub ssid: String,
    pub label: String,
    pub passphrase: String,
    pub pmk: Pmk,
    pub segment: Segment,
    pub valid_from: i64,
    pub expire_at: Option<i64>,
    /// Extra Cisco-AVPairs (`name=value`).
    pub avpairs: Vec<String>,
}

/// An iPSK device entry.
#[derive(Debug, Clone)]
pub struct Device {
    pub name: String,
    pub psk_id: Option<i64>,
    pub enabled: bool,
}

/// Where an iPSK answer came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpskSource {
    Device,
    Default,
}

impl Candidate {
    pub fn valid_at(&self, t: i64) -> bool {
        self.valid_from <= t && self.expire_at.is_none_or(|e| e > t)
    }
}

#[derive(Default)]
pub struct Candidates {
    /// EasyPSK SSIDs only: candidates searched by MIC.
    pub by_ssid: HashMap<String, Vec<Arc<Candidate>>>,
    /// Every enabled PSK, by id.
    pub by_id: HashMap<i64, Arc<Candidate>>,
    /// iPSK SSIDs and their default PSK.
    pub ipsk_ssids: HashMap<String, Option<i64>>,
    pub devices: HashMap<MacAddr, Device>,
    /// Controllers allowed to send RADIUS, with their decrypted shared secrets.
    pub clients: Vec<RadiusClient>,
    pub db_id: String,
    pub revision: i64,
    pub decrypt_errors: usize,
}

impl Candidates {
    pub fn count(&self) -> usize {
        self.by_id.len()
    }

    pub fn is_ipsk(&self, ssid: &str) -> bool {
        self.ipsk_ssids.contains_key(ssid)
    }

    /// iPSK: the PSK for `mac` on `ssid`: its device entry's PSK if that is
    /// valid on this SSID, else the SSID's default. `Err` explains a rejection.
    pub fn ipsk_lookup(
        &self,
        ssid: &str,
        mac: &MacAddr,
        t: i64,
    ) -> Result<(Arc<Candidate>, IpskSource, Option<&Device>), String> {
        let Some(default) = self.ipsk_ssids.get(ssid) else {
            return Err(format!("SSID {ssid:?} is not an iPSK SSID here"));
        };
        let usable = |id: &i64| {
            self.by_id
                .get(id)
                .filter(|c| c.ssid == ssid && c.valid_at(t))
                .cloned()
        };
        let device = self.devices.get(mac);
        if let Some(d) = device {
            if !d.enabled {
                return Err("device is blocked".into());
            }
            if let Some(c) = d.psk_id.as_ref().and_then(usable) {
                return Ok((c, IpskSource::Device, device));
            }
        }
        match default.as_ref().and_then(usable) {
            Some(c) => Ok((c, IpskSource::Default, device)),
            None => Err(if default.is_some() {
                "the SSID's default PSK is disabled or outside its validity".into()
            } else {
                "device not listed and the SSID has no default PSK".into()
            }),
        }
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuthEvent {
    /// Unique per node and increasing, also across restarts (set by `record`).
    #[serde(default)]
    pub seq: u64,
    /// The node that answered (set by `record`).
    #[serde(default)]
    pub node: String,
    pub at: i64,
    /// The controller that asked.
    pub nas: String,
    pub client_mac: String,
    pub ssid: String,
    /// "easypsk" or "ipsk".
    pub mode: String,
    /// iPSK: the device's name, if listed.
    pub device: Option<String>,
    /// "accept" or "reject".
    pub result: String,
    pub psk: Option<String>,
    pub segment: Option<Segment>,
    pub reason: String,
    pub micros: u64,
    /// The AP, from Called-Station-Id (its MAC, or its name if the WLC sends that).
    #[serde(default)]
    pub ap: Option<String>,
    /// MAC vendor, if the MAC is not randomized.
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub random_mac: bool,
    /// Every request attribute, secrets masked (`radius::describe`).
    #[serde(default)]
    pub attrs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatus {
    pub last_attempt: Option<i64>,
    pub last_success: Option<i64>,
    pub last_change: Option<i64>,
    pub last_error: Option<String>,
}

/// What the controllers told us about a client: where it last authenticated
/// (used to disconnect it) and, from accounting, details that identify it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientSeen {
    /// The controller it last authenticated through.
    pub nas: Option<std::net::IpAddr>,
    /// Calling-Station-Id exactly as the controller sent it.
    pub calling_station_id: Option<String>,
    /// Last authentication.
    pub at: i64,
    /// The node that saw that authentication.
    pub node: String,
    pub ap: Option<String>,
    pub ip: Option<String>,
    /// DHCP option 12.
    pub hostname: Option<String>,
    /// DHCP option 60 (e.g. "udhcp 1.30.1", "android-dhcp-14").
    pub dhcp_vendor: Option<String>,
    pub user_agent: Option<String>,
    /// The WLC's device classification (dc-profile-name and similar).
    pub device_type: Option<String>,
    /// The last Accounting-Request's attributes, secrets masked.
    pub accounting: Vec<String>,
    /// When details were last updated.
    pub updated_at: i64,
    /// First and last time any controller mentioned this client.
    #[serde(default)]
    pub first_seen: i64,
    #[serde(default)]
    pub last_seen: i64,
}

impl ClientSeen {
    /// Takes newer values from `other`, keeping ours where it has none.
    pub fn merge(&mut self, other: ClientSeen) {
        if other.first_seen > 0 && (self.first_seen == 0 || other.first_seen < self.first_seen) {
            self.first_seen = other.first_seen;
        }
        self.last_seen = self.last_seen.max(other.last_seen);
        if other.at >= self.at && other.nas.is_some() {
            self.nas = other.nas;
            self.calling_station_id = other.calling_station_id;
            self.at = other.at;
            self.node = other.node;
        }
        if other.updated_at < self.updated_at {
            return;
        }
        macro_rules! take {
            ($($f:ident),*) => { $( if other.$f.is_some() { self.$f = other.$f; } )* };
        }
        take!(ap, ip, hostname, dhcp_vendor, user_agent, device_type);
        if !other.accounting.is_empty() {
            self.accounting = other.accounting;
        }
        self.updated_at = other.updated_at;
    }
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
    next_seq: AtomicU64,
    pub radius_up: AtomicBool,
    pub sync: Mutex<SyncStatus>,
    pub seen: Mutex<HashMap<MacAddr, ClientSeen>>,
    /// Clients changed since the last save to the database.
    pub seen_dirty: Mutex<std::collections::HashSet<MacAddr>>,
    pub replicas: Mutex<HashMap<String, ReplicaSeen>>,
    pub started_at: i64,
    pub sessions: Mutex<Sessions>,
    pub throttle: Mutex<Throttle>,
    /// Present while no admin account exists (primary only).
    pub setup_code: Mutex<Option<String>>,
}

const MAX_EVENTS: usize = 500;
const MAX_CLIENTS: usize = 20_000;

/// Keeps the client table bounded: drops the least recently seen.
fn prune(m: &mut HashMap<MacAddr, ClientSeen>) {
    if m.len() <= MAX_CLIENTS {
        return;
    }
    let mut seen: Vec<i64> = m.values().map(|c| c.last_seen).collect();
    seen.sort_unstable();
    let cutoff = seen[m.len() - MAX_CLIENTS * 9 / 10];
    m.retain(|_, c| c.last_seen > cutoff);
}

impl Shared {
    pub fn new(cfg: Config, store: Store, keys: Keys) -> Self {
        Self {
            cfg,
            store,
            keys,
            candidates: RwLock::new(Arc::new(Candidates::default())),
            reload_lock: Mutex::new(()),
            events: Mutex::new(VecDeque::with_capacity(MAX_EVENTS)),
            // Starts at the boot time in microseconds, so it keeps increasing across restarts.
            next_seq: AtomicU64::new(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_micros() as u64)
                    .unwrap_or(1),
            ),
            radius_up: AtomicBool::new(false),
            sync: Mutex::new(SyncStatus::default()),
            seen: Mutex::new(HashMap::new()),
            seen_dirty: Mutex::new(Default::default()),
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
    /// the optional CISCO_PSK_* variables, or prints a setup code for the web UI.
    pub fn bootstrap(&self) -> Result<()> {
        if self.cfg.role != Role::Primary {
            if self.cfg.bootstrap_admin_password.is_some() || !self.cfg.bootstrap_clients.is_empty()
            {
                tracing::warn!(
                    "CISCO_PSK_ADMIN_PASSWORD and CISCO_PSK_RADIUS_* are ignored on a replica: accounts and controllers come from the primary; remove them"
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
                        "imported from CISCO_PSK_RADIUS_CLIENTS",
                    )?;
                }
                tracing::warn!(
                    count = self.cfg.bootstrap_clients.len(),
                    "imported controllers from CISCO_PSK_RADIUS_CLIENTS/SECRET into the database; manage them in the web UI and remove the variables"
                );
            } else {
                tracing::warn!(
                    "CISCO_PSK_RADIUS_CLIENTS/SECRET are ignored: controllers are managed in the web UI; remove the variables"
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
                tracing::warn!(user = %self.cfg.bootstrap_admin_user, "created the web admin from CISCO_PSK_ADMIN_PASSWORD; remove the variable (change the password in the web UI)");
            } else {
                let code = crate::auth::new_setup_code();
                tracing::warn!("no web admin yet: open the web UI and enter setup code {code}");
                *self.setup_code.lock().unwrap_or_else(|e| e.into_inner()) = Some(code);
            }
        } else if self.cfg.bootstrap_admin_password.is_some() {
            tracing::warn!(
                "CISCO_PSK_ADMIN_PASSWORD is ignored: the admin account is in the database; remove the variable"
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
        let ssid_rows = self.store.ssids()?;
        let ssids: HashMap<i64, String> =
            ssid_rows.iter().map(|s| (s.id, s.name.clone())).collect();
        let ipsk_ssids: HashMap<String, Option<i64>> = ssid_rows
            .iter()
            .filter(|s| s.mode == "ipsk")
            .map(|s| (s.name.clone(), s.default_psk_id))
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
                // iPSK never searches by MIC, so it needs no PMK.
                let pmk = if ipsk_ssids.contains_key(&ssid) {
                    [0u8; 32]
                } else {
                    cached
                        .get(&(ssid.as_str(), pass.as_str()))
                        .copied()
                        .unwrap_or_else(|| derive_pmk(&pass, ssid.as_bytes()))
                };
                let c = Candidate {
                    psk_id: row.id,
                    ssid: ssid.clone(),
                    label: row.label,
                    passphrase: pass,
                    pmk,
                    segment: Segment::from_db(&row.seg_type, &row.seg_value),
                    valid_from: row.valid_from,
                    expire_at: row.expire_at,
                    avpairs: row
                        .avpairs
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(String::from)
                        .collect(),
                };
                (ssid, c)
            })
            .collect();

        let mut by_ssid: HashMap<String, Vec<Arc<Candidate>>> = HashMap::new();
        let mut by_id = HashMap::new();
        for (ssid, c) in derived {
            let c = Arc::new(c);
            by_id.insert(c.psk_id, c.clone());
            if !ipsk_ssids.contains_key(&ssid) {
                by_ssid.entry(ssid).or_default().push(c);
            }
        }
        let mut devices = HashMap::new();
        for d in self.store.devices()? {
            match crate::easypsk::parse_mac(d.mac.as_bytes()) {
                Some(mac) => {
                    devices.insert(
                        mac,
                        Device {
                            name: d.name,
                            psk_id: d.psk_id,
                            enabled: d.enabled,
                        },
                    );
                }
                None => tracing::error!(mac = %d.mac, "skipping device with an invalid MAC"),
            }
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
            by_id,
            ipsk_ssids,
            devices,
            clients,
            db_id,
            revision,
            decrypt_errors,
        };
        tracing::info!(
            revision,
            psks = next.count(),
            devices = next.devices.len(),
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

    pub fn record(&self, mut e: AuthEvent) {
        e.seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        e.node = self.cfg.node_name.clone();
        let mut ev = self.events.lock().unwrap_or_else(|e| e.into_inner());
        if ev.len() == MAX_EVENTS {
            ev.pop_back();
        }
        ev.push_front(e);
    }

    /// Adds a replica's events (primary), newest first, skipping ones already held.
    pub fn merge_events(&self, incoming: Vec<AuthEvent>) {
        let mut ev = self.events.lock().unwrap_or_else(|e| e.into_inner());
        for e in incoming {
            if !ev.iter().any(|x| x.seq == e.seq && x.node == e.node) {
                ev.push_back(e);
            }
        }
        ev.make_contiguous()
            .sort_by(|a, b| b.at.cmp(&a.at).then(b.seq.cmp(&a.seq)));
        ev.truncate(MAX_EVENTS);
    }

    /// Updates what is known about a client.
    pub fn update_client(&self, mac: MacAddr, f: impl FnOnce(&mut ClientSeen)) {
        let t = now();
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        prune(&mut m);
        let entry = m.entry(mac).or_default();
        f(entry);
        entry.updated_at = t;
        if entry.first_seen == 0 {
            entry.first_seen = t;
        }
        entry.last_seen = t;
        drop(m);
        self.seen_dirty
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(mac);
    }

    /// Merges client details reported by another node.
    pub fn merge_clients(&self, incoming: Vec<(MacAddr, ClientSeen)>) {
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let mut dirty = self.seen_dirty.lock().unwrap_or_else(|e| e.into_inner());
        for (mac, c) in incoming {
            match m.get_mut(&mac) {
                Some(mine) => mine.merge(c),
                None => {
                    m.insert(mac, c);
                }
            }
            dirty.insert(mac);
        }
        prune(&mut m);
    }

    /// Loads saved client details (at start).
    pub fn load_clients(&self) -> Result<()> {
        let rows = self.store.clients_seen()?;
        let mut m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        for (mac, json) in rows {
            if let (Some(mac), Ok(c)) = (
                crate::easypsk::parse_mac(mac.as_bytes()),
                serde_json::from_str::<ClientSeen>(&json),
            ) {
                m.insert(mac, c);
            }
        }
        Ok(())
    }

    /// Saves changed client details to this node's database (not synced).
    pub fn save_clients(&self) -> Result<()> {
        let macs: Vec<MacAddr> = self
            .seen_dirty
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .collect();
        if macs.is_empty() {
            return Ok(());
        }
        let rows: Vec<(String, Option<String>)> = {
            let m = self.seen.lock().unwrap_or_else(|e| e.into_inner());
            macs.iter()
                .map(|mac| {
                    (
                        crate::easypsk::format_mac(mac),
                        m.get(mac)
                            .map(|c| serde_json::to_string(c).expect("serializes")),
                    )
                })
                .collect()
        };
        self.store.save_clients_seen(&rows)
    }

    pub fn client(&self, mac: &MacAddr) -> Option<ClientSeen> {
        self.seen
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(mac)
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validity_window() {
        let c = Candidate {
            psk_id: 1,
            ssid: "s".into(),
            avpairs: vec![],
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

    fn cand(id: i64, ssid: &str, enabled_window: (i64, Option<i64>)) -> Arc<Candidate> {
        Arc::new(Candidate {
            psk_id: id,
            ssid: ssid.into(),
            label: format!("p{id}"),
            passphrase: "x".into(),
            pmk: [0; 32],
            segment: Segment::None,
            valid_from: enabled_window.0,
            expire_at: enabled_window.1,
            avpairs: vec![],
        })
    }

    #[test]
    fn client_merge_keeps_newer_and_known_fields() {
        let mut a = ClientSeen {
            nas: Some("10.0.0.1".parse().unwrap()),
            at: 100,
            node: "a".into(),
            hostname: Some("plug".into()),
            ip: Some("10.0.11.5".into()),
            updated_at: 100,
            ..Default::default()
        };
        a.merge(ClientSeen {
            nas: Some("10.0.0.2".parse().unwrap()),
            at: 200,
            node: "b".into(),
            ip: Some("10.0.11.6".into()),
            updated_at: 200,
            ..Default::default()
        });
        assert_eq!(a.node, "b");
        assert_eq!(a.nas, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(a.ip.as_deref(), Some("10.0.11.6"));
        assert_eq!(
            a.hostname.as_deref(),
            Some("plug"),
            "kept: the other side had none"
        );
        a.merge(ClientSeen {
            nas: Some("10.0.0.9".parse().unwrap()),
            at: 50,
            hostname: Some("old".into()),
            updated_at: 50,
            ..Default::default()
        });
        assert_eq!(
            a.nas,
            Some("10.0.0.2".parse().unwrap()),
            "older auth ignored"
        );
        assert_eq!(a.hostname.as_deref(), Some("plug"), "older details ignored");
    }

    #[test]
    fn ipsk_lookup_order() {
        let mut c = Candidates::default();
        for p in [
            cand(1, "IoT", (0, None)),
            cand(2, "IoT", (0, None)),
            cand(3, "IoT", (0, Some(50))),
            cand(4, "Other", (0, None)),
        ] {
            c.by_id.insert(p.psk_id, p);
        }
        c.ipsk_ssids.insert("IoT".into(), Some(2));
        let dev = |psk_id, enabled| Device {
            name: "d".into(),
            psk_id,
            enabled,
        };
        let (a, b, x, e, f, z) = ([1u8; 6], [2u8; 6], [3u8; 6], [4u8; 6], [5u8; 6], [6u8; 6]);
        c.devices.insert(a, dev(Some(1), true));
        c.devices.insert(b, dev(Some(1), false));
        c.devices.insert(x, dev(Some(3), true));
        c.devices.insert(e, dev(Some(4), true));
        c.devices.insert(f, dev(None, true));

        let got = |c: &Candidates, m: &MacAddr| {
            c.ipsk_lookup("IoT", m, 100).map(|(p, s, _)| (p.psk_id, s))
        };
        assert_eq!(got(&c, &a), Ok((1, IpskSource::Device)));
        assert!(got(&c, &b).unwrap_err().contains("blocked"));
        assert_eq!(
            got(&c, &x),
            Ok((2, IpskSource::Default)),
            "expired PSK falls back"
        );
        assert_eq!(
            got(&c, &e),
            Ok((2, IpskSource::Default)),
            "PSK of another SSID"
        );
        assert_eq!(got(&c, &f), Ok((2, IpskSource::Default)));
        assert_eq!(got(&c, &z), Ok((2, IpskSource::Default)));
        assert!(c.ipsk_lookup("Nope", &a, 100).is_err());
        c.ipsk_ssids.insert("IoT".into(), None);
        assert!(got(&c, &z).is_err());
        assert_eq!(got(&c, &a), Ok((1, IpskSource::Device)));
    }
}
