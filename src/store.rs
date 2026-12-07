// SPDX-License-Identifier: MIT
//! SQLite storage: SSIDs, PSKs, devices (iPSK), RADIUS clients (controllers)
//! and web admins.
//! Passphrases and RADIUS secrets are stored sealed (AES-GCM); admin
//! passwords as argon2id hashes.
//!
//! Every write bumps `revision` in the same transaction, which is what the
//! replica compares to know whether it is current.

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Mutex;

pub const SNAPSHOT_FORMAT: u32 = 3;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ssids (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS psks (
    id             INTEGER PRIMARY KEY,
    ssid_id        INTEGER NOT NULL REFERENCES ssids(id) ON DELETE CASCADE,
    label          TEXT NOT NULL,
    passphrase_enc TEXT NOT NULL,
    seg_type       TEXT NOT NULL CHECK (seg_type IN ('none', 'vlan', 'udn')),
    seg_value      TEXT NOT NULL DEFAULT '',
    valid_from     INTEGER NOT NULL,
    expire_at      INTEGER,
    enabled        INTEGER NOT NULL DEFAULT 1,
    note           TEXT NOT NULL DEFAULT '',
    created_at     INTEGER NOT NULL,
    updated_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS psks_by_ssid ON psks(ssid_id);
CREATE TABLE IF NOT EXISTS radius_clients (
    id          INTEGER PRIMARY KEY,
    cidr        TEXT NOT NULL UNIQUE,
    secret_enc  TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS admins (
    username   TEXT PRIMARY KEY,
    pw_hash    TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    id         INTEGER PRIMARY KEY,
    mac        TEXT NOT NULL UNIQUE,
    psk_id     INTEGER REFERENCES psks(id) ON DELETE SET NULL,
    name       TEXT NOT NULL DEFAULT '',
    enabled    INTEGER NOT NULL DEFAULT 1,
    note       TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
-- What this node has seen of each client (first/last seen, hostname, ...).
-- Local to the node: not part of the snapshot and not counted in `revision`.
CREATE TABLE IF NOT EXISTS clients_seen (
    mac  TEXT PRIMARY KEY,
    info TEXT NOT NULL
);
"#;

/// Columns added after 0.2, for databases created by an older version.
const MIGRATIONS: &[(&str, &str, &str)] = &[
    ("ssids", "mode", "TEXT NOT NULL DEFAULT 'easypsk'"),
    (
        "ssids",
        "default_psk_id",
        "INTEGER REFERENCES psks(id) ON DELETE SET NULL",
    ),
    ("psks", "avpairs", "TEXT NOT NULL DEFAULT ''"),
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SsidRow {
    pub id: i64,
    pub name: String,
    pub description: String,
    /// "easypsk" (the PSK is found from the client's handshake) or "ipsk"
    /// (the PSK is chosen by the client's MAC address before it connects).
    #[serde(default = "easypsk_mode")]
    pub mode: String,
    /// iPSK: the PSK for devices that are not listed (or not listed for this SSID).
    #[serde(default)]
    pub default_psk_id: Option<i64>,
}

fn easypsk_mode() -> String {
    "easypsk".into()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRow {
    pub id: i64,
    /// Lowercase, colon-separated.
    pub mac: String,
    /// `None`: the SSID's default PSK.
    pub psk_id: Option<i64>,
    pub name: String,
    /// A disabled device is rejected.
    pub enabled: bool,
    pub note: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone)]
pub struct DeviceFields {
    pub mac: String,
    pub psk_id: Option<i64>,
    pub name: String,
    pub enabled: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PskRow {
    pub id: i64,
    pub ssid_id: i64,
    pub label: String,
    pub passphrase_enc: String,
    pub seg_type: String,
    pub seg_value: String,
    pub valid_from: i64,
    pub expire_at: Option<i64>,
    pub enabled: bool,
    pub note: String,
    pub created_at: i64,
    pub updated_at: i64,
    /// Extra Cisco-AVPairs sent with this PSK, one `name=value` per line.
    #[serde(default)]
    pub avpairs: String,
}

/// Fields an administrator sets on a PSK. The passphrase is already sealed.
#[derive(Debug, Clone)]
pub struct PskFields {
    pub ssid_id: i64,
    pub label: String,
    pub passphrase_enc: Option<String>,
    pub seg_type: String,
    pub seg_value: String,
    pub valid_from: i64,
    pub expire_at: Option<i64>,
    pub enabled: bool,
    pub note: String,
    pub avpairs: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientRow {
    pub id: i64,
    pub cidr: String,
    pub secret_enc: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AdminRow {
    pub username: String,
    pub pw_hash: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub format: u32,
    pub db_id: String,
    pub revision: i64,
    pub generated_at: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unchanged: bool,
    #[serde(default)]
    pub ssids: Vec<SsidRow>,
    #[serde(default)]
    pub psks: Vec<PskRow>,
    #[serde(default)]
    pub clients: Vec<ClientRow>,
    #[serde(default)]
    pub admins: Vec<AdminRow>,
    #[serde(default)]
    pub devices: Vec<DeviceRow>,
}

pub struct Store {
    conn: Mutex<Connection>,
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn psk_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<PskRow> {
    Ok(PskRow {
        id: r.get(0)?,
        ssid_id: r.get(1)?,
        label: r.get(2)?,
        passphrase_enc: r.get(3)?,
        seg_type: r.get(4)?,
        seg_value: r.get(5)?,
        valid_from: r.get(6)?,
        expire_at: r.get(7)?,
        enabled: r.get(8)?,
        note: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
        avpairs: r.get(12)?,
    })
}

const PSK_COLUMNS: &str = "id, ssid_id, label, passphrase_enc, seg_type, seg_value, valid_from, expire_at, enabled, note, created_at, updated_at, avpairs";

fn ssid_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SsidRow> {
    Ok(SsidRow {
        id: r.get(0)?,
        name: r.get(1)?,
        description: r.get(2)?,
        mode: r.get(3)?,
        default_psk_id: r.get(4)?,
    })
}

const SSID_COLUMNS: &str = "id, name, description, mode, default_psk_id";

fn device_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceRow> {
    Ok(DeviceRow {
        id: r.get(0)?,
        mac: r.get(1)?,
        psk_id: r.get(2)?,
        name: r.get(3)?,
        enabled: r.get(4)?,
        note: r.get(5)?,
        created_at: r.get(6)?,
        updated_at: r.get(7)?,
    })
}

const DEVICE_COLUMNS: &str = "id, mac, psk_id, name, enabled, note, created_at, updated_at";

fn bump(tx: &rusqlite::Transaction<'_>) -> Result<i64> {
    tx.execute(
        "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'revision'",
        [],
    )?;
    Ok(tx.query_row(
        "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision'",
        [],
        |r| r.get(0),
    )?)
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.execute_batch(SCHEMA)?;
        for (table, column, decl) in MIGRATIONS {
            let has: bool = conn.query_row(
                &format!(
                    "SELECT EXISTS(SELECT 1 FROM pragma_table_info('{table}') WHERE name = ?1)"
                ),
                [column],
                |r| r.get(0),
            )?;
            if !has {
                conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"))?;
            }
        }
        let db_id = hex::encode(rand::random::<[u8; 8]>());
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('db_id', ?1)",
            [db_id],
        )?;
        conn.execute(
            "INSERT OR IGNORE INTO meta(key, value) VALUES ('revision', '0')",
            [],
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// (db_id, revision)
    pub fn version(&self) -> Result<(String, i64)> {
        let c = self.conn();
        let id: String = c.query_row("SELECT value FROM meta WHERE key = 'db_id'", [], |r| {
            r.get(0)
        })?;
        let rev: i64 = c.query_row(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key = 'revision'",
            [],
            |r| r.get(0),
        )?;
        Ok((id, rev))
    }

    pub fn ssids(&self) -> Result<Vec<SsidRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!("SELECT {SSID_COLUMNS} FROM ssids ORDER BY name"))?;
        let rows = st.query_map([], ssid_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn psks(&self) -> Result<Vec<PskRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {PSK_COLUMNS} FROM psks ORDER BY ssid_id, label"
        ))?;
        let rows = st.query_map([], psk_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn psk(&self, id: i64) -> Result<Option<PskRow>> {
        let c = self.conn();
        Ok(c.query_row(
            &format!("SELECT {PSK_COLUMNS} FROM psks WHERE id = ?1"),
            [id],
            psk_from_row,
        )
        .optional()?)
    }

    pub fn insert_ssid(&self, name: &str, description: &str, mode: &str) -> Result<i64> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM ssids WHERE name = ?1)",
            [name],
            |r| r.get(0),
        )?;
        if exists {
            bail!("SSID {name:?} already exists");
        }
        tx.execute(
            "INSERT INTO ssids(name, description, mode) VALUES (?1, ?2, ?3)",
            params![name, description, mode],
        )?;
        let id = tx.last_insert_rowid();
        bump(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn update_ssid(
        &self,
        id: i64,
        description: &str,
        mode: &str,
        default_psk_id: Option<i64>,
    ) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        if let Some(p) = default_psk_id {
            let ok: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM psks WHERE id = ?1 AND ssid_id = ?2)",
                params![p, id],
                |r| r.get(0),
            )?;
            if !ok {
                bail!("the default PSK must belong to this SSID");
            }
        }
        let n = tx.execute(
            "UPDATE ssids SET description = ?2, mode = ?3, default_psk_id = ?4 WHERE id = ?1",
            params![id, description, mode, default_psk_id],
        )?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Deletes an SSID and all of its PSKs.
    pub fn delete_ssid(&self, id: i64) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute("DELETE FROM ssids WHERE id = ?1", [id])?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn insert_psk(&self, f: &PskFields) -> Result<i64> {
        let enc = f
            .passphrase_enc
            .as_deref()
            .context("a new PSK needs a passphrase")?;
        let mut c = self.conn();
        let tx = c.transaction()?;
        let t = now();
        tx.execute(
            "INSERT INTO psks(ssid_id, label, passphrase_enc, seg_type, seg_value, valid_from, expire_at, enabled, note, created_at, updated_at, avpairs)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11)",
            params![f.ssid_id, f.label, enc, f.seg_type, f.seg_value, f.valid_from, f.expire_at, f.enabled, f.note, t, f.avpairs],
        )?;
        let id = tx.last_insert_rowid();
        bump(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn update_psk(&self, id: i64, f: &PskFields) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute(
            "UPDATE psks SET ssid_id = ?2, label = ?3, passphrase_enc = COALESCE(?4, passphrase_enc), seg_type = ?5,
                    seg_value = ?6, valid_from = ?7, expire_at = ?8, enabled = ?9, note = ?10, updated_at = ?11, avpairs = ?12
             WHERE id = ?1",
            params![id, f.ssid_id, f.label, f.passphrase_enc, f.seg_type, f.seg_value, f.valid_from, f.expire_at, f.enabled, f.note, now(), f.avpairs],
        )?;
        // A PSK moved to another SSID can no longer be the old SSID's default.
        tx.execute(
            "UPDATE ssids SET default_psk_id = NULL WHERE default_psk_id = ?1 AND id <> ?2",
            params![id, f.ssid_id],
        )?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    /// Sets one new (sealed) passphrase on several PSKs in one revision, so a
    /// replica never sees only some of them changed. Returns how many changed.
    pub fn set_passphrase(&self, ids: &[i64], passphrase_enc: &str) -> Result<usize> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let t = now();
        let mut n = 0;
        for id in ids {
            n += tx.execute(
                "UPDATE psks SET passphrase_enc = ?2, updated_at = ?3 WHERE id = ?1",
                params![id, passphrase_enc, t],
            )?;
        }
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn delete_psk(&self, id: i64) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute("DELETE FROM psks WHERE id = ?1", [id])?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn devices(&self) -> Result<Vec<DeviceRow>> {
        let c = self.conn();
        let mut st = c.prepare(&format!(
            "SELECT {DEVICE_COLUMNS} FROM devices ORDER BY name, mac"
        ))?;
        let rows = st.query_map([], device_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn device(&self, id: i64) -> Result<Option<DeviceRow>> {
        let c = self.conn();
        Ok(c.query_row(
            &format!("SELECT {DEVICE_COLUMNS} FROM devices WHERE id = ?1"),
            [id],
            device_from_row,
        )
        .optional()?)
    }

    pub fn insert_device(&self, f: &DeviceFields) -> Result<i64> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE mac = ?1)",
            [&f.mac],
            |r| r.get(0),
        )?;
        if exists {
            bail!("device {} is already listed", f.mac);
        }
        tx.execute(
            "INSERT INTO devices(mac, psk_id, name, enabled, note, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![f.mac, f.psk_id, f.name, f.enabled, f.note, now()],
        )?;
        let id = tx.last_insert_rowid();
        bump(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn update_device(&self, id: i64, f: &DeviceFields) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let clash: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM devices WHERE mac = ?1 AND id <> ?2)",
            params![f.mac, id],
            |r| r.get(0),
        )?;
        if clash {
            bail!("device {} is already listed", f.mac);
        }
        let n = tx.execute(
            "UPDATE devices SET mac = ?2, psk_id = ?3, name = ?4, enabled = ?5, note = ?6, updated_at = ?7 WHERE id = ?1",
            params![id, f.mac, f.psk_id, f.name, f.enabled, f.note, now()],
        )?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn delete_device(&self, id: i64) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute("DELETE FROM devices WHERE id = ?1", [id])?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn clients_seen(&self) -> Result<Vec<(String, String)>> {
        let c = self.conn();
        let mut st = c.prepare("SELECT mac, info FROM clients_seen")?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Upserts (or with `None`, deletes) client records. Does not bump the revision.
    pub fn save_clients_seen(&self, rows: &[(String, Option<String>)]) -> Result<()> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        for (mac, info) in rows {
            match info {
                Some(i) => tx.execute(
                    "INSERT INTO clients_seen(mac, info) VALUES (?1, ?2) ON CONFLICT(mac) DO UPDATE SET info = excluded.info",
                    params![mac, i],
                )?,
                None => tx.execute("DELETE FROM clients_seen WHERE mac = ?1", [mac])?,
            };
        }
        tx.commit()?;
        Ok(())
    }

    pub fn clients(&self) -> Result<Vec<ClientRow>> {
        let c = self.conn();
        let mut st = c.prepare(
            "SELECT id, cidr, secret_enc, description FROM radius_clients ORDER BY cidr",
        )?;
        let rows = st.query_map([], |r| {
            Ok(ClientRow {
                id: r.get(0)?,
                cidr: r.get(1)?,
                secret_enc: r.get(2)?,
                description: r.get(3)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn insert_client(&self, cidr: &str, secret_enc: &str, description: &str) -> Result<i64> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM radius_clients WHERE cidr = ?1)",
            [cidr],
            |r| r.get(0),
        )?;
        if exists {
            bail!("controller {cidr} is already listed");
        }
        tx.execute(
            "INSERT INTO radius_clients(cidr, secret_enc, description) VALUES (?1, ?2, ?3)",
            params![cidr, secret_enc, description],
        )?;
        let id = tx.last_insert_rowid();
        bump(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    /// Updates a controller; `secret_enc = None` keeps the current secret.
    pub fn update_client(
        &self,
        id: i64,
        cidr: &str,
        secret_enc: Option<&str>,
        description: &str,
    ) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let clash: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM radius_clients WHERE cidr = ?1 AND id <> ?2)",
            params![cidr, id],
            |r| r.get(0),
        )?;
        if clash {
            bail!("controller {cidr} is already listed");
        }
        let n = tx.execute(
            "UPDATE radius_clients SET cidr = ?2, secret_enc = COALESCE(?3, secret_enc), description = ?4 WHERE id = ?1",
            params![id, cidr, secret_enc, description],
        )?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn delete_client(&self, id: i64) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute("DELETE FROM radius_clients WHERE id = ?1", [id])?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn admins(&self) -> Result<Vec<AdminRow>> {
        let c = self.conn();
        let mut st =
            c.prepare("SELECT username, pw_hash, updated_at FROM admins ORDER BY username")?;
        let rows = st.query_map([], |r| {
            Ok(AdminRow {
                username: r.get(0)?,
                pw_hash: r.get(1)?,
                updated_at: r.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn admin(&self, username: &str) -> Result<Option<AdminRow>> {
        let c = self.conn();
        Ok(c.query_row(
            "SELECT username, pw_hash, updated_at FROM admins WHERE username = ?1",
            [username],
            |r| {
                Ok(AdminRow {
                    username: r.get(0)?,
                    pw_hash: r.get(1)?,
                    updated_at: r.get(2)?,
                })
            },
        )
        .optional()?)
    }

    /// Creates the first admin. Fails if any admin exists, so a setup request
    /// cannot replace an existing account.
    pub fn create_first_admin(&self, username: &str, pw_hash: &str) -> Result<()> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let any: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM admins)", [], |r| r.get(0))?;
        if any {
            bail!("an admin account already exists");
        }
        tx.execute(
            "INSERT INTO admins(username, pw_hash, updated_at) VALUES (?1, ?2, ?3)",
            params![username, pw_hash, now()],
        )?;
        bump(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub fn set_admin_password(&self, username: &str, pw_hash: &str) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute(
            "UPDATE admins SET pw_hash = ?2, updated_at = ?3 WHERE username = ?1",
            params![username, pw_hash, now()],
        )?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
    }

    pub fn snapshot(&self) -> Result<Snapshot> {
        let (db_id, revision) = self.version()?;
        Ok(Snapshot {
            format: SNAPSHOT_FORMAT,
            db_id,
            revision,
            generated_at: now(),
            unchanged: false,
            ssids: self.ssids()?,
            psks: self.psks()?,
            clients: self.clients()?,
            admins: self.admins()?,
            devices: self.devices()?,
        })
    }

    /// Replaces everything with the primary's snapshot, keeping its ids and version.
    pub fn apply_snapshot(&self, s: &Snapshot) -> Result<()> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM devices", [])?;
        tx.execute("DELETE FROM psks", [])?;
        tx.execute("DELETE FROM ssids", [])?;
        // Default PSKs are set after the PSKs exist (foreign key).
        for r in &s.ssids {
            tx.execute(
                "INSERT INTO ssids(id, name, description, mode) VALUES (?1, ?2, ?3, ?4)",
                params![r.id, r.name, r.description, r.mode],
            )?;
        }
        for p in &s.psks {
            tx.execute(
                &format!("INSERT INTO psks({PSK_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"),
                params![
                    p.id,
                    p.ssid_id,
                    p.label,
                    p.passphrase_enc,
                    p.seg_type,
                    p.seg_value,
                    p.valid_from,
                    p.expire_at,
                    p.enabled,
                    p.note,
                    p.created_at,
                    p.updated_at,
                    p.avpairs
                ],
            )?;
        }
        for r in s.ssids.iter().filter(|r| r.default_psk_id.is_some()) {
            tx.execute(
                "UPDATE ssids SET default_psk_id = ?2 WHERE id = ?1",
                params![r.id, r.default_psk_id],
            )?;
        }
        for d in &s.devices {
            tx.execute(
                &format!(
                    "INSERT INTO devices({DEVICE_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
                ),
                params![
                    d.id,
                    d.mac,
                    d.psk_id,
                    d.name,
                    d.enabled,
                    d.note,
                    d.created_at,
                    d.updated_at
                ],
            )?;
        }
        tx.execute("DELETE FROM radius_clients", [])?;
        for r in &s.clients {
            tx.execute(
                "INSERT INTO radius_clients(id, cidr, secret_enc, description) VALUES (?1, ?2, ?3, ?4)",
                params![r.id, r.cidr, r.secret_enc, r.description],
            )?;
        }
        tx.execute("DELETE FROM admins", [])?;
        for a in &s.admins {
            tx.execute(
                "INSERT INTO admins(username, pw_hash, updated_at) VALUES (?1, ?2, ?3)",
                params![a.username, a.pw_hash, a.updated_at],
            )?;
        }
        tx.execute("UPDATE meta SET value = ?1 WHERE key = 'db_id'", [&s.db_id])?;
        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'revision'",
            [s.revision.to_string()],
        )?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fields(ssid_id: i64, label: &str) -> PskFields {
        PskFields {
            ssid_id,
            label: label.into(),
            passphrase_enc: Some("sealed".into()),
            seg_type: "vlan".into(),
            seg_value: "20".into(),
            valid_from: 0,
            expire_at: None,
            enabled: true,
            note: String::new(),
            avpairs: String::new(),
        }
    }

    #[test]
    fn writes_bump_revision_and_snapshot_roundtrips() {
        let a = Store::open_in_memory().unwrap();
        let (_, r0) = a.version().unwrap();
        let s = a.insert_ssid("Guest", "", "easypsk").unwrap();
        assert!(a.insert_ssid("Guest", "", "easypsk").is_err());
        let p = a.insert_psk(&fields(s, "tenant-a")).unwrap();
        let mut f = fields(s, "tenant-a2");
        f.passphrase_enc = None;
        assert!(a.update_psk(p, &f).unwrap());
        assert_eq!(
            a.psk(p).unwrap().unwrap().passphrase_enc,
            "sealed",
            "passphrase kept when not given"
        );
        let (db_id, r1) = a.version().unwrap();
        assert_eq!(r1, r0 + 3);

        let b = Store::open_in_memory().unwrap();
        b.apply_snapshot(&a.snapshot().unwrap()).unwrap();
        assert_eq!(b.version().unwrap(), (db_id, r1));
        assert_eq!(b.psks().unwrap(), a.psks().unwrap());
        assert_eq!(b.ssids().unwrap(), a.ssids().unwrap());

        let c = a
            .insert_client("10.0.0.0/24", "sealed-secret", "wlc")
            .unwrap();
        assert!(a.insert_client("10.0.0.0/24", "x", "").is_err());
        assert!(a.update_client(c, "10.0.0.5/32", None, "wlc-a").unwrap());
        a.create_first_admin("admin", "hash1").unwrap();
        assert!(
            a.create_first_admin("other", "hash2").is_err(),
            "setup cannot run twice"
        );
        assert!(a.set_admin_password("admin", "hash3").unwrap());
        let b = Store::open_in_memory().unwrap();
        b.apply_snapshot(&a.snapshot().unwrap()).unwrap();
        assert_eq!(b.clients().unwrap(), a.clients().unwrap());
        assert_eq!(
            b.clients().unwrap()[0].secret_enc,
            "sealed-secret",
            "secret kept when not given"
        );
        assert_eq!(b.admin("admin").unwrap().unwrap().pw_hash, "hash3");

        assert!(a.delete_ssid(s).unwrap());
        assert!(a.psks().unwrap().is_empty(), "PSKs cascade with their SSID");
    }

    #[test]
    fn ipsk_defaults_and_devices_sync() {
        let a = Store::open_in_memory().unwrap();
        let s = a.insert_ssid("IoT", "", "ipsk").unwrap();
        let other = a.insert_ssid("Other", "", "ipsk").unwrap();
        let local = a.insert_psk(&fields(s, "iot-local")).unwrap();
        let cloud = a.insert_psk(&fields(s, "iot-cloud")).unwrap();
        let foreign = a.insert_psk(&fields(other, "x")).unwrap();
        assert!(
            a.update_ssid(s, "", "ipsk", Some(foreign)).is_err(),
            "default from another SSID"
        );
        assert!(a.update_ssid(s, "", "ipsk", Some(cloud)).unwrap());
        let d = a
            .insert_device(&DeviceFields {
                mac: "24:6f:28:00:00:01".into(),
                psk_id: Some(local),
                name: "plug".into(),
                enabled: true,
                note: String::new(),
            })
            .unwrap();
        assert!(
            a.insert_device(&DeviceFields {
                mac: "24:6f:28:00:00:01".into(),
                psk_id: None,
                name: String::new(),
                enabled: true,
                note: String::new(),
            })
            .is_err()
        );

        let b = Store::open_in_memory().unwrap();
        b.apply_snapshot(&a.snapshot().unwrap()).unwrap();
        assert_eq!(b.ssids().unwrap(), a.ssids().unwrap());
        assert_eq!(b.devices().unwrap(), a.devices().unwrap());
        assert_eq!(b.psks().unwrap(), a.psks().unwrap());

        // Deleting a PSK leaves its devices on the SSID default and clears the default.
        assert!(a.delete_psk(local).unwrap());
        assert_eq!(a.device(d).unwrap().unwrap().psk_id, None);
        assert!(a.delete_psk(cloud).unwrap());
        let ssid = a.ssids().unwrap().into_iter().find(|r| r.id == s).unwrap();
        assert_eq!(ssid.default_psk_id, None);
    }

    #[test]
    fn migrates_a_0_2_database() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE ssids (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '');
             INSERT INTO ssids(name) VALUES ('Old');
             CREATE TABLE psks (id INTEGER PRIMARY KEY, ssid_id INTEGER NOT NULL REFERENCES ssids(id) ON DELETE CASCADE,
               label TEXT NOT NULL, passphrase_enc TEXT NOT NULL, seg_type TEXT NOT NULL, seg_value TEXT NOT NULL DEFAULT '',
               valid_from INTEGER NOT NULL, expire_at INTEGER, enabled INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '',
               created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);",
        )
        .unwrap();
        let st = Store::init(conn).unwrap();
        let s = st.ssids().unwrap();
        assert_eq!(s[0].mode, "easypsk");
        assert_eq!(s[0].default_psk_id, None);
        st.insert_psk(&fields(s[0].id, "p")).unwrap();
        assert_eq!(st.psks().unwrap()[0].avpairs, "");
    }
}
