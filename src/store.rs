// SPDX-License-Identifier: MIT
//! SQLite storage: SSIDs, PSKs, RADIUS clients (controllers) and web admins.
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

pub const SNAPSHOT_FORMAT: u32 = 2;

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
"#;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SsidRow {
    pub id: i64,
    pub name: String,
    pub description: String,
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
    })
}

const PSK_COLUMNS: &str = "id, ssid_id, label, passphrase_enc, seg_type, seg_value, valid_from, expire_at, enabled, note, created_at, updated_at";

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
        let mut st = c.prepare("SELECT id, name, description FROM ssids ORDER BY name")?;
        let rows = st.query_map([], |r| {
            Ok(SsidRow {
                id: r.get(0)?,
                name: r.get(1)?,
                description: r.get(2)?,
            })
        })?;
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

    pub fn insert_ssid(&self, name: &str, description: &str) -> Result<i64> {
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
            "INSERT INTO ssids(name, description) VALUES (?1, ?2)",
            params![name, description],
        )?;
        let id = tx.last_insert_rowid();
        bump(&tx)?;
        tx.commit()?;
        Ok(id)
    }

    pub fn update_ssid(&self, id: i64, description: &str) -> Result<bool> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        let n = tx.execute(
            "UPDATE ssids SET description = ?2 WHERE id = ?1",
            params![id, description],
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
            "INSERT INTO psks(ssid_id, label, passphrase_enc, seg_type, seg_value, valid_from, expire_at, enabled, note, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10)",
            params![f.ssid_id, f.label, enc, f.seg_type, f.seg_value, f.valid_from, f.expire_at, f.enabled, f.note, t],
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
                    seg_value = ?6, valid_from = ?7, expire_at = ?8, enabled = ?9, note = ?10, updated_at = ?11
             WHERE id = ?1",
            params![id, f.ssid_id, f.label, f.passphrase_enc, f.seg_type, f.seg_value, f.valid_from, f.expire_at, f.enabled, f.note, now()],
        )?;
        if n > 0 {
            bump(&tx)?;
        }
        tx.commit()?;
        Ok(n > 0)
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
        })
    }

    /// Replaces everything with the primary's snapshot, keeping its ids and version.
    pub fn apply_snapshot(&self, s: &Snapshot) -> Result<()> {
        let mut c = self.conn();
        let tx = c.transaction()?;
        tx.execute("DELETE FROM psks", [])?;
        tx.execute("DELETE FROM ssids", [])?;
        for r in &s.ssids {
            tx.execute(
                "INSERT INTO ssids(id, name, description) VALUES (?1, ?2, ?3)",
                params![r.id, r.name, r.description],
            )?;
        }
        for p in &s.psks {
            tx.execute(
                &format!("INSERT INTO psks({PSK_COLUMNS}) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"),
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
                    p.updated_at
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
        }
    }

    #[test]
    fn writes_bump_revision_and_snapshot_roundtrips() {
        let a = Store::open_in_memory().unwrap();
        let (_, r0) = a.version().unwrap();
        let s = a.insert_ssid("Guest", "").unwrap();
        assert!(a.insert_ssid("Guest", "").is_err());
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
}
