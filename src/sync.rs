// SPDX-License-Identifier: MIT
//! Primary → replica replication.
//!
//! The replica polls `GET /api/sync/snapshot` on the primary. The primary signs
//! every response body with an HMAC key derived from the shared master key, and
//! the replica applies only bodies whose signature verifies and whose
//! `generated_at` is recent. That gives integrity without needing a trusted TLS
//! certificate between the nodes. Passphrases inside are AES-GCM sealed. The
//! replica keeps its copy in its own SQLite file, so it keeps answering RADIUS
//! with the last good data while the primary is down, including across restarts.
//!
//! The other way, the replica posts its recent authentications and what it
//! learned about clients to `POST /api/sync/report`, signed the same way, so
//! the primary's UI shows every node's activity (and can add those devices).

use anyhow::{Context, Result, anyhow, bail};
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;

use crate::config::Config;
use crate::keys::Keys;
use crate::state::{AuthEvent, ClientSeen, ReplicaSeen, Shared};
use crate::store::{SNAPSHOT_FORMAT, Snapshot, now};

pub const SIGNATURE_HEADER: &str = "x-cisco-psk-signature";
pub const NODE_HEADER: &str = "x-cisco-psk-node";

#[derive(Deserialize)]
pub struct SnapshotQuery {
    db: Option<String>,
    rev: Option<i64>,
}

/// Primary side: `GET /api/sync/snapshot?db=<db_id>&rev=<revision>`.
pub async fn serve_snapshot(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<SnapshotQuery>,
) -> Response {
    if !sync_token_ok(&shared, &headers) {
        tracing::warn!(%peer, "rejected snapshot request with a wrong sync token (different master key?)");
        return (
            StatusCode::UNAUTHORIZED,
            "bad sync token: the replica's master key differs from the primary's",
        )
            .into_response();
    }
    if shared.cfg.role != crate::config::Role::Primary {
        return (StatusCode::CONFLICT, "this node is a replica").into_response();
    }

    let result = (|| -> Result<Snapshot> {
        let (db_id, revision) = shared.store.version()?;
        if q.db.as_deref() == Some(db_id.as_str()) && q.rev == Some(revision) {
            return Ok(Snapshot {
                format: SNAPSHOT_FORMAT,
                db_id,
                revision,
                generated_at: now(),
                unchanged: true,
                ssids: vec![],
                psks: vec![],
                clients: vec![],
                admins: vec![],
                devices: vec![],
            });
        }
        shared.store.snapshot()
    })();
    let snap = match result {
        Ok(s) => s,
        Err(e) => return (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")).into_response(),
    };

    let node = headers
        .get(NODE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("replica")
        .chars()
        .take(64)
        .collect::<String>();
    shared
        .replicas
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            format!("{node}@{}", peer.ip()),
            ReplicaSeen {
                node,
                addr: peer.ip().to_canonical().to_string(),
                at: now(),
                revision: q.rev.unwrap_or(-1),
            },
        );

    let body = serde_json::to_vec(&snap).expect("snapshot serializes");
    let sig = shared.keys.sign(&body);
    (
        [
            (header::CONTENT_TYPE, "application/json".to_string()),
            (header::HeaderName::from_static(SIGNATURE_HEADER), sig),
        ],
        body,
    )
        .into_response()
}

/// Replica → primary: activity since the last report.
#[derive(Serialize, Deserialize)]
pub struct Report {
    pub node: String,
    pub generated_at: i64,
    pub events: Vec<AuthEvent>,
    pub clients: Vec<(String, ClientSeen)>,
}

fn sync_token_ok(shared: &Shared, headers: &HeaderMap) -> bool {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| {
            subtle::ConstantTimeEq::ct_eq(t.as_bytes(), shared.keys.sync_token().as_bytes()).into()
        })
}

/// Primary side: `POST /api/sync/report`.
pub async fn receive_report(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !sync_token_ok(&shared, &headers) {
        tracing::warn!(%peer, "rejected report with a wrong sync token");
        return (StatusCode::UNAUTHORIZED, "bad sync token").into_response();
    }
    if shared.cfg.role != crate::config::Role::Primary {
        return (StatusCode::CONFLICT, "this node is a replica").into_response();
    }
    let sig = headers
        .get(SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !shared.keys.verify(&body, sig) {
        return (StatusCode::UNAUTHORIZED, "report signature does not verify").into_response();
    }
    let report: Report = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, format!("bad report: {e}")).into_response(),
    };
    if (now() - report.generated_at).unsigned_abs() > shared.cfg.sync_max_skew.as_secs() {
        return (StatusCode::BAD_REQUEST, "report too old: check NTP").into_response();
    }
    let node: String = report.node.chars().take(64).collect();
    let events: Vec<AuthEvent> = report
        .events
        .into_iter()
        .take(500)
        .map(|mut e| {
            e.node = node.clone();
            e
        })
        .collect();
    let clients: Vec<_> = report
        .clients
        .into_iter()
        .take(5000)
        .filter_map(|(m, c)| crate::easypsk::parse_mac(m.as_bytes()).map(|m| (m, c)))
        .collect();
    tracing::debug!(%node, events = events.len(), clients = clients.len(), "report from replica");
    shared.merge_events(events);
    shared.merge_clients(clients);
    StatusCode::NO_CONTENT.into_response()
}

/// Replica side: what to report next.
#[derive(Default)]
struct ReportCursor {
    last_seq: u64,
    clients_since: i64,
}

async fn report_once(
    shared: &Arc<Shared>,
    client: &reqwest::Client,
    base: &str,
    cur: &mut ReportCursor,
) -> Result<()> {
    let started = now();
    let events: Vec<AuthEvent> = shared
        .events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|e| e.seq > cur.last_seq)
        .take(200)
        .cloned()
        .collect();
    let clients: Vec<(String, ClientSeen)> = shared
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .filter(|(_, c)| c.updated_at >= cur.clients_since)
        .take(2000)
        .map(|(m, c)| (crate::easypsk::format_mac(m), c.clone()))
        .collect();
    if events.is_empty() && clients.is_empty() {
        return Ok(());
    }
    let max_seq = events.iter().map(|e| e.seq).max().unwrap_or(cur.last_seq);
    let body = serde_json::to_vec(&Report {
        node: shared.cfg.node_name.clone(),
        generated_at: started,
        events,
        clients,
    })?;
    let resp = client
        .post(format!("{base}/api/sync/report"))
        .bearer_auth(shared.keys.sync_token())
        .header(SIGNATURE_HEADER, shared.keys.sign(&body))
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("primary refused the activity report: {}", resp.status());
    }
    cur.last_seq = max_seq;
    cur.clients_since = started;
    Ok(())
}

/// Checks a fetched body and decides what to do with it.
pub fn verify_snapshot(shared: &Shared, body: &[u8], signature: &str) -> Result<Snapshot> {
    verify_with(
        &shared.keys,
        shared.cfg.sync_max_skew.as_secs(),
        body,
        signature,
    )
}

fn verify_with(keys: &Keys, max_skew: u64, body: &[u8], signature: &str) -> Result<Snapshot> {
    if !keys.verify(body, signature) {
        bail!("snapshot signature does not verify: the master keys of primary and replica differ");
    }
    let snap: Snapshot = serde_json::from_slice(body).context("snapshot is not valid JSON")?;
    if snap.format != SNAPSHOT_FORMAT {
        bail!(
            "snapshot format {} is not supported by this version (expected {SNAPSHOT_FORMAT}); upgrade both nodes",
            snap.format
        );
    }
    let skew = (now() - snap.generated_at).unsigned_abs();
    if skew > max_skew {
        bail!(
            "snapshot generated {skew}s away from this node's clock (limit {max_skew}s): check NTP on both hosts"
        );
    }
    Ok(snap)
}

pub fn http_client() -> reqwest::Client {
    // Integrity comes from the HMAC signature, so the primary's self-signed certificate is accepted.
    reqwest::Client::builder()
        .tls_danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(15))
        .build()
        .expect("HTTP client")
}

async fn fetch(
    client: &reqwest::Client,
    keys: &Keys,
    base: &str,
    node: &str,
    query: &str,
) -> Result<(reqwest::StatusCode, Option<String>, Vec<u8>)> {
    let url = format!("{base}/api/sync/snapshot{query}");
    let resp = client
        .get(&url)
        .bearer_auth(keys.sync_token())
        .header(NODE_HEADER, node)
        .send()
        .await
        .with_context(|| format!("cannot reach primary at {base}"))?;
    let status = resp.status();
    let sig = resp
        .headers()
        .get(SIGNATURE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    Ok((status, sig, resp.bytes().await?.to_vec()))
}

/// Proves a candidate master key is the primary's: the primary must accept its
/// sync token and the returned snapshot must carry a valid signature.
pub async fn check_key(cfg: &Config, keys: &Keys) -> Result<()> {
    let base = cfg
        .primary_url
        .as_deref()
        .context("CISCO_PSK_PRIMARY_URL is not set")?;
    let (status, sig, body) = fetch(&http_client(), keys, base, &cfg.node_name, "").await?;
    if status == reqwest::StatusCode::UNAUTHORIZED {
        bail!("the primary rejected this key: it is not the primary's master key");
    }
    if !status.is_success() {
        bail!(
            "primary answered {status}: {}",
            String::from_utf8_lossy(&body)
                .chars()
                .take(200)
                .collect::<String>()
        );
    }
    verify_with(
        keys,
        cfg.sync_max_skew.as_secs(),
        &body,
        sig.as_deref()
            .context("primary response has no signature")?,
    )?;
    Ok(())
}

async fn sync_once(shared: &Arc<Shared>, client: &reqwest::Client, base: &str) -> Result<bool> {
    let (db_id, revision) = shared.store.version()?;
    let (status, sig, body) = fetch(
        client,
        &shared.keys,
        base,
        &shared.cfg.node_name,
        &format!("?db={db_id}&rev={revision}"),
    )
    .await?;
    if !status.is_success() {
        bail!(
            "primary answered {status}: {}",
            String::from_utf8_lossy(&body)
                .chars()
                .take(200)
                .collect::<String>()
        );
    }
    let sig = sig.ok_or_else(|| anyhow!("primary response has no signature"))?;
    let snap = verify_snapshot(shared, &body, &sig)?;

    if snap.unchanged {
        if snap.db_id != db_id || snap.revision != revision {
            bail!("primary said unchanged but reports a different version");
        }
        return Ok(false);
    }
    if snap.db_id == db_id && snap.revision == revision {
        return Ok(false);
    }
    let shared2 = shared.clone();
    tokio::task::spawn_blocking(move || -> Result<()> {
        shared2.store.apply_snapshot(&snap)?;
        shared2.reload()
    })
    .await??;
    Ok(true)
}

/// Replica side: poll the primary forever.
pub async fn run_replica(shared: Arc<Shared>) {
    let base = shared
        .cfg
        .primary_url
        .clone()
        .expect("replica has a primary URL");
    let client = http_client();
    let mut cursor = ReportCursor::default();
    let mut report_error = false;
    let mut interval = tokio::time::interval(shared.cfg.sync_interval);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tracing::info!(primary = %base, every = ?shared.cfg.sync_interval, "replica sync started");
    loop {
        interval.tick().await;
        let t = now();
        let result = sync_once(&shared, &client, &base).await;
        if result.is_ok() {
            match report_once(&shared, &client, &base, &mut cursor).await {
                Ok(()) => report_error = false,
                Err(e) if !report_error => {
                    report_error = true;
                    tracing::warn!("could not send recent activity to the primary: {e:#}");
                }
                Err(_) => {}
            }
        }
        let mut st = shared.sync.lock().unwrap_or_else(|e| e.into_inner());
        st.last_attempt = Some(t);
        match result {
            Ok(changed) => {
                if st.last_error.take().is_some() {
                    tracing::info!("sync with primary recovered");
                }
                st.last_success = Some(t);
                if changed {
                    st.last_change = Some(t);
                    tracing::info!("applied a new snapshot from the primary");
                }
            }
            Err(e) => {
                let msg = format!("{e:#}");
                if st.last_error.as_deref() != Some(msg.as_str()) {
                    tracing::warn!(
                        "sync with primary failed (still serving the last good copy): {msg}"
                    );
                }
                st.last_error = Some(msg);
            }
        }
    }
}
