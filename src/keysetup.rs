// SPDX-License-Identifier: MIT
//! First start of a replica that has no master key yet.
//!
//! Instead of failing, the replica serves a one-page form on its web port where
//! the primary's master key can be pasted. A key is only accepted after it has
//! been proven against the primary (the primary accepts its sync token and the
//! snapshot it returns verifies), so a guessed or wrong key gets nowhere and the
//! form needs no login. As a fallback, copying `master.key` into the data
//! folder works too: the file is checked every few seconds.

use anyhow::Result;
use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};

use crate::config::Config;
use crate::keys::{self, Keys};
use crate::{sync, web};

struct Setup {
    cfg: Config,
    done: Notify,
    /// Serializes attempts; each one waits a moment, which limits guessing.
    attempt: Mutex<()>,
}

/// Returns once `<data>/master.key` exists and holds a key.
pub async fn wait_for_master_key(cfg: &Config) -> Result<()> {
    let path = keys::master_key_path(cfg);
    tracing::warn!(
        "this replica has no master key yet. Open this node's web UI and paste the primary's key \
         (primary web UI: Status → Show master key), or copy master.key from the primary's data folder to {}",
        path.display()
    );
    let setup = Arc::new(Setup {
        cfg: cfg.clone(),
        done: Notify::new(),
        attempt: Mutex::new(()),
    });
    let app = Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route(
            "/healthz",
            get(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({ "status": "waiting for master key" })),
                )
            }),
        )
        .route("/api/master-key", post(submit))
        .layer(middleware::from_fn(web::security_headers))
        .with_state(setup.clone());

    let s = setup.clone();
    let watch_path = path.clone();
    let watcher = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            if watch_path.exists() {
                s.done.notify_one();
                return;
            }
        }
    });
    let s = setup.clone();
    web::serve_app(cfg, app, async move { s.done.notified().await }).await?;
    watcher.abort();
    tracing::info!(path = %path.display(), "master key present; starting normally");
    Ok(())
}

#[derive(Deserialize)]
struct Submit {
    key: String,
}

async fn submit(State(setup): State<Arc<Setup>>, Json(s): Json<Submit>) -> Response {
    let _guard = setup.attempt.lock().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let fail =
        |code: StatusCode, msg: String| (code, Json(json!({ "error": msg }))).into_response();
    let master = match keys::decode_master(&s.key) {
        Ok(m) => m,
        Err(e) => return fail(StatusCode::BAD_REQUEST, format!("{e:#}")),
    };
    if let Err(e) = sync::check_key(&setup.cfg, &Keys::from_master(&master)).await {
        tracing::warn!("master key from the web UI not accepted: {e:#}");
        return fail(StatusCode::FORBIDDEN, format!("{e:#}"));
    }
    let path = keys::master_key_path(&setup.cfg);
    if !path.exists()
        && let Err(e) = keys::write_private(&path, s.key.trim())
    {
        return fail(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
    }
    tracing::info!("master key verified against the primary and saved");
    setup.done.notify_one();
    StatusCode::NO_CONTENT.into_response()
}

const PAGE: &str = r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cisco PSK RADIUS: replica setup</title>
<style>
  :root { --bg:#f6f7f9; --card:#fff; --text:#1d2330; --muted:#657085; --line:#e3e6eb; --accent:#1f6feb; --bad:#cf222e; --ok:#1a7f37;
          font-family: system-ui, -apple-system, "Segoe UI", sans-serif; font-size: 14px; }
  @media (prefers-color-scheme: dark) { :root { --bg:#0d1117; --card:#161b22; --text:#e6edf3; --muted:#8b949e; --line:#30363d; --accent:#4493f8; --bad:#f85149; --ok:#3fb950; } }
  body { margin:0; background:var(--bg); color:var(--text); }
  form { max-width:480px; margin:60px auto; background:var(--card); border:1px solid var(--line); border-radius:8px; padding:18px; display:grid; gap:12px; }
  h1 { font-size:18px; margin:0; } p { margin:0; color:var(--muted); line-height:1.45; }
  input { font:inherit; font-family:ui-monospace,monospace; padding:6px 8px; border:1px solid var(--line); border-radius:6px; background:var(--bg); color:var(--text); }
  button { font:inherit; padding:7px 12px; border-radius:6px; border:1px solid var(--accent); background:var(--accent); color:#fff; cursor:pointer; }
  #msg.bad { color:var(--bad); } #msg.ok { color:var(--ok); }
</style></head>
<body>
<form id="f">
  <h1>Replica setup: master key</h1>
  <p>This replica needs the primary's master key to sync. On the primary's web UI open <b>Status → Show master key</b> and paste it here. The key is checked against the primary before it is saved.</p>
  <p>Alternatively copy <code>master.key</code> from the primary's data folder into this node's data folder; it is picked up within a few seconds.</p>
  <input name="key" autocomplete="off" spellcheck="false" placeholder="base64 key, 44 characters" required>
  <button>Save key</button>
  <p id="msg"></p>
</form>
<script>
"use strict";
const msg = document.getElementById("msg");
document.getElementById("f").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  msg.className = ""; msg.textContent = "Checking with the primary…";
  try {
    const r = await fetch("/api/master-key", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ key: ev.target.key.value }) });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
    msg.className = "ok"; msg.textContent = "Key accepted. Starting the replica…";
    setTimeout(() => location.reload(), 4000);
  } catch (e) { msg.className = "bad"; msg.textContent = e.message; }
});
</script>
</body></html>
"#;
