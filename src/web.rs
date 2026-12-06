// SPDX-License-Identifier: MIT
//! Management UI and JSON API (HTTPS by default), plus `/healthz` and the sync endpoint.

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, put};
use axum::{Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::config::Role;
use crate::state::Shared;
use crate::store::{PskFields, now};
use crate::sync;

const UI: &str = include_str!("ui.html");

type AppResult<T> = std::result::Result<T, ApiError>;

pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(e: anyhow::Error) -> Self {
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"))
    }
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

pub fn router(shared: Arc<Shared>) -> Router {
    let admin = Router::new()
        .route("/", get(|| async { Html(UI) }))
        .route("/api/status", get(status))
        .route("/api/ssids", get(list_ssids).post(create_ssid))
        .route("/api/ssids/{id}", put(update_ssid).delete(delete_ssid))
        .route("/api/psks", get(list_psks).post(create_psk))
        .route("/api/psks/{id}", put(update_psk).delete(delete_psk))
        .route("/api/events", get(events))
        .route_layer(middleware::from_fn_with_state(
            shared.clone(),
            require_admin,
        ));

    Router::new()
        .merge(admin)
        .route("/healthz", get(healthz))
        .route("/api/sync/snapshot", get(sync::serve_snapshot))
        .layer(middleware::from_fn(security_headers))
        .with_state(shared)
}

async fn security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; frame-ancestors 'none'"),
    );
    resp
}

/// HTTP Basic authentication against EASYPSK_ADMIN_USER / EASYPSK_ADMIN_PASSWORD.
/// Writes only accept JSON bodies, which a cross-site form cannot send without a CORS preflight.
async fn require_admin(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: Request,
    next: Next,
) -> Response {
    let Some(password) = shared.cfg.admin_password.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "The web UI is disabled: set EASYPSK_ADMIN_PASSWORD to enable it.",
        )
            .into_response();
    };
    let expected = format!("{}:{}", shared.cfg.admin_user, password);
    let given = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
        });
    match given {
        Some(g) if subtle::ConstantTimeEq::ct_eq(g.as_slice(), expected.as_bytes()).into() => {
            next.run(req).await
        }
        Some(_) => {
            tracing::warn!(%peer, "failed web UI login");
            // Slow down password guessing.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            unauthorized()
        }
        None => unauthorized(),
    }
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"EasyPSK RADIUS\", charset=\"UTF-8\"",
        )],
        "login required",
    )
        .into_response()
}

fn writable(shared: &Shared) -> AppResult<()> {
    match shared.cfg.role {
        Role::Primary => Ok(()),
        Role::Replica => Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "This node is a read-only replica. Make changes on the primary ({}).",
                shared.cfg.primary_url.as_deref().unwrap_or("?")
            ),
        )),
    }
}

async fn healthz(State(shared): State<Arc<Shared>>) -> Response {
    let up = shared.radius_up.load(Ordering::Relaxed);
    let cands = shared.candidates();
    let sync = shared
        .sync
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let body = json!({
        "status": if up { "ok" } else { "starting" },
        "role": shared.cfg.role,
        "node": shared.cfg.node_name,
        "revision": cands.revision,
        "psks": cands.count(),
        "sync": if shared.cfg.role == Role::Replica { Some(sync) } else { None },
    });
    (
        if up {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        },
        Json(body),
    )
        .into_response()
}

async fn status(State(shared): State<Arc<Shared>>) -> Json<serde_json::Value> {
    let cands = shared.candidates();
    let replicas: Vec<_> = shared
        .replicas
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    Json(json!({
        "node": shared.cfg.node_name,
        "role": shared.cfg.role,
        "version": env!("CARGO_PKG_VERSION"),
        "now": now(),
        "started_at": shared.started_at,
        "db_id": cands.db_id,
        "revision": cands.revision,
        "active_psks": cands.count(),
        "decrypt_errors": cands.decrypt_errors,
        "primary_url": shared.cfg.primary_url,
        "sync": shared.sync.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "replicas": replicas,
        "radius": {
            "auth_port": shared.cfg.auth_port,
            "acct_port": shared.cfg.acct_port,
            "clients": shared.cfg.clients.iter().map(|c| c.net.to_string()).collect::<Vec<_>>(),
            "require_message_authenticator": shared.cfg.require_message_authenticator,
        },
    }))
}

async fn events(State(shared): State<Arc<Shared>>) -> Json<serde_json::Value> {
    let ev: Vec<_> = shared
        .events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .take(200)
        .cloned()
        .collect();
    Json(json!(ev))
}

// ---- SSIDs ----

#[derive(Deserialize)]
struct SsidInput {
    name: Option<String>,
    #[serde(default)]
    description: String,
}

fn check_text(field: &str, v: &str, max: usize) -> AppResult<()> {
    if v.chars().count() > max || v.chars().any(char::is_control) {
        return Err(bad(format!(
            "{field}: at most {max} characters, no control characters"
        )));
    }
    Ok(())
}

async fn list_ssids(State(shared): State<Arc<Shared>>) -> AppResult<Json<serde_json::Value>> {
    Ok(Json(json!(shared.store.ssids()?)))
}

async fn create_ssid(
    State(shared): State<Arc<Shared>>,
    Json(inp): Json<SsidInput>,
) -> AppResult<Json<serde_json::Value>> {
    writable(&shared)?;
    let name = inp.name.unwrap_or_default();
    if name.is_empty() || name.len() > 32 {
        return Err(bad(
            "SSID name must be 1 to 32 bytes, exactly as broadcast (case-sensitive)",
        ));
    }
    check_text("SSID", &name, 32)?;
    check_text("description", &inp.description, 200)?;
    let id = shared
        .store
        .insert_ssid(&name, &inp.description)
        .map_err(|e| bad(format!("{e:#}")))?;
    shared.reload_async().await?;
    Ok(Json(json!({ "id": id })))
}

async fn update_ssid(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
    Json(inp): Json<SsidInput>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    check_text("description", &inp.description, 200)?;
    if !shared.store.update_ssid(id, &inp.description)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such SSID".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_ssid(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    if !shared.store.delete_ssid(id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such SSID".into()));
    }
    shared.reload_async().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- PSKs ----

#[derive(Deserialize)]
struct PskInput {
    ssid_id: i64,
    label: String,
    /// Required when creating; empty or absent on update keeps the current one.
    passphrase: Option<String>,
    #[serde(default = "none_str")]
    seg_type: String,
    #[serde(default)]
    seg_value: String,
    valid_from: Option<i64>,
    expire_at: Option<i64>,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    note: String,
}

fn none_str() -> String {
    "none".into()
}
fn yes() -> bool {
    true
}

#[derive(Serialize)]
struct PskView {
    id: i64,
    ssid_id: i64,
    ssid: String,
    label: String,
    passphrase: Option<String>,
    seg_type: String,
    seg_value: String,
    valid_from: i64,
    expire_at: Option<i64>,
    enabled: bool,
    note: String,
    created_at: i64,
    updated_at: i64,
}

async fn list_psks(State(shared): State<Arc<Shared>>) -> AppResult<Json<serde_json::Value>> {
    let ssids: std::collections::HashMap<i64, String> = shared
        .store
        .ssids()?
        .into_iter()
        .map(|s| (s.id, s.name))
        .collect();
    let rows: Vec<PskView> = shared
        .store
        .psks()?
        .into_iter()
        .map(|r| PskView {
            id: r.id,
            ssid_id: r.ssid_id,
            ssid: ssids.get(&r.ssid_id).cloned().unwrap_or_default(),
            label: r.label,
            passphrase: shared.keys.open(&r.passphrase_enc).ok(),
            seg_type: r.seg_type,
            seg_value: r.seg_value,
            valid_from: r.valid_from,
            expire_at: r.expire_at,
            enabled: r.enabled,
            note: r.note,
            created_at: r.created_at,
            updated_at: r.updated_at,
        })
        .collect();
    Ok(Json(json!(rows)))
}

/// WPA2 passphrase rules: 8 to 63 printable ASCII characters.
pub fn valid_passphrase(p: &str) -> bool {
    (8..=63).contains(&p.len()) && p.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn valid_segment(t: &str, v: &str) -> AppResult<()> {
    match t {
        "none" if v.is_empty() => Ok(()),
        "none" => Err(bad("no segmentation value expected for type none")),
        "vlan" => {
            let ok = match v.parse::<u16>() {
                Ok(n) => (1..=4094).contains(&n),
                Err(_) => {
                    !v.is_empty()
                        && v.len() <= 32
                        && v.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                }
            };
            if ok {
                Ok(())
            } else {
                Err(bad(
                    "VLAN must be an ID 1-4094 or a VLAN name (letters, digits, - and _)",
                ))
            }
        }
        "udn" => match v.parse::<u32>() {
            Ok(n) if n > 0 => Ok(()),
            _ => Err(bad("UDN private group ID must be a positive number")),
        },
        _ => Err(bad("segmentation type must be none, vlan or udn")),
    }
}

/// Validates input and rejects a passphrase another PSK of the same SSID already uses
/// (two identical passphrases would be indistinguishable on the air).
fn psk_fields(shared: &Shared, inp: PskInput, editing: Option<i64>) -> AppResult<PskFields> {
    let label = inp.label.trim().to_string();
    if label.is_empty() {
        return Err(bad("label is required"));
    }
    check_text("label", &label, 64)?;
    check_text("note", &inp.note, 500)?;
    valid_segment(&inp.seg_type, inp.seg_value.trim())?;
    if !shared.store.ssids()?.iter().any(|s| s.id == inp.ssid_id) {
        return Err(bad("unknown SSID"));
    }
    let valid_from = inp.valid_from.unwrap_or_else(now);
    if let Some(e) = inp.expire_at
        && e <= valid_from
    {
        return Err(bad("expiry must be after the start time"));
    }

    let passphrase = inp.passphrase.filter(|p| !p.is_empty());
    if editing.is_none() && passphrase.is_none() {
        return Err(bad("passphrase is required"));
    }
    if let Some(p) = &passphrase {
        if !valid_passphrase(p) {
            return Err(bad("passphrase must be 8 to 63 printable ASCII characters"));
        }
        for other in shared
            .store
            .psks()?
            .iter()
            .filter(|r| r.ssid_id == inp.ssid_id && Some(r.id) != editing)
        {
            if shared.keys.open(&other.passphrase_enc).ok().as_deref() == Some(p.as_str()) {
                return Err(bad(format!(
                    "PSK {:?} on this SSID already uses that passphrase",
                    other.label
                )));
            }
        }
    } else if let Some(id) = editing {
        // Moving a PSK to another SSID must not create a duplicate there either.
        let current = shared
            .store
            .psk(id)?
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such PSK".into()))?;
        if current.ssid_id != inp.ssid_id {
            let mine = shared.keys.open(&current.passphrase_enc)?;
            for other in shared
                .store
                .psks()?
                .iter()
                .filter(|r| r.ssid_id == inp.ssid_id && r.id != id)
            {
                if shared.keys.open(&other.passphrase_enc).ok().as_deref() == Some(mine.as_str()) {
                    return Err(bad(format!(
                        "PSK {:?} on that SSID already uses this passphrase",
                        other.label
                    )));
                }
            }
        }
    }

    Ok(PskFields {
        ssid_id: inp.ssid_id,
        label,
        passphrase_enc: passphrase.map(|p| shared.keys.seal(&p)),
        seg_type: inp.seg_type,
        seg_value: inp.seg_value.trim().to_string(),
        valid_from,
        expire_at: inp.expire_at,
        enabled: inp.enabled,
        note: inp.note,
    })
}

async fn create_psk(
    State(shared): State<Arc<Shared>>,
    Json(inp): Json<PskInput>,
) -> AppResult<Json<serde_json::Value>> {
    writable(&shared)?;
    let f = psk_fields(&shared, inp, None)?;
    let id = shared.store.insert_psk(&f)?;
    shared.reload_async().await?;
    tracing::info!(id, label = %f.label, "PSK created");
    Ok(Json(json!({ "id": id })))
}

async fn update_psk(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
    Json(inp): Json<PskInput>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    let f = psk_fields(&shared, inp, Some(id))?;
    if !shared.store.update_psk(id, &f)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such PSK".into()));
    }
    shared.reload_async().await?;
    tracing::info!(id, label = %f.label, "PSK updated");
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_psk(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    if !shared.store.delete_psk(id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such PSK".into()));
    }
    shared.reload_async().await?;
    tracing::info!(id, "PSK deleted");
    Ok(StatusCode::NO_CONTENT)
}

// ---- serving ----

/// Returns (cert.pem, key.pem) under `<data>/tls`, generating a self-signed pair on first start.
fn ensure_cert(shared: &Shared) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let dir = shared.cfg.data_dir.join("tls");
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    let ck = rcgen::generate_simple_self_signed(shared.cfg.web_tls_names.clone())
        .context("generating TLS certificate")?;
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&cert, ck.cert.pem())?;
    crate::keys::write_private(&key, &ck.signing_key.serialize_pem())?;
    tracing::info!(path = %cert.display(), names = ?shared.cfg.web_tls_names, "generated a self-signed web certificate (replace cert.pem/key.pem to use your own)");
    Ok((cert, key))
}

pub async fn serve(shared: Arc<Shared>) -> Result<()> {
    let addr = SocketAddr::new(shared.cfg.web_bind, shared.cfg.web_port);
    let app = router(shared.clone()).into_make_service_with_connect_info::<SocketAddr>();
    if shared.cfg.web_tls {
        let (cert, key) = ensure_cert(&shared)?;
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
            .await
            .context("loading TLS certificate")?;
        tracing::info!(%addr, "web UI listening (HTTPS)");
        axum_server::bind_rustls(addr, tls).serve(app).await?;
    } else {
        tracing::info!(%addr, "web UI listening (plain HTTP: keep it on a management network)");
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding {addr}"))?;
        axum::serve(listener, app).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passphrase_rules() {
        assert!(valid_passphrase("12345678"));
        assert!(valid_passphrase(&"x".repeat(63)));
        assert!(!valid_passphrase("1234567"));
        assert!(!valid_passphrase(&"x".repeat(64)));
        assert!(!valid_passphrase("pässword1"));
        assert!(!valid_passphrase("tab\there!"));
    }

    #[test]
    fn segment_rules() {
        assert!(valid_segment("none", "").is_ok());
        assert!(valid_segment("vlan", "20").is_ok());
        assert!(valid_segment("vlan", "tenant_a").is_ok());
        assert!(valid_segment("vlan", "0").is_err());
        assert!(valid_segment("vlan", "4095").is_err());
        assert!(valid_segment("vlan", "").is_err());
        assert!(valid_segment("udn", "123").is_ok());
        assert!(valid_segment("udn", "x").is_err());
        assert!(valid_segment("acl", "x").is_err());
    }
}
