// SPDX-License-Identifier: MIT
//! Management UI and JSON API (HTTPS by default), plus `/healthz`, the sync
//! endpoint.
//!
//! Login uses a session cookie (HttpOnly, SameSite=Strict). Scripts may use
//! HTTP Basic instead. Writes only accept JSON bodies, which a cross-site form
//! cannot send without a CORS preflight.

use anyhow::{Context, Result};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::auth::{self, SESSION_COOKIE, SESSION_TTL_SECS};
use crate::config::{Config, Role, parse_net};
use crate::state::Shared;
use crate::store::{DeviceFields, PskFields, now};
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

/// The logged-in admin, set by `require_admin`.
#[derive(Clone)]
struct Admin {
    user: String,
    token: Option<String>,
}

pub fn router(shared: Arc<Shared>) -> Router {
    let admin = Router::new()
        .route("/api/status", get(status))
        .route("/api/ssids", get(list_ssids).post(create_ssid))
        .route("/api/ssids/{id}", put(update_ssid).delete(delete_ssid))
        .route("/api/psks", get(list_psks).post(create_psk))
        .route("/api/psks/{id}", put(update_psk).delete(delete_psk))
        .route("/api/psks/{id}/passphrase", post(rotate_passphrase))
        .route("/api/devices", get(list_devices).post(create_device))
        .route(
            "/api/devices/{id}",
            put(update_device).delete(delete_device),
        )
        .route("/api/disconnect", post(disconnect_client))
        .route("/api/clients", get(list_clients).post(create_client))
        .route(
            "/api/clients/{id}",
            put(update_client).delete(delete_client),
        )
        .route("/api/events", get(events))
        .route("/api/account/password", post(change_password))
        .route("/api/master-key/reveal", post(reveal_master_key))
        .route_layer(middleware::from_fn_with_state(
            shared.clone(),
            require_admin,
        ));

    Router::new()
        .merge(admin)
        .route("/", get(|| async { Html(UI) }))
        .route("/healthz", get(healthz))
        .route("/api/session", get(session_info))
        .route("/api/setup", post(setup))
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/sync/snapshot", get(sync::serve_snapshot))
        .route("/api/sync/report", post(sync::receive_report))
        .layer(middleware::from_fn(security_headers))
        .with_state(shared)
}

pub async fn security_headers(req: Request, next: Next) -> Response {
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

// ---- sessions ----

fn session_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == SESSION_COOKIE)
        .map(|(_, v)| v.to_string())
}

fn session_cookie(shared: &Shared, token: &str, max_age: i64) -> String {
    let secure = if shared.cfg.web_tls { "; Secure" } else { "" };
    format!(
        "{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}"
    )
}

async fn check_password(shared: &Arc<Shared>, user: &str, password: &str) -> Result<bool> {
    let Some(row) = shared.store.admin(user)? else {
        // Spend comparable time for unknown users.
        let _ = tokio::task::spawn_blocking(|| auth::hash_password("timing")).await;
        return Ok(false);
    };
    let password = password.to_string();
    Ok(tokio::task::spawn_blocking(move || auth::verify_password(&password, &row.pw_hash)).await?)
}

async fn require_admin(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
    next: Next,
) -> Response {
    if let Some(token) = session_token(req.headers()) {
        let user = shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch(&token);
        if let Some(user) = user {
            req.extensions_mut().insert(Admin {
                user,
                token: Some(token),
            });
            return next.run(req).await;
        }
    }
    // HTTP Basic for scripts.
    let basic = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|b| {
            base64::engine::general_purpose::STANDARD
                .decode(b.trim())
                .ok()
        })
        .and_then(|b| String::from_utf8(b).ok());
    if let Some((user, password)) = basic.as_deref().and_then(|b| b.split_once(':')) {
        let ip = peer.ip().to_canonical();
        if shared
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .blocked(ip)
        {
            return ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "too many failed logins; wait 5 minutes".into(),
            )
            .into_response();
        }
        match check_password(&shared, user, password).await {
            Ok(true) => {
                shared
                    .throttle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clear(ip);
                req.extensions_mut().insert(Admin {
                    user: user.to_string(),
                    token: None,
                });
                return next.run(req).await;
            }
            Ok(false) => {
                tracing::warn!(%peer, user, "failed API login");
                shared
                    .throttle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .fail(ip);
            }
            Err(e) => return ApiError::from(e).into_response(),
        }
    }
    ApiError(StatusCode::UNAUTHORIZED, "login required".into()).into_response()
}

#[derive(Serialize)]
struct SessionInfo {
    authenticated: bool,
    user: Option<String>,
    setup_required: bool,
    waiting_for_sync: bool,
    role: Role,
    node: String,
}

async fn session_info(
    State(shared): State<Arc<Shared>>,
    headers: HeaderMap,
) -> AppResult<Json<SessionInfo>> {
    let user = session_token(&headers).and_then(|t| {
        shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch(&t)
    });
    let no_admins = shared.store.admins()?.is_empty();
    Ok(Json(SessionInfo {
        authenticated: user.is_some(),
        user,
        setup_required: shared.cfg.role == Role::Primary && no_admins,
        waiting_for_sync: shared.cfg.role == Role::Replica && no_admins,
        role: shared.cfg.role,
        node: shared.cfg.node_name.clone(),
    }))
}

#[derive(Deserialize)]
struct Credentials {
    username: String,
    password: String,
    #[serde(default)]
    setup_code: String,
}

fn logged_in(shared: &Shared, user: &str) -> Response {
    let token = shared
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .create(user);
    (
        [(
            header::SET_COOKIE,
            session_cookie(shared, &token, SESSION_TTL_SECS),
        )],
        Json(json!({ "user": user })),
    )
        .into_response()
}

/// First-time setup: creates the first admin. Requires the code from the log.
async fn setup(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(c): Json<Credentials>,
) -> AppResult<Response> {
    if shared.cfg.role != Role::Primary {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "accounts are created on the primary and synced to replicas".into(),
        ));
    }
    let ip = peer.ip().to_canonical();
    if shared
        .throttle
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .blocked(ip)
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts; wait 5 minutes".into(),
        ));
    }
    let expected = shared
        .setup_code
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(expected) = expected else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "setup is already complete; log in instead".into(),
        ));
    };
    if !auth::setup_code_matches(&expected, &c.setup_code) {
        shared
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fail(ip);
        tracing::warn!(%peer, "wrong setup code");
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "wrong setup code: copy it from the container log".into(),
        ));
    }
    let user = c.username.trim().to_string();
    if !auth::valid_username(&user) {
        return Err(bad("user name: 1 to 32 letters, digits or . _ - @"));
    }
    auth::check_new_password(&c.password).map_err(bad)?;
    let pw = c.password.clone();
    let hash = tokio::task::spawn_blocking(move || auth::hash_password(&pw))
        .await
        .map_err(anyhow::Error::from)??;
    shared
        .store
        .create_first_admin(&user, &hash)
        .map_err(|e| ApiError(StatusCode::CONFLICT, format!("{e:#}")))?;
    *shared.setup_code.lock().unwrap_or_else(|e| e.into_inner()) = None;
    tracing::info!(%peer, user, "first admin account created");
    Ok(logged_in(&shared, &user))
}

async fn login(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Json(c): Json<Credentials>,
) -> AppResult<Response> {
    let ip = peer.ip().to_canonical();
    if shared
        .throttle
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .blocked(ip)
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed logins; wait 5 minutes".into(),
        ));
    }
    if check_password(&shared, c.username.trim(), &c.password).await? {
        shared
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear(ip);
        tracing::info!(%peer, user = c.username.trim(), "logged in");
        Ok(logged_in(&shared, c.username.trim()))
    } else {
        shared
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fail(ip);
        tracing::warn!(%peer, user = c.username.trim(), "failed login");
        Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "wrong user name or password".into(),
        ))
    }
}

async fn logout(State(shared): State<Arc<Shared>>, headers: HeaderMap) -> Response {
    if let Some(t) = session_token(&headers) {
        shared
            .sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&t);
    }
    (
        [(header::SET_COOKIE, session_cookie(&shared, "", 0))],
        StatusCode::NO_CONTENT,
    )
        .into_response()
}

#[derive(Deserialize)]
struct PasswordChange {
    current: String,
    new: String,
}

async fn change_password(
    State(shared): State<Arc<Shared>>,
    Extension(admin): Extension<Admin>,
    Json(p): Json<PasswordChange>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    if !check_password(&shared, &admin.user, &p.current).await? {
        return Err(ApiError(
            StatusCode::FORBIDDEN,
            "current password is wrong".into(),
        ));
    }
    auth::check_new_password(&p.new).map_err(bad)?;
    let new = p.new.clone();
    let hash = tokio::task::spawn_blocking(move || auth::hash_password(&new))
        .await
        .map_err(anyhow::Error::from)??;
    shared.store.set_admin_password(&admin.user, &hash)?;
    shared
        .sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .revoke_user(&admin.user, admin.token.as_deref());
    tracing::info!(user = %admin.user, "password changed; other sessions ended");
    Ok(StatusCode::NO_CONTENT)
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
        "controllers": cands.clients.len(),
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
        "devices": cands.devices.len(),
        "controllers": cands.clients.len(),
        "decrypt_errors": cands.decrypt_errors,
        "primary_url": shared.cfg.primary_url,
        "sync": shared.sync.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        "replicas": replicas,
        "radius": {
            "auth_port": shared.cfg.auth_port,
            "acct_port": shared.cfg.acct_port,
            "require_message_authenticator": shared.cfg.require_message_authenticator,
            "coa_port": shared.cfg.coa_port,
        },
    }))
}

/// What is known about a client, for the UI.
fn client_json(c: &crate::state::ClientSeen) -> serde_json::Value {
    json!({
        "ap": c.ap,
        "ip": c.ip,
        "hostname": c.hostname,
        "dhcp_vendor": c.dhcp_vendor,
        "user_agent": c.user_agent,
        "device_type": c.device_type,
        "first_seen": c.first_seen,
        "last_seen": c.last_seen,
        "last_node": c.node,
        "accounting": c.accounting,
    })
}

/// Recent authentications: this node's and, on a primary, its replicas'. Each
/// carries what is currently known about the client.
async fn events(State(shared): State<Arc<Shared>>) -> Json<serde_json::Value> {
    let ev: Vec<_> = shared
        .events
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .take(200)
        .cloned()
        .collect();
    let seen = shared.seen.lock().unwrap_or_else(|e| e.into_inner());
    let out: Vec<serde_json::Value> = ev
        .iter()
        .map(|e| {
            let mut v = json!(e);
            if let Some(c) =
                crate::easypsk::parse_mac(e.client_mac.as_bytes()).and_then(|m| seen.get(&m))
            {
                v["client"] = client_json(c);
            }
            v
        })
        .collect();
    Json(json!(out))
}

#[derive(Deserialize)]
struct Reveal {
    password: String,
}

/// Shows the master key (to set up a replica) after the admin re-enters their password.
async fn reveal_master_key(
    State(shared): State<Arc<Shared>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    Extension(admin): Extension<Admin>,
    Json(r): Json<Reveal>,
) -> AppResult<Json<serde_json::Value>> {
    let ip = peer.ip().to_canonical();
    if shared
        .throttle
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .blocked(ip)
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed attempts; wait 5 minutes".into(),
        ));
    }
    if !check_password(&shared, &admin.user, &r.password).await? {
        shared
            .throttle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .fail(ip);
        return Err(ApiError(StatusCode::FORBIDDEN, "wrong password".into()));
    }
    tracing::warn!(user = %admin.user, %peer, "master key revealed in the web UI");
    Ok(Json(json!({ "key": shared.keys.master_b64() })))
}

fn check_text(field: &str, v: &str, max: usize) -> AppResult<()> {
    if v.chars().count() > max || v.chars().any(char::is_control) {
        return Err(bad(format!(
            "{field}: at most {max} characters, no control characters"
        )));
    }
    Ok(())
}

// ---- RADIUS clients (controllers) ----

#[derive(Deserialize)]
struct ClientInput {
    cidr: String,
    /// Required when creating; empty or absent on update keeps the current one.
    secret: Option<String>,
    #[serde(default)]
    description: String,
}

#[derive(Serialize)]
struct ClientView {
    id: i64,
    cidr: String,
    secret: Option<String>,
    description: String,
}

async fn list_clients(State(shared): State<Arc<Shared>>) -> AppResult<Json<serde_json::Value>> {
    let rows: Vec<ClientView> = shared
        .store
        .clients()?
        .into_iter()
        .map(|c| ClientView {
            id: c.id,
            secret: shared.keys.open(&c.secret_enc).ok(),
            cidr: c.cidr,
            description: c.description,
        })
        .collect();
    Ok(Json(json!(rows)))
}

fn client_fields(
    shared: &Shared,
    inp: &ClientInput,
    creating: bool,
) -> AppResult<(String, Option<String>)> {
    let net = parse_net(&inp.cidr).map_err(|e| bad(format!("{e:#}")))?;
    check_text("description", &inp.description, 200)?;
    let secret = inp.secret.as_deref().filter(|s| !s.is_empty());
    match secret {
        Some(s)
            if s.len() < 12 || s.len() > 128 || !s.bytes().all(|b| (0x21..=0x7e).contains(&b)) =>
        {
            Err(bad(
                "shared secret: 12 to 128 printable characters without spaces",
            ))
        }
        None if creating => Err(bad("shared secret is required")),
        s => Ok((net.to_string(), s.map(|s| shared.keys.seal(s)))),
    }
}

async fn create_client(
    State(shared): State<Arc<Shared>>,
    Json(inp): Json<ClientInput>,
) -> AppResult<Json<serde_json::Value>> {
    writable(&shared)?;
    let (cidr, sealed) = client_fields(&shared, &inp, true)?;
    let id = shared
        .store
        .insert_client(&cidr, sealed.as_deref().expect("checked"), &inp.description)
        .map_err(|e| bad(format!("{e:#}")))?;
    shared.reload_async().await?;
    tracing::info!(%cidr, "controller added");
    Ok(Json(json!({ "id": id })))
}

async fn update_client(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
    Json(inp): Json<ClientInput>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    let (cidr, sealed) = client_fields(&shared, &inp, false)?;
    if !shared
        .store
        .update_client(id, &cidr, sealed.as_deref(), &inp.description)
        .map_err(|e| bad(format!("{e:#}")))?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such controller".into()));
    }
    shared.reload_async().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_client(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    if !shared.store.delete_client(id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such controller".into()));
    }
    shared.reload_async().await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- SSIDs ----

#[derive(Deserialize)]
struct SsidInput {
    name: Option<String>,
    #[serde(default)]
    description: String,
    #[serde(default = "easypsk_str")]
    mode: String,
    #[serde(default)]
    default_psk_id: Option<i64>,
}

fn easypsk_str() -> String {
    "easypsk".into()
}

fn check_mode(mode: &str) -> AppResult<()> {
    match mode {
        "easypsk" | "ipsk" => Ok(()),
        _ => Err(bad("mode must be easypsk or ipsk")),
    }
}

/// EasyPSK tells PSKs apart by passphrase, so an EasyPSK SSID cannot have two
/// PSKs with the same one. iPSK chooses by MAC, so it can.
fn duplicate_passphrase(
    shared: &Shared,
    ssid_id: i64,
    passphrase: &str,
    except: Option<i64>,
) -> AppResult<Option<String>> {
    for other in shared
        .store
        .psks()?
        .iter()
        .filter(|r| r.ssid_id == ssid_id && Some(r.id) != except)
    {
        if shared.keys.open(&other.passphrase_enc).ok().as_deref() == Some(passphrase) {
            return Ok(Some(other.label.clone()));
        }
    }
    Ok(None)
}

fn ssid_mode(shared: &Shared, ssid_id: i64) -> AppResult<String> {
    shared
        .store
        .ssids()?
        .into_iter()
        .find(|s| s.id == ssid_id)
        .map(|s| s.mode)
        .ok_or_else(|| bad("unknown SSID"))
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
    check_mode(&inp.mode)?;
    let id = shared
        .store
        .insert_ssid(&name, &inp.description, &inp.mode)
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
    check_mode(&inp.mode)?;
    if inp.mode == "easypsk" {
        // Switching to EasyPSK: passphrases must be unique on the SSID.
        let rows: Vec<_> = shared
            .store
            .psks()?
            .into_iter()
            .filter(|r| r.ssid_id == id)
            .collect();
        for r in &rows {
            if let Ok(p) = shared.keys.open(&r.passphrase_enc)
                && let Some(other) = duplicate_passphrase(&shared, id, &p, Some(r.id))?
            {
                return Err(bad(format!(
                    "PSKs {:?} and {other:?} share a passphrase, which EasyPSK cannot tell apart",
                    r.label
                )));
            }
        }
    }
    if !shared
        .store
        .update_ssid(id, &inp.description, &inp.mode, inp.default_psk_id)
        .map_err(|e| bad(format!("{e:#}")))?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such SSID".into()));
    }
    shared.reload_async().await?;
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
    #[serde(default)]
    avpairs: String,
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
    avpairs: String,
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
            avpairs: r.avpairs,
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

/// Extra Cisco-AVPairs: one `name=value` per line. The PSK itself is set by the server.
pub fn normalize_avpairs(v: &str) -> AppResult<String> {
    let lines: Vec<&str> = v.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.len() > 16 {
        return Err(bad("at most 16 extra AVPairs"));
    }
    for l in &lines {
        let ok = l.len() <= 240
            && l.bytes().all(|b| (0x20..=0x7e).contains(&b))
            && l.split_once('=').is_some_and(|(n, _)| {
                !n.is_empty()
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_:".contains(&b))
            });
        if !ok {
            return Err(bad(format!(
                "AVPair {l:?}: expected name=value (printable ASCII, at most 240 characters)"
            )));
        }
        let name = l.split_once('=').expect("checked").0.to_ascii_lowercase();
        if name == "psk" || name == "psk-mode" {
            return Err(bad("psk and psk-mode are set from the passphrase"));
        }
    }
    Ok(lines.join("\n"))
}

/// Validates input. On an EasyPSK SSID, rejects a passphrase another PSK there
/// already uses (two identical passphrases would be indistinguishable on the air).
fn psk_fields(shared: &Shared, inp: PskInput, editing: Option<i64>) -> AppResult<PskFields> {
    let label = inp.label.trim().to_string();
    if label.is_empty() {
        return Err(bad("label is required"));
    }
    check_text("label", &label, 64)?;
    check_text("note", &inp.note, 500)?;
    valid_segment(&inp.seg_type, inp.seg_value.trim())?;
    let avpairs = normalize_avpairs(&inp.avpairs)?;
    let unique = ssid_mode(shared, inp.ssid_id)? == "easypsk";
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
        if unique && let Some(other) = duplicate_passphrase(shared, inp.ssid_id, p, editing)? {
            return Err(bad(format!(
                "PSK {other:?} on this EasyPSK SSID already uses that passphrase"
            )));
        }
    } else if let Some(id) = editing {
        // Moving a PSK to another SSID must not create a duplicate there either.
        let current = shared
            .store
            .psk(id)?
            .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such PSK".into()))?;
        if current.ssid_id != inp.ssid_id && unique {
            let mine = shared.keys.open(&current.passphrase_enc)?;
            if let Some(other) = duplicate_passphrase(shared, inp.ssid_id, &mine, Some(id))? {
                return Err(bad(format!(
                    "PSK {other:?} on that EasyPSK SSID already uses this passphrase"
                )));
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
        avpairs,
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

#[derive(Deserialize)]
struct RotateInput {
    passphrase: String,
    /// iPSK: also change every other PSK (group) of the SSID that has the
    /// same current passphrase, since devices can't tell them apart.
    #[serde(default)]
    include_shared: bool,
}

/// PSKs of the same SSID whose passphrase equals PSK `id`'s, `id` excluded.
fn sharing_passphrase(shared: &Shared, id: i64) -> AppResult<Vec<crate::store::PskRow>> {
    let rows = shared.store.psks()?;
    let me = rows
        .iter()
        .find(|r| r.id == id)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such PSK".into()))?;
    let mine = shared.keys.open(&me.passphrase_enc).ok();
    Ok(rows
        .iter()
        .filter(|r| r.ssid_id == me.ssid_id && r.id != id)
        .filter(|r| mine.is_some() && shared.keys.open(&r.passphrase_enc).ok() == mine)
        .cloned()
        .collect())
}

async fn rotate_passphrase(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
    Json(inp): Json<RotateInput>,
) -> AppResult<Json<serde_json::Value>> {
    writable(&shared)?;
    if !valid_passphrase(&inp.passphrase) {
        return Err(bad("passphrase must be 8 to 63 printable ASCII characters"));
    }
    let row = shared
        .store
        .psk(id)?
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, "no such PSK".into()))?;
    let ipsk = ssid_mode(&shared, row.ssid_id)? == "ipsk";
    let mut targets = vec![row.clone()];
    if ipsk && inp.include_shared {
        targets.extend(sharing_passphrase(&shared, id)?);
    }
    let ids: Vec<i64> = targets.iter().map(|r| r.id).collect();
    if !ipsk
        && let Some(other) = duplicate_passphrase(&shared, row.ssid_id, &inp.passphrase, Some(id))?
    {
        return Err(bad(format!(
            "PSK {other:?} on this EasyPSK SSID already uses that passphrase"
        )));
    }
    shared
        .store
        .set_passphrase(&ids, &shared.keys.seal(&inp.passphrase))?;
    shared.reload_async().await?;
    let labels: Vec<&str> = targets.iter().map(|r| r.label.as_str()).collect();
    tracing::info!(?labels, "passphrase changed");
    Ok(Json(json!({ "updated": labels })))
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

// ---- iPSK devices ----

#[derive(Deserialize)]
struct DeviceInput {
    mac: String,
    /// `None`: the SSID's default PSK.
    psk_id: Option<i64>,
    #[serde(default)]
    name: String,
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default)]
    note: String,
    /// Disconnect the client after saving so it reconnects with its new PSK/VLAN.
    #[serde(default)]
    reconnect: bool,
}

#[derive(Serialize)]
struct DeviceView {
    id: i64,
    mac: String,
    psk_id: Option<i64>,
    psk: Option<String>,
    name: String,
    enabled: bool,
    note: String,
    last_seen: Option<i64>,
    vendor: Option<String>,
    random_mac: bool,
    client: Option<serde_json::Value>,
    created_at: i64,
    updated_at: i64,
}

async fn list_devices(State(shared): State<Arc<Shared>>) -> AppResult<Json<serde_json::Value>> {
    let labels: std::collections::HashMap<i64, String> = shared
        .store
        .psks()?
        .into_iter()
        .map(|p| (p.id, p.label))
        .collect();
    let devices = shared.store.devices()?;
    let seen = shared.seen.lock().unwrap_or_else(|e| e.into_inner());
    let rows: Vec<DeviceView> = devices
        .into_iter()
        .map(|d| {
            let mac = crate::easypsk::parse_mac(d.mac.as_bytes());
            let c = mac.and_then(|m| seen.get(&m));
            DeviceView {
                id: d.id,
                last_seen: c.map(|c| c.last_seen),
                vendor: mac.and_then(|m| crate::oui::vendor(&m)),
                random_mac: mac.is_some_and(|m| crate::oui::is_random(&m)),
                client: c.map(client_json),
                psk: d.psk_id.and_then(|p| labels.get(&p).cloned()),
                psk_id: d.psk_id,
                mac: d.mac,
                name: d.name,
                enabled: d.enabled,
                note: d.note,
                created_at: d.created_at,
                updated_at: d.updated_at,
            }
        })
        .collect();
    Ok(Json(json!(rows)))
}

fn parse_device_mac(v: &str) -> AppResult<crate::wpa::MacAddr> {
    let v = v.trim();
    if v.len() > 17 {
        return Err(bad(
            "MAC address: 12 hex digits, optionally separated by : - or .",
        ));
    }
    crate::easypsk::parse_mac(v.as_bytes())
        .ok_or_else(|| bad("MAC address: 12 hex digits, optionally separated by : - or ."))
}

fn device_fields(shared: &Shared, inp: &DeviceInput) -> AppResult<DeviceFields> {
    let mac = parse_device_mac(&inp.mac)?;
    check_text("name", inp.name.trim(), 64)?;
    check_text("note", &inp.note, 500)?;
    if let Some(p) = inp.psk_id {
        let row = shared.store.psk(p)?.ok_or_else(|| bad("unknown PSK"))?;
        if ssid_mode(shared, row.ssid_id)? != "ipsk" {
            return Err(bad("devices can only be given a PSK of an iPSK SSID"));
        }
    }
    Ok(DeviceFields {
        mac: crate::easypsk::format_mac(&mac),
        psk_id: inp.psk_id,
        name: inp.name.trim().to_string(),
        enabled: inp.enabled,
        note: inp.note.clone(),
    })
}

async fn reconnect_if(shared: &Shared, want: bool, mac: &str) -> Option<serde_json::Value> {
    if !want {
        return None;
    }
    let mac = crate::easypsk::parse_mac(mac.as_bytes())?;
    Some(match crate::coa::disconnect(shared, &mac).await {
        Ok(r) => json!(r),
        Err(e) => json!([{ "controller": "", "ok": false, "detail": format!("{e:#}") }]),
    })
}

async fn create_device(
    State(shared): State<Arc<Shared>>,
    Json(inp): Json<DeviceInput>,
) -> AppResult<Json<serde_json::Value>> {
    writable(&shared)?;
    let f = device_fields(&shared, &inp)?;
    let id = shared
        .store
        .insert_device(&f)
        .map_err(|e| bad(format!("{e:#}")))?;
    shared.reload_async().await?;
    tracing::info!(id, mac = %f.mac, "device added");
    let disconnect = reconnect_if(&shared, inp.reconnect, &f.mac).await;
    Ok(Json(json!({ "id": id, "disconnect": disconnect })))
}

async fn update_device(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
    Json(inp): Json<DeviceInput>,
) -> AppResult<Json<serde_json::Value>> {
    writable(&shared)?;
    let f = device_fields(&shared, &inp)?;
    let old = shared.store.device(id)?;
    if !shared
        .store
        .update_device(id, &f)
        .map_err(|e| bad(format!("{e:#}")))?
    {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such device".into()));
    }
    shared.reload_async().await?;
    tracing::info!(id, mac = %f.mac, "device updated");
    let disconnect = reconnect_if(&shared, inp.reconnect, &f.mac).await;
    // A changed MAC: the old address must not keep its session either.
    if let Some(old) = old.filter(|o| o.mac != f.mac) {
        let _ = reconnect_if(&shared, inp.reconnect, &old.mac).await;
    }
    Ok(Json(json!({ "disconnect": disconnect })))
}

async fn delete_device(
    State(shared): State<Arc<Shared>>,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    writable(&shared)?;
    if !shared.store.delete_device(id)? {
        return Err(ApiError(StatusCode::NOT_FOUND, "no such device".into()));
    }
    shared.reload_async().await?;
    tracing::info!(id, "device deleted");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DisconnectInput {
    mac: String,
}

/// Asks the controller to drop a client so it reconnects (CoA Disconnect-Request).
async fn disconnect_client(
    State(shared): State<Arc<Shared>>,
    Json(inp): Json<DisconnectInput>,
) -> AppResult<Json<serde_json::Value>> {
    let mac = parse_device_mac(&inp.mac)?;
    let r = crate::coa::disconnect(&shared, &mac)
        .await
        .map_err(|e| bad(format!("{e:#}")))?;
    Ok(Json(json!(r)))
}

// ---- serving ----

/// Returns (cert.pem, key.pem) under `<data>/tls`, generating a self-signed pair on first start.
fn ensure_cert(cfg: &Config) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let dir = cfg.data_dir.join("tls");
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    let ck = rcgen::generate_simple_self_signed(cfg.web_tls_names.clone())
        .context("generating TLS certificate")?;
    std::fs::create_dir_all(&dir)?;
    std::fs::write(&cert, ck.cert.pem())?;
    crate::keys::write_private(&key, &ck.signing_key.serialize_pem())?;
    tracing::info!(path = %cert.display(), names = ?cfg.web_tls_names, "generated a self-signed web certificate (replace cert.pem/key.pem to use your own)");
    Ok((cert, key))
}

/// Serves `app` on the configured web address until `shutdown` completes.
pub async fn serve_app(
    cfg: &Config,
    app: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<()> {
    let addr = SocketAddr::new(cfg.web_bind, cfg.web_port);
    let app = app.into_make_service_with_connect_info::<SocketAddr>();
    if cfg.web_tls {
        let (cert, key) = ensure_cert(cfg)?;
        let tls = axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert, &key)
            .await
            .context("loading TLS certificate")?;
        let handle = axum_server::Handle::new();
        let h = handle.clone();
        tokio::spawn(async move {
            shutdown.await;
            h.shutdown();
        });
        tracing::info!(%addr, "web UI listening (HTTPS)");
        axum_server::bind_rustls(addr, tls)
            .handle(handle)
            .serve(app)
            .await?;
    } else {
        tracing::info!(%addr, "web UI listening (plain HTTP: keep it on a management network)");
        let listener = tokio::net::TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding {addr}"))?;
        axum::serve(listener, app)
            .with_graceful_shutdown(shutdown)
            .await?;
    }
    Ok(())
}

pub async fn serve(shared: Arc<Shared>) -> Result<()> {
    serve_app(&shared.cfg, router(shared.clone()), std::future::pending()).await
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

    #[test]
    fn avpair_rules() {
        assert_eq!(
            normalize_avpairs(" private-group-id=iot-local \n\n url-redirect-acl=X\n").ok(),
            Some("private-group-id=iot-local\nurl-redirect-acl=X".into())
        );
        assert_eq!(normalize_avpairs("").ok(), Some(String::new()));
        assert!(normalize_avpairs("psk=override").is_err());
        assert!(normalize_avpairs("PSK-Mode=hex").is_err());
        assert!(normalize_avpairs("no-equals").is_err());
        assert!(normalize_avpairs("=x").is_err());
        assert!(normalize_avpairs("bad name=x").is_err());
        assert!(normalize_avpairs("n=café").is_err());
    }

    #[test]
    fn cookie_parsing() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; cisco_psk_session=abc123; b=2"),
        );
        assert_eq!(session_token(&h).as_deref(), Some("abc123"));
        assert_eq!(session_token(&HeaderMap::new()), None);
    }
}
