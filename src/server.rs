// SPDX-License-Identifier: MIT
//! RADIUS UDP listeners (authentication and accounting).

use anyhow::{Context, Result};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;

use crate::easypsk::{self, ErrorCause};
use crate::radius::{
    self, ACCESS_ACCEPT, ACCESS_REJECT, ACCESS_REQUEST, ACCOUNTING_REQUEST, ACCOUNTING_RESPONSE,
    Packet, Reply, STATUS_SERVER,
};
use crate::state::Shared;

/// Remembers recent requests so a controller's retransmission gets the same
/// answer instead of a second search (RFC 5080 2.2.2).
/// (source, RADIUS id, Request Authenticator)
type RequestKey = (SocketAddr, u8, [u8; 16]);

#[derive(Default)]
struct Dedup {
    entries: HashMap<RequestKey, (Instant, Option<Vec<u8>>)>,
}

const DEDUP_TTL: Duration = Duration::from_secs(30);

enum Seen {
    New,
    InFlight,
    Done(Vec<u8>),
}

impl Dedup {
    fn check(&mut self, key: RequestKey) -> Seen {
        let now = Instant::now();
        if self.entries.len() > 4096 {
            self.entries
                .retain(|_, (t, _)| now.duration_since(*t) < DEDUP_TTL);
        }
        match self.entries.get(&key) {
            Some((t, _)) if now.duration_since(*t) >= DEDUP_TTL => {
                self.entries.insert(key, (now, None));
                Seen::New
            }
            Some((_, Some(resp))) => Seen::Done(resp.clone()),
            Some((_, None)) => Seen::InFlight,
            None => {
                self.entries.insert(key, (now, None));
                Seen::New
            }
        }
    }

    fn finish(&mut self, key: RequestKey, resp: Vec<u8>) {
        self.entries.insert(key, (Instant::now(), Some(resp)));
    }
}

fn code_name(c: u8) -> String {
    match c {
        1 => "Access-Request".into(),
        2 => "Access-Accept".into(),
        3 => "Access-Reject".into(),
        4 => "Accounting-Request".into(),
        5 => "Accounting-Response".into(),
        12 => "Status-Server".into(),
        c => format!("code {c}"),
    }
}

/// CISCO_PSK_LOG_ATTRIBUTES: logs a packet's attributes (secrets masked).
fn log_packet(shared: &Shared, dir: &str, peer: SocketAddr, raw: &[u8]) {
    if !shared.cfg.log_attributes {
        return;
    }
    match Packet::parse(raw) {
        Ok(p) => tracing::info!(
            "{dir} {peer}: {} id={} ({} attributes)\n    {}",
            code_name(p.code),
            p.id,
            p.attrs.len(),
            radius::describe(&p.attrs).join("\n    ")
        ),
        Err(e) => tracing::info!(
            "{dir} {peer}: unparseable packet ({e}), {} bytes",
            raw.len()
        ),
    }
}

/// Shared-secret lookup and packet authentication common to both ports.
/// Returns `None` (drop silently, as RFC 2865 requires) for anything not trustworthy.
fn admit(shared: &Shared, buf: &[u8], src: SocketAddr) -> Option<(Packet, Vec<u8>)> {
    log_packet(shared, "received from", src, buf);
    let Some(secret) = shared.client_secret(src.ip()) else {
        tracing::warn!(%src, "dropping RADIUS packet from an address that is not a configured controller (add it in the web UI)");
        return None;
    };
    let pkt = match Packet::parse(buf) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!(%src, "dropping malformed RADIUS packet: {e}");
            return None;
        }
    };
    match pkt.message_authenticator_ok(&secret) {
        Some(true) => {}
        Some(false) => {
            tracing::warn!(%src, "dropping packet with a bad Message-Authenticator (wrong shared secret?)");
            return None;
        }
        None if pkt.code == STATUS_SERVER
            || (pkt.code == ACCESS_REQUEST && shared.cfg.require_message_authenticator) =>
        {
            tracing::warn!(%src, "dropping packet without Message-Authenticator (set CISCO_PSK_REQUIRE_MESSAGE_AUTHENTICATOR=false only for old controllers)");
            return None;
        }
        None => {}
    }
    Some((pkt, secret))
}

pub async fn bind(shared: &Shared, port: u16) -> Result<Arc<UdpSocket>> {
    let addr = SocketAddr::new(shared.cfg.radius_bind, port);
    Ok(Arc::new(
        UdpSocket::bind(addr)
            .await
            .with_context(|| format!("binding RADIUS UDP {addr}"))?,
    ))
}

pub async fn run_auth(shared: Arc<Shared>, sock: Arc<UdpSocket>) -> Result<()> {
    let dedup = Arc::new(Mutex::new(Dedup::default()));
    let limit = Arc::new(Semaphore::new(shared.cfg.max_in_flight));
    shared.radius_up.store(true, Ordering::Relaxed);
    tracing::info!(addr = %sock.local_addr()?, "RADIUS authentication listening");
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("RADIUS recv error: {e}");
                continue;
            }
        };
        let Some((pkt, secret)) = admit(&shared, &buf[..n], src) else {
            continue;
        };

        let key = (src, pkt.id, pkt.authenticator);
        let seen = dedup.lock().unwrap_or_else(|e| e.into_inner()).check(key);
        match seen {
            Seen::New => {}
            Seen::InFlight => continue,
            Seen::Done(resp) => {
                let _ = sock.send_to(&resp, src).await;
                continue;
            }
        }

        match pkt.code {
            STATUS_SERVER => {
                let resp = Reply::new().encode(ACCESS_ACCEPT, &pkt, &secret);
                dedup
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .finish(key, resp.clone());
                let _ = sock.send_to(&resp, src).await;
            }
            ACCESS_REQUEST => {
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    tracing::warn!(%src, "too many requests in flight; answering Server Busy");
                    let resp = easypsk::reject_reply(ErrorCause::ServerBusy).encode(
                        ACCESS_REJECT,
                        &pkt,
                        &secret,
                    );
                    let _ = sock.send_to(&resp, src).await;
                    continue;
                };
                let (shared, sock, dedup) = (shared.clone(), sock.clone(), dedup.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    let resp =
                        easypsk::handle(&shared, pkt, &secret, src.ip().to_canonical()).await;
                    dedup
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .finish(key, resp.clone());
                    log_packet(&shared, "sending to", src, &resp);
                    if let Err(e) = sock.send_to(&resp, src).await {
                        tracing::warn!(%src, "sending RADIUS response: {e}");
                    }
                });
            }
            other => {
                tracing::debug!(%src, code = other, "ignoring unexpected packet on the authentication port")
            }
        }
    }
}

pub async fn run_acct(shared: Arc<Shared>, sock: Arc<UdpSocket>) -> Result<()> {
    tracing::info!(addr = %sock.local_addr()?, "RADIUS accounting listening");
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, src) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("RADIUS accounting recv error: {e}");
                continue;
            }
        };
        let Some((pkt, secret)) = admit(&shared, &buf[..n], src) else {
            continue;
        };
        if pkt.code != ACCOUNTING_REQUEST {
            continue;
        }
        if !pkt.accounting_authenticator_ok(&secret) {
            tracing::warn!(%src, "dropping Accounting-Request with a bad authenticator (wrong shared secret?)");
            continue;
        }
        crate::clientinfo::accounting(&shared, &pkt, &secret);
        let status = pkt
            .attr(radius::ATTR_ACCT_STATUS_TYPE)
            .and_then(|v| v.try_into().ok())
            .map(u32::from_be_bytes);
        tracing::debug!(
            %src,
            status = ?status,
            user = pkt.attr_str(radius::ATTR_USER_NAME).unwrap_or_default(),
            "Accounting-Request"
        );
        let resp = Reply::new().encode(ACCOUNTING_RESPONSE, &pkt, &secret);
        let _ = sock.send_to(&resp, src).await;
    }
}
