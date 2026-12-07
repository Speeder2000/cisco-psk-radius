// SPDX-License-Identifier: MIT
//! RFC 5176 Disconnect-Request: makes the controller drop a client so it
//! reconnects and gets its new PSK/VLAN right away. The controller must list
//! this server under `aaa server radius dynamic-author` with the same secret.

use anyhow::{Context, Result, bail};
use md5::{Digest, Md5};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

use crate::easypsk::format_mac;
use crate::radius::{self, Packet, response_authenticator_ok};
use crate::state::Shared;
use crate::wpa::MacAddr;

pub const DISCONNECT_REQUEST: u8 = 40;
pub const DISCONNECT_ACK: u8 = 41;
pub const DISCONNECT_NAK: u8 = 42;
const ATTR_EVENT_TIMESTAMP: u8 = 55;
const ATTR_ERROR_CAUSE: u8 = 101;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Outcome {
    pub controller: String,
    pub ok: bool,
    pub detail: String,
}

/// Builds a signed Disconnect-Request (Message-Authenticator first).
pub fn encode_disconnect(id: u8, calling_station_id: &[u8], secret: &[u8]) -> Vec<u8> {
    let ts = (crate::store::now() as u32).to_be_bytes().to_vec();
    let attrs = [
        (radius::ATTR_CALLING_STATION_ID, calling_station_id.to_vec()),
        (ATTR_EVENT_TIMESTAMP, ts),
    ];
    // Message-Authenticator is computed with a zero Request Authenticator,
    // which is then computed over the finished packet (RFC 5176 3.5, 3579 3.2).
    let mut buf = radius::encode_request(DISCONNECT_REQUEST, id, [0u8; 16], &attrs, secret);
    let mut h = Md5::new();
    h.update(&buf);
    h.update(secret);
    buf[4..20].copy_from_slice(&h.finalize());
    buf
}

fn error_cause(p: &Packet) -> Option<String> {
    let v: [u8; 4] = p.attr(ATTR_ERROR_CAUSE)?.try_into().ok()?;
    let n = u32::from_be_bytes(v);
    Some(match n {
        401 => "unsupported attribute".into(),
        403 => "NAS identification mismatch".into(),
        404 => "invalid request".into(),
        503 => "client not connected (session not found)".into(),
        506 => "resources unavailable".into(),
        n => format!("error cause {n}"),
    })
}

async fn send_one(addr: SocketAddr, req: &[u8], secret: &[u8]) -> Result<String> {
    let sock = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    let req_auth: [u8; 16] = req[4..20].try_into()?;
    let mut buf = [0u8; 4096];
    for _ in 0..2 {
        sock.send_to(req, addr).await?;
        let Ok(r) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf)).await
        else {
            continue;
        };
        let (n, from) = r?;
        if from.ip().to_canonical() != addr.ip().to_canonical() || n < 20 || buf[1] != req[1] {
            continue;
        }
        let resp = &buf[..n];
        if !response_authenticator_ok(resp, &req_auth, secret) {
            bail!("reply does not verify: shared secret mismatch");
        }
        let p = Packet::parse(resp)?;
        return match p.code {
            DISCONNECT_ACK => Ok("disconnected".into()),
            DISCONNECT_NAK => bail!(
                "refused: {}",
                error_cause(&p).unwrap_or_else(|| "no reason given".into())
            ),
            c => bail!("unexpected reply code {c}"),
        };
    }
    bail!(
        "no reply: is this server listed under `aaa server radius dynamic-author` on the controller?"
    )
}

/// Disconnects `mac`: through the controller it last authenticated with on this
/// node, otherwise through every controller listed by a single address.
pub async fn disconnect(shared: &Shared, mac: &MacAddr) -> Result<Vec<Outcome>> {
    let seen = shared
        .seen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(mac)
        .cloned();
    let cands = shared.candidates();
    let targets: Vec<IpAddr> = match &seen {
        Some(s) => vec![s.nas],
        None => cands
            .clients
            .iter()
            .filter(|c| c.net.prefix_len() == c.net.max_prefix_len())
            .map(|c| c.net.addr())
            .collect(),
    };
    if targets.is_empty() {
        bail!(
            "this client has not connected through this server, and no controller is listed by a single address"
        );
    }
    let csid = seen
        .and_then(|s| s.calling_station_id)
        .unwrap_or_else(|| format_mac(mac).replace(':', "-").into_bytes());
    let mut out = Vec::new();
    for ip in targets {
        let secret = shared
            .client_secret(ip)
            .with_context(|| format!("{ip} is not a configured controller"))?;
        let addr = SocketAddr::new(ip, shared.cfg.coa_port);
        let req = encode_disconnect(rand::random(), &csid, &secret);
        let res = send_one(addr, &req, &secret).await;
        tracing::info!(controller = %addr, client = %format_mac(mac), result = ?res, "Disconnect-Request");
        out.push(match res {
            Ok(d) => Outcome {
                controller: addr.to_string(),
                ok: true,
                detail: d,
            },
            Err(e) => Outcome {
                controller: addr.to_string(),
                ok: false,
                detail: format!("{e:#}"),
            },
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnect_request_is_signed() {
        let secret = b"coa-secret";
        let raw = encode_disconnect(7, b"24-6f-28-00-00-01", secret);
        let p = Packet::parse(&raw).unwrap();
        assert_eq!(p.code, DISCONNECT_REQUEST);
        // Request Authenticator per RFC 5176 3.5.
        let mut zeroed = raw.clone();
        zeroed[4..20].fill(0);
        let mut h = Md5::new();
        h.update(&zeroed);
        h.update(secret);
        assert_eq!(&h.finalize()[..], &raw[4..20]);
        // Message-Authenticator over the packet with a zero authenticator.
        let mut ma = zeroed.clone();
        let pos = 20;
        assert_eq!(ma[pos], radius::ATTR_MESSAGE_AUTHENTICATOR);
        let got: [u8; 16] = ma[pos + 2..pos + 18].try_into().unwrap();
        ma[pos + 2..pos + 18].fill(0);
        use hmac::{Hmac, KeyInit, Mac};
        let mut m = <Hmac<Md5> as KeyInit>::new_from_slice(secret).unwrap();
        m.update(&ma);
        assert_eq!(&m.finalize().into_bytes()[..], &got);
        assert_eq!(
            p.attr(radius::ATTR_CALLING_STATION_ID),
            Some(&b"24-6f-28-00-00-01"[..])
        );
    }
}
