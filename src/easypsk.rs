// SPDX-License-Identifier: MIT
//! Access-Request handling. Requests for an iPSK SSID go to `crate::ipsk`;
//! everything else is treated as EasyPSK.
//!
//! The controller sends, besides the usual MAC-filtering attributes, these
//! Cisco-AVPairs (found by inspecting traffic; not publicly documented):
//!
//! - `cisco-wlan-ssid=<ssid>`
//! - `cisco-bssid=<BSSID>`: the AP radio MAC for this SSID (the PTK's AA)
//! - `cisco-anonce=<32 raw bytes>`
//! - `cisco-8021x-data=<raw EAPOL-Key frame>`: 4-way handshake message 2,
//!   possibly split across several AVPairs
//!
//! The client MAC is the decoded User-Password (MAC filtering), falling back to
//! Calling-Station-Id. Any missing or malformed field rejects (fail closed).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use crate::radius::{self, ACCESS_ACCEPT, ACCESS_REJECT, Packet, Reply};
use crate::state::{Candidate, Segment, Shared};
use crate::store::now;
use crate::wpa::{FrameError, Handshake, MacAddr, parse_m2};

/// Values of `cisco-easy-psk-error-cause` mapped from WLC debug output (Intility).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ErrorCause {
    Unspecified = 1,
    PasswordMismatch = 2,
    ServerBusy = 3,
    #[allow(dead_code)] // no per-PSK client limit is implemented yet
    StaLimitReached = 4,
    BadFrame = 5,
    MissingAttribute = 6,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    pub cause: ErrorCause,
    pub reason: String,
}

fn reject(cause: ErrorCause, reason: impl Into<String>) -> Rejection {
    Rejection {
        cause,
        reason: reason.into(),
    }
}

#[derive(Debug, Clone)]
pub struct EasyPskRequest {
    pub ssid: String,
    pub handshake: Handshake,
}

/// Parses a MAC given as text (`aabbccddeeff`, `aa:bb:..`, `aa-bb-..`, `aabb.ccdd.eeff`)
/// or as 6 raw bytes.
pub fn parse_mac(v: &[u8]) -> Option<MacAddr> {
    let hex: Vec<u8> = v
        .iter()
        .copied()
        .filter(|b| !matches!(b, b':' | b'-' | b'.'))
        .collect();
    if hex.len() == 12 && hex.iter().all(u8::is_ascii_hexdigit) {
        return hex::decode(&hex).ok()?.try_into().ok();
    }
    if v.len() == 6 {
        return v.try_into().ok();
    }
    None
}

pub fn format_mac(m: &MacAddr) -> String {
    m.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The SSID a request is for: `cisco-wlan-ssid`, else the Called-Station-Id suffix.
pub fn request_ssid(pkt: &Packet) -> Option<String> {
    match pkt.cisco_values("cisco-wlan-ssid").first() {
        Some(v) => String::from_utf8(v.to_vec()).ok(),
        None => pkt
            .attr_str(radius::ATTR_CALLED_STATION_ID)
            .and_then(|v| ssid_from_called_station(&v)),
    }
}

/// Splits a Called-Station-Id `<ap>:<ssid>` into (AP, SSID). The AP is its MAC
/// (`aa-bb-cc-dd-ee-ff`, `aabbccddeeff`, `aa:bb:cc:dd:ee:ff`) or, when the WLC is
/// set to send it, its name (which must not contain ':').
pub fn split_called_station(v: &str) -> Option<(String, String)> {
    for mac_len in [17, 12] {
        if v.len() > mac_len + 1
            && v.as_bytes()[mac_len] == b':'
            && parse_mac(&v.as_bytes()[..mac_len]).is_some()
        {
            return Some((v[..mac_len].to_string(), v[mac_len + 1..].to_string()));
        }
    }
    let (ap, ssid) = v.split_once(':')?;
    (!ap.is_empty() && !ssid.is_empty()).then(|| (ap.to_string(), ssid.to_string()))
}

fn ssid_from_called_station(v: &str) -> Option<String> {
    split_called_station(v).map(|(_, ssid)| ssid)
}

pub fn extract(pkt: &Packet, secret: &[u8]) -> Result<EasyPskRequest, Rejection> {
    use ErrorCause::*;

    let eapol: Vec<u8> = pkt.cisco_values("cisco-8021x-data").concat();
    if eapol.is_empty() {
        return Err(reject(
            MissingAttribute,
            "not an EasyPSK request (no cisco-8021x-data); for iPSK, add this SSID in iPSK mode",
        ));
    }

    let ssid = match pkt.cisco_values("cisco-wlan-ssid").first() {
        Some(v) => String::from_utf8(v.to_vec())
            .map_err(|_| reject(BadFrame, "cisco-wlan-ssid is not UTF-8"))?,
        None => pkt
            .attr_str(radius::ATTR_CALLED_STATION_ID)
            .and_then(|v| ssid_from_called_station(&v))
            .ok_or_else(|| {
                reject(
                    MissingAttribute,
                    "no SSID (cisco-wlan-ssid or Called-Station-Id)",
                )
            })?,
    };

    let client_mac = pkt
        .user_password(secret)
        .and_then(|p| parse_mac(&p))
        .or_else(|| {
            pkt.attr(radius::ATTR_CALLING_STATION_ID)
                .and_then(parse_mac)
        })
        .ok_or_else(|| {
            reject(
                MissingAttribute,
                "no client MAC (User-Password or Calling-Station-Id)",
            )
        })?;

    let ap_mac = match pkt.cisco_values("cisco-bssid").first() {
        Some(v) => {
            parse_mac(v).ok_or_else(|| reject(BadFrame, "cisco-bssid is not a MAC address"))?
        }
        None => return Err(reject(MissingAttribute, "no cisco-bssid")),
    };

    let anonce: [u8; 32] = match pkt.cisco_values("cisco-anonce").first() {
        None => return Err(reject(MissingAttribute, "no cisco-anonce")),
        Some(v) if v.len() == 32 => (*v).try_into().expect("len 32"),
        Some(v) if v.len() == 64 && v.iter().all(u8::is_ascii_hexdigit) => {
            hex::decode(v).expect("hex").try_into().expect("len 32")
        }
        Some(v) => {
            return Err(reject(
                BadFrame,
                format!("cisco-anonce has {} bytes, expected 32", v.len()),
            ));
        }
    };

    let m2 = parse_m2(&eapol)
        .map_err(|e: FrameError| reject(BadFrame, format!("cisco-8021x-data: {e}")))?;

    Ok(EasyPskRequest {
        ssid,
        handshake: Handshake {
            ap_mac,
            client_mac,
            anonce,
            m2,
        },
    })
}

pub fn accept_reply(c: &Candidate) -> Reply {
    let mut r = Reply::new();
    r.cisco_avpair("psk-mode=ascii");
    r.cisco_avpair(&format!("psk={}", c.passphrase));
    for pair in &c.avpairs {
        r.cisco_avpair(pair);
    }
    match &c.segment {
        Segment::None => {}
        Segment::Vlan(v) => {
            r.tagged_int(radius::ATTR_TUNNEL_TYPE, 13); // VLAN
            r.tagged_int(radius::ATTR_TUNNEL_MEDIUM_TYPE, 6); // IEEE-802
            r.add(radius::ATTR_TUNNEL_PRIVATE_GROUP_ID, v.as_bytes());
        }
        Segment::Udn(id) => {
            r.cisco_avpair(&format!("udn:private-group-id={id}"));
        }
    }
    r
}

pub fn reject_reply(cause: ErrorCause) -> Reply {
    let mut r = Reply::new();
    r.cisco_avpair(&format!("cisco-easy-psk-error-cause={}", cause as u8));
    r
}

/// Handles a verified Access-Request and returns the encoded response.
/// Runs the MIC search on a blocking thread.
pub async fn handle(shared: &Arc<Shared>, pkt: Packet, secret: &[u8], nas: IpAddr) -> Vec<u8> {
    let start = Instant::now();
    if let Some(ssid) = request_ssid(&pkt)
        && shared.candidates().is_ipsk(&ssid)
    {
        return crate::ipsk::handle(shared, &pkt, secret, nas, ssid, start);
    }
    let (mut event, _) = crate::clientinfo::begin_event(shared, &pkt, secret, nas, "easypsk");
    event.ssid = request_ssid(&pkt).unwrap_or_default();

    let outcome = match extract(&pkt, secret) {
        Err(r) => Err(r),
        Ok(req) => {
            event.client_mac = format_mac(&req.handshake.client_mac);
            event.ssid = req.ssid.clone();
            let cands = shared.candidates();
            let found =
                tokio::task::spawn_blocking(move || cands.find(&req.ssid, &req.handshake, now()))
                    .await;
            match found {
                Ok(Some(c)) => Ok(c),
                Ok(None) => Err(reject(
                    ErrorCause::PasswordMismatch,
                    "no valid PSK for this SSID matches",
                )),
                Err(e) => Err(reject(
                    ErrorCause::Unspecified,
                    format!("internal error: {e}"),
                )),
            }
        }
    };

    let out = match outcome {
        Ok(c) => {
            event.result = "accept".into();
            event.psk = Some(c.label.clone());
            event.segment = Some(c.segment.clone());
            tracing::info!(ssid = %event.ssid, client = %event.client_mac, psk = %c.label, psk_id = c.psk_id, "Access-Accept");
            accept_reply(&c).encode(ACCESS_ACCEPT, &pkt, secret)
        }
        Err(r) => {
            event.reason = r.reason.clone();
            tracing::info!(ssid = %event.ssid, client = %event.client_mac, cause = ?r.cause, "Access-Reject: {}", r.reason);
            reject_reply(r.cause).encode(ACCESS_REJECT, &pkt, secret)
        }
    };
    event.micros = start.elapsed().as_micros() as u64;
    shared.record(event);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sim::{SimRequest, build_access_request};
    use crate::wpa::derive_pmk;

    const SECRET: &[u8] = b"wlc-secret";

    fn cand(pass: &str, ssid: &str, seg: Segment) -> Candidate {
        Candidate {
            psk_id: 1,
            ssid: ssid.into(),
            avpairs: vec!["private-group-id=iot-local".into()],
            label: "tenant".into(),
            passphrase: pass.into(),
            pmk: derive_pmk(pass, ssid.as_bytes()),
            segment: seg,
            valid_from: 0,
            expire_at: None,
        }
    }

    #[test]
    fn extracts_simulated_request_and_verifies_mic() {
        let sim = SimRequest::new("Tenants", "tenant-a-secret");
        let raw = build_access_request(&sim, SECRET, 7);
        let pkt = Packet::parse(&raw).unwrap();
        let req = extract(&pkt, SECRET).unwrap();
        assert_eq!(req.ssid, "Tenants");
        assert_eq!(req.handshake.client_mac, sim.client_mac);
        assert_eq!(req.handshake.ap_mac, sim.bssid);
        assert!(
            req.handshake
                .matches(&derive_pmk("tenant-a-secret", b"Tenants"))
        );
        assert!(
            !req.handshake
                .matches(&derive_pmk("tenant-b-secret", b"Tenants"))
        );
    }

    #[test]
    fn eapol_split_across_avpairs() {
        let mut sim = SimRequest::new("Tenants", "tenant-a-secret");
        sim.split_eapol_at = Some(50);
        let pkt = Packet::parse(&build_access_request(&sim, SECRET, 1)).unwrap();
        assert!(
            extract(&pkt, SECRET)
                .unwrap()
                .handshake
                .matches(&derive_pmk("tenant-a-secret", b"Tenants"))
        );
    }

    #[test]
    fn ssid_and_mac_fallbacks() {
        let mut sim = SimRequest::new("Café Guest", "pass-word-1");
        sim.include_wlan_ssid = false;
        sim.include_user_password = false;
        let pkt = Packet::parse(&build_access_request(&sim, SECRET, 1)).unwrap();
        let req = extract(&pkt, SECRET).unwrap();
        assert_eq!(req.ssid, "Café Guest");
        assert_eq!(req.handshake.client_mac, sim.client_mac);
        assert_eq!(
            ssid_from_called_station("aa:bb:cc:dd:ee:ff:Lab:5G").as_deref(),
            Some("Lab:5G")
        );
        assert_eq!(
            ssid_from_called_station("aabbccddeeff:Lab").as_deref(),
            Some("Lab")
        );
        assert_eq!(ssid_from_called_station("Lab"), None);
        assert_eq!(
            split_called_station("AP-Kitchen:IoT"),
            Some(("AP-Kitchen".into(), "IoT".into()))
        );
    }

    #[test]
    fn fails_closed_on_missing_fields() {
        for drop in ["cisco-bssid", "cisco-anonce", "cisco-8021x-data"] {
            let mut sim = SimRequest::new("Tenants", "tenant-a-secret");
            sim.omit = Some(drop);
            let pkt = Packet::parse(&build_access_request(&sim, SECRET, 1)).unwrap();
            let err = extract(&pkt, SECRET).unwrap_err();
            assert_eq!(
                err.cause,
                ErrorCause::MissingAttribute,
                "{drop}: {}",
                err.reason
            );
        }
        let mut sim = SimRequest::new("Tenants", "tenant-a-secret");
        sim.corrupt_eapol = true;
        let pkt = Packet::parse(&build_access_request(&sim, SECRET, 1)).unwrap();
        assert_eq!(
            extract(&pkt, SECRET).unwrap_err().cause,
            ErrorCause::BadFrame
        );
    }

    #[test]
    fn accept_reply_carries_psk_and_segment() {
        let req = Packet::parse(&build_access_request(
            &SimRequest::new("S", "passphrase"),
            SECRET,
            3,
        ))
        .unwrap();
        let vlan = accept_reply(&cand("passphrase", "S", Segment::Vlan("120".into()))).encode(
            ACCESS_ACCEPT,
            &req,
            SECRET,
        );
        let mut v = vlan.clone();
        v[4..20].copy_from_slice(&req.authenticator);
        let p = Packet::parse(&v).unwrap();
        assert_eq!(p.cisco_values("psk-mode"), vec![&b"ascii"[..]]);
        assert_eq!(p.cisco_values("psk"), vec![&b"passphrase"[..]]);
        assert_eq!(p.cisco_values("private-group-id"), vec![&b"iot-local"[..]]);
        assert_eq!(
            p.attr(radius::ATTR_TUNNEL_PRIVATE_GROUP_ID),
            Some(&b"120"[..])
        );
        assert_eq!(
            p.attr(radius::ATTR_TUNNEL_MEDIUM_TYPE),
            Some(&[0u8, 0, 0, 6][..])
        );

        let udn = accept_reply(&cand("passphrase", "S", Segment::Udn("4242".into()))).encode(
            ACCESS_ACCEPT,
            &req,
            SECRET,
        );
        let mut u = udn.clone();
        u[4..20].copy_from_slice(&req.authenticator);
        let p = Packet::parse(&u).unwrap();
        assert_eq!(p.cisco_values("udn:private-group-id"), vec![&b"4242"[..]]);
        assert!(p.attr(radius::ATTR_TUNNEL_TYPE).is_none());
    }
}
