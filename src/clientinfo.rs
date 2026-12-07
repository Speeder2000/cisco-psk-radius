// SPDX-License-Identifier: MIT
//! Details that help identify a client, taken from what the controller sends.
//!
//! At association a MAC-filtering request carries little beyond the MAC and the
//! AP (Called-Station-Id). After DHCP, a Catalyst 9800 with accounting and
//! `radius-profiling` / `dhcp-tlv-caching` / `http-tlv-caching` on the policy
//! profile sends Accounting-Requests with Framed-IP-Address and Cisco-AVPairs
//! `dhcp-option=<TLV>` (hostname, vendor class), `http-tlv=<TLV>` (user agent),
//! and with device classification, `dc-profile-name` and similar. The TLVs are
//! a 2-byte type, a 2-byte length and the value.

use std::net::IpAddr;

use crate::easypsk::{format_mac, split_called_station};
use crate::radius::{self, Packet};
use crate::state::{AuthEvent, ClientSeen, Shared};
use crate::store::now;
use crate::wpa::MacAddr;

/// Type and value of a Cisco TLV-in-AVPair, if it is one.
fn tlv(v: &[u8]) -> Option<(u16, &[u8])> {
    if v.len() < 4 {
        return None;
    }
    let t = u16::from_be_bytes([v[0], v[1]]);
    let l = u16::from_be_bytes([v[2], v[3]]) as usize;
    v.get(4..4 + l).map(|val| (t, val))
}

fn text(v: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(v)
        .trim_matches(|c: char| c.is_control() || c.is_whitespace())
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect::<String>();
    (!s.is_empty()).then_some(s)
}

/// The AP named in Called-Station-Id.
pub fn ap(pkt: &Packet) -> Option<String> {
    pkt.attr_str(radius::ATTR_CALLED_STATION_ID)
        .and_then(|v| split_called_station(&v))
        .map(|(ap, _)| ap)
}

/// Copies whatever identifying details `pkt` carries into `c`.
pub fn apply(pkt: &Packet, c: &mut ClientSeen) {
    if let Some(ap) = ap(pkt) {
        c.ap = Some(ap);
    }
    if let Some(v) = pkt.attr(8)
        && v.len() == 4
    {
        c.ip = Some(format!("{}.{}.{}.{}", v[0], v[1], v[2], v[3]));
    }
    for (name, value) in ["dhcp-option", "http-tlv"]
        .iter()
        .flat_map(|n| pkt.cisco_values(n).into_iter().map(move |v| (*n, v)))
    {
        let Some((t, val)) = tlv(value) else { continue };
        match (name, t) {
            ("dhcp-option", 12) => c.hostname = text(val).or(c.hostname.take()),
            ("dhcp-option", 60) => c.dhcp_vendor = text(val).or(c.dhcp_vendor.take()),
            ("http-tlv", _) if val.len() > 8 => c.user_agent = text(val).or(c.user_agent.take()),
            _ => {}
        }
    }
    for n in ["dc-profile-name", "dc-device-name", "dc-device-class-tag"] {
        if let Some(v) = pkt.cisco_values(n).first().and_then(|v| text(v)) {
            c.device_type = Some(v);
            break;
        }
    }
}

/// Starts the event for an Access-Request: client MAC, AP, vendor and the
/// attribute list. Also records where the client authenticated (for CoA) and
/// any details the request carries. Returns the client MAC, if there is one.
pub fn begin_event(
    shared: &Shared,
    pkt: &Packet,
    secret: &[u8],
    nas: IpAddr,
    mode: &str,
) -> (AuthEvent, Option<MacAddr>) {
    let mac = crate::ipsk::client_mac(pkt, secret);
    let mut e = AuthEvent {
        at: now(),
        nas: nas.to_string(),
        mode: mode.into(),
        result: "reject".into(),
        ap: ap(pkt),
        attrs: radius::describe(&pkt.attrs),
        ..Default::default()
    };
    if let Some(m) = mac {
        e.client_mac = format_mac(&m);
        e.random_mac = crate::oui::is_random(&m);
        e.vendor = crate::oui::vendor(&m);
        let node = shared.cfg.node_name.clone();
        let csid = pkt
            .attr_str(radius::ATTR_CALLING_STATION_ID)
            .filter(|s| s.len() <= 64);
        shared.update_client(m, |c| {
            c.nas = Some(nas);
            c.calling_station_id = csid;
            c.at = e.at;
            c.node = node;
            apply(pkt, c);
        });
    }
    (e, mac)
}

/// Accounting-Request: updates what is known about the client.
pub fn accounting(shared: &Shared, pkt: &Packet, secret: &[u8]) {
    if let Some(m) = crate::ipsk::client_mac(pkt, secret) {
        let attrs = radius::describe(&pkt.attrs);
        shared.update_client(m, |c| {
            apply(pkt, c);
            c.accounting = attrs;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radius::{cisco_vsa, encode_request};

    fn opt(t: u16, v: &[u8]) -> Vec<u8> {
        let mut out = t.to_be_bytes().to_vec();
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
        out.extend_from_slice(v);
        out
    }

    #[test]
    fn reads_accounting_details() {
        let raw = encode_request(
            radius::ACCOUNTING_REQUEST,
            1,
            [0u8; 16],
            &[
                (radius::ATTR_CALLED_STATION_ID, b"AP-Kitchen:IoT".to_vec()),
                (8, vec![10, 10, 11, 23]),
                (
                    26,
                    cisco_vsa("dhcp-option", &opt(12, b"shellyplug-s-1A2B3C")),
                ),
                (26, cisco_vsa("dhcp-option", &opt(60, b"udhcp 1.30.1"))),
                (26, cisco_vsa("dhcp-option", &opt(55, &[1, 3, 6]))),
                (
                    26,
                    cisco_vsa("http-tlv", &opt(1, b"Mozilla/5.0 (Linux; Android 14)")),
                ),
                (26, cisco_vsa("dc-profile-name", b"Shelly-Device")),
            ],
            b"s",
        );
        let mut c = ClientSeen::default();
        apply(&Packet::parse(&raw).unwrap(), &mut c);
        assert_eq!(c.ap.as_deref(), Some("AP-Kitchen"));
        assert_eq!(c.ip.as_deref(), Some("10.10.11.23"));
        assert_eq!(c.hostname.as_deref(), Some("shellyplug-s-1A2B3C"));
        assert_eq!(c.dhcp_vendor.as_deref(), Some("udhcp 1.30.1"));
        assert_eq!(
            c.user_agent.as_deref(),
            Some("Mozilla/5.0 (Linux; Android 14)")
        );
        assert_eq!(c.device_type.as_deref(), Some("Shelly-Device"));
        assert_eq!(tlv(&[0, 12, 0, 9, b'x']), None, "truncated TLV");
    }
}
