// SPDX-License-Identifier: MIT
//! Identity PSK (iPSK): the controller sends a MAC-filtering Access-Request
//! when a client associates (User-Name and User-Password = the client MAC,
//! Called-Station-Id = `<ap-mac>:<ssid>`), and the answer tells it which
//! passphrase that client must use, plus its VLAN and other attributes.
//!
//! Unlike EasyPSK this works with FlexConnect local switching, but the PSK is
//! chosen by MAC: a client that is not listed gets the SSID's default PSK.

use std::net::IpAddr;
use std::time::Instant;

use crate::easypsk::{accept_reply, format_mac, parse_mac};
use crate::radius::{self, ACCESS_ACCEPT, ACCESS_REJECT, Packet, Reply};
use crate::state::{AuthEvent, ClientSeen, IpskSource, Shared};
use crate::store::now;
use crate::wpa::MacAddr;

/// The client MAC: Calling-Station-Id, else User-Name, else User-Password.
pub fn client_mac(pkt: &Packet, secret: &[u8]) -> Option<MacAddr> {
    pkt.attr(radius::ATTR_CALLING_STATION_ID)
        .and_then(parse_mac)
        .or_else(|| pkt.attr(radius::ATTR_USER_NAME).and_then(parse_mac))
        .or_else(|| pkt.user_password(secret).and_then(|p| parse_mac(&p)))
}

pub fn handle(
    shared: &Shared,
    pkt: &Packet,
    secret: &[u8],
    nas: IpAddr,
    ssid: String,
    start: Instant,
) -> Vec<u8> {
    let mut event = AuthEvent {
        at: now(),
        nas: nas.to_string(),
        client_mac: String::new(),
        ssid,
        mode: "ipsk",
        device: None,
        result: "reject",
        psk: None,
        segment: None,
        reason: String::new(),
        micros: 0,
    };

    let outcome = match client_mac(pkt, secret) {
        None => Err("no client MAC (Calling-Station-Id or User-Name)".to_string()),
        Some(mac) => {
            event.client_mac = format_mac(&mac);
            shared.saw_client(
                mac,
                ClientSeen {
                    nas,
                    calling_station_id: pkt
                        .attr(radius::ATTR_CALLING_STATION_ID)
                        .map(<[u8]>::to_vec),
                    at: event.at,
                },
            );
            let cands = shared.candidates();
            match cands.ipsk_lookup(&event.ssid, &mac, event.at) {
                Ok((c, source, device)) => {
                    event.device = device.map(|d| d.name.clone()).filter(|n| !n.is_empty());
                    Ok((c, source))
                }
                Err(reason) => {
                    event.device = cands
                        .devices
                        .get(&mac)
                        .map(|d| d.name.clone())
                        .filter(|n| !n.is_empty());
                    Err(reason)
                }
            }
        }
    };

    let out = match outcome {
        Ok((c, source)) => {
            event.result = "accept";
            event.psk = Some(match source {
                IpskSource::Device => c.label.clone(),
                IpskSource::Default => format!("{} (default)", c.label),
            });
            event.segment = Some(c.segment.clone());
            tracing::info!(ssid = %event.ssid, client = %event.client_mac, psk = %c.label, ?source, "iPSK Access-Accept");
            accept_reply(&c).encode(ACCESS_ACCEPT, pkt, secret)
        }
        Err(reason) => {
            tracing::info!(ssid = %event.ssid, client = %event.client_mac, "iPSK Access-Reject: {reason}");
            event.reason = reason;
            Reply::new().encode(ACCESS_REJECT, pkt, secret)
        }
    };
    event.micros = start.elapsed().as_micros() as u64;
    shared.record(event);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::radius::{encode_request, hide_password};

    #[test]
    fn mac_sources() {
        let secret = b"s";
        let auth = [9u8; 16];
        let with = |attrs: Vec<(u8, Vec<u8>)>| {
            Packet::parse(&encode_request(
                radius::ACCESS_REQUEST,
                1,
                auth,
                &attrs,
                secret,
            ))
            .unwrap()
        };
        let m = [0x24, 0x6f, 0x28, 0, 0, 1];
        assert_eq!(
            client_mac(
                &with(vec![(
                    radius::ATTR_CALLING_STATION_ID,
                    b"24-6F-28-00-00-01".to_vec()
                )]),
                secret
            ),
            Some(m)
        );
        assert_eq!(
            client_mac(
                &with(vec![(radius::ATTR_USER_NAME, b"246f28000001".to_vec())]),
                secret
            ),
            Some(m)
        );
        assert_eq!(
            client_mac(
                &with(vec![(
                    radius::ATTR_USER_PASSWORD,
                    hide_password(b"246f28000001", secret, &auth)
                )]),
                secret
            ),
            Some(m)
        );
        assert_eq!(
            client_mac(
                &with(vec![(radius::ATTR_USER_NAME, b"bob".to_vec())]),
                secret
            ),
            None
        );
    }
}
