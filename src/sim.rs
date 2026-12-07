// SPDX-License-Identifier: MIT
//! A controller simulator: builds an EasyPSK Access-Request the way a Catalyst
//! WLC does, for tests and for `cisco-psk-radius simulate` (checking a deployment
//! without a real controller or client).

use anyhow::{Context, Result, bail};
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::Duration;

use crate::easypsk::format_mac;
use crate::radius::{
    self, Packet, cisco_vsa, encode_request, hide_password, response_authenticator_ok,
};
use crate::wpa::{MacAddr, MicAlgo, compute_mic, derive_kck, derive_pmk};

/// RSN IE a WPA2-PSK/CCMP client puts in message 2.
const RSN_IE: [u8; 22] = [
    0x30, 0x14, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00,
    0x00, 0x0f, 0xac, 0x02, 0x00, 0x00,
];

#[derive(Debug, Clone)]
pub struct SimRequest {
    pub ssid: String,
    pub passphrase: String,
    pub client_mac: MacAddr,
    pub bssid: MacAddr,
    pub anonce: [u8; 32],
    pub snonce: [u8; 32],
    pub include_wlan_ssid: bool,
    pub include_user_password: bool,
    pub split_eapol_at: Option<usize>,
    pub omit: Option<&'static str>,
    pub corrupt_eapol: bool,
}

impl SimRequest {
    pub fn new(ssid: &str, passphrase: &str) -> Self {
        Self {
            ssid: ssid.into(),
            passphrase: passphrase.into(),
            client_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            bssid: [0x34, 0x5d, 0xa8, 0x0b, 0xb3, 0x61],
            anonce: rand::random(),
            snonce: rand::random(),
            include_wlan_ssid: true,
            include_user_password: true,
            split_eapol_at: None,
            omit: None,
            corrupt_eapol: false,
        }
    }
}

/// EAPOL-Key message 2 (RSN, descriptor version 2), MIC computed with the passphrase.
pub fn build_m2(s: &SimRequest) -> Vec<u8> {
    let mut body = vec![0x02]; // descriptor type RSN
    body.extend_from_slice(&0x010au16.to_be_bytes()); // pairwise | MIC | version 2
    body.extend_from_slice(&0u16.to_be_bytes()); // key length
    body.extend_from_slice(&1u64.to_be_bytes()); // replay counter
    body.extend_from_slice(&s.snonce);
    body.extend_from_slice(&[0u8; 16 + 8 + 8]); // IV, RSC, ID
    body.extend_from_slice(&[0u8; 16]); // MIC placeholder
    body.extend_from_slice(&(RSN_IE.len() as u16).to_be_bytes());
    body.extend_from_slice(&RSN_IE);

    let mut frame = vec![0x01, 0x03];
    frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
    frame.extend_from_slice(&body);

    let pmk = derive_pmk(&s.passphrase, s.ssid.as_bytes());
    let kck = derive_kck(&pmk, &s.bssid, &s.client_mac, &s.anonce, &s.snonce);
    let mic = compute_mic(MicAlgo::HmacSha1, &kck, &frame);
    frame[81..97].copy_from_slice(&mic);
    frame
}

pub fn build_access_request(s: &SimRequest, secret: &[u8], id: u8) -> Vec<u8> {
    let auth: [u8; 16] = rand::random();
    let mac_plain = hex::encode(s.client_mac);
    let dashed = |m: &MacAddr| format_mac(m).replace(':', "-");

    let mut attrs: Vec<(u8, Vec<u8>)> =
        vec![(radius::ATTR_USER_NAME, mac_plain.clone().into_bytes())];
    if s.include_user_password {
        attrs.push((
            radius::ATTR_USER_PASSWORD,
            hide_password(mac_plain.as_bytes(), secret, &auth),
        ));
    }
    attrs.push((6, 10u32.to_be_bytes().to_vec())); // Service-Type = Call-Check
    attrs.push((
        radius::ATTR_CALLED_STATION_ID,
        format!("{}:{}", dashed(&s.bssid), s.ssid).into_bytes(),
    ));
    attrs.push((
        radius::ATTR_CALLING_STATION_ID,
        dashed(&s.client_mac).into_bytes(),
    ));
    attrs.push((61, 19u32.to_be_bytes().to_vec())); // NAS-Port-Type = Wireless-802.11
    if s.include_wlan_ssid {
        attrs.push((
            radius::ATTR_VENDOR_SPECIFIC,
            cisco_vsa("cisco-wlan-ssid", s.ssid.as_bytes()),
        ));
    }
    if s.omit != Some("cisco-bssid") {
        attrs.push((
            radius::ATTR_VENDOR_SPECIFIC,
            cisco_vsa("cisco-bssid", format_mac(&s.bssid).as_bytes()),
        ));
    }
    if s.omit != Some("cisco-anonce") {
        attrs.push((
            radius::ATTR_VENDOR_SPECIFIC,
            cisco_vsa("cisco-anonce", &s.anonce),
        ));
    }
    if s.omit != Some("cisco-8021x-data") {
        let mut m2 = build_m2(s);
        if s.corrupt_eapol {
            m2[1] = 0; // not an EAPOL-Key frame
        }
        match s.split_eapol_at {
            Some(at) => {
                attrs.push((
                    radius::ATTR_VENDOR_SPECIFIC,
                    cisco_vsa("cisco-8021x-data", &m2[..at]),
                ));
                attrs.push((
                    radius::ATTR_VENDOR_SPECIFIC,
                    cisco_vsa("cisco-8021x-data", &m2[at..]),
                ));
            }
            None => attrs.push((
                radius::ATTR_VENDOR_SPECIFIC,
                cisco_vsa("cisco-8021x-data", &m2),
            )),
        }
    }
    encode_request(radius::ACCESS_REQUEST, id, auth, &attrs, secret)
}

/// An iPSK (MAC filtering) Access-Request, as a Catalyst WLC sends when a client
/// associates. The SSID is only in Called-Station-Id.
pub fn build_mab_request(ssid: &str, client_mac: &MacAddr, secret: &[u8], id: u8) -> Vec<u8> {
    let auth: [u8; 16] = rand::random();
    let plain = hex::encode(client_mac);
    let dashed = format_mac(client_mac).replace(':', "-");
    let attrs: Vec<(u8, Vec<u8>)> = vec![
        (radius::ATTR_USER_NAME, plain.clone().into_bytes()),
        (
            radius::ATTR_USER_PASSWORD,
            hide_password(plain.as_bytes(), secret, &auth),
        ),
        (6, 10u32.to_be_bytes().to_vec()), // Service-Type = Call-Check
        (
            radius::ATTR_CALLED_STATION_ID,
            format!("34-5d-a8-0b-b3-60:{ssid}").into_bytes(),
        ),
        (radius::ATTR_CALLING_STATION_ID, dashed.into_bytes()),
        (61, 19u32.to_be_bytes().to_vec()), // NAS-Port-Type = Wireless-802.11
    ];
    encode_request(radius::ACCESS_REQUEST, id, auth, &attrs, secret)
}

/// An Accounting-Request (Start) as a 9800 with RADIUS profiling sends after
/// DHCP: Framed-IP-Address and `dhcp-option` TLVs (12 hostname, 60 vendor class).
pub fn build_accounting(
    ssid: &str,
    client_mac: &MacAddr,
    ip: Option<std::net::Ipv4Addr>,
    hostname: Option<&str>,
    secret: &[u8],
    id: u8,
) -> Vec<u8> {
    let dashed = format_mac(client_mac).replace(':', "-");
    let tlv = |t: u16, v: &[u8]| {
        let mut out = t.to_be_bytes().to_vec();
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
        out.extend_from_slice(v);
        out
    };
    let mut attrs: Vec<(u8, Vec<u8>)> = vec![
        (radius::ATTR_ACCT_STATUS_TYPE, 1u32.to_be_bytes().to_vec()),
        (radius::ATTR_USER_NAME, hex::encode(client_mac).into_bytes()),
        (
            radius::ATTR_CALLED_STATION_ID,
            format!("34-5d-a8-0b-b3-60:{ssid}").into_bytes(),
        ),
        (radius::ATTR_CALLING_STATION_ID, dashed.into_bytes()),
        (44, rand::random::<u32>().to_string().into_bytes()), // Acct-Session-Id
    ];
    if let Some(ip) = ip {
        attrs.push((8, ip.octets().to_vec()));
    }
    if let Some(h) = hostname {
        attrs.push((
            radius::ATTR_VENDOR_SPECIFIC,
            cisco_vsa("dhcp-option", &tlv(12, h.as_bytes())),
        ));
        attrs.push((
            radius::ATTR_VENDOR_SPECIFIC,
            cisco_vsa("dhcp-option", &tlv(60, b"udhcp 1.30.1")),
        ));
    }
    radius::encode_signed_request(radius::ACCOUNTING_REQUEST, id, &attrs, secret)
}

/// `cisco-psk-radius simulate --server HOST[:PORT] --secret S --ssid SSID (--passphrase P | --mac MAC [--hostname H] [--ip IP])`
pub fn run(args: &[String]) -> Result<()> {
    let mut server = None;
    let mut secret = std::env::var("CISCO_PSK_RADIUS_SECRET").ok();
    let mut ssid = None;
    let mut pass = None;
    let mut mac = None;
    let mut hostname = None;
    let mut client_ip = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .cloned()
                .with_context(|| format!("{a} needs a value"))
        };
        match a.as_str() {
            "--server" => server = Some(val()?),
            "--secret" => secret = Some(val()?),
            "--ssid" => ssid = Some(val()?),
            "--passphrase" => pass = Some(val()?),
            "--mac" => mac = Some(val()?),
            "--hostname" => hostname = Some(val()?),
            "--ip" => client_ip = Some(val()?.parse::<std::net::Ipv4Addr>().context("--ip")?),
            other => bail!("unknown option {other}"),
        }
    }
    let usage = "usage: cisco-psk-radius simulate --server HOST[:PORT] --secret SECRET --ssid SSID --passphrase PASSPHRASE   (EasyPSK)\n       cisco-psk-radius simulate --server HOST[:PORT] --secret SECRET --ssid SSID --mac MAC [--hostname NAME] [--ip IP]   (iPSK; --hostname/--ip also send accounting to port+1)";
    let (Some(server), Some(secret), Some(ssid)) = (server, secret, ssid) else {
        bail!(usage)
    };
    let mode = match (pass, mac) {
        (Some(p), None) => Ok(p),
        (None, Some(m)) => Err(crate::easypsk::parse_mac(m.as_bytes())
            .with_context(|| format!("--mac {m:?} is not a MAC address"))?),
        _ => bail!(usage),
    };
    let server = if server.contains(':') {
        server
    } else {
        format!("{server}:1812")
    };
    let addr = server
        .to_socket_addrs()?
        .next()
        .context("cannot resolve server")?;

    let (req, client) = match &mode {
        Ok(pass) => {
            let sim = SimRequest::new(&ssid, pass);
            (
                build_access_request(&sim, secret.as_bytes(), rand::random()),
                sim.client_mac,
            )
        }
        Err(mac) => (
            build_mab_request(&ssid, mac, secret.as_bytes(), rand::random()),
            *mac,
        ),
    };
    let req_auth: [u8; 16] = req[4..20].try_into()?;
    let sock = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    sock.send_to(&req, addr)?;
    let mut buf = [0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf).context(
        "no response within 3s: is this host listed under Controllers in the web UI, and is the secret right? (the server drops unknown clients silently)",
    )?;
    let resp = &buf[..n];
    if !response_authenticator_ok(resp, &req_auth, secret.as_bytes()) {
        bail!("response authenticator does not verify: shared secret mismatch");
    }
    let mut check = resp.to_vec();
    check[4..20].copy_from_slice(&req_auth);
    let p = Packet::parse(&check)?;
    let verdict = match p.code {
        radius::ACCESS_ACCEPT => "Access-Accept",
        radius::ACCESS_REJECT => "Access-Reject",
        _ => "unexpected response",
    };
    println!(
        "{verdict} from {addr} (client {}, SSID {ssid:?})",
        format_mac(&client)
    );
    for pair in p.cisco_avpairs() {
        let s = String::from_utf8_lossy(pair);
        if let Some(rest) = s.strip_prefix("psk=") {
            println!("  Cisco-AVPair psk=<{} characters>", rest.len());
        } else {
            println!("  Cisco-AVPair {s}");
        }
    }
    if let Some(v) = p.attr(radius::ATTR_TUNNEL_PRIVATE_GROUP_ID) {
        println!("  Tunnel-Private-Group-Id {}", String::from_utf8_lossy(v));
    }
    if p.code == radius::ACCESS_ACCEPT && (hostname.is_some() || client_ip.is_some()) {
        let acct = std::net::SocketAddr::new(addr.ip(), addr.port() + 1);
        let req = build_accounting(
            &ssid,
            &client,
            client_ip,
            hostname.as_deref(),
            secret.as_bytes(),
            rand::random(),
        );
        sock.send_to(&req, acct)?;
        match sock.recv_from(&mut buf) {
            Ok((n, _)) if n >= 20 && buf[0] == radius::ACCOUNTING_RESPONSE => {
                println!("Accounting-Response from {acct}")
            }
            _ => bail!("no Accounting-Response from {acct}"),
        }
    }
    if p.code != radius::ACCESS_ACCEPT {
        std::process::exit(2);
    }
    Ok(())
}
