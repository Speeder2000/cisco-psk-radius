// SPDX-License-Identifier: MIT
//! Minimal RADIUS codec (RFC 2865/2866/2869/3579/5997): only what EasyPSK needs.

use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest, Md5};
use thiserror::Error;

pub const ACCESS_REQUEST: u8 = 1;
pub const ACCESS_ACCEPT: u8 = 2;
pub const ACCESS_REJECT: u8 = 3;
pub const ACCOUNTING_REQUEST: u8 = 4;
pub const ACCOUNTING_RESPONSE: u8 = 5;
pub const STATUS_SERVER: u8 = 12;

pub const ATTR_USER_NAME: u8 = 1;
pub const ATTR_USER_PASSWORD: u8 = 2;
pub const ATTR_CALLED_STATION_ID: u8 = 30;
pub const ATTR_CALLING_STATION_ID: u8 = 31;
pub const ATTR_ACCT_STATUS_TYPE: u8 = 40;
pub const ATTR_VENDOR_SPECIFIC: u8 = 26;
pub const ATTR_TUNNEL_TYPE: u8 = 64;
pub const ATTR_TUNNEL_MEDIUM_TYPE: u8 = 65;
pub const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;
pub const ATTR_TUNNEL_PRIVATE_GROUP_ID: u8 = 81;

pub const VENDOR_CISCO: u32 = 9;
pub const CISCO_AVPAIR: u8 = 1;

const HEADER_LEN: usize = 20;
const MAX_PACKET: usize = 4096;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PacketError {
    #[error("packet shorter than the RADIUS header")]
    TooShort,
    #[error("length field {0} does not fit the datagram")]
    BadLength(usize),
    #[error("malformed attribute at offset {0}")]
    BadAttribute(usize),
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub code: u8,
    pub id: u8,
    pub authenticator: [u8; 16],
    pub attrs: Vec<(u8, Vec<u8>)>,
    /// The packet exactly as received, trimmed to its length field.
    pub raw: Vec<u8>,
}

impl Packet {
    pub fn parse(buf: &[u8]) -> Result<Self, PacketError> {
        if buf.len() < HEADER_LEN {
            return Err(PacketError::TooShort);
        }
        let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        if !(HEADER_LEN..=MAX_PACKET).contains(&len) || len > buf.len() {
            return Err(PacketError::BadLength(len));
        }
        let raw = buf[..len].to_vec();
        let mut attrs = Vec::new();
        let mut off = HEADER_LEN;
        while off < len {
            if off + 2 > len {
                return Err(PacketError::BadAttribute(off));
            }
            let alen = raw[off + 1] as usize;
            if alen < 2 || off + alen > len {
                return Err(PacketError::BadAttribute(off));
            }
            attrs.push((raw[off], raw[off + 2..off + alen].to_vec()));
            off += alen;
        }
        let mut authenticator = [0u8; 16];
        authenticator.copy_from_slice(&raw[4..20]);
        Ok(Self {
            code: raw[0],
            id: raw[1],
            authenticator,
            attrs,
            raw,
        })
    }

    pub fn attr(&self, t: u8) -> Option<&[u8]> {
        self.attrs
            .iter()
            .find(|(at, _)| *at == t)
            .map(|(_, v)| v.as_slice())
    }

    pub fn attr_str(&self, t: u8) -> Option<String> {
        self.attr(t)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    /// Every Cisco-AVPair value ("name=value" bytes), in packet order.
    pub fn cisco_avpairs(&self) -> Vec<&[u8]> {
        let mut out = Vec::new();
        for (t, v) in &self.attrs {
            if *t != ATTR_VENDOR_SPECIFIC || v.len() < 6 || v[..4] != VENDOR_CISCO.to_be_bytes() {
                continue;
            }
            // A VSA may hold several vendor sub-attributes.
            let mut off = 4;
            while off + 2 <= v.len() {
                let (vt, vl) = (v[off], v[off + 1] as usize);
                if vl < 2 || off + vl > v.len() {
                    break;
                }
                if vt == CISCO_AVPAIR {
                    out.push(&v[off + 2..off + vl]);
                }
                off += vl;
            }
        }
        out
    }

    /// Values of every Cisco-AVPair named `name` (case-insensitive), bytes after the first '='.
    pub fn cisco_values(&self, name: &str) -> Vec<&[u8]> {
        self.cisco_avpairs()
            .into_iter()
            .filter_map(|pair| {
                let eq = pair.iter().position(|b| *b == b'=')?;
                pair[..eq]
                    .trim_ascii()
                    .eq_ignore_ascii_case(name.as_bytes())
                    .then(|| &pair[eq + 1..])
            })
            .collect()
    }

    /// Checks Message-Authenticator (RFC 3579 3.2). `None` when the attribute is absent.
    pub fn message_authenticator_ok(&self, secret: &[u8]) -> Option<bool> {
        let pos = self.attr_offset(ATTR_MESSAGE_AUTHENTICATOR)?;
        let mut copy = self.raw.clone();
        if copy[pos + 1] != 18 {
            return Some(false);
        }
        let received: [u8; 16] = copy[pos + 2..pos + 18].try_into().ok()?;
        copy[pos + 2..pos + 18].fill(0);
        if self.code == ACCOUNTING_REQUEST {
            copy[4..20].fill(0);
        }
        let expected = hmac_md5(secret, &copy);
        Some(subtle::ConstantTimeEq::ct_eq(&expected[..], &received[..]).into())
    }

    /// Checks the Request Authenticator of an Accounting-Request (RFC 2866 3).
    pub fn accounting_authenticator_ok(&self, secret: &[u8]) -> bool {
        let mut copy = self.raw.clone();
        copy[4..20].fill(0);
        let mut h = Md5::new();
        h.update(&copy);
        h.update(secret);
        subtle::ConstantTimeEq::ct_eq(&h.finalize()[..], &self.authenticator[..]).into()
    }

    /// Decodes User-Password (RFC 2865 5.2), trailing NUL padding removed.
    pub fn user_password(&self, secret: &[u8]) -> Option<Vec<u8>> {
        let enc = self.attr(ATTR_USER_PASSWORD)?;
        if enc.is_empty() || enc.len() % 16 != 0 {
            return None;
        }
        let mut out = Vec::with_capacity(enc.len());
        let mut prev: &[u8] = &self.authenticator;
        for chunk in enc.chunks(16) {
            let mut h = Md5::new();
            h.update(secret);
            h.update(prev);
            let b = h.finalize();
            out.extend(chunk.iter().zip(b.iter()).map(|(c, k)| c ^ k));
            prev = chunk;
        }
        while out.last() == Some(&0) {
            out.pop();
        }
        Some(out)
    }

    fn attr_offset(&self, t: u8) -> Option<usize> {
        let mut off = HEADER_LEN;
        while off + 2 <= self.raw.len() {
            if self.raw[off] == t {
                return Some(off);
            }
            off += (self.raw[off + 1] as usize).max(2);
        }
        None
    }
}

fn hmac_md5(key: &[u8], data: &[u8]) -> [u8; 16] {
    let mut m = <Hmac<Md5> as KeyInit>::new_from_slice(key).expect("HMAC key");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// Attributes for a response packet.
#[derive(Debug, Default, Clone)]
pub struct Reply {
    attrs: Vec<(u8, Vec<u8>)>,
}

impl Reply {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&mut self, t: u8, value: impl Into<Vec<u8>>) -> &mut Self {
        let v = value.into();
        debug_assert!(v.len() <= 253, "attribute too long");
        self.attrs.push((t, v));
        self
    }

    pub fn cisco_avpair(&mut self, pair: &str) -> &mut Self {
        let mut v = VENDOR_CISCO.to_be_bytes().to_vec();
        v.push(CISCO_AVPAIR);
        v.push((pair.len() + 2) as u8);
        v.extend_from_slice(pair.as_bytes());
        self.add(ATTR_VENDOR_SPECIFIC, v)
    }

    /// RFC 2868 tagged integer, tag 0.
    pub fn tagged_int(&mut self, t: u8, value: u32) -> &mut Self {
        let b = value.to_be_bytes();
        self.add(t, vec![0, b[1], b[2], b[3]])
    }

    /// Encodes a response to `req`, signing it with a leading Message-Authenticator
    /// (placed first, as the BlastRADIUS mitigations recommend).
    pub fn encode(&self, code: u8, req: &Packet, secret: &[u8]) -> Vec<u8> {
        let mut buf = vec![code, req.id, 0, 0];
        buf.extend_from_slice(&req.authenticator);
        let ma_at = buf.len();
        buf.extend_from_slice(&[ATTR_MESSAGE_AUTHENTICATOR, 18]);
        buf.extend_from_slice(&[0u8; 16]);
        for (t, v) in &self.attrs {
            buf.push(*t);
            buf.push((v.len() + 2) as u8);
            buf.extend_from_slice(v);
        }
        let len = buf.len() as u16;
        buf[2..4].copy_from_slice(&len.to_be_bytes());

        let ma = hmac_md5(secret, &buf);
        buf[ma_at + 2..ma_at + 18].copy_from_slice(&ma);

        let mut h = Md5::new();
        h.update(&buf);
        h.update(secret);
        let resp_auth = h.finalize();
        buf[4..20].copy_from_slice(&resp_auth);
        buf
    }
}

fn attr_name(t: u8) -> Option<&'static str> {
    Some(match t {
        1 => "User-Name",
        2 => "User-Password",
        4 => "NAS-IP-Address",
        5 => "NAS-Port",
        6 => "Service-Type",
        8 => "Framed-IP-Address",
        12 => "Framed-MTU",
        18 => "Reply-Message",
        25 => "Class",
        27 => "Session-Timeout",
        30 => "Called-Station-Id",
        31 => "Calling-Station-Id",
        32 => "NAS-Identifier",
        40 => "Acct-Status-Type",
        41 => "Acct-Delay-Time",
        42 => "Acct-Input-Octets",
        43 => "Acct-Output-Octets",
        44 => "Acct-Session-Id",
        45 => "Acct-Authentic",
        46 => "Acct-Session-Time",
        47 => "Acct-Input-Packets",
        48 => "Acct-Output-Packets",
        49 => "Acct-Terminate-Cause",
        55 => "Event-Timestamp",
        61 => "NAS-Port-Type",
        64 => "Tunnel-Type",
        65 => "Tunnel-Medium-Type",
        79 => "EAP-Message",
        80 => "Message-Authenticator",
        81 => "Tunnel-Private-Group-Id",
        87 => "NAS-Port-Id",
        95 => "NAS-IPv6-Address",
        101 => "Error-Cause",
        102 => "EAP-Key-Name",
        168 => "Framed-IPv6-Address",
        _ => return None,
    })
}

const VENDOR_AIRESPACE: u32 = 14179;

/// Names from the Cisco/Airespace RADIUS dictionary for vendor attributes a
/// 9800 sends.
fn vendor_attr_name(vendor: u32, t: u8) -> Option<&'static str> {
    Some(match (vendor, t) {
        (VENDOR_AIRESPACE, 1) => "Airespace-WLAN-Id",
        (VENDOR_AIRESPACE, 2) => "Airespace-QoS-Level",
        (VENDOR_AIRESPACE, 3) => "Airespace-DSCP",
        (VENDOR_AIRESPACE, 4) => "Airespace-802.1p-Tag",
        (VENDOR_AIRESPACE, 5) => "Airespace-Interface-Name",
        (VENDOR_AIRESPACE, 6) => "Airespace-ACL-Name",
        _ => return None,
    })
}

fn show_value(v: &[u8]) -> String {
    if !v.is_empty() && v.iter().all(|b| (0x20..=0x7e).contains(b)) {
        format!("{:?}", String::from_utf8_lossy(v))
    } else if v.len() == 4 {
        format!(
            "{} (0x{})",
            u32::from_be_bytes(v.try_into().expect("len 4")),
            hex::encode(v)
        )
    } else if v.len() > 64 {
        format!("0x{}… ({} bytes)", hex::encode(&v[..64]), v.len())
    } else {
        format!("0x{}", hex::encode(v))
    }
}

/// Human-readable attribute list for debug logging. Secrets are masked:
/// User-Password, Message-Authenticator and any `psk=` AVPair.
pub fn describe(attrs: &[(u8, Vec<u8>)]) -> Vec<String> {
    let mut out = Vec::new();
    for (t, v) in attrs {
        match *t {
            ATTR_USER_PASSWORD => out.push(format!("User-Password = <hidden, {} bytes>", v.len())),
            ATTR_MESSAGE_AUTHENTICATOR => out.push("Message-Authenticator = <present>".into()),
            4 | 8 if v.len() == 4 => out.push(format!(
                "{} = {}.{}.{}.{}",
                attr_name(*t).expect("named"),
                v[0],
                v[1],
                v[2],
                v[3]
            )),
            95 | 168 if v.len() == 16 => out.push(format!(
                "{} = {}",
                attr_name(*t).expect("named"),
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&v[..]).expect("len 16"))
            )),
            ATTR_VENDOR_SPECIFIC if v.len() >= 4 => {
                let vendor = u32::from_be_bytes(v[..4].try_into().expect("len 4"));
                let mut off = 4;
                while off + 2 <= v.len() {
                    let (vt, vl) = (v[off], v[off + 1] as usize);
                    if vl < 2 || off + vl > v.len() {
                        out.push(format!(
                            "Vendor-{vendor} = malformed {}",
                            show_value(&v[off..])
                        ));
                        break;
                    }
                    let val = &v[off + 2..off + vl];
                    out.push(if vendor == VENDOR_CISCO && vt == CISCO_AVPAIR {
                        let eq = val.iter().position(|b| *b == b'=');
                        match eq {
                            Some(i) => {
                                let name = String::from_utf8_lossy(&val[..i]);
                                let rest = &val[i + 1..];
                                let tlv = (rest.len() >= 4
                                    && u16::from_be_bytes([rest[2], rest[3]]) as usize
                                        == rest.len() - 4)
                                    .then(|| (u16::from_be_bytes([rest[0], rest[1]]), &rest[4..]));
                                if name.trim().eq_ignore_ascii_case("psk") {
                                    format!(
                                        "Cisco-AVPair = \"{name}=<hidden, {} characters>\"",
                                        rest.len()
                                    )
                                } else if let Some((t, val)) = tlv
                                    .filter(|_| ["dhcp-option", "http-tlv"].contains(&name.trim()))
                                {
                                    format!(
                                        "Cisco-AVPair = \"{name}\" type {t} = {}",
                                        show_value(val)
                                    )
                                } else if rest.iter().all(|b| (0x20..=0x7e).contains(b)) {
                                    format!("Cisco-AVPair = {:?}", String::from_utf8_lossy(val))
                                } else {
                                    format!("Cisco-AVPair = \"{name}=\" {}", show_value(rest))
                                }
                            }
                            None => format!("Cisco-AVPair = {}", show_value(val)),
                        }
                    } else if let Some(name) = vendor_attr_name(vendor, vt) {
                        format!("{name} = {}", show_value(val))
                    } else {
                        let vname = match vendor {
                            VENDOR_CISCO => "Cisco".to_string(),
                            VENDOR_AIRESPACE => "Airespace".to_string(),
                            n => n.to_string(),
                        };
                        format!("Vendor-{vname}-{vt} = {}", show_value(val))
                    });
                    off += vl;
                }
            }
            _ => out.push(format!(
                "{} = {}",
                attr_name(*t)
                    .map(String::from)
                    .unwrap_or_else(|| format!("Attr-{t}")),
                show_value(v)
            )),
        }
    }
    out
}

/// Builds requests: used by tests and the `simulate` subcommand.
pub fn encode_request(
    code: u8,
    id: u8,
    authenticator: [u8; 16],
    attrs: &[(u8, Vec<u8>)],
    secret: &[u8],
) -> Vec<u8> {
    let mut buf = vec![code, id, 0, 0];
    buf.extend_from_slice(&authenticator);
    let ma_at = buf.len();
    buf.extend_from_slice(&[ATTR_MESSAGE_AUTHENTICATOR, 18]);
    buf.extend_from_slice(&[0u8; 16]);
    for (t, v) in attrs {
        buf.push(*t);
        buf.push((v.len() + 2) as u8);
        buf.extend_from_slice(v);
    }
    let len = buf.len() as u16;
    buf[2..4].copy_from_slice(&len.to_be_bytes());
    let ma = hmac_md5(secret, &buf);
    buf[ma_at + 2..ma_at + 18].copy_from_slice(&ma);
    buf
}

/// Builds an Accounting-Request, Disconnect-Request or CoA-Request: the
/// Message-Authenticator is computed with a zero Request Authenticator, which
/// is then MD5 over the finished packet and the secret (RFC 2866, 5176, 3579).
pub fn encode_signed_request(code: u8, id: u8, attrs: &[(u8, Vec<u8>)], secret: &[u8]) -> Vec<u8> {
    let mut buf = encode_request(code, id, [0u8; 16], attrs, secret);
    let mut h = Md5::new();
    h.update(&buf);
    h.update(secret);
    buf[4..20].copy_from_slice(&h.finalize());
    buf
}

/// RFC 2865 User-Password hiding, for building test requests.
pub fn hide_password(password: &[u8], secret: &[u8], authenticator: &[u8; 16]) -> Vec<u8> {
    let mut padded = password.to_vec();
    let pad = (16 - padded.len() % 16) % 16;
    padded.extend(std::iter::repeat_n(
        0,
        if padded.is_empty() { 16 } else { pad },
    ));
    let mut out = Vec::with_capacity(padded.len());
    let mut prev = authenticator.to_vec();
    for chunk in padded.chunks(16) {
        let mut h = Md5::new();
        h.update(secret);
        h.update(&prev);
        let b = h.finalize();
        let c: Vec<u8> = chunk.iter().zip(b.iter()).map(|(p, k)| p ^ k).collect();
        out.extend_from_slice(&c);
        prev = c;
    }
    out
}

/// A Cisco-AVPair VSA value for building test requests.
pub fn cisco_vsa(name: &str, value: &[u8]) -> Vec<u8> {
    let mut pair = format!("{name}=").into_bytes();
    pair.extend_from_slice(value);
    let mut v = VENDOR_CISCO.to_be_bytes().to_vec();
    v.push(CISCO_AVPAIR);
    v.push((pair.len() + 2) as u8);
    v.extend_from_slice(&pair);
    v
}

/// Verifies a response's Response Authenticator against the request authenticator.
pub fn response_authenticator_ok(resp: &[u8], req_auth: &[u8; 16], secret: &[u8]) -> bool {
    if resp.len() < HEADER_LEN {
        return false;
    }
    let mut copy = resp.to_vec();
    copy[4..20].copy_from_slice(req_auth);
    let mut h = Md5::new();
    h.update(&copy);
    h.update(secret);
    h.finalize()[..] == resp[4..20]
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"testing123";

    #[test]
    fn password_roundtrip_and_padding() {
        let auth = [7u8; 16];
        for pw in [
            &b"aabbccddeeff"[..],
            b"exactly-16-bytes",
            b"a password longer than sixteen bytes",
        ] {
            let hidden = hide_password(pw, SECRET, &auth);
            let raw = encode_request(
                ACCESS_REQUEST,
                1,
                auth,
                &[(ATTR_USER_PASSWORD, hidden)],
                SECRET,
            );
            let p = Packet::parse(&raw).unwrap();
            assert_eq!(p.user_password(SECRET).unwrap(), pw);
            assert_ne!(p.user_password(b"wrong").unwrap(), pw);
        }
    }

    // RFC 2865 section 7.1 example: User-Password "arctangent", secret "xyzzy5461".
    #[test]
    fn rfc2865_password_example() {
        let auth: [u8; 16] = hex::decode("0f403f9473978057bd83d5cb98f4227a")
            .unwrap()
            .try_into()
            .unwrap();
        let hidden = hex::decode("0dbe708d93d413ce3196e43f782a0aee").unwrap();
        assert_eq!(hide_password(b"arctangent", b"xyzzy5461", &auth), hidden);
    }

    #[test]
    fn message_authenticator_verifies_and_detects_tampering() {
        let raw = encode_request(
            ACCESS_REQUEST,
            9,
            [1u8; 16],
            &[(ATTR_USER_NAME, b"x".to_vec())],
            SECRET,
        );
        let p = Packet::parse(&raw).unwrap();
        assert_eq!(p.message_authenticator_ok(SECRET), Some(true));
        assert_eq!(p.message_authenticator_ok(b"other"), Some(false));
        let mut bad = raw.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert_eq!(
            Packet::parse(&bad)
                .unwrap()
                .message_authenticator_ok(SECRET),
            Some(false)
        );

        let no_ma = {
            let mut b = vec![ACCESS_REQUEST, 1, 0, 23];
            b.extend_from_slice(&[0u8; 16]);
            b.extend_from_slice(&[ATTR_USER_NAME, 3, b'x']);
            b
        };
        assert_eq!(
            Packet::parse(&no_ma)
                .unwrap()
                .message_authenticator_ok(SECRET),
            None
        );
    }

    #[test]
    fn reply_is_signed() {
        let req =
            Packet::parse(&encode_request(ACCESS_REQUEST, 42, [3u8; 16], &[], SECRET)).unwrap();
        let mut r = Reply::new();
        r.cisco_avpair("psk-mode=ascii")
            .tagged_int(ATTR_TUNNEL_TYPE, 13);
        let out = r.encode(ACCESS_ACCEPT, &req, SECRET);
        assert!(response_authenticator_ok(&out, &req.authenticator, SECRET));

        // Message-Authenticator in a response is computed over the Request Authenticator.
        let mut check = out.clone();
        check[4..20].copy_from_slice(&req.authenticator);
        let p = Packet::parse(&check).unwrap();
        assert_eq!(p.message_authenticator_ok(SECRET), Some(true));
        assert_eq!(p.cisco_values("psk-mode"), vec![&b"ascii"[..]]);
        assert_eq!(p.attr(ATTR_TUNNEL_TYPE), Some(&[0u8, 0, 0, 13][..]));
    }

    #[test]
    fn parses_cisco_avpairs_with_binary_values() {
        let nonce = [0x3du8; 32]; // contains '=' bytes
        let raw = encode_request(
            ACCESS_REQUEST,
            1,
            [0u8; 16],
            &[
                (ATTR_VENDOR_SPECIFIC, cisco_vsa("cisco-anonce", &nonce)),
                (ATTR_VENDOR_SPECIFIC, cisco_vsa("cisco-wlan-ssid", b"Guest")),
            ],
            SECRET,
        );
        let p = Packet::parse(&raw).unwrap();
        assert_eq!(p.cisco_values("cisco-anonce"), vec![&nonce[..]]);
        assert_eq!(p.cisco_values("CISCO-WLAN-SSID"), vec![&b"Guest"[..]]);
        assert!(p.cisco_values("cisco-bssid").is_empty());
    }

    #[test]
    fn describe_masks_secrets() {
        let raw = encode_request(
            ACCESS_REQUEST,
            1,
            [0u8; 16],
            &[
                (ATTR_USER_NAME, b"246f28000001".to_vec()),
                (
                    ATTR_USER_PASSWORD,
                    hide_password(b"246f28000001", SECRET, &[0u8; 16]),
                ),
                (ATTR_VENDOR_SPECIFIC, cisco_vsa("cisco-wlan-ssid", b"IoT")),
                (ATTR_VENDOR_SPECIFIC, cisco_vsa("psk", b"super-secret-pass")),
                (ATTR_VENDOR_SPECIFIC, cisco_vsa("cisco-anonce", &[0u8; 32])),
                (4, vec![10, 0, 0, 5]),
                (8, vec![10, 10, 11, 7]),
                (
                    ATTR_VENDOR_SPECIFIC,
                    cisco_vsa("dhcp-option", &[0, 12, 0, 4, b'p', b'l', b'u', b'g']),
                ),
                (61, 19u32.to_be_bytes().to_vec()),
                (102, b"0123".to_vec()),
                (
                    168,
                    "2001:db8::7"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets()
                        .to_vec(),
                ),
                (ATTR_VENDOR_SPECIFIC, {
                    let mut v = 14179u32.to_be_bytes().to_vec();
                    v.extend([1, 6, 0, 0, 0, 10]);
                    v
                }),
            ],
            SECRET,
        );
        let d = describe(&Packet::parse(&raw).unwrap().attrs).join("\n");
        assert!(d.contains("User-Name = \"246f28000001\""), "{d}");
        assert!(d.contains("User-Password = <hidden"), "{d}");
        assert!(d.contains("Cisco-AVPair = \"cisco-wlan-ssid=IoT\""), "{d}");
        assert!(d.contains("psk=<hidden, 17 characters>"), "{d}");
        assert!(!d.contains("super-secret"), "{d}");
        assert!(d.contains("NAS-IP-Address = 10.0.0.5"), "{d}");
        assert!(d.contains("Framed-IP-Address = 10.10.11.7"), "{d}");
        assert!(d.contains("\"dhcp-option\" type 12 = \"plug\""), "{d}");
        assert!(d.contains("NAS-Port-Type = 19"), "{d}");
        assert!(d.contains("\"cisco-anonce=\" 0x0000"), "{d}");
        assert!(d.contains("EAP-Key-Name = \"0123\""), "{d}");
        assert!(d.contains("Framed-IPv6-Address = 2001:db8::7"), "{d}");
        assert!(d.contains("Airespace-WLAN-Id = 10 (0x0000000a)"), "{d}");
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(
            Packet::parse(&[1, 2, 3]).unwrap_err(),
            PacketError::TooShort
        );
        let mut b = encode_request(ACCESS_REQUEST, 1, [0u8; 16], &[], SECRET);
        b[3] = 200;
        assert!(matches!(Packet::parse(&b), Err(PacketError::BadLength(_))));
        let mut b = encode_request(ACCESS_REQUEST, 1, [0u8; 16], &[], SECRET);
        b[21] = 1; // attribute length < 2
        assert!(matches!(
            Packet::parse(&b),
            Err(PacketError::BadAttribute(_))
        ));
    }
}
