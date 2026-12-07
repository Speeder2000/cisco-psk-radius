// SPDX-License-Identifier: MIT
//! MAC vendor names, from Wireshark's `manuf` list (reduced to `XXXXXX<TAB>Name`
//! lines at image build time). Missing file → no names, nothing else changes.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::wpa::MacAddr;

pub const DEFAULT_PATH: &str = "/usr/share/cisco-psk-radius/oui.txt";

fn table() -> &'static HashMap<[u8; 3], String> {
    static T: OnceLock<HashMap<[u8; 3], String>> = OnceLock::new();
    T.get_or_init(|| {
        let path = std::env::var("CISCO_PSK_OUI_FILE").unwrap_or_else(|_| DEFAULT_PATH.into());
        match std::fs::read_to_string(&path) {
            Ok(s) => {
                let t = parse(&s);
                tracing::info!(entries = t.len(), "loaded MAC vendor list");
                t
            }
            Err(e) => {
                tracing::info!("no MAC vendor list at {path} ({e}): vendor names are not shown");
                HashMap::new()
            }
        }
    })
}

pub fn parse(s: &str) -> HashMap<[u8; 3], String> {
    s.lines()
        .filter_map(|l| {
            let (prefix, name) = l.split_once('\t')?;
            let b: [u8; 3] = hex::decode(prefix.trim()).ok()?.try_into().ok()?;
            let name = name.trim();
            (!name.is_empty()).then(|| (b, name.to_string()))
        })
        .collect()
}

/// A locally administered address: phones and laptops use these as private
/// (randomized) MACs, so no vendor can be known.
pub fn is_random(mac: &MacAddr) -> bool {
    mac[0] & 0x02 != 0
}

pub fn vendor(mac: &MacAddr) -> Option<String> {
    if is_random(mac) {
        return None;
    }
    table().get(&[mac[0], mac[1], mac[2]]).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_reduced_manuf() {
        let t = parse("246F28\tEspressif\n0017F2\tApple\nbad line\nZZZZZZ\tX\n");
        assert_eq!(
            t.get(&[0x24, 0x6f, 0x28]).map(String::as_str),
            Some("Espressif")
        );
        assert_eq!(t.len(), 2);
        assert!(is_random(&[0x02, 0, 0, 0, 0, 1]));
        assert!(is_random(&[0xda, 0xa1, 0x19, 0, 0, 1]));
        assert!(!is_random(&[0x24, 0x6f, 0x28, 0, 0, 1]));
    }
}
