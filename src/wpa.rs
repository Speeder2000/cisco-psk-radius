// SPDX-License-Identifier: MIT
//! WPA2-Personal key derivation and EAPOL-Key MIC verification.
//!
//! The RADIUS server never sees the client's passphrase. It sees message 2 of
//! the 4-way handshake (SNonce + MIC) plus the ANonce, and checks which
//! configured passphrase reproduces the client's MIC:
//!
//! ```text
//! PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 32)
//! PTK = PRF-SHA1(PMK, "Pairwise key expansion",
//!                Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce))
//! KCK = PTK[0..16]
//! MIC = HMAC(KCK, EAPOL frame with the MIC field zeroed)[0..16]
//! ```

use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use thiserror::Error;

pub type Pmk = [u8; 32];
pub type Mic = [u8; 16];
pub type MacAddr = [u8; 6];

/// PBKDF2 iteration count fixed by IEEE 802.11i for WPA/WPA2-Personal.
const PMK_ITERATIONS: u32 = 4096;

/// Derives the Pairwise Master Key from a passphrase and the SSID bytes.
pub fn derive_pmk(passphrase: &str, ssid: &[u8]) -> Pmk {
    let mut pmk = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha1>(passphrase.as_bytes(), ssid, PMK_ITERATIONS, &mut pmk);
    pmk
}

/// Derives the Key Confirmation Key: the first 16 bytes of the PTK.
///
/// Only the first PRF block is needed, because the KCK is the first 128 bits of
/// the PTK and one HMAC-SHA1 block yields 160 bits.
pub fn derive_kck(
    pmk: &Pmk,
    aa: &MacAddr,
    spa: &MacAddr,
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> [u8; 16] {
    let (mac_lo, mac_hi) = if aa <= spa { (aa, spa) } else { (spa, aa) };
    let (nonce_lo, nonce_hi) = if anonce <= snonce {
        (anonce, snonce)
    } else {
        (snonce, anonce)
    };

    let mut prf =
        <Hmac<Sha1> as KeyInit>::new_from_slice(pmk).expect("HMAC accepts any key length");
    prf.update(b"Pairwise key expansion");
    prf.update(&[0x00]);
    prf.update(mac_lo);
    prf.update(mac_hi);
    prf.update(nonce_lo);
    prf.update(nonce_hi);
    prf.update(&[0x00]); // PRF counter i = 0
    let block = prf.finalize().into_bytes();

    let mut kck = [0u8; 16];
    kck.copy_from_slice(&block[..16]);
    kck
}

/// MIC algorithm selected by the Key Descriptor Version bits of Key Information.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicAlgo {
    /// Version 1: HMAC-MD5 (WPA/TKIP).
    HmacMd5,
    /// Version 2: HMAC-SHA1-128 (WPA2/CCMP), the normal EasyPSK case.
    HmacSha1,
}

pub fn compute_mic(algo: MicAlgo, kck: &[u8; 16], zeroed_frame: &[u8]) -> Mic {
    let mut out = [0u8; 16];
    match algo {
        MicAlgo::HmacMd5 => {
            let mut m = <Hmac<Md5> as KeyInit>::new_from_slice(kck).expect("HMAC key");
            m.update(zeroed_frame);
            out.copy_from_slice(&m.finalize().into_bytes()[..16]);
        }
        MicAlgo::HmacSha1 => {
            let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(kck).expect("HMAC key");
            m.update(zeroed_frame);
            out.copy_from_slice(&m.finalize().into_bytes()[..16]);
        }
    }
    out
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FrameError {
    #[error("EAPOL frame too short ({0} bytes)")]
    TooShort(usize),
    #[error("not an EAPOL-Key frame (packet type {0})")]
    NotKeyFrame(u8),
    #[error("unsupported key descriptor type {0}")]
    DescriptorType(u8),
    #[error("unsupported key descriptor version {0} (PMF/802.11w and FT must be off for EasyPSK)")]
    DescriptorVersion(u16),
    #[error("frame is not message 2 of the 4-way handshake (key info {0:#06x})")]
    NotMessage2(u16),
    #[error("EAPOL length field {declared} exceeds received data {actual}")]
    Truncated { declared: usize, actual: usize },
}

/// The parts of handshake message 2 needed to verify a candidate PSK.
#[derive(Debug, Clone)]
pub struct EapolM2 {
    pub snonce: [u8; 32],
    pub client_mic: Mic,
    pub algo: MicAlgo,
    /// The EAPOL frame exactly as the MIC covers it, with the MIC field zeroed.
    pub zeroed_frame: Vec<u8>,
}

// Offsets within an EAPOL-Key frame (802.1X header included).
const OFF_PACKET_TYPE: usize = 1;
const OFF_BODY_LEN: usize = 2;
const OFF_DESC_TYPE: usize = 4;
const OFF_KEY_INFO: usize = 5;
const OFF_NONCE: usize = 17;
const OFF_MIC: usize = 81;
const OFF_KEY_DATA_LEN: usize = 97;
const MIN_KEY_FRAME: usize = 99;

const KEY_INFO_VERSION_MASK: u16 = 0x0007;
const KEY_INFO_PAIRWISE: u16 = 0x0008;
const KEY_INFO_ACK: u16 = 0x0080;
const KEY_INFO_MIC: u16 = 0x0100;

/// Parses message 2 of the 4-way handshake as carried in `cisco-8021x-data`.
pub fn parse_m2(data: &[u8]) -> Result<EapolM2, FrameError> {
    if data.len() < MIN_KEY_FRAME {
        return Err(FrameError::TooShort(data.len()));
    }
    if data[OFF_PACKET_TYPE] != 3 {
        return Err(FrameError::NotKeyFrame(data[OFF_PACKET_TYPE]));
    }
    // 2 = RSN (WPA2), 254 = legacy WPA.
    let desc = data[OFF_DESC_TYPE];
    if desc != 2 && desc != 254 {
        return Err(FrameError::DescriptorType(desc));
    }

    // The MIC covers exactly the 802.1X header plus the declared body; drop any padding.
    let declared = 4 + u16::from_be_bytes([data[OFF_BODY_LEN], data[OFF_BODY_LEN + 1]]) as usize;
    if declared > data.len() {
        return Err(FrameError::Truncated {
            declared,
            actual: data.len(),
        });
    }
    if declared < MIN_KEY_FRAME {
        return Err(FrameError::TooShort(declared));
    }
    let frame = &data[..declared];
    let key_data_len =
        u16::from_be_bytes([frame[OFF_KEY_DATA_LEN], frame[OFF_KEY_DATA_LEN + 1]]) as usize;
    if MIN_KEY_FRAME + key_data_len > frame.len() {
        return Err(FrameError::Truncated {
            declared: MIN_KEY_FRAME + key_data_len,
            actual: frame.len(),
        });
    }

    let key_info = u16::from_be_bytes([frame[OFF_KEY_INFO], frame[OFF_KEY_INFO + 1]]);
    let algo = match key_info & KEY_INFO_VERSION_MASK {
        1 => MicAlgo::HmacMd5,
        2 => MicAlgo::HmacSha1,
        v => return Err(FrameError::DescriptorVersion(v)),
    };
    // Message 2: pairwise, MIC set, ACK clear.
    if key_info & KEY_INFO_PAIRWISE == 0
        || key_info & KEY_INFO_MIC == 0
        || key_info & KEY_INFO_ACK != 0
    {
        return Err(FrameError::NotMessage2(key_info));
    }

    let mut snonce = [0u8; 32];
    snonce.copy_from_slice(&frame[OFF_NONCE..OFF_NONCE + 32]);
    let mut client_mic = [0u8; 16];
    client_mic.copy_from_slice(&frame[OFF_MIC..OFF_MIC + 16]);
    let mut zeroed_frame = frame.to_vec();
    zeroed_frame[OFF_MIC..OFF_MIC + 16].fill(0);

    Ok(EapolM2 {
        snonce,
        client_mic,
        algo,
        zeroed_frame,
    })
}

/// The handshake material from one Access-Request.
#[derive(Debug, Clone)]
pub struct Handshake {
    pub ap_mac: MacAddr,
    pub client_mac: MacAddr,
    pub anonce: [u8; 32],
    pub m2: EapolM2,
}

impl Handshake {
    /// True if `pmk` (derived from a candidate passphrase) reproduces the client's MIC.
    pub fn matches(&self, pmk: &Pmk) -> bool {
        let kck = derive_kck(
            pmk,
            &self.ap_mac,
            &self.client_mac,
            &self.anonce,
            &self.m2.snonce,
        );
        let mic = compute_mic(self.m2.algo, &kck, &self.m2.zeroed_frame);
        subtle::ConstantTimeEq::ct_eq(&mic[..], &self.m2.client_mic[..]).into()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn h<const N: usize>(s: &str) -> [u8; N] {
        hex::decode(s).unwrap().try_into().unwrap()
    }

    // IEEE 802.11i-2004 Annex H.4 PSK test vectors.
    #[test]
    fn pmk_ieee_vectors() {
        assert_eq!(
            hex::encode(derive_pmk("password", b"IEEE")),
            "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"
        );
        assert_eq!(
            hex::encode(derive_pmk("ThisIsAPassword", b"ThisIsASSID")),
            "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"
        );
    }

    // hashcat mode 22000 self-test (PMKID = HMAC-SHA1-128(PMK, "PMK Name" || AA || SPA)),
    // password "hashcat!": checks PBKDF2 against an external implementation.
    #[test]
    fn pmk_hashcat_pmkid_vector() {
        let pmk = derive_pmk("hashcat!", b"hashcat-essid");
        let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(&pmk).unwrap();
        m.update(b"PMK Name");
        m.update(&h::<6>("fc690c158264"));
        m.update(&h::<6>("f4747f87f9f4"));
        assert_eq!(
            hex::encode(&m.finalize().into_bytes()[..16]),
            "4d4fe7aac3a2cecab195321ceb99a7d0"
        );
    }

    /// hashcat mode 2500 self-test: a real captured WPA handshake, password "hashcat!", ESSID "58".
    pub(crate) const HC_AP: &str = "9265784da83b";
    pub(crate) const HC_STA: &str = "a1cd402aed44";
    pub(crate) const HC_ANONCE: &str =
        "9cced04f552c5b5acfebf06ae96a09c96d9a01c443a17aa62258c4f651a68aa6";
    pub(crate) const HC_EAPOL_ZEROED: &str = "01030077fe010900200000000000000001a4cf88375c44c830e6e5aa5d6faf352aa496a9ee129fb8292f7435df5420b8230000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000018dd160050f20101000050f20201000050f20201000050f202";
    pub(crate) const HC_MIC: &str = "51aecc428f182acefbd1a9e62d369a07";

    pub(crate) fn hashcat_frame_with_mic() -> Vec<u8> {
        let mut f = hex::decode(HC_EAPOL_ZEROED).unwrap();
        f[OFF_MIC..OFF_MIC + 16].copy_from_slice(&hex::decode(HC_MIC).unwrap());
        f
    }

    #[test]
    fn hashcat_captured_handshake_md5() {
        let m2 = parse_m2(&hashcat_frame_with_mic()).unwrap();
        assert_eq!(m2.algo, MicAlgo::HmacMd5);
        assert_eq!(hex::encode(m2.client_mic), HC_MIC);
        assert_eq!(hex::encode(&m2.zeroed_frame), HC_EAPOL_ZEROED);
        let hs = Handshake {
            ap_mac: h(HC_AP),
            client_mac: h(HC_STA),
            anonce: h(HC_ANONCE),
            m2,
        };
        assert!(hs.matches(&derive_pmk("hashcat!", b"58")));
        assert!(!hs.matches(&derive_pmk("hashcat?", b"58")));
        assert!(!hs.matches(&derive_pmk("hashcat!", b"59")));
    }

    #[test]
    fn rejects_bad_frames() {
        let good = hashcat_frame_with_mic();
        assert!(matches!(
            parse_m2(&good[..60]),
            Err(FrameError::TooShort(60))
        ));

        let mut f = good.clone();
        f[1] = 0; // EAP packet, not EAPOL-Key
        assert_eq!(parse_m2(&f).unwrap_err(), FrameError::NotKeyFrame(0));

        let mut f = good.clone();
        f[6] = (f[6] & !0x07) | 0x03; // AES-CMAC (PMF)
        assert_eq!(parse_m2(&f).unwrap_err(), FrameError::DescriptorVersion(3));

        let mut f = good.clone();
        f[6] |= 0x80; // ACK bit: message 1 or 3
        assert!(matches!(parse_m2(&f), Err(FrameError::NotMessage2(_))));

        let mut f = good.clone();
        f[3] = 0xff; // body length beyond the data
        assert!(matches!(parse_m2(&f), Err(FrameError::Truncated { .. })));
    }

    #[test]
    fn trailing_padding_is_ignored() {
        let mut f = hashcat_frame_with_mic();
        f.extend_from_slice(&[0u8; 7]);
        let m2 = parse_m2(&f).unwrap();
        assert_eq!(hex::encode(&m2.zeroed_frame), HC_EAPOL_ZEROED);
    }
}
