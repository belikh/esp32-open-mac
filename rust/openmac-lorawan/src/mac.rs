//! LoRaWAN 1.0.4 Class A MAC state machine (OTAA / ABP, replay guard, RX1/RX2).

use crate::crypto::{
    apply_frm_payload_cipher, data_frame_mic, decrypt_join_accept, derive_session_keys, mic_eq_ct,
    LorawanCrypto,
};
#[cfg(any(test, feature = "tx-lab"))]
use crate::crypto::join_request_mic;
use crate::frame::{parse_mhdr, DataFrame, MType};
#[cfg(any(test, feature = "tx-lab"))]
use crate::frame::{encode_data_body, encode_mhdr, Fctrl};
use crate::region::{RegionPlan, RegionState, RxParams};
use crate::LorawanError;

/// Active LoRaWAN 1.0.4 session keys and counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionKeys {
    /// Device address.
    pub dev_addr: u32,
    /// Network session key.
    pub nwk_s_key: [u8; 16],
    /// Application session key.
    pub app_s_key: [u8; 16],
}

/// Static device provisioning parameters.
#[derive(Debug, Clone, Copy)]
pub struct MacConfig {
    /// JoinEUI as MSB-first IEEE EUI-64 (reversed to little-endian on the wire).
    pub join_eui: [u8; 8],
    /// DevEUI as MSB-first IEEE EUI-64 (reversed to little-endian on the wire).
    pub dev_eui: [u8; 8],
    /// Root AES-128 AppKey for OTAA.
    pub app_key: [u8; 16],
    /// Regional channel plan.
    pub region: RegionPlan,
}

/// Computed RX1 and RX2 receive windows after an uplink ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxWindowTiming {
    /// RX1 start offset from `tx_end_ms` (milliseconds).
    pub rx1_at_ms: u32,
    /// RX1 tuning.
    pub rx1: RxParams,
    /// RX2 start offset from `tx_end_ms` (milliseconds).
    pub rx2_at_ms: u32,
    /// RX2 tuning.
    pub rx2: RxParams,
}

/// Decoded and authenticated downlink payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Downlink {
    /// True if the frame was `ConfirmedDataDown`.
    pub confirmed: bool,
    /// Validated 32-bit downlink frame counter.
    pub fcnt_down: u32,
    /// `FPort` if present.
    pub fport: Option<u8>,
    /// `FPending` flag from `FCtrl`.
    pub fpending: bool,
    /// `ACK` flag from `FCtrl`.
    pub ack: bool,
    /// Number of decrypted `FRMPayload` bytes written into the caller buffer.
    pub payload_len: usize,
    /// Number of `FOpts` bytes copied into the caller buffer.
    pub fopts_len: usize,
}

/// LoRaWAN 1.0.4 Class A MAC state machine.
#[derive(Debug, Clone)]
pub struct ClassAMac {
    cfg: MacConfig,
    /// Mutable region state (channels, RX offsets, duty tracker).
    pub region: RegionState,
    session: Option<SessionKeys>,
    dev_nonce: u16,
    dev_nonce_exhausted: bool,
    last_join_nonce: Option<u32>,
    pending_join_nonce: Option<u16>,
    fcnt_up: u32,
    next_fcnt_down: u32,
    fcnt_down_exhausted: bool,
    /// `RxDelay` in seconds (`0` maps to `1` s = `1000 ms`).
    rx_delay_s: u8,
}

impl ClassAMac {
    /// Creates an unjoined Class A MAC.
    pub const fn new(cfg: MacConfig) -> Self {
        Self {
            cfg,
            region: RegionState::new(cfg.region),
            session: None,
            dev_nonce: 0,
            dev_nonce_exhausted: false,
            last_join_nonce: None,
            pending_join_nonce: None,
            fcnt_up: 0,
            next_fcnt_down: 0,
            fcnt_down_exhausted: false,
            rx_delay_s: 1,
        }
    }

    /// Activates the device via ABP with pre-provisioned keys.
    pub fn activate_abp(&mut self, keys: SessionKeys) {
        self.session = Some(keys);
        self.fcnt_up = 0;
        self.next_fcnt_down = 0;
        self.fcnt_down_exhausted = false;
    }

    /// Returns current session keys if joined.
    pub fn session(&self) -> Option<&SessionKeys> {
        self.session.as_ref()
    }

    /// Current expected next downlink frame counter.
    pub const fn next_fcnt_down(&self) -> u32 {
        self.next_fcnt_down
    }

    /// Current uplink frame counter.
    pub const fn fcnt_up(&self) -> u32 {
        self.fcnt_up
    }

    /// Sets `DevNonce` (for restoring non-volatile state or boundary testing).
    pub fn set_dev_nonce(&mut self, nonce: u16) {
        self.dev_nonce = nonce;
        self.dev_nonce_exhausted = false;
    }

    /// Computes RX1/RX2 timing for a completed data or join uplink.
    pub fn rx_windows(&self, tx_end_ms: u32, ul_ch: u8, ul_dr: u8, is_join: bool) -> Result<RxWindowTiming, LorawanError> {
        let d1_ms = if is_join {
            5_000u32
        } else {
            let s = if self.rx_delay_s == 0 { 1 } else { self.rx_delay_s };
            u32::from(s) * 1_000
        };
        let rx1_at_ms = tx_end_ms.wrapping_add(d1_ms);
        Ok(RxWindowTiming {
            rx1_at_ms,
            rx1: self.region.rx1_params(ul_ch, ul_dr)?,
            rx2_at_ms: rx1_at_ms.wrapping_add(1_000),
            rx2: self.region.rx2_params(),
        })
    }

    /// Builds a `JoinRequest` frame (23 bytes) incrementing `DevNonce` strictly.
    /// Rejects `DevNonce == u16::MAX` with [`LorawanError::DevNonceExhausted`].
    #[cfg(any(test, feature = "tx-lab"))]
    pub fn build_join_request<C: LorawanCrypto>(
        &mut self,
        permit: &crate::TxPermitToken,
        crypto: &C,
        now_ms: u32,
        ul_ch: u8,
        airtime_ms: u32,
        out: &mut [u8],
    ) -> Result<usize, LorawanError> {
        let _ = permit;
        if out.len() < 23 {
            return Err(LorawanError::BufferTooSmall);
        }
        if self.dev_nonce_exhausted || self.dev_nonce == u16::MAX {
            return Err(LorawanError::DevNonceExhausted);
        }
        self.region.check_and_record_tx(now_ms, ul_ch, airtime_ms)?;
        let nonce = self.dev_nonce;
        self.dev_nonce += 1;
        if self.dev_nonce == u16::MAX {
            self.dev_nonce_exhausted = true;
        }
        self.pending_join_nonce = Some(nonce);

        out[0] = encode_mhdr(MType::JoinRequest);
        // Wire order is little-endian.
        for i in 0..8 {
            out[1 + i] = self.cfg.join_eui[7 - i];
            out[9 + i] = self.cfg.dev_eui[7 - i];
        }
        out[17..19].copy_from_slice(&nonce.to_le_bytes());
        let mic = join_request_mic(crypto, &self.cfg.app_key, &out[..19])?;
        out[19..23].copy_from_slice(&mic);
        Ok(23)
    }

    /// Decrypts, authenticates and commits a `JoinAccept` (17 B or 33 B with CFList).
    pub fn process_join_accept<C: LorawanCrypto>(
        &mut self,
        crypto: &C,
        raw: &[u8],
    ) -> Result<(), LorawanError> {
        if raw.len() != 17 && raw.len() != 33 {
            return Err(LorawanError::Truncated);
        }
        let mtype = parse_mhdr(raw[0])?;
        if mtype != MType::JoinAccept {
            return Err(LorawanError::InvalidMType(mtype as u8));
        }
        let dev_nonce = self.pending_join_nonce.ok_or(LorawanError::InvalidArg)?;
        let mut plain = [0u8; 33];
        plain[0] = raw[0];
        let dec_len = decrypt_join_accept(crypto, &self.cfg.app_key, &raw[1..], &mut plain[1..])?;
        let total = 1 + dec_len;
        let body = &plain[..total - 4];
        let rx_mic = [plain[total - 4], plain[total - 3], plain[total - 2], plain[total - 1]];
        let mac = crypto.aes128_cmac(&self.cfg.app_key, &[body])?;
        let calc_mic = [mac[0], mac[1], mac[2], mac[3]];
        if !mic_eq_ct(&rx_mic, &calc_mic) {
            return Err(LorawanError::MicMismatch);
        }
        let join_nonce = [body[1], body[2], body[3]];
        let jn_u32 = u32::from_le_bytes([join_nonce[0], join_nonce[1], join_nonce[2], 0]);
        if let Some(prev) = self.last_join_nonce {
            if jn_u32 <= prev {
                return Err(LorawanError::JoinNonceReplay);
            }
        }
        let net_id = [body[4], body[5], body[6]];
        let dev_addr = u32::from_le_bytes([body[7], body[8], body[9], body[10]]);
        let dl_settings = body[11];
        let rx_delay = body[12] & 0x0F;
        if body.len() == 29 {
            let mut cf = [0u8; 16];
            cf.copy_from_slice(&body[13..29]);
            self.region.apply_cflist(&cf)?;
        }
        let (nwk_s_key, app_s_key) =
            derive_session_keys(crypto, &self.cfg.app_key, &join_nonce, &net_id, dev_nonce)?;
        self.region.rx1_dr_offset = (dl_settings >> 4) & 0x07;
        self.region.rx2_dr = dl_settings & 0x0F;
        self.rx_delay_s = if rx_delay == 0 { 1 } else { rx_delay };
        self.last_join_nonce = Some(jn_u32);
        self.pending_join_nonce = None;
        self.fcnt_up = 0;
        self.next_fcnt_down = 0;
        self.fcnt_down_exhausted = false;
        self.session = Some(SessionKeys {
            dev_addr,
            nwk_s_key,
            app_s_key,
        });
        Ok(())
    }

    /// Builds, encrypts and signs an uplink data frame.
    #[cfg(any(test, feature = "tx-lab"))]
    #[allow(clippy::too_many_arguments)]
    pub fn build_uplink<C: LorawanCrypto>(
        &mut self,
        permit: &crate::TxPermitToken,
        crypto: &C,
        now_ms: u32,
        ul_ch: u8,
        airtime_ms: u32,
        confirmed: bool,
        fopts: &[u8],
        fport: Option<u8>,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, LorawanError> {
        let _ = permit;
        let sess = self.session.as_ref().ok_or(LorawanError::NotJoined)?;
        if self.fcnt_up == u32::MAX {
            return Err(LorawanError::FcntExhausted);
        }
        let mtype = if confirmed {
            MType::ConfirmedDataUp
        } else {
            MType::UnconfirmedDataUp
        };
        let mut enc_buf = [0u8; 242];
        if payload.len() > enc_buf.len() {
            return Err(LorawanError::BufferTooSmall);
        }
        enc_buf[..payload.len()].copy_from_slice(payload);
        if !payload.is_empty() {
            let key = if fport == Some(0) {
                &sess.nwk_s_key
            } else {
                &sess.app_s_key
            };
            apply_frm_payload_cipher(crypto, key, 0, sess.dev_addr, self.fcnt_up, &mut enc_buf[..payload.len()])?;
        }
        let body_len = encode_data_body(
            mtype,
            sess.dev_addr,
            Fctrl::default(),
            self.fcnt_up as u16,
            fopts,
            fport,
            &enc_buf[..payload.len()],
            out,
        )?;
        if out.len() < body_len + 4 {
            return Err(LorawanError::BufferTooSmall);
        }
        self.region.check_and_record_tx(now_ms, ul_ch, airtime_ms)?;
        let mic = data_frame_mic(crypto, &sess.nwk_s_key, 0, sess.dev_addr, self.fcnt_up, &out[..body_len])?;
        out[body_len..body_len + 4].copy_from_slice(&mic);
        self.fcnt_up += 1;
        Ok(body_len + 4)
    }

    /// Validates a downlink data frame, checking replay and 16-bit rollover against
    /// the MIC **before** mutating `next_fcnt_down`.
    pub fn process_downlink<C: LorawanCrypto>(
        &mut self,
        crypto: &C,
        raw: &[u8],
        payload_out: &mut [u8],
        fopts_out: &mut [u8],
    ) -> Result<Downlink, LorawanError> {
        let sess = self.session.as_ref().ok_or(LorawanError::NotJoined)?;
        if self.fcnt_down_exhausted {
            return Err(LorawanError::ReplayDetected);
        }
        if raw.len() < 12 {
            return Err(LorawanError::Truncated);
        }
        let msg = &raw[..raw.len() - 4];
        let rx_mic = [
            raw[raw.len() - 4],
            raw[raw.len() - 3],
            raw[raw.len() - 2],
            raw[raw.len() - 1],
        ];
        let frame = DataFrame::parse(msg)?;
        if frame.mtype.is_uplink() {
            return Err(LorawanError::InvalidMType(frame.mtype as u8));
        }
        if frame.dev_addr != sess.dev_addr {
            return Err(LorawanError::InvalidArg);
        }
        let low_exp = self.next_fcnt_down as u16;
        let upper = self.next_fcnt_down & 0xFFFF_0000;
        let candidate = if frame.fcnt16 >= low_exp {
            upper | u32::from(frame.fcnt16)
        } else {
            // Candidate 16-bit rollover: MUST pass MIC before updating `next_fcnt_down`.
            match upper.checked_add(0x0001_0000) {
                Some(next_up) => next_up | u32::from(frame.fcnt16),
                None => return Err(LorawanError::ReplayDetected),
            }
        };
        let calc = data_frame_mic(crypto, &sess.nwk_s_key, 1, sess.dev_addr, candidate, msg)?;
        if !mic_eq_ct(&rx_mic, &calc) {
            if frame.fcnt16 < low_exp {
                let replayed = upper | u32::from(frame.fcnt16);
                let replay_mic =
                    data_frame_mic(crypto, &sess.nwk_s_key, 1, sess.dev_addr, replayed, msg)?;
                if mic_eq_ct(&rx_mic, &replay_mic) {
                    return Err(LorawanError::ReplayDetected);
                }
            }
            return Err(LorawanError::MicMismatch);
        }
        if frame.frm_payload.len() > payload_out.len() || frame.fopts.len() > fopts_out.len() {
            return Err(LorawanError::BufferTooSmall);
        }
        payload_out[..frame.frm_payload.len()].copy_from_slice(frame.frm_payload);
        if !frame.frm_payload.is_empty() {
            let key = if frame.fport == Some(0) {
                &sess.nwk_s_key
            } else {
                &sess.app_s_key
            };
            apply_frm_payload_cipher(
                crypto,
                key,
                1,
                sess.dev_addr,
                candidate,
                &mut payload_out[..frame.frm_payload.len()],
            )?;
        }
        fopts_out[..frame.fopts.len()].copy_from_slice(frame.fopts);
        if candidate == u32::MAX {
            self.fcnt_down_exhausted = true;
        } else {
            self.next_fcnt_down = candidate + 1;
        }
        Ok(Downlink {
            confirmed: frame.mtype == MType::ConfirmedDataDown,
            fcnt_down: candidate,
            fport: frame.fport,
            fpending: frame.fctrl.fpending_or_class_b,
            ack: frame.fctrl.ack,
            payload_len: frame.frm_payload.len(),
            fopts_len: frame.fopts.len(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SoftwareLorawanCrypto;
    use crate::TxPermitToken;

    fn cfg(region: RegionPlan) -> MacConfig {
        MacConfig {
            join_eui: [0x70, 0xB3, 0xD5, 0x7E, 0xD0, 0x00, 0x00, 0x01],
            dev_eui: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
            app_key: [0x2B; 16],
            region,
        }
    }

    fn build_join_accept(
        crypto: &SoftwareLorawanCrypto,
        app_key: &[u8; 16],
        join_nonce: [u8; 3],
        net_id: [u8; 3],
        dev_addr: u32,
        cflist: Option<[u8; 16]>,
    ) -> ([u8; 33], usize) {
        let mut plain = [0u8; 33];
        plain[0] = encode_mhdr(MType::JoinAccept);
        plain[1..4].copy_from_slice(&join_nonce);
        plain[4..7].copy_from_slice(&net_id);
        plain[7..11].copy_from_slice(&dev_addr.to_le_bytes());
        plain[11] = 0x12; // rx1_dr_offset=1, rx2_dr=2
        plain[12] = 0x00; // maps to 1 s
        let body_len = if let Some(cf) = cflist {
            plain[13..29].copy_from_slice(&cf);
            29
        } else {
            13
        };
        let mac = crypto.aes128_cmac(app_key, &[&plain[..body_len]]).unwrap();
        plain[body_len..body_len + 4].copy_from_slice(&mac[..4]);
        let enc_len = body_len + 4 - 1;
        // Encrypt with inverse? Wait: in LoRaWAN the network encrypts with AES-decrypt;
        // verify our MAC decrypts via AES-encrypt by precomputing ciphertext with AES-decrypt.
        let mut out = [0u8; 33];
        out[0] = plain[0];
        let mut off = 0;
        while off < enc_len {
            let mut blk = [0u8; 16];
            blk.copy_from_slice(&plain[1 + off..1 + off + 16]);
            out[1 + off..1 + off + 16].copy_from_slice(&aes128_decrypt_block_for_test(app_key, &blk));
            off += 16;
        }
        (out, 1 + enc_len)
    }

    // Minimal inverse AES-128 solely to construct encrypted JoinAccept test frames.
    fn aes128_decrypt_block_for_test(key: &[u8; 16], ct: &[u8; 16]) -> [u8; 16] {
        // Compute SBOX inverse table on the fly to avoid shipping unused tables in prod.
        const SBOX_TEST: [u8; 256] = [
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
        ];
        const RCON: [u8; 10] = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36];
        let mut inv_s = [0u8; 256];
        for (i, &v) in SBOX_TEST.iter().enumerate() {
            inv_s[usize::from(v)] = i as u8;
        }
        let gmul = |mut a: u8, mut b: u8| -> u8 {
            let mut p = 0u8;
            for _ in 0..8 {
                if b & 1 != 0 { p ^= a; }
                let hi = a & 0x80;
                a <<= 1;
                if hi != 0 { a ^= 0x1B; }
                b >>= 1;
            }
            p
        };
        let mut rk = [[0u8; 16]; 11];
        rk[0] = *key;
        for r in 1..=10 {
            let p = rk[r - 1];
            let mut c = [0u8; 16];
            c[0] = p[0] ^ SBOX_TEST[usize::from(p[13])] ^ RCON[r - 1];
            c[1] = p[1] ^ SBOX_TEST[usize::from(p[14])];
            c[2] = p[2] ^ SBOX_TEST[usize::from(p[15])];
            c[3] = p[3] ^ SBOX_TEST[usize::from(p[12])];
            for i in 4..16 { c[i] = c[i - 4] ^ p[i]; }
            rk[r] = c;
        }
        let mut s = *ct;
        for i in 0..16 { s[i] ^= rk[10][i]; }
        for r in (0..10).rev() {
            let t = s;
            s[1]=t[13]; s[5]=t[1]; s[9]=t[5]; s[13]=t[9];
            s[2]=t[10]; s[6]=t[14]; s[10]=t[2]; s[14]=t[6];
            s[3]=t[7]; s[7]=t[11]; s[11]=t[15]; s[15]=t[3];
            for b in &mut s { *b = inv_s[usize::from(*b)]; }
            for i in 0..16 { s[i] ^= rk[r][i]; }
            if r > 0 {
                for col in 0..4 {
                    let i = col * 4;
                    let (a0,a1,a2,a3) = (s[i],s[i+1],s[i+2],s[i+3]);
                    s[i]   = gmul(a0,14)^gmul(a1,11)^gmul(a2,13)^gmul(a3,9);
                    s[i+1] = gmul(a0,9)^gmul(a1,14)^gmul(a2,11)^gmul(a3,13);
                    s[i+2] = gmul(a0,13)^gmul(a1,9)^gmul(a2,14)^gmul(a3,11);
                    s[i+3] = gmul(a0,11)^gmul(a1,13)^gmul(a2,9)^gmul(a3,14);
                }
            }
        }
        s
    }

    #[test]
    fn otaa_join_with_and_without_cflist_and_devnonce_guard() {
        let crypto = SoftwareLorawanCrypto;
        let c = cfg(RegionPlan::Eu868);
        let permit = TxPermitToken::acquire_lab_only();
        let mut req = [0u8; 32];

        let mut mac1 = ClassAMac::new(c);
        assert_eq!(mac1.build_join_request(&permit, &crypto, 0, 0, 100, &mut req), Ok(23));
        let (ja1, n1) = build_join_accept(&crypto, &c.app_key, [1, 0, 0], [0x13, 0, 0], 0x2601_0001, None);
        mac1.process_join_accept(&crypto, &ja1[..n1]).unwrap();
        let k1 = mac1.session().unwrap().clone();

        let mut mac2 = ClassAMac::new(c);
        assert_eq!(mac2.build_join_request(&permit, &crypto, 0, 0, 100, &mut req), Ok(23));
        let mut cf = [0u8; 16];
        let ch3 = 8_671_000u32.to_le_bytes();
        cf[0..3].copy_from_slice(&ch3[..3]);
        let (ja2, n2) = build_join_accept(&crypto, &c.app_key, [1, 0, 0], [0x13, 0, 0], 0x2601_0001, Some(cf));
        mac2.process_join_accept(&crypto, &ja2[..n2]).unwrap();
        let k2 = mac2.session().unwrap().clone();
        assert_eq!(k1, k2);
        assert_eq!(mac2.region.uplink_freq_hz(3), Ok(867_100_000));

        // DevNonce exhaustion guard never wraps to 0.
        mac1.set_dev_nonce(u16::MAX);
        assert_eq!(
            mac1.build_join_request(&permit, &crypto, 10_000, 0, 100, &mut req),
            Err(LorawanError::DevNonceExhausted)
        );
    }

    #[test]
    fn bad_mic_rollover_does_not_mutate_fcnt_down() {
        let crypto = SoftwareLorawanCrypto;
        let mut mac = ClassAMac::new(cfg(RegionPlan::Us915));
        let keys = SessionKeys {
            dev_addr: 0x2601_1234,
            nwk_s_key: [0x11; 16],
            app_s_key: [0x22; 16],
        };
        mac.activate_abp(keys.clone());
        // Advance next_fcnt_down to 10.
        let mut dl = [0u8; 32];
        let mut enc = *b"Hi";
        apply_frm_payload_cipher(&crypto, &keys.app_s_key, 1, keys.dev_addr, 10, &mut enc).unwrap();
        let n = encode_data_body(MType::UnconfirmedDataDown, keys.dev_addr, Fctrl::default(), 10, &[], Some(1), &enc, &mut dl).unwrap();
        let mic = data_frame_mic(&crypto, &keys.nwk_s_key, 1, keys.dev_addr, 10, &dl[..n]).unwrap();
        dl[n..n + 4].copy_from_slice(&mic);
        let mut pout = [0u8; 16];
        let mut fout = [0u8; 16];
        let info = mac.process_downlink(&crypto, &dl[..n + 4], &mut pout, &mut fout).unwrap();
        assert_eq!(&pout[..info.payload_len], b"Hi");
        assert_eq!(mac.next_fcnt_down(), 11);

        // Forge a lower fcnt16 (5 < 11) with a bad MIC pretending to roll over to 65541.
        let mut bad = [0u8; 32];
        let m = encode_data_body(MType::UnconfirmedDataDown, keys.dev_addr, Fctrl::default(), 5, &[], Some(1), &[0xAA], &mut bad).unwrap();
        bad[m..m + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(
            mac.process_downlink(&crypto, &bad[..m + 4], &mut pout, &mut fout),
            Err(LorawanError::MicMismatch)
        );
        assert_eq!(mac.next_fcnt_down(), 11, "state must not mutate on bad MIC");
    }

    #[test]
    fn genuine_lower_fcnt_replay_and_u32_max_exhaustion() {
        let crypto = SoftwareLorawanCrypto;
        let mut mac = ClassAMac::new(cfg(RegionPlan::Us915));
        let keys = SessionKeys {
            dev_addr: 0x2601_1234,
            nwk_s_key: [0x11; 16],
            app_s_key: [0x22; 16],
        };
        mac.activate_abp(keys.clone());

        let build_dl = |fcnt32: u32, plain: &[u8]| -> ([u8; 32], usize) {
            let mut buf = [0u8; 32];
            let mut enc = [0u8; 16];
            enc[..plain.len()].copy_from_slice(plain);
            apply_frm_payload_cipher(&crypto, &keys.app_s_key, 1, keys.dev_addr, fcnt32, &mut enc[..plain.len()]).unwrap();
            let n = encode_data_body(
                MType::UnconfirmedDataDown,
                keys.dev_addr,
                Fctrl::default(),
                fcnt32 as u16,
                &[],
                Some(1),
                &enc[..plain.len()],
                &mut buf,
            )
            .unwrap();
            let mic = data_frame_mic(&crypto, &keys.nwk_s_key, 1, keys.dev_addr, fcnt32, &buf[..n]).unwrap();
            buf[n..n + 4].copy_from_slice(&mic);
            (buf, n + 4)
        };

        let (dl10, n10) = build_dl(10, b"ten");
        let (dl11, n11) = build_dl(11, b"eleven");
        let mut pout = [0u8; 16];
        let mut fout = [0u8; 16];

        assert_eq!(mac.process_downlink(&crypto, &dl11[..n11], &mut pout, &mut fout).unwrap().fcnt_down, 11);
        assert_eq!(mac.next_fcnt_down(), 12);

        // Genuine frame 10 replayed after 11 must report ReplayDetected, not MicMismatch.
        assert_eq!(
            mac.process_downlink(&crypto, &dl10[..n10], &mut pout, &mut fout),
            Err(LorawanError::ReplayDetected)
        );
        assert_eq!(mac.next_fcnt_down(), 12);

        // Accepting u32::MAX marks the counter exhausted so replaying u32::MAX fails.
        let (dl_max, n_max) = build_dl(u32::MAX, b"last");
        mac.next_fcnt_down = u32::MAX;
        assert_eq!(
            mac.process_downlink(&crypto, &dl_max[..n_max], &mut pout, &mut fout).unwrap().fcnt_down,
            u32::MAX
        );
        assert_eq!(
            mac.process_downlink(&crypto, &dl_max[..n_max], &mut pout, &mut fout),
            Err(LorawanError::ReplayDetected)
        );
        // Re-activation clears the exhaustion flag.
        mac.activate_abp(keys);
        assert_eq!(mac.process_downlink(&crypto, &dl10[..n10], &mut pout, &mut fout).unwrap().fcnt_down, 10);
    }

    #[test]
    fn rx_window_timing_defaults() {
        let mac = ClassAMac::new(cfg(RegionPlan::Au915));
        let w = mac.rx_windows(500, 8, 2, false).unwrap();
        assert_eq!(w.rx1_at_ms, 1_500);
        assert_eq!(w.rx2_at_ms, 2_500);
        assert_eq!(w.rx1.freq_hz, 923_300_000);
        let j = mac.rx_windows(500, 0, 0, true).unwrap();
        assert_eq!(j.rx1_at_ms, 5_500);
        assert_eq!(j.rx2_at_ms, 6_500);
    }
}
