use rand_core::{OsRng, RngCore};

/// Obfuscation profile selectable via `--obfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfsMode {
    Off,
    Auto,
    Junk,
    Pad,
    MimicQuic,
    Stun,
    Full,
}

impl ObfsMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Self::Off,
            "junk" => Self::Junk,
            "pad" | "padding" => Self::Pad,
            "quic" | "mimic-quic" | "mimic_quic" => Self::MimicQuic,
            "stun" | "webrtc" | "stun-webrtc" => Self::Stun,
            "full" | "max" | "stealth" => Self::Full,
            _ => Self::Auto,
        }
    }

    pub fn uses_junk(self) -> bool {
        matches!(self, Self::Auto | Self::Junk | Self::Stun | Self::Full)
    }

    pub fn uses_padding(self) -> bool {
        matches!(self, Self::Auto | Self::Pad | Self::Full)
    }

    pub fn uses_quic_mimic(self) -> bool {
        matches!(self, Self::MimicQuic | Self::Full)
    }
}

/// Decoy profile used for standards-compatible pre-handshake UDP bursts against WireGuard peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyKind {
    Random,
    QuicLike,
    QuicInitialLike,
    DtlsLike,
    StunLike,
}

/// Generate a random duration in `[min_ms, max_ms]` milliseconds to break fixed packet timing signatures.
pub fn random_jitter_ms(min_ms: u64, max_ms: u64) -> u64 {
    let low = min_ms.min(max_ms);
    let high = max_ms.max(low);
    if high == low {
        return low;
    }
    low + (OsRng.next_u64() % (high - low + 1))
}

/// Pick a slightly randomized keepalive interval in `[min_secs, max_secs]` to avoid periodic fingerprints.
pub fn random_keepalive_secs(min_secs: u16, max_secs: u16) -> u16 {
    random_jitter_ms(min_secs as u64, max_secs as u64) as u16
}

/// Generate a burst of random pre-handshake junk packets (AmneziaWG-style)
/// to defeat static first-packet DPI signatures.
pub fn build_junk_burst(count: usize, min_len: usize, max_len: usize) -> Vec<Vec<u8>> {
    let low = min_len.max(16);
    let high = max_len.max(low);
    let span = (high - low + 1) as u64;
    let mut burst = Vec::with_capacity(count);
    for _ in 0..count {
        let len = low + ((OsRng.next_u64() % span) as usize);
        let mut buf = vec![0u8; len];
        OsRng.fill_bytes(&mut buf);
        // Ensure first byte never collides with standard WireGuard message types (1..=4).
        if buf[0] <= 4 {
            buf[0] = 0x80 | (buf[0] + 0x10);
        }
        burst.push(buf);
    }
    burst
}

/// Build a stealth decoy burst shaped like random entropy, QUIC short-header, or DTLS app-data.
/// Never emits WireGuard message type bytes `1..=4` so standard peers silently discard decoys.
pub fn build_decoy_burst(kind: DecoyKind, count: usize) -> Vec<Vec<u8>> {
    match kind {
        DecoyKind::Random => build_junk_burst(count, 28, 120),
        DecoyKind::QuicLike => {
            let mut token = [0u8; 4];
            OsRng.fill_bytes(&mut token);
            (0..count)
                .map(|_| {
                    let inner_len = 32 + ((OsRng.next_u64() % 80) as usize);
                    let mut inner = vec![0u8; inner_len];
                    OsRng.fill_bytes(&mut inner);
                    wrap_quic_mimic(&inner, token)
                })
                .collect()
        }
        DecoyKind::QuicInitialLike => (0..count)
            .map(|_| {
                // Authentic RFC 9000 QUIC v1 Initial Long-Header decoy (first byte 0xC0..0xCF != WG 1..=4,
                // version 0x00000001, 8B DCID, 8B SCID, 1200-byte minimum Initial size).
                let total_len = 1200usize;
                let mut pkt = vec![0u8; total_len];
                OsRng.fill_bytes(&mut pkt);
                pkt[0] = 0xC0 | (pkt[0] & 0x0F); // Long Header + Fixed Bit + Initial type (00)
                pkt[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
                pkt[5] = 8; // DCID len
                pkt[14] = 8; // SCID len
                pkt[23] = 0; // Token length = 0
                pkt
            })
            .collect(),
        DecoyKind::DtlsLike => (0..count)
            .map(|_| {
                let total_len = 40 + ((OsRng.next_u64() % 88) as usize);
                let mut buf = vec![0u8; total_len];
                OsRng.fill_bytes(&mut buf);
                // DTLS 1.2 Application Data header (0x17, 0xFE, 0xFD) — non-WG, looks like VoIP/WebRTC DTLS.
                buf[0] = 0x17;
                buf[1] = 0xFE;
                buf[2] = 0xFD;
                buf
            })
            .collect(),
        DecoyKind::StunLike => (0..count)
            .map(|_| {
                // Valid RFC 5389 STUN Binding Request (looks like WebRTC / Telegram / Google ICE probe).
                // First byte is 0x00, so it never collides with WireGuard message types 1..=4.
                let mut attrs = Vec::with_capacity(32);
                // PRIORITY attribute (0x0024, len 4)
                attrs.extend_from_slice(&[0x00, 0x24, 0x00, 0x04]);
                let mut prio = [0u8; 4];
                OsRng.fill_bytes(&mut prio);
                attrs.extend_from_slice(&prio);
                // ICE-CONTROLLING attribute (0x802A, len 8)
                attrs.extend_from_slice(&[0x80, 0x2A, 0x00, 0x08]);
                let mut tie = [0u8; 8];
                OsRng.fill_bytes(&mut tie);
                attrs.extend_from_slice(&tie);
                // Optional USERNAME-style random attribute aligned to 4 bytes for length jitter.
                let extra_words = 1 + ((OsRng.next_u64() % 5) as usize);
                let extra_len = extra_words * 4;
                attrs.extend_from_slice(&[0x00, 0x06]);
                attrs.extend_from_slice(&(extra_len as u16).to_be_bytes());
                let mut user = vec![0u8; extra_len];
                OsRng.fill_bytes(&mut user);
                for b in &mut user {
                    *b = b'a' + (*b % 26);
                }
                attrs.extend_from_slice(&user);

                let mut pkt = Vec::with_capacity(20 + attrs.len());
                pkt.extend_from_slice(&[0x00, 0x01]); // Binding Request
                pkt.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
                pkt.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // RFC 5389 magic cookie
                let mut txn_id = [0u8; 12];
                OsRng.fill_bytes(&mut txn_id);
                pkt.extend_from_slice(&txn_id);
                pkt.extend_from_slice(&attrs);
                pkt
            })
            .collect(),
    }
}

/// Pad a frame with a 2-byte big-endian original length header + random tail bytes.
/// Output is always `<= max_mtu` when `payload.len() + 2 <= max_mtu`.
pub fn pad_frame(payload: &[u8], min_pad: usize, max_pad: usize, max_mtu: usize) -> Vec<u8> {
    let base_len = 2 + payload.len();
    if base_len >= max_mtu {
        let mut out = Vec::with_capacity(base_len);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        return out;
    }
    let headroom = max_mtu - base_len;
    let low = min_pad.min(headroom);
    let high = max_pad.max(low).min(headroom);
    let pad_len = if high == low {
        low
    } else {
        low + ((OsRng.next_u64() % ((high - low + 1) as u64)) as usize)
    };

    let mut out = Vec::with_capacity(base_len + pad_len);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    if pad_len > 0 {
        let start = out.len();
        out.resize(start + pad_len, 0);
        OsRng.fill_bytes(&mut out[start..]);
    }
    out
}

/// Remove length-prefixed padding produced by `pad_frame`.
pub fn unpad_frame(frame: &[u8]) -> Option<&[u8]> {
    if frame.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([frame[0], frame[1]]) as usize;
    if 2 + len > frame.len() {
        return None;
    }
    Some(&frame[2..2 + len])
}

/// Mask the first bytes of a packet using a session-derived key mask + reserved bytes.
/// Symmetric (XOR): calling twice restores the original bytes.
pub fn mask_header(packet: &mut [u8], key_mask: &[u8; 4], reserved: [u8; 3]) {
    if packet.is_empty() {
        return;
    }
    packet[0] ^= key_mask[0];
    if packet.len() >= 4 {
        packet[1] ^= key_mask[1] ^ reserved[0];
        packet[2] ^= key_mask[2] ^ reserved[1];
        packet[3] ^= key_mask[3] ^ reserved[2];
    }
}

/// Prepend a 5-byte QUIC-like short-header decoy prefix (`0x40..0x4F` + 4-byte token)
/// so UDP traffic resembles ordinary HTTP/3 QUIC packets to shallow DPI classifiers.
pub fn wrap_quic_mimic(payload: &[u8], conn_token: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0x40 | (conn_token[0] & 0x0F));
    out.extend_from_slice(&conn_token);
    out.extend_from_slice(payload);
    out
}

/// Strip the 5-byte QUIC-like header added by `wrap_quic_mimic`.
pub fn unwrap_quic_mimic(packet: &[u8], expected_token: [u8; 4]) -> Option<&[u8]> {
    if packet.len() < 5 {
        return None;
    }
    if packet[0] != (0x40 | (expected_token[0] & 0x0F)) || packet[1..5] != expected_token {
        return None;
    }
    Some(&packet[5..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn junk_burst_avoids_wireguard_type_bytes() {
        let burst = build_junk_burst(8, 32, 96);
        assert_eq!(burst.len(), 8);
        for p in burst {
            assert!((32..=96).contains(&p.len()));
            assert!(p[0] > 4);
        }
    }

    #[test]
    fn decoy_bursts_match_profiles_and_avoid_wg_types() {
        for kind in [DecoyKind::Random, DecoyKind::QuicLike, DecoyKind::QuicInitialLike, DecoyKind::DtlsLike] {
            let burst = build_decoy_burst(kind, 4);
            assert_eq!(burst.len(), 4);
            assert!(burst.iter().all(|p| p.len() >= 28 && p[0] > 4));
        }
        let qi = build_decoy_burst(DecoyKind::QuicInitialLike, 1);
        assert_eq!(qi[0].len(), 1200);
        assert_eq!(qi[0][0] & 0xF0, 0xC0);
        assert_eq!(&qi[0][1..5], &[0x00, 0x00, 0x00, 0x01]);
        let dtls = build_decoy_burst(DecoyKind::DtlsLike, 1);
        assert_eq!(&dtls[0][..3], &[0x17, 0xFE, 0xFD]);
        let stun = build_decoy_burst(DecoyKind::StunLike, 4);
        assert_eq!(stun.len(), 4);
        for p in stun {
            assert!(p.len() >= 40 && p.len() % 4 == 0);
            assert_eq!(&p[0..2], &[0x00, 0x01]);
            assert_eq!(&p[4..8], &[0x21, 0x12, 0xA4, 0x42]);
            let body_len = u16::from_be_bytes([p[2], p[3]]) as usize;
            assert_eq!(20 + body_len, p.len());
        }
    }

    #[test]
    fn jitter_and_keepalive_stay_in_bounds() {
        for _ in 0..16 {
            let j = random_jitter_ms(5, 25);
            assert!((5..=25).contains(&j));
            let k = random_keepalive_secs(15, 22);
            assert!((15..=22).contains(&k));
        }
    }

    #[test]
    fn pad_and_unpad_roundtrip_respects_mtu() {
        let msg = b"alfredcore anti-dpi payload";
        let framed = pad_frame(msg, 12, 48, 1280);
        assert!(framed.len() >= msg.len() + 2 + 12);
        assert!(framed.len() <= 1280);
        assert_eq!(unpad_frame(&framed), Some(&msg[..]));
    }

    #[test]
    fn header_mask_is_symmetric() {
        let mut pkt = [0x01, 0x02, 0x03, 0x04, 0xFF];
        let orig = pkt;
        let mask = [0xA5, 0x5A, 0x3C, 0xC3];
        let reserved = [10, 20, 30];
        mask_header(&mut pkt, &mask, reserved);
        assert_ne!(pkt, orig);
        mask_header(&mut pkt, &mask, reserved);
        assert_eq!(pkt, orig);
    }

    #[test]
    fn quic_mimic_roundtrip() {
        let token = [0xDE, 0xAD, 0xBE, 0xEF];
        let payload = b"encrypted inner frame";
        let wrapped = wrap_quic_mimic(payload, token);
        assert_eq!(unwrap_quic_mimic(&wrapped, token), Some(&payload[..]));
        assert_eq!(unwrap_quic_mimic(&wrapped, [0, 0, 0, 0]), None);
    }
}
