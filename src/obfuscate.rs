use rand_core::{OsRng, RngCore};

/// Obfuscation profile selectable via `--obfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfsMode {
    Off,
    Auto,
    Junk,
    Pad,
    MimicQuic,
    Full,
}

impl ObfsMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Self::Off,
            "junk" => Self::Junk,
            "pad" | "padding" => Self::Pad,
            "quic" | "mimic-quic" | "mimic_quic" => Self::MimicQuic,
            "full" | "max" => Self::Full,
            _ => Self::Auto,
        }
    }

    pub fn uses_junk(self) -> bool {
        matches!(self, Self::Auto | Self::Junk | Self::Full)
    }

    pub fn uses_padding(self) -> bool {
        matches!(self, Self::Auto | Self::Pad | Self::Full)
    }

    pub fn uses_quic_mimic(self) -> bool {
        matches!(self, Self::MimicQuic | Self::Full)
    }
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
