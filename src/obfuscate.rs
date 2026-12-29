//! Anti-DPI obfuscation primitives, UDP pre-handshake openers (RFC 5389 ICE STUN connectivity
//! checks with CRC32 FINGERPRINT + RFC 9369 QUIC v2 Version-Negotiation bait), IKEv2-framed CPS
//! signature packets, and configurable stealth intensity profiles.

use rand_core::{OsRng, RngCore};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;

/// Obfuscation mode/profile selectable via `--obfs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObfsMode {
    Off,
    Auto,
    Light,
    Balanced,
    Firewall,
    Gfw,
    Aggressive,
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
            "light" => Self::Light,
            "balanced" => Self::Balanced,
            "firewall" => Self::Firewall,
            "gfw" => Self::Gfw,
            "aggressive" | "heavy" => Self::Aggressive,
            "junk" => Self::Junk,
            "pad" | "padding" => Self::Pad,
            "quic" | "mimic-quic" | "mimic_quic" => Self::MimicQuic,
            "stun" | "webrtc" | "stun-webrtc" => Self::Stun,
            "full" | "max" | "stealth" => Self::Full,
            _ => Self::Auto,
        }
    }

    pub fn uses_junk(self) -> bool {
        !matches!(self, Self::Off | Self::Pad)
    }

    pub fn uses_padding(self) -> bool {
        matches!(
            self,
            Self::Auto | Self::Pad | Self::Full | Self::Firewall | Self::Gfw | Self::Aggressive
        )
    }

    pub fn uses_quic_mimic(self) -> bool {
        matches!(self, Self::MimicQuic | Self::Full | Self::Gfw)
    }

    pub fn uses_ikev2_cps(self) -> bool {
        matches!(
            self,
            Self::Light | Self::Balanced | Self::Firewall | Self::Gfw | Self::Aggressive | Self::Full
        )
    }
}

/// UDP opener strategy sent ahead of QUIC/WireGuard handshakes (`--opener`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOpener {
    pub stun: bool,
    pub quic_v2: bool,
}

impl UdpOpener {
    pub const OFF: Self = Self {
        stun: false,
        quic_v2: false,
    };

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "none" => Self::OFF,
            "stun" | "webrtc" => Self {
                stun: true,
                quic_v2: false,
            },
            "quic-v2" | "quicv2" => Self {
                stun: false,
                quic_v2: true,
            },
            _ => Self {
                stun: true,
                quic_v2: true,
            },
        }
    }

    pub fn label(self) -> &'static str {
        match (self.stun, self.quic_v2) {
            (true, true) => "stun+quic-v2",
            (true, false) => "stun",
            (false, true) => "quic-v2",
            (false, false) => "off",
        }
    }
}

/// Decoy profile used for standards-compatible pre-handshake UDP bursts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecoyKind {
    Random,
    QuicLike,
    QuicInitialLike,
    QuicV2Bait,
    DtlsLike,
    StunLike,
    IkeV2Like,
}

/// Generate a random duration in `[min_ms, max_ms]` milliseconds.
pub fn random_jitter_ms(min_ms: u64, max_ms: u64) -> u64 {
    let low = min_ms.min(max_ms);
    let high = max_ms.max(low);
    if high == low {
        return low;
    }
    low + (OsRng.next_u64() % (high - low + 1))
}

/// Pick a slightly randomized keepalive interval in `[min_secs, max_secs]`.
pub fn random_keepalive_secs(min_secs: u16, max_secs: u16) -> u16 {
    random_jitter_ms(min_secs as u64, max_secs as u64) as u16
}

/// Generate a burst of random pre-handshake junk packets (never starting with WG types 1..=4).
pub fn build_junk_burst(count: usize, min_len: usize, max_len: usize) -> Vec<Vec<u8>> {
    let low = min_len.max(16);
    let high = max_len.max(low);
    let span = (high - low + 1) as u64;
    let mut burst = Vec::with_capacity(count);
    for _ in 0..count {
        let len = low + ((OsRng.next_u64() % span) as usize);
        let mut buf = vec![0u8; len];
        OsRng.fill_bytes(&mut buf);
        if buf[0] <= 4 {
            buf[0] = 0x80 | (buf[0] + 0x10);
        }
        burst.push(buf);
    }
    burst
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn append_stun_attr(buf: &mut Vec<u8>, attr_type: u16, val: &[u8]) {
    buf.extend_from_slice(&attr_type.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
    let pad = (4 - (val.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

/// Build an authentic RFC 5389 / RFC 8445 ICE STUN Binding Request complete with
/// `USERNAME`, `NETWORK-COST`, `ICE-CONTROLLING`, `PRIORITY`, `MESSAGE-INTEGRITY`,
/// and valid CRC32 `FINGERPRINT` (0x8028 XOR 0x5354554e). Looks indistinguishable from
/// WebRTC voice/video calls to stateful mobile DPI firewalls; first byte is `0x00` (non-WG).
pub fn build_ice_stun_packet() -> Vec<u8> {
    const ICE_ALPHABET: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut user = [b':'; 9];
    for (i, ch) in user.iter_mut().enumerate() {
        if i != 4 {
            *ch = ICE_ALPHABET[(OsRng.next_u64() as usize) % ICE_ALPHABET.len()];
        }
    }
    let mut tie = [0u8; 8];
    let mut txn = [0u8; 12];
    let mut hmac_placeholder = [0u8; 20];
    OsRng.fill_bytes(&mut tie);
    OsRng.fill_bytes(&mut txn);
    OsRng.fill_bytes(&mut hmac_placeholder);

    let mut msg = Vec::with_capacity(112);
    msg.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // Binding Request + placeholder len
    msg.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]); // RFC 5389 magic cookie
    msg.extend_from_slice(&txn);
    append_stun_attr(&mut msg, 0x0006, &user); // USERNAME
    append_stun_attr(&mut msg, 0xC057, &[0x00, 0x01, 0x00, 0x0A]); // ICE network-cost
    append_stun_attr(&mut msg, 0x802A, &tie); // ICE-CONTROLLING
    append_stun_attr(&mut msg, 0x0024, &0x6E7F_1EFFu32.to_be_bytes()); // PRIORITY
    append_stun_attr(&mut msg, 0x0008, &hmac_placeholder); // MESSAGE-INTEGRITY
    // Length field covers everything after the 20-byte header including the 8-byte FINGERPRINT attr
    let final_body_len = (msg.len() - 20 + 8) as u16;
    msg[2..4].copy_from_slice(&final_body_len.to_be_bytes());
    let fp = crc32_ieee(&msg) ^ 0x5354_554E;
    append_stun_attr(&mut msg, 0x8028, &fp.to_be_bytes());
    msg
}

/// Build an RFC 9369 QUIC v2 (0x6b3343cf) 1200-byte Long-Header packet designed to provoke
/// a legitimate Version Negotiation response from Cloudflare edges before QUIC v1 Initial.
pub fn build_quic_v2_bait_packet() -> Vec<u8> {
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC3; // Long Header + Fixed Bit
    pkt[1..5].copy_from_slice(&0x6B33_43CFu32.to_be_bytes()); // QUIC v2
    pkt[5] = 8; // DCID len
    OsRng.fill_bytes(&mut pkt[6..14]);
    pkt[14] = 8; // SCID len
    OsRng.fill_bytes(&mut pkt[15..23]);
    pkt[23] = 0x00; // Token length 0
    let rem = (1200 - 26) as u16;
    let var_len = (rem & 0x3FFF) | 0x4000;
    pkt[24..26].copy_from_slice(&var_len.to_be_bytes());
    OsRng.fill_bytes(&mut pkt[26..42]);
    pkt
}

static CPS_SEQ: AtomicU32 = AtomicU32::new(1);

/// Build an IKEv2 SA_INIT-shaped decoy packet (first byte guaranteed > 4 to avoid WG collision).
pub fn build_ikev2_decoy_packet() -> Vec<u8> {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let seq = CPS_SEQ.fetch_add(1, Ordering::Relaxed);
    let body_rand = random_jitter_ms(28, 72) as usize;
    let mut payload = Vec::with_capacity(8 + body_rand);
    payload.extend_from_slice(&ts.to_be_bytes());
    payload.extend_from_slice(&seq.to_be_bytes());
    let s = payload.len();
    payload.resize(s + body_rand, 0);
    OsRng.fill_bytes(&mut payload[s..]);

    let total_len = (28 + 24 + payload.len()) as u32;
    let sa_len = (24 + payload.len()) as u16;
    let mut out = Vec::with_capacity(total_len as usize);
    let mut spi_i = [0u8; 8];
    let mut spi_r = [0u8; 8];
    OsRng.fill_bytes(&mut spi_i);
    OsRng.fill_bytes(&mut spi_r);
    if spi_i[0] <= 4 {
        spi_i[0] |= 0x50;
    }
    out.extend_from_slice(&spi_i);
    out.extend_from_slice(&spi_r);
    out.extend_from_slice(&[0x21, 0x20, 0x22, 0x08, 0x00, 0x00, 0x00, 0x00]);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x00]);
    out.extend_from_slice(&sa_len.to_be_bytes());
    out.extend_from_slice(&[
        0x00, 0x00, 0x00, 0x14, 0x01, 0x01, 0x00, 0x04, 0x03, 0x00, 0x00, 0x08, 0x01, 0x00, 0x00,
        0x0C, 0x00, 0x00, 0x00, 0x00,
    ]);
    out.extend_from_slice(&payload);
    out
}

/// Build a stealth decoy burst shaped like random entropy, QUIC, DTLS, ICE STUN, or IKEv2.
/// Never emits WireGuard message type bytes `1..=4` so standard peers silently discard decoys.
pub fn build_decoy_burst(kind: DecoyKind, count: usize) -> Vec<Vec<u8>> {
    match kind {
        DecoyKind::Random => build_junk_burst(count, 40, 180),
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
                let mut pkt = vec![0u8; 1200];
                OsRng.fill_bytes(&mut pkt);
                pkt[0] = 0xC0 | (pkt[0] & 0x0F);
                pkt[1..5].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
                pkt[5] = 8;
                pkt[14] = 8;
                pkt[23] = 0;
                pkt
            })
            .collect(),
        DecoyKind::QuicV2Bait => (0..count).map(|_| build_quic_v2_bait_packet()).collect(),
        DecoyKind::DtlsLike => (0..count)
            .map(|_| {
                let total_len = 48 + ((OsRng.next_u64() % 112) as usize);
                let mut buf = vec![0u8; total_len];
                OsRng.fill_bytes(&mut buf);
                buf[0] = 0x17;
                buf[1] = 0xFE;
                buf[2] = 0xFD;
                buf
            })
            .collect(),
        DecoyKind::StunLike => (0..count).map(|_| build_ice_stun_packet()).collect(),
        DecoyKind::IkeV2Like => (0..count).map(|_| build_ikev2_decoy_packet()).collect(),
    }
}

/// Send pre-handshake UDP opener + anti-DPI Noize burst on an already-bound `std::net::UdpSocket`
/// (before handing the socket to `quinn` or WireGuard, preserving the exact 5-tuple!).
pub async fn send_udp_opener_std(
    std_sock: &std::net::UdpSocket,
    peer: SocketAddr,
    opener: UdpOpener,
    obfs: ObfsMode,
) {
    let Ok(cloned) = std_sock.try_clone() else {
        return;
    };
    let Ok(sock) = UdpSocket::from_std(cloned) else {
        return;
    };
    send_udp_opener_async(&sock, peer, opener, obfs, false).await;
}

/// Send pre-handshake UDP opener (ICE STUN + optional QUIC v2 VN bait) + anti-DPI burst.
pub async fn send_udp_opener_async(
    sock: &UdpSocket,
    peer: SocketAddr,
    opener: UdpOpener,
    obfs: ObfsMode,
    connected: bool,
) {
    let send_pkt = |pkt: Vec<u8>| async move {
        if connected {
            let _ = sock.send(&pkt).await;
        } else {
            let _ = sock.send_to(&pkt, peer).await;
        }
    };

    // 1. ICE STUN connectivity checks (2 packets mimicking WebRTC setup)
    if opener.stun {
        for _ in 0..2 {
            send_pkt(build_ice_stun_packet()).await;
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(2, 6))).await;
        }
    }

    // 2. Anti-DPI Noize burst scaled by obfuscation intensity
    let (junk_count, min_l, max_l) = match obfs {
        ObfsMode::Off | ObfsMode::Pad => (0, 0, 0),
        ObfsMode::Light => (1, 32, 96),
        ObfsMode::Balanced | ObfsMode::Auto | ObfsMode::Junk | ObfsMode::Stun => (2, 48, 192),
        ObfsMode::Firewall | ObfsMode::MimicQuic => (3, 64, 260),
        ObfsMode::Gfw | ObfsMode::Aggressive | ObfsMode::Full => (4, 80, 380),
    };
    if obfs.uses_ikev2_cps() {
        send_pkt(build_ikev2_decoy_packet()).await;
        tokio::time::sleep(Duration::from_millis(random_jitter_ms(2, 5))).await;
    }
    if junk_count > 0 {
        for pkt in build_junk_burst(junk_count, min_l, max_l) {
            send_pkt(pkt).await;
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(1, 5))).await;
        }
    }

    // 3. QUIC v2 Version-Negotiation bait (wait briefly for VN reply to establish bidirectional state)
    if opener.quic_v2 {
        let bait = build_quic_v2_bait_packet();
        send_pkt(bait).await;
        let mut buf = [0u8; 2048];
        let recv_fut = async {
            if connected {
                sock.recv(&mut buf).await.ok()
            } else {
                sock.recv_from(&mut buf).await.ok().map(|(n, _)| n)
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(350), recv_fut).await;
    }
}

/// Pad a frame with a 2-byte big-endian original length header + random tail bytes.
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

/// Symmetric XOR mask on packet header bytes.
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

/// Prepend a 5-byte QUIC-like short-header decoy prefix.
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
        for kind in [
            DecoyKind::Random,
            DecoyKind::QuicLike,
            DecoyKind::QuicInitialLike,
            DecoyKind::QuicV2Bait,
            DecoyKind::DtlsLike,
            DecoyKind::IkeV2Like,
        ] {
            let burst = build_decoy_burst(kind, 4);
            assert_eq!(burst.len(), 4);
            assert!(burst.iter().all(|p| p.len() >= 28 && p[0] > 4));
        }
        let stun = build_ice_stun_packet();
        assert!(stun.len() >= 80 && stun.len() % 4 == 0);
        assert_eq!(&stun[0..2], &[0x00, 0x01]);
        assert_eq!(&stun[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        let body_len = u16::from_be_bytes([stun[2], stun[3]]) as usize;
        assert_eq!(20 + body_len, stun.len());
    }

    #[test]
    fn obfs_profiles_parse() {
        assert_eq!(ObfsMode::parse("gfw"), ObfsMode::Gfw);
        assert_eq!(ObfsMode::parse("firewall"), ObfsMode::Firewall);
        assert_eq!(ObfsMode::parse("stun"), ObfsMode::Stun);
        assert_eq!(ObfsMode::parse("off"), ObfsMode::Off);
        assert_eq!(UdpOpener::parse("auto"), UdpOpener { stun: true, quic_v2: true });
        assert_eq!(UdpOpener::parse("off"), UdpOpener::OFF);
    }

    #[test]
    fn pad_and_unpad_roundtrip_respects_mtu() {
        let msg = b"alfredcore anti-dpi payload";
        let framed = pad_frame(msg, 12, 48, 1280);
        assert!(framed.len() >= msg.len() + 2 + 12);
        assert!(framed.len() <= 1280);
        assert_eq!(unpad_frame(&framed), Some(&msg[..]));
    }
}
