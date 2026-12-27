//! AlfredProto v2 — Hardened, TLS 1.3-Camouflaged Anti-DPI TCP Tunnel Protocol.
//!
//! Security & Censorship-Resistance Guarantees:
//! - **Double-DH Perfect Forward Secrecy (PFS):** Combines static server auth
//!   `DH(client_eph, server_static)` with ephemeral exchange `DH(client_eph, server_eph)`
//!   over X25519 + HKDF-SHA256 transcript-bound key schedule.
//! - **Authentic TLS 1.3 Wire Camouflage:**
//!   - Client handshake is framed as a valid TLS 1.3 ClientHello record (`16 03 01 ... 01 ... 03 03 ...`)
//!     carrying `client_eph_pub` in Client Random, `client_salt` in Session ID, a realistic browser
//!     cipher-suite & extension envelope (with plausible SNI), and an AEAD-sealed auth extension.
//!   - Server reply is framed as TLS 1.3 ServerHello (`16 03 03 ...`) + ChangeCipherSpec (`14 03 03 00 01 01`)
//!     + encrypted ServerFinish record (`17 03 03 ...`) verified by the client before sending the target.
//!   - All tunnel traffic uses authentic TLS 1.3 Application Data records (`17 03 03 <len_be16> <AEAD>`)
//!     with the 5-byte TLS record header authenticated as AEAD AAD.
//! - **Zero Plaintext Counters & Automatic Key Ratcheting:** Uses `RatchetCipher` (implicit TLS 1.3
//!   nonce XOR'd with HKDF IV salt, automatic HKDF rekey every 1024 frames, key zeroization on Drop).
//! - **Traffic-Shaping Padding & Cover Frames:** Variable random padding (`16..=160` bytes) + dummy
//!   cover frame support (`0x02`) defeat packet-length statistical classifiers.
//! - **Active-Probe & Replay Defense:** Timestamp window (`±120s`), bounded server-side replay cache
//!   keyed on `client_salt`, and jittered silent drain on bad/probed connections.

use crate::crypto::{generate_keypair, zeroize_bytes, RatchetCipher};
use crate::obfuscate::random_jitter_ms;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::x25519::{PublicKey, StaticSecret};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_TLS_RECORD_LEN: usize = 16384;
const MAX_HANDSHAKE_LEN: usize = 4096;
/// Maximum plaintext bytes carried in a single TLS 1.3 Application Data record.
/// Fits comfortably inside `MAX_TLS_RECORD_LEN` (16384) with 3B frame header + 16B Poly1305 tag + padding.
pub const MAX_PAYLOAD_CHUNK: usize = 16_000;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const TIMESTAMP_SKEW_SECS: i64 = 120;
const REPLAY_CACHE_MAX: usize = 4096;
const REPLAY_TTL: Duration = Duration::from_secs(300);

const FRAME_TYPE_DATA: u8 = 0x01;
const FRAME_TYPE_COVER: u8 = 0x02;

const EARLY_INFO: &[u8] = b"AlfredProto-v2-EARLY-AUTH";
const MASTER_INFO: &[u8] = b"AlfredProto-v2-MASTER";
const C2S_KEY_INFO: &[u8] = b"AlfredProto-v2-C2S-KEY";
const S2C_KEY_INFO: &[u8] = b"AlfredProto-v2-S2C-KEY";
const FINISH_INFO: &[u8] = b"AlfredProto-v2-SERVER-FINISH";

// Standard TLS 1.3 browser cipher suites (Chrome/Android BoringSSL order).
const TLS_CIPHER_SUITES: &[u8] = &[
    0x00, 0x08, // length = 8 bytes (4 suites)
    0x13, 0x01, // TLS_AES_128_GCM_SHA256
    0x13, 0x02, // TLS_AES_256_GCM_SHA384
    0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
    0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
];

// Plausible mainstream CDN/HTTPS SNI hostnames rotated per connection to blend with ordinary traffic.
const COVER_SNIS: &[&str] = &[
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "fonts.gstatic.com",
    "ajax.googleapis.com",
    "dl.google.com",
    "www.microsoft.com",
    "www.apple.com",
];

// RFC 8701 GREASE codepoints (randomized per connection to break static JA3/JA4 signatures).
const GREASE_VALUES: &[u16] = &[
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
    0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa,
];

// Custom extension type (0x0033 = key_share) used to carry the encrypted auth blob naturally inside ClientHello.
const EXT_KEY_SHARE: [u8; 2] = [0x00, 0x33];

/// Bounded server-side replay guard tracking recently observed handshake salts.
#[derive(Default)]
pub struct ReplayGuard {
    seen: Mutex<HashMap<[u8; 32], Instant>>,
}

impl ReplayGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `salt` is fresh and records it; `false` if replayed within `REPLAY_TTL`.
    pub fn check_and_insert(&self, salt: [u8; 32]) -> bool {
        let mut map = match self.seen.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let now = Instant::now();
        if let Some(&prev) = map.get(&salt) {
            if now.duration_since(prev) < REPLAY_TTL {
                return false;
            }
        }
        if map.len() >= REPLAY_CACHE_MAX {
            map.retain(|_, ts| now.duration_since(*ts) < REPLAY_TTL);
            if map.len() >= REPLAY_CACHE_MAX {
                let mut by_age: Vec<([u8; 32], Instant)> = map.iter().map(|(&k, &v)| (k, v)).collect();
                by_age.sort_by_key(|(_, ts)| *ts);
                for (old_k, _) in by_age.into_iter().take(REPLAY_CACHE_MAX / 4) {
                    map.remove(&old_k);
                }
            }
        }
        map.insert(salt, now);
        true
    }
}

/// Zeroizing container for a pre-decoded 32-byte server X25519 static private key.
pub struct ServerStaticKey([u8; 32]);

impl ServerStaticKey {
    pub fn from_base64(priv_b64: &str) -> Result<Self> {
        Ok(Self(decode_key32(priv_b64, "server_priv")?))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl Drop for ServerStaticKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

pub struct AlfredSessionKeys {
    pub tx: RatchetCipher,
    pub rx: RatchetCipher,
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn decode_key32(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(b64.trim())
        .with_context(|| format!("invalid base64 for {label}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

fn derive_early_aead(dh_static: &[u8; 32], client_salt: &[u8; 32]) -> Result<(ChaCha20Poly1305, [u8; 12])> {
    let hk = Hkdf::<Sha256>::new(Some(client_salt), dh_static);
    let mut okm = [0u8; 44];
    hk.expand(EARLY_INFO, &mut okm)
        .map_err(|_| anyhow!("HKDF early key failed"))?;
    let mut key = [0u8; 32];
    let mut iv = [0u8; 12];
    key.copy_from_slice(&okm[..32]);
    iv.copy_from_slice(&okm[32..44]);
    let cipher = ChaCha20Poly1305::new((&key).into());
    zeroize_bytes(&mut okm);
    zeroize_bytes(&mut key);
    Ok((cipher, iv))
}

fn derive_master_keys(
    dh_static: &[u8; 32],
    dh_ephem: &[u8; 32],
    client_salt: &[u8; 32],
    server_salt: &[u8; 32],
    transcript_hash: &[u8; 32],
    is_client: bool,
) -> Result<(AlfredSessionKeys, [u8; 32])> {
    let mut ikm = [0u8; 64];
    ikm[..32].copy_from_slice(dh_static);
    ikm[32..64].copy_from_slice(dh_ephem);
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_salt);
    salt[32..64].copy_from_slice(server_salt);

    let hk_master = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut master = [0u8; 32];
    hk_master
        .expand(MASTER_INFO, &mut master)
        .map_err(|_| anyhow!("HKDF master expand failed"))?;
    zeroize_bytes(&mut ikm);

    // Bind both traffic keys and ServerFinish verifier to the full handshake transcript hash.
    let hk = Hkdf::<Sha256>::new(Some(transcript_hash), &master);
    let mut c2s_okm = [0u8; 44];
    let mut s2c_okm = [0u8; 44];
    let mut finish_tag = [0u8; 32];
    hk.expand(C2S_KEY_INFO, &mut c2s_okm)
        .map_err(|_| anyhow!("HKDF C2S failed"))?;
    hk.expand(S2C_KEY_INFO, &mut s2c_okm)
        .map_err(|_| anyhow!("HKDF S2C failed"))?;
    hk.expand(FINISH_INFO, &mut finish_tag)
        .map_err(|_| anyhow!("HKDF FINISH failed"))?;
    zeroize_bytes(&mut master);

    let mut c2s_key = [0u8; 32];
    let mut c2s_iv = [0u8; 12];
    c2s_key.copy_from_slice(&c2s_okm[..32]);
    c2s_iv.copy_from_slice(&c2s_okm[32..44]);
    let mut s2c_key = [0u8; 32];
    let mut s2c_iv = [0u8; 12];
    s2c_key.copy_from_slice(&s2c_okm[..32]);
    s2c_iv.copy_from_slice(&s2c_okm[32..44]);
    zeroize_bytes(&mut c2s_okm);
    zeroize_bytes(&mut s2c_okm);

    let keys = if is_client {
        AlfredSessionKeys {
            tx: RatchetCipher::new(c2s_key, c2s_iv),
            rx: RatchetCipher::new(s2c_key, s2c_iv),
        }
    } else {
        AlfredSessionKeys {
            tx: RatchetCipher::new(s2c_key, s2c_iv),
            rx: RatchetCipher::new(c2s_key, c2s_iv),
        }
    };
    zeroize_bytes(&mut c2s_key);
    zeroize_bytes(&mut s2c_key);
    Ok((keys, finish_tag))
}

fn build_sni_extension(host: &str) -> Vec<u8> {
    let hb = host.as_bytes();
    let list_len = 1 + 2 + hb.len();
    let ext_len = 2 + list_len;
    let mut out = Vec::with_capacity(4 + ext_len);
    out.extend_from_slice(&[0x00, 0x00]); // server_name (SNI)
    out.extend_from_slice(&(ext_len as u16).to_be_bytes());
    out.extend_from_slice(&(list_len as u16).to_be_bytes());
    out.push(0x00); // host_name
    out.extend_from_slice(&(hb.len() as u16).to_be_bytes());
    out.extend_from_slice(hb);
    out
}

fn build_client_hello_record(
    eph_pub: &[u8; 32],
    client_salt: &[u8; 32],
    dh_static: &[u8; 32],
) -> Result<Vec<u8>> {
    let sni = COVER_SNIS[(OsRng.next_u64() as usize) % COVER_SNIS.len()];
    let sni_ext = build_sni_extension(sni);
    let grease_cs = GREASE_VALUES[(OsRng.next_u64() as usize) % GREASE_VALUES.len()].to_be_bytes();
    let grease_ext = GREASE_VALUES[(OsRng.next_u64() as usize) % GREASE_VALUES.len()].to_be_bytes();
    let grease_grp = GREASE_VALUES[(OsRng.next_u64() as usize) % GREASE_VALUES.len()].to_be_bytes();

    // Realistic Chrome/Android BoringSSL TLS 1.3 extensions (still 100% wire-compatible with v0.9.8+ servers).
    let mut static_exts = Vec::with_capacity(96);
    // GREASE empty extension
    static_exts.extend_from_slice(&grease_ext);
    static_exts.extend_from_slice(&[0x00, 0x00]);
    // supported_versions (GREASE + TLS 1.3 + TLS 1.2)
    static_exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x07, 0x06]);
    static_exts.extend_from_slice(&grease_grp);
    static_exts.extend_from_slice(&[0x03, 0x04, 0x03, 0x03]);
    // supported_groups (GREASE + x25519 + secp256r1 + secp384r1)
    static_exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08]);
    static_exts.extend_from_slice(&grease_grp);
    static_exts.extend_from_slice(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // ec_point_formats (uncompressed)
    static_exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // signature_algorithms (standard browser order)
    static_exts.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x10, 0x00, 0x0e,
        0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06,
    ]);
    // psk_key_exchange_modes (psk_dhe_ke)
    static_exts.extend_from_slice(&[0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]);
    // alpn (h2, http/1.1)
    static_exts.extend_from_slice(&[
        0x00, 0x10, 0x00, 0x0e, 0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
    ]);

    // Auth plaintext: [unix_ts_be64][pad_len_be16][random_padding(16..=80B)]
    let pad_len = random_jitter_ms(16, 80) as usize;
    let mut auth_pt = Vec::with_capacity(10 + pad_len);
    auth_pt.extend_from_slice(&unix_now_secs().to_be_bytes());
    auth_pt.extend_from_slice(&(pad_len as u16).to_be_bytes());
    let start = auth_pt.len();
    auth_pt.resize(start + pad_len, 0);
    OsRng.fill_bytes(&mut auth_pt[start..]);

    let (early_cipher, early_iv) = derive_early_aead(dh_static, client_salt)?;
    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(eph_pub);
    aad[32..64].copy_from_slice(client_salt);
    let auth_ct = early_cipher
        .encrypt(Nonce::from_slice(&early_iv), Payload { msg: &auth_pt, aad: &aad })
        .map_err(|_| anyhow!("early auth seal failed"))?;

    // Randomized RFC 7685 TLS padding extension (0x0015) so ClientHello size varies realistically.
    let tls_pad_len = random_jitter_ms(24, 192) as usize;
    let mut exts = Vec::with_capacity(sni_ext.len() + static_exts.len() + 8 + auth_ct.len() + tls_pad_len);
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&static_exts);
    exts.extend_from_slice(&EXT_KEY_SHARE);
    exts.extend_from_slice(&(auth_ct.len() as u16).to_be_bytes());
    exts.extend_from_slice(&auth_ct);
    exts.extend_from_slice(&[0x00, 0x15]);
    exts.extend_from_slice(&(tls_pad_len as u16).to_be_bytes());
    exts.resize(exts.len() + tls_pad_len, 0);

    let mut cipher_suites = Vec::with_capacity(2 + 2 + TLS_CIPHER_SUITES.len());
    let cs_bytes_len = 2 + (TLS_CIPHER_SUITES.len() - 2);
    cipher_suites.extend_from_slice(&(cs_bytes_len as u16).to_be_bytes());
    cipher_suites.extend_from_slice(&grease_cs);
    cipher_suites.extend_from_slice(&TLS_CIPHER_SUITES[2..]);

    let mut body = Vec::with_capacity(2 + 32 + 1 + 32 + cipher_suites.len() + 2 + 2 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version = TLS 1.2
    body.extend_from_slice(eph_pub); // 32B Client Random = ephemeral X25519 pubkey
    body.push(32); // 32B Session ID len
    body.extend_from_slice(client_salt); // 32B Session ID = client_salt
    body.extend_from_slice(&cipher_suites);
    body.extend_from_slice(&[0x01, 0x00]); // legacy compression methods: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut rec = Vec::with_capacity(5 + rec_len);
    rec.extend_from_slice(&[0x16, 0x03, 0x01]); // TLS Handshake record (TLS 1.0 legacy record version)
    rec.extend_from_slice(&(rec_len as u16).to_be_bytes());
    rec.push(0x01); // HandshakeType::ClientHello
    rec.push(((hs_len >> 16) & 0xFF) as u8);
    rec.push(((hs_len >> 8) & 0xFF) as u8);
    rec.push((hs_len & 0xFF) as u8);
    rec.extend_from_slice(&body);
    Ok(rec)
}

fn parse_client_hello_body(hs_body: &[u8]) -> Result<([u8; 32], [u8; 32], Vec<u8>)> {
    // Expect: [0x01][3B len][0x03 0x03][32B eph_pub][32][32B salt][cipher_suites][comp][exts]
    if hs_body.len() < 4 + 2 + 32 + 1 + 32 + 2 {
        return Err(anyhow!("ClientHello too short"));
    }
    if hs_body[0] != 0x01 || hs_body[4] != 0x03 || hs_body[5] != 0x03 {
        return Err(anyhow!("not a TLS ClientHello"));
    }
    let mut off = 6;
    let client_pub: [u8; 32] = hs_body[off..off + 32].try_into()?;
    off += 32;
    let sid_len = hs_body[off] as usize;
    off += 1;
    if sid_len != 32 || off + 32 + 2 > hs_body.len() {
        return Err(anyhow!("unexpected session_id length"));
    }
    let client_salt: [u8; 32] = hs_body[off..off + 32].try_into()?;
    off += 32;

    let cs_len = u16::from_be_bytes([hs_body[off], hs_body[off + 1]]) as usize;
    off += 2 + cs_len;
    if off >= hs_body.len() {
        return Err(anyhow!("truncated cipher suites"));
    }
    let comp_len = hs_body[off] as usize;
    off += 1 + comp_len;
    if off + 2 > hs_body.len() {
        return Err(anyhow!("truncated extensions header"));
    }
    let ext_total = u16::from_be_bytes([hs_body[off], hs_body[off + 1]]) as usize;
    off += 2;
    if off + ext_total > hs_body.len() {
        return Err(anyhow!("truncated extensions body"));
    }
    let end = off + ext_total;
    while off + 4 <= end {
        let etype = [hs_body[off], hs_body[off + 1]];
        let elen = u16::from_be_bytes([hs_body[off + 2], hs_body[off + 3]]) as usize;
        off += 4;
        if off + elen > end {
            return Err(anyhow!("malformed extension"));
        }
        if etype == EXT_KEY_SHARE {
            return Ok((client_pub, client_salt, hs_body[off..off + elen].to_vec()));
        }
        off += elen;
    }
    Err(anyhow!("missing auth key_share extension"))
}

fn build_server_hello_record(server_eph_pub: &[u8; 32], server_salt: &[u8; 32]) -> Vec<u8> {
    // TLS 1.3 ServerHello + ChangeCipherSpec record (standard middlebox compatibility).
    let exts: &[u8] = &[
        0x00, 0x2b, 0x00, 0x02, 0x03, 0x04, // supported_versions: TLS 1.3
    ];
    let mut body = Vec::with_capacity(2 + 32 + 1 + 32 + 3 + 2 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version
    body.extend_from_slice(server_eph_pub); // 32B Server Random = server_eph_pub
    body.push(32);
    body.extend_from_slice(server_salt); // 32B Session ID = server_salt
    body.extend_from_slice(&[0x13, 0x03, 0x00]); // TLS_CHACHA20_POLY1305_SHA256 + null comp
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(exts);

    let hs_len = body.len();
    let rec_len = 4 + hs_len;
    let mut out = Vec::with_capacity(5 + rec_len + 6);
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&(rec_len as u16).to_be_bytes());
    out.push(0x02); // HandshakeType::ServerHello
    out.push(((hs_len >> 16) & 0xFF) as u8);
    out.push(((hs_len >> 8) & 0xFF) as u8);
    out.push((hs_len & 0xFF) as u8);
    out.extend_from_slice(&body);
    // ChangeCipherSpec record
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    out
}

fn parse_server_hello_body(hs_body: &[u8]) -> Result<([u8; 32], [u8; 32])> {
    if hs_body.len() < 4 + 2 + 32 + 1 + 32 + 3 {
        return Err(anyhow!("ServerHello too short"));
    }
    if hs_body[0] != 0x02 || hs_body[4] != 0x03 || hs_body[5] != 0x03 {
        return Err(anyhow!("not a TLS ServerHello"));
    }
    let server_eph_pub: [u8; 32] = hs_body[6..38].try_into()?;
    if hs_body[38] != 32 {
        return Err(anyhow!("unexpected ServerHello session_id len"));
    }
    let server_salt: [u8; 32] = hs_body[39..71].try_into()?;
    Ok((server_eph_pub, server_salt))
}

fn transcript_digest(client_hello_rec: &[u8], server_hello_rec: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(client_hello_rec);
    hasher.update(server_hello_rec);
    let mut out = [0u8; 32];
    out.copy_from_slice(&hasher.finalize());
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff: u8 = 0;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Active-probe silent defense: delay with random jitter before closing an unauthenticated peer.
async fn silent_probe_delay() {
    tokio::time::sleep(Duration::from_millis(random_jitter_ms(220, 880))).await;
}

/// Client-side AlfredProto v2 mutual PFS handshake camouflaged as TLS 1.3 ClientHello/ServerHello.
pub async fn client_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    server_pub_b64: &str,
) -> Result<AlfredSessionKeys> {
    let server_pub_bytes = decode_key32(server_pub_b64, "server_pubkey")?;
    let eph = generate_keypair();
    let mut eph_priv_bytes = decode_key32(&eph.private_b64, "eph_priv")?;
    let eph_priv = StaticSecret::from(eph_priv_bytes);
    zeroize_bytes(&mut eph_priv_bytes);
    let eph_pub_bytes = decode_key32(&eph.public_b64, "eph_pub")?;
    let server_static_pub = PublicKey::from(server_pub_bytes);

    let dh_static = eph_priv.diffie_hellman(&server_static_pub);
    if dh_static.as_bytes().iter().all(|&b| b == 0) {
        return Err(anyhow!("rejected weak/low-order server X25519 public key"));
    }
    let mut client_salt = [0u8; 32];
    OsRng.fill_bytes(&mut client_salt);

    let ch_rec = build_client_hello_record(&eph_pub_bytes, &client_salt, dh_static.as_bytes())?;
    stream.write_all(&ch_rec).await?;

    // Read TLS 1.3 ServerHello record
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != 0x16 || hdr[1] != 0x03 {
        return Err(anyhow!("invalid TLS ServerHello header"));
    }
    let sh_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if sh_len < 72 || sh_len > MAX_HANDSHAKE_LEN {
        return Err(anyhow!("invalid ServerHello length: {sh_len}"));
    }
    let mut sh_body = vec![0u8; sh_len];
    stream.read_exact(&mut sh_body).await?;
    let (server_eph_pub_bytes, server_salt) = parse_server_hello_body(&sh_body)?;

    // Read ChangeCipherSpec record (6 bytes)
    let mut ccs = [0u8; 6];
    stream.read_exact(&mut ccs).await?;
    if ccs[0] != 0x14 || ccs[1] != 0x03 {
        return Err(anyhow!("missing TLS ChangeCipherSpec"));
    }

    let mut sh_full = Vec::with_capacity(5 + sh_len + 6);
    sh_full.extend_from_slice(&hdr);
    sh_full.extend_from_slice(&sh_body);
    sh_full.extend_from_slice(&ccs);

    let dh_ephem = eph_priv.diffie_hellman(&PublicKey::from(server_eph_pub_bytes));
    if dh_ephem.as_bytes().iter().all(|&b| b == 0) {
        return Err(anyhow!("rejected weak/low-order server ephemeral X25519 key"));
    }
    let transcript = transcript_digest(&ch_rec, &sh_full);
    let (mut keys, expected_finish) = derive_master_keys(
        dh_static.as_bytes(),
        dh_ephem.as_bytes(),
        &client_salt,
        &server_salt,
        &transcript,
        true,
    )?;

    // Verify encrypted ServerFinish record before sending target (prevents MITM/spoofing).
    let finish_frame = read_frame(stream, &mut keys.rx)
        .await?
        .ok_or_else(|| anyhow!("server closed before ServerFinish"))?;
    let got_finish: [u8; 32] = finish_frame
        .try_into()
        .map_err(|_| anyhow!("invalid ServerFinish length"))?;
    if !ct_eq_32(&got_finish, &expected_finish) {
        return Err(anyhow!("ServerFinish verification failed"));
    }
    Ok(keys)
}

/// Server-side AlfredProto v2 mutual PFS handshake with handshake timeout, timestamp skew check,
/// post-auth replay guard (immune to unauthenticated cache-flush DoS), and active-probe trap.
pub async fn server_handshake<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    server_priv_b64: &str,
    replay_guard: Option<&ReplayGuard>,
) -> Result<AlfredSessionKeys> {
    let key = ServerStaticKey::from_base64(server_priv_b64)?;
    server_handshake_with_key(stream, &key, replay_guard).await
}

/// Fast path accepting a pre-decoded `ServerStaticKey` (avoids per-connection Base64 decoding).
pub async fn server_handshake_with_key<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    server_key: &ServerStaticKey,
    replay_guard: Option<&ReplayGuard>,
) -> Result<AlfredSessionKeys> {
    let server_static_priv = StaticSecret::from(*server_key.as_bytes());

    let mut hdr = [0u8; 5];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut hdr))
        .await
        .map_err(|_| anyhow!("ClientHello header timeout"))??;
    if hdr[0] != 0x16 || hdr[1] != 0x03 {
        silent_probe_delay().await;
        return Err(anyhow!("rejected non-TLS ClientHello probe"));
    }
    let ch_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if ch_len < 72 || ch_len > MAX_HANDSHAKE_LEN {
        silent_probe_delay().await;
        return Err(anyhow!("rejected invalid ClientHello length: {ch_len}"));
    }
    let mut ch_body = vec![0u8; ch_len];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut ch_body))
        .await
        .map_err(|_| anyhow!("ClientHello body timeout"))??;

    let (client_eph_pub_bytes, client_salt, auth_ct) = match parse_client_hello_body(&ch_body) {
        Ok(parsed) => parsed,
        Err(err) => {
            silent_probe_delay().await;
            return Err(err);
        }
    };

    let client_eph_pub = PublicKey::from(client_eph_pub_bytes);
    let dh_static = server_static_priv.diffie_hellman(&client_eph_pub);
    if dh_static.as_bytes().iter().all(|&b| b == 0) {
        silent_probe_delay().await;
        return Err(anyhow!("rejected weak/low-order client X25519 public key"));
    }
    let (early_cipher, early_iv) = derive_early_aead(dh_static.as_bytes(), &client_salt)?;
    let mut aad = [0u8; 64];
    aad[..32].copy_from_slice(&client_eph_pub_bytes);
    aad[32..64].copy_from_slice(&client_salt);

    let auth_pt = match early_cipher.decrypt(Nonce::from_slice(&early_iv), Payload { msg: &auth_ct, aad: &aad }) {
        Ok(pt) => pt,
        Err(_) => {
            silent_probe_delay().await;
            return Err(anyhow!("rejected unauthenticated ClientHello"));
        }
    };
    if auth_pt.len() < 10 {
        silent_probe_delay().await;
        return Err(anyhow!("malformed auth payload"));
    }
    let ts = i64::from_be_bytes(auth_pt[0..8].try_into()?);
    let now = unix_now_secs();
    if (now - ts).abs() > TIMESTAMP_SKEW_SECS {
        silent_probe_delay().await;
        return Err(anyhow!("rejected stale/skewed ClientHello timestamp"));
    }

    // Record salt only AFTER cryptographic authentication + timestamp verification so
    // unauthenticated probes cannot pollute or evict legitimate replay-guard entries.
    if let Some(guard) = replay_guard {
        if !guard.check_and_insert(client_salt) {
            silent_probe_delay().await;
            return Err(anyhow!("rejected replayed AlfredProto v2 ClientHello"));
        }
    }

    // Generate per-connection ephemeral X25519 keypair for full Perfect Forward Secrecy.
    let s_eph = generate_keypair();
    let mut s_eph_priv_bytes = decode_key32(&s_eph.private_b64, "s_eph_priv")?;
    let s_eph_priv = StaticSecret::from(s_eph_priv_bytes);
    zeroize_bytes(&mut s_eph_priv_bytes);
    let s_eph_pub_bytes = decode_key32(&s_eph.public_b64, "s_eph_pub")?;

    let mut server_salt = [0u8; 32];
    OsRng.fill_bytes(&mut server_salt);
    let sh_full = build_server_hello_record(&s_eph_pub_bytes, &server_salt);

    let mut ch_full = Vec::with_capacity(5 + ch_len);
    ch_full.extend_from_slice(&hdr);
    ch_full.extend_from_slice(&ch_body);

    let dh_ephem = s_eph_priv.diffie_hellman(&client_eph_pub);
    let transcript = transcript_digest(&ch_full, &sh_full);
    let (mut keys, finish_tag) = derive_master_keys(
        dh_static.as_bytes(),
        dh_ephem.as_bytes(),
        &client_salt,
        &server_salt,
        &transcript,
        false,
    )?;

    stream.write_all(&sh_full).await?;
    write_frame(stream, &mut keys.tx, &finish_tag).await?;
    Ok(keys)
}

/// Seal and transmit one payload inside an authentic TLS 1.3 Application Data record (`17 03 03 <len> <AEAD>`),
/// with variable traffic-shaping padding and the 5-byte TLS record header authenticated as AEAD AAD.
pub async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    cipher: &mut RatchetCipher,
    payload: &[u8],
) -> Result<()> {
    let mut wire = Vec::with_capacity(5 + 3 + payload.len() + 160 + 16);
    write_frame_with_buf(writer, cipher, payload, &mut wire).await
}

/// Zero-allocation frame writer reusing `wire` across calls.
pub async fn write_frame_with_buf<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    cipher: &mut RatchetCipher,
    payload: &[u8],
    wire: &mut Vec<u8>,
) -> Result<()> {
    write_typed_frame_with_buf(writer, cipher, FRAME_TYPE_DATA, payload, wire).await
}

/// Transmit a covert traffic-shaping cover frame (transparently discarded by receiver).
pub async fn write_cover_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    cipher: &mut RatchetCipher,
) -> Result<()> {
    let cover_len = random_jitter_ms(24, 128) as usize;
    let mut noise = vec![0u8; cover_len];
    OsRng.fill_bytes(&mut noise);
    let mut wire = Vec::with_capacity(5 + 3 + cover_len + 160 + 16);
    write_typed_frame_with_buf(writer, cipher, FRAME_TYPE_COVER, &noise, &mut wire).await
}

async fn write_typed_frame_with_buf<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    cipher: &mut RatchetCipher,
    frame_type: u8,
    payload: &[u8],
    wire: &mut Vec<u8>,
) -> Result<()> {
    if payload.len() > MAX_TLS_RECORD_LEN - 256 {
        return Err(anyhow!("payload too large: {}", payload.len()));
    }
    let headroom = MAX_TLS_RECORD_LEN.saturating_sub(16 + 3 + payload.len());
    // Full traffic-shaping padding on small/interactive frames; lighter jitter on bulk TLS records.
    let pad_len = if payload.len() < 1200 {
        if headroom >= 16 {
            random_jitter_ms(16, headroom.min(160) as u64) as usize
        } else {
            random_jitter_ms(0, headroom as u64) as usize
        }
    } else {
        random_jitter_ms(0, headroom.min(64) as u64) as usize
    };
    let pt_len = 3 + payload.len() + pad_len;
    let ct_len = pt_len + 16; // ChaCha20-Poly1305 tag is 16 bytes
    if ct_len > MAX_TLS_RECORD_LEN {
        return Err(anyhow!("TLS record too large: {ct_len}"));
    }
    let tls_hdr = [
        0x17,
        0x03,
        0x03,
        ((ct_len >> 8) & 0xFF) as u8,
        (ct_len & 0xFF) as u8,
    ];

    wire.clear();
    wire.reserve(5 + ct_len);
    wire.extend_from_slice(&tls_hdr);
    wire.push(frame_type);
    wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    wire.extend_from_slice(payload);
    if pad_len > 0 {
        let start = wire.len();
        wire.resize(start + pad_len, 0);
        OsRng.fill_bytes(&mut wire[start..]);
    }
    let tag = cipher.seal_in_place_detached(&mut wire[5..5 + pt_len], &tls_hdr)?;
    wire.extend_from_slice(&tag);
    writer.write_all(wire).await?;
    Ok(())
}

/// Receive and authenticate the next data frame into caller-supplied `buf` (zero steady-state alloc),
/// silently skipping any cover frames (`FRAME_TYPE_COVER`).
/// Returns the payload byte range `(start, end)` within `buf`, or `None` on clean EOF.
pub async fn read_frame_into<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    cipher: &mut RatchetCipher,
    buf: &mut Vec<u8>,
) -> Result<Option<(usize, usize)>> {
    loop {
        let mut tls_hdr = [0u8; 5];
        match reader.read_exact(&mut tls_hdr).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err.into()),
        }
        if tls_hdr[0] != 0x17 || tls_hdr[1] != 0x03 || tls_hdr[2] != 0x03 {
            return Err(anyhow!("invalid TLS AppData record header: {:02x?}", tls_hdr));
        }
        let ct_len = u16::from_be_bytes([tls_hdr[3], tls_hdr[4]]) as usize;
        if ct_len < 19 || ct_len > MAX_TLS_RECORD_LEN {
            return Err(anyhow!("invalid TLS record length: {ct_len}"));
        }
        buf.resize(ct_len, 0);
        reader.read_exact(&mut buf[..ct_len]).await?;
        let pt_len = ct_len - 16;
        let tag: [u8; 16] = buf[pt_len..ct_len].try_into()?;
        cipher.open_in_place_detached(&mut buf[..pt_len], &tag, &tls_hdr)?;
        if pt_len < 3 {
            return Err(anyhow!("truncated decrypted AlfredProto frame"));
        }
        let ftype = buf[0];
        let plen = u16::from_be_bytes([buf[1], buf[2]]) as usize;
        if 3 + plen > pt_len {
            return Err(anyhow!("invalid decrypted payload length"));
        }
        if ftype == FRAME_TYPE_COVER {
            continue;
        }
        if ftype != FRAME_TYPE_DATA {
            return Err(anyhow!("unknown AlfredProto frame type: {ftype}"));
        }
        return Ok(Some((3, 3 + plen)));
    }
}

/// Receive and authenticate the next data frame from TLS 1.3 Application Data records (`17 03 03 ...`),
/// silently skipping any cover frames (`FRAME_TYPE_COVER`).
pub async fn read_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    cipher: &mut RatchetCipher,
) -> Result<Option<Vec<u8>>> {
    let mut buf = Vec::with_capacity(2048);
    Ok(read_frame_into(reader, cipher, &mut buf)
        .await?
        .map(|(s, e)| buf[s..e].to_vec()))
}

/// Encode a TCP dial target (`host:port` or IP) as `[ATYP][ADDR][PORT]`.
pub fn encode_target(target: &str) -> Result<Vec<u8>> {
    if let Ok(sa) = target.parse::<std::net::SocketAddr>() {
        let mut out = Vec::with_capacity(20);
        match sa.ip() {
            std::net::IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&sa.port().to_be_bytes());
        return Ok(out);
    }
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid target '{target}'"))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let port: u16 = port_str.parse()?;
    if host.len() > 255 {
        return Err(anyhow!("domain too long"));
    }
    let mut out = Vec::with_capacity(4 + host.len());
    out.push(0x03);
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Decode a TCP dial target encoded by `encode_target`.
pub fn decode_target(buf: &[u8]) -> Result<String> {
    if buf.is_empty() {
        return Err(anyhow!("empty target"));
    }
    match buf[0] {
        0x01 if buf.len() == 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(format!("{ip}:{port}"))
        }
        0x03 if buf.len() >= 4 => {
            let len = buf[1] as usize;
            if buf.len() != 2 + len + 2 {
                return Err(anyhow!("bad domain target length"));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok(format!("{host}:{port}"))
        }
        0x04 if buf.len() == 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(format!("[{ip}]:{port}"))
        }
        other => Err(anyhow!("unsupported AlfredProto ATYP: {other}")),
    }
}

/// Open and authenticate an AlfredProto v2 TLS 1.3-camouflaged stream to `target`.
pub async fn dial_tunnel(
    server_addr: std::net::SocketAddr,
    server_pub_b64: &str,
    target: &str,
) -> Result<(TcpStream, AlfredSessionKeys)> {
    let mut remote = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(server_addr))
        .await
        .map_err(|_| anyhow!("timeout connecting to alfredcore-server {server_addr}"))?
        .with_context(|| format!("failed to connect to alfredcore-server {server_addr}"))?;
    let _ = remote.set_nodelay(true);

    let keys = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut keys = client_handshake(&mut remote, server_pub_b64).await?;
        let encoded_target = encode_target(target)?;
        write_frame(&mut remote, &mut keys.tx, &encoded_target).await?;
        let status = read_frame(&mut remote, &mut keys.rx)
            .await?
            .ok_or_else(|| anyhow!("server closed before connect reply"))?;
        if status.first().copied() != Some(0x00) {
            return Err(anyhow!("alfredcore-server failed to dial {target}"));
        }
        Ok::<_, anyhow::Error>(keys)
    })
    .await
    .map_err(|_| anyhow!("alfredcore-server handshake/dial timeout for {target}"))??;

    Ok((remote, keys))
}

/// Relay bytes bidirectionally between a plaintext local stream and an established AlfredProto v2 stream
/// using zero-allocation reusable frame buffers and idle timeouts.
pub async fn relay_tunnel(client: TcpStream, remote: TcpStream, keys: AlfredSessionKeys) -> Result<()> {
    let (mut cr, mut cw) = client.into_split();
    let (mut rr, mut rw) = remote.into_split();
    let mut tx_cipher = keys.tx;
    let mut rx_cipher = keys.rx;

    let mut c2s = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_PAYLOAD_CHUNK];
        let mut wire = Vec::with_capacity(5 + 3 + MAX_PAYLOAD_CHUNK + 80);
        let mut write_err = false;
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, cr.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if write_frame_with_buf(&mut rw, &mut tx_cipher, &buf[..n], &mut wire)
                        .await
                        .is_err()
                    {
                        write_err = true;
                        break;
                    }
                }
                _ => {
                    write_err = true;
                    break;
                }
            }
        }
        let _ = rw.shutdown().await;
        write_err
    });
    let mut s2c = tokio::spawn(async move {
        let mut rx_buf = Vec::with_capacity(MAX_TLS_RECORD_LEN);
        let mut write_err = false;
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, read_frame_into(&mut rr, &mut rx_cipher, &mut rx_buf)).await {
                Ok(Ok(Some((s, e)))) => {
                    if cw.write_all(&rx_buf[s..e]).await.is_err() {
                        write_err = true;
                        break;
                    }
                }
                Ok(Ok(None)) => break,
                _ => {
                    write_err = true;
                    break;
                }
            }
        }
        let _ = cw.shutdown().await;
        write_err
    });

    tokio::select! {
        res = &mut c2s => {
            if matches!(res, Ok(true) | Err(_)) {
                s2c.abort();
            } else {
                let _ = s2c.await;
            }
        }
        res = &mut s2c => {
            if matches!(res, Ok(true) | Err(_)) {
                c2s.abort();
            } else {
                let _ = c2s.await;
            }
        }
    }
    Ok(())
}

/// Dial an upstream TCP target via an `alfredcore-server` running AlfredProto v2 (TLS 1.3-camouflaged PFS)
/// and reply on the SOCKS5 control stream before relaying.
pub async fn client_connect_and_relay(
    mut client: TcpStream,
    server_addr: std::net::SocketAddr,
    server_pub_b64: &str,
    target: &str,
) -> Result<()> {
    let (remote, keys) = match dial_tunnel(server_addr, server_pub_b64, target).await {
        Ok(pair) => pair,
        Err(err) => {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(err);
        }
    };
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    relay_tunnel(client, remote, keys).await
}

/// Shared replay guard helper type alias for server binaries.
pub type SharedReplayGuard = Arc<ReplayGuard>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_encode_decode_v4_domain_v6() {
        for raw in ["1.2.3.4:443", "example.com:8443", "[2606:4700:4700::1111]:53"] {
            let enc = encode_target(raw).unwrap();
            assert_eq!(decode_target(&enc).unwrap(), raw);
        }
    }

    #[tokio::test]
    async fn v2_tls_camouflaged_pfs_handshake_cover_and_replay_defense() {
        let server_kp = generate_keypair();
        let guard = Arc::new(ReplayGuard::new());

        let (mut c_stream, mut s_stream) = tokio::io::duplex(32768);
        let pub_b64 = server_kp.public_b64.clone();
        let priv_b64 = server_kp.private_b64.clone();
        let g_clone = Arc::clone(&guard);

        let server_task = tokio::spawn(async move {
            let mut sk = server_handshake(&mut s_stream, &priv_b64, Some(&g_clone)).await.unwrap();
            let msg1 = read_frame(&mut s_stream, &mut sk.rx).await.unwrap().unwrap();
            assert_eq!(msg1, b"classified-payload-over-tls13");
            write_cover_frame(&mut s_stream, &mut sk.tx).await.unwrap();
            write_frame(&mut s_stream, &mut sk.tx, b"server-ack-ok").await.unwrap();
        });

        let mut ck = client_handshake(&mut c_stream, &pub_b64).await.unwrap();
        write_cover_frame(&mut c_stream, &mut ck.tx).await.unwrap();
        write_frame(&mut c_stream, &mut ck.tx, b"classified-payload-over-tls13").await.unwrap();
        let reply = read_frame(&mut c_stream, &mut ck.rx).await.unwrap().unwrap();
        assert_eq!(reply, b"server-ack-ok");
        server_task.await.unwrap();

        // Active-probe garbage must be rejected cleanly.
        let (mut bad_c, mut bad_s) = tokio::io::duplex(1024);
        bad_c.write_all(b"GET / HTTP/1.1\r\nHost: probe\r\n\r\n").await.unwrap();
        drop(bad_c);
        assert!(server_handshake(&mut bad_s, &server_kp.private_b64, Some(&guard)).await.is_err());

        // ReplayGuard rejects duplicate salt and ignores cache-flush attempts (authenticated check).
        let salt = [0xABu8; 32];
        assert!(guard.check_and_insert(salt));
        assert!(!guard.check_and_insert(salt));

        // Send a fake ClientHello carrying a known salt: must fail auth and must NOT consume the salt.
        let fake_kp = generate_keypair();
        let fake_priv = decode_key32(&fake_kp.private_b64, "fake_priv").unwrap();
        let fake_pub = decode_key32(&fake_kp.public_b64, "fake_pub").unwrap();
        let fresh_salt = [0xCDu8; 32];
        let fake_ch = build_client_hello_record(&fake_pub, &fresh_salt, &fake_priv).unwrap();
        let (mut probe_c, mut probe_s) = tokio::io::duplex(4096);
        probe_c.write_all(&fake_ch).await.unwrap();
        drop(probe_c);
        assert!(server_handshake(&mut probe_s, &server_kp.private_b64, Some(&guard)).await.is_err());
        assert!(guard.check_and_insert(fresh_salt));
    }

    #[tokio::test]
    async fn bulk_16kb_frame_roundtrip_with_reusable_buffers() {
        let mut tx = RatchetCipher::new([0x11u8; 32], [0x22u8; 12]);
        let mut rx = RatchetCipher::new([0x11u8; 32], [0x22u8; 12]);
        let payload: Vec<u8> = (0..MAX_PAYLOAD_CHUNK).map(|i| (i % 251) as u8).collect();
        let mut wire = Vec::new();
        write_frame_with_buf(&mut wire, &mut tx, &payload, &mut Vec::new()).await.unwrap();
        assert!(wire.len() <= 5 + MAX_TLS_RECORD_LEN);
        let mut rx_buf = Vec::new();
        let (s, e) = read_frame_into(&mut wire.as_slice(), &mut rx, &mut rx_buf)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&rx_buf[s..e], payload.as_slice());
    }

    #[tokio::test]
    async fn tls_record_wire_format_has_zero_plaintext_counter() {
        let mut tx = RatchetCipher::new([0x77u8; 32], [0x33u8; 12]);
        let mut rx = RatchetCipher::new([0x77u8; 32], [0x33u8; 12]);
        let mut wire = Vec::new();
        write_frame(&mut wire, &mut tx, b"hello").await.unwrap();
        // Starts with TLS 1.3 Application Data header 17 03 03
        assert_eq!(&wire[0..3], &[0x17, 0x03, 0x03]);
        let rec_len = u16::from_be_bytes([wire[3], wire[4]]) as usize;
        assert_eq!(5 + rec_len, wire.len());
        let got = read_frame(&mut wire.as_slice(), &mut rx).await.unwrap().unwrap();
        assert_eq!(got, b"hello");

        // Replaying the exact wire record must fail authentication.
        assert!(read_frame(&mut wire.as_slice(), &mut rx).await.is_err());
    }
}
