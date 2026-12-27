use anyhow::{anyhow, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::x25519::{PublicKey, StaticSecret};
use chacha20poly1305::{
    aead::{Aead, AeadInPlace, KeyInit, Payload},
    ChaCha20Poly1305, Nonce, Tag,
};
use hkdf::Hkdf;
use rand_core::OsRng;
use sha2::Sha256;
use std::sync::atomic::{AtomicU64, Ordering};

const FRAME_INFO: &[u8] = b"AlfredCore-v1-AEAD";
const RATCHET_INFO: &[u8] = b"AlfredProto-v2-RATCHET";
pub const REKEY_FRAME_INTERVAL: u64 = 1024;

/// Overwrite sensitive key bytes using volatile writes so the compiler never elides zeroization.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
}

/// An X25519 keypair encoded in WireGuard-compatible base64.
#[derive(Debug, Clone)]
pub struct WireGuardKeypair {
    pub private_b64: String,
    pub public_b64: String,
}

pub fn generate_keypair() -> WireGuardKeypair {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    WireGuardKeypair {
        private_b64: B64.encode(secret.to_bytes()),
        public_b64: B64.encode(public.to_bytes()),
    }
}

/// Derive a 32-byte symmetric key from an X25519 shared secret using HKDF-SHA256.
pub fn derive_session_key(my_private_b64: &str, peer_public_b64: &str, salt: &[u8]) -> Result<[u8; 32]> {
    let mut priv_bytes: [u8; 32] = B64
        .decode(my_private_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid private key length"))?;
    let pub_bytes: [u8; 32] = B64
        .decode(peer_public_b64)?
        .try_into()
        .map_err(|_| anyhow!("invalid public key length"))?;

    let secret = StaticSecret::from(priv_bytes);
    zeroize_bytes(&mut priv_bytes);
    let peer = PublicKey::from(pub_bytes);
    let shared = secret.diffie_hellman(&peer);

    let hk = Hkdf::<Sha256>::new(Some(salt), shared.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(FRAME_INFO, &mut okm)
        .map_err(|_| anyhow!("HKDF expand failed"))?;
    Ok(okm)
}

/// Implicit-nonce, forward-secret ratcheting ChaCha20-Poly1305 AEAD cipher (TLS 1.3-style).
/// - Zero counter bytes are ever sent on the wire (prevents static counter fingerprinting).
/// - 96-bit nonce is `iv_salt[0..12] XOR [0,0,0,0 || counter_be64]`.
/// - Automatically ratchets key + IV salt every `REKEY_FRAME_INTERVAL` (1024) frames via HKDF-SHA256.
/// - Zeroizes key material on Drop.
pub struct RatchetCipher {
    key: [u8; 32],
    iv: [u8; 12],
    cipher: ChaCha20Poly1305,
    counter: u64,
    epoch: u64,
}

impl Drop for RatchetCipher {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.iv);
    }
}

impl RatchetCipher {
    pub fn new(key: [u8; 32], iv: [u8; 12]) -> Self {
        let cipher = ChaCha20Poly1305::new((&key).into());
        Self {
            key,
            iv,
            cipher,
            counter: 0,
            epoch: 0,
        }
    }

    fn current_nonce(&self) -> Nonce {
        let mut n = self.iv;
        let ctr_bytes = self.counter.to_be_bytes();
        for i in 0..8 {
            n[4 + i] ^= ctr_bytes[i];
        }
        *Nonce::from_slice(&n)
    }

    fn maybe_ratchet(&mut self) -> Result<()> {
        if self.counter < REKEY_FRAME_INTERVAL {
            return Ok(());
        }
        self.epoch = self.epoch.wrapping_add(1);
        let mut info = Vec::with_capacity(RATCHET_INFO.len() + 8);
        info.extend_from_slice(RATCHET_INFO);
        info.extend_from_slice(&self.epoch.to_be_bytes());
        let hk = Hkdf::<Sha256>::new(Some(&self.iv), &self.key);
        let mut okm = [0u8; 44];
        hk.expand(&info, &mut okm)
            .map_err(|_| anyhow!("AEAD ratchet HKDF failed"))?;
        let mut next_key = [0u8; 32];
        let mut next_iv = [0u8; 12];
        next_key.copy_from_slice(&okm[..32]);
        next_iv.copy_from_slice(&okm[32..44]);
        zeroize_bytes(&mut okm);
        zeroize_bytes(&mut self.key);
        zeroize_bytes(&mut self.iv);
        self.key = next_key;
        self.iv = next_iv;
        self.cipher = ChaCha20Poly1305::new((&self.key).into());
        self.counter = 0;
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Seal `plaintext` with implicit monotonic nonce and AAD; output is pure `[ciphertext || 16B tag]`.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.maybe_ratchet()?;
        let nonce = self.current_nonce();
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad })
            .map_err(|_| anyhow!("ratchet AEAD seal failed"))?;
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("nonce counter overflow"))?;
        Ok(ct)
    }

    /// Authenticate and decrypt pure `[ciphertext || 16B tag]` using the synchronized implicit nonce.
    pub fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        if ciphertext.len() < 16 {
            return Err(anyhow!("ratchet AEAD frame too short"));
        }
        self.maybe_ratchet()?;
        let nonce = self.current_nonce();
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: ciphertext, aad })
            .map_err(|_| anyhow!("ratchet AEAD authentication failed"))?;
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("nonce counter overflow"))?;
        Ok(pt)
    }

    /// Zero-allocation in-place seal returning the detached 16-byte Poly1305 tag.
    pub fn seal_in_place_detached(&mut self, buffer: &mut [u8], aad: &[u8]) -> Result<[u8; 16]> {
        self.maybe_ratchet()?;
        let nonce = self.current_nonce();
        let tag = self
            .cipher
            .encrypt_in_place_detached(&nonce, aad, buffer)
            .map_err(|_| anyhow!("ratchet AEAD in-place seal failed"))?;
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("nonce counter overflow"))?;
        let mut out = [0u8; 16];
        out.copy_from_slice(tag.as_slice());
        Ok(out)
    }

    /// Zero-allocation in-place decrypt verifying the detached 16-byte Poly1305 tag.
    pub fn open_in_place_detached(&mut self, buffer: &mut [u8], tag: &[u8; 16], aad: &[u8]) -> Result<()> {
        self.maybe_ratchet()?;
        let nonce = self.current_nonce();
        self.cipher
            .decrypt_in_place_detached(&nonce, aad, buffer, Tag::from_slice(tag))
            .map_err(|_| anyhow!("ratchet AEAD authentication failed"))?;
        self.counter = self.counter.checked_add(1).ok_or_else(|| anyhow!("nonce counter overflow"))?;
        Ok(())
    }
}

/// Stateful ChaCha20-Poly1305 AEAD cipher with explicit monotonic nonce counter (legacy v1 compat).
pub struct SessionCipher {
    cipher: ChaCha20Poly1305,
    tx_counter: AtomicU64,
}

impl SessionCipher {
    pub fn new(key: &[u8; 32]) -> Self {
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            tx_counter: AtomicU64::new(1),
        }
    }

    fn nonce_from_counter(counter: u64) -> Nonce {
        let mut n = [0u8; 12];
        n[4..12].copy_from_slice(&counter.to_le_bytes());
        *Nonce::from_slice(&n)
    }

    /// Encrypt `plaintext` with monotonic counter and optional AAD.
    /// Wire format: `[8-byte LE counter][ciphertext + 16-byte Poly1305 tag]`.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        let ctr = self.tx_counter.fetch_add(1, Ordering::Relaxed);
        let nonce = Self::nonce_from_counter(ctr);
        let ct = self
            .cipher
            .encrypt(&nonce, Payload { msg: plaintext, aad })
            .map_err(|_| anyhow!("AEAD seal failed"))?;
        let mut out = Vec::with_capacity(8 + ct.len());
        out.extend_from_slice(&ctr.to_le_bytes());
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypt a frame produced by `seal`, verifying authenticity via Poly1305 tag.
    pub fn open(&self, frame: &[u8], aad: &[u8]) -> Result<(u64, Vec<u8>)> {
        if frame.len() < 8 + 16 {
            return Err(anyhow!("encrypted frame too short"));
        }
        let ctr = u64::from_le_bytes(frame[..8].try_into()?);
        let nonce = Self::nonce_from_counter(ctr);
        let pt = self
            .cipher
            .decrypt(&nonce, Payload { msg: &frame[8..], aad })
            .map_err(|_| anyhow!("AEAD authentication failed"))?;
        Ok((ctr, pt))
    }
}

/// Apply lightweight header obfuscation (XORing the first 4 bytes with a session mask).
pub fn obfuscate_wire_header(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 {
        packet[1] ^= reserved[0];
        packet[2] ^= reserved[1];
        packet[3] ^= reserved[2];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_and_aead_roundtrip() {
        let a = generate_keypair();
        let b = generate_keypair();
        let salt = b"alfred-test-salt";
        let ka = derive_session_key(&a.private_b64, &b.public_b64, salt).unwrap();
        let kb = derive_session_key(&b.private_b64, &a.public_b64, salt).unwrap();
        assert_eq!(ka, kb);

        let ca = SessionCipher::new(&ka);
        let cb = SessionCipher::new(&kb);
        let aad = b"hdr";
        let msg = b"hello alfredcore encrypted tunnel";

        let frame = ca.seal(msg, aad).unwrap();
        let (ctr, pt) = cb.open(&frame, aad).unwrap();
        assert_eq!(ctr, 1);
        assert_eq!(pt, msg);

        let mut bad = frame.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0x01;
        assert!(cb.open(&bad, aad).is_err());
    }

    #[test]
    fn ratchet_cipher_rotates_keys_and_rejects_replay_or_aad_tamper() {
        let key = [0x42u8; 32];
        let iv = [0x19u8; 12];
        let mut tx = RatchetCipher::new(key, iv);
        let mut rx = RatchetCipher::new(key, iv);

        let aad = [0x17, 0x03, 0x03, 0x00, 0x20];
        // Cross the 1024-frame rekey boundary and verify continuous synchronized ratcheting.
        let mut first_ct = Vec::new();
        for i in 0..(REKEY_FRAME_INTERVAL + 12) {
            let msg = format!("frame-{i}");
            let ct = tx.seal(msg.as_bytes(), &aad).unwrap();
            if i == 0 {
                first_ct = ct.clone();
            }
            let pt = rx.open(&ct, &aad).unwrap();
            assert_eq!(pt, msg.as_bytes());
        }
        assert_eq!(tx.epoch(), 1);
        assert_eq!(rx.epoch(), 1);

        // Replaying an earlier ciphertext must fail (implicit nonce moved + key ratcheted).
        assert!(rx.open(&first_ct, &aad).is_err());

        // Modifying AAD (TLS record header) must fail authentication.
        let ct = tx.seal(b"protected", &aad).unwrap();
        let bad_aad = [0x17, 0x03, 0x03, 0x00, 0x21];
        assert!(rx.open(&ct, &bad_aad).is_err());
    }

    #[test]
    fn ratchet_cipher_in_place_interoperates_with_allocating_api() {
        let key = [0x55u8; 32];
        let iv = [0xAAu8; 12];
        let mut tx = RatchetCipher::new(key, iv);
        let mut rx = RatchetCipher::new(key, iv);
        let aad = [0x17, 0x03, 0x03, 0x01, 0x00];

        let mut buf = b"zero-alloc-payload".to_vec();
        let tag = tx.seal_in_place_detached(&mut buf, &aad).unwrap();
        let mut wire = buf.clone();
        wire.extend_from_slice(&tag);
        assert_eq!(rx.open(&wire, &aad).unwrap(), b"zero-alloc-payload");

        let mut rx2_buf = tx.seal(b"second-frame", &aad).unwrap();
        let split = rx2_buf.len() - 16;
        let t: [u8; 16] = rx2_buf[split..].try_into().unwrap();
        rx2_buf.truncate(split);
        rx.open_in_place_detached(&mut rx2_buf, &t, &aad).unwrap();
        assert_eq!(rx2_buf, b"second-frame");
    }

    #[test]
    fn header_obfuscation_is_reversible() {
        let mut pkt = [0x01, 0x00, 0x00, 0x00, 0xAA, 0xBB];
        let orig = pkt;
        let res = [0x12, 0x34, 0x56];
        obfuscate_wire_header(&mut pkt, res);
        assert_ne!(pkt, orig);
        obfuscate_wire_header(&mut pkt, res);
        assert_eq!(pkt, orig);
    }
}
