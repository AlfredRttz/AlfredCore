//! Pure-Rust TLS 1.3 utilities:
//! - TLS ClientHello SNI fragmentation (`FragmentingStream`) to defeat SNI-reset DPI
//! - Cloudflare MASQUE SPKI SHA-256 certificate pinning + WebPKI fallback verifier
//! - ECDSA P-256 (`secp256r1`) keypair + SPKI DER + self-signed mTLS X.509 cert generator
//! - Resilient pure-Rust DNS lookup fallback (works on Termux & static musl without `/etc/resolv.conf`)
//! - Upstream SOCKS5 TCP dialer + lightweight HTTPS JSON client for WARP API registration

use crate::netstack::{build_dns_query_a, parse_dns_response_a};
use crate::obfuscate::random_jitter_ms;
use crate::sysprofile::tcp_connect_marked;
use anyhow::{anyhow, Context, Result};
use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
use rand_core::{OsRng, RngCore};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Cloudflare MASQUE gateway SPKI SHA-256 pins (self-signed gateway keys + cloudflareaccess cert).
pub const CF_MASQUE_SPKI_PINS: &[[u8; 32]] = &[
    *b"\xeb\x59\x1b\x36\xab\x26\xba\x61\x7e\x98\x37\x19\x18\xc1\x0b\xcd\xea\xe3\x74\x2d\xb6\xe7\x65\x43\xf9\x4b\xe5\x24\xdc\xe1\xd5\x55",
    *b"\x2a\x38\xb6\x9b\x25\x66\x96\xc0\x9a\x11\xfb\xf1\x47\x4f\xe3\x90\x23\x63\x63\x3a\xb0\x0d\xd9\xc2\x97\xb2\xde\x64\x9b\x72\xd7\x2e",
    *b"\x3f\xbb\x1d\x74\x52\xd3\x2b\x38\x81\xeb\x4b\x5d\x48\x42\x14\x45\xb6\xb9\xd8\xf5\x22\x59\x59\xf0\x33\x53\x2d\x50\x26\x37\xb0\x40",
];

/// Default SNI rotation pool accepted by Cloudflare MASQUE edges without leaking `cloudflareclient.com`.
pub const MASQUE_SNI_POOL: &[&str] = &[
    "www.cloudflare.com",
    "cdnjs.cloudflare.com",
    "speed.cloudflare.com",
    "imagedelivery.net",
    "developers.cloudflare.com",
    "static.cloudflareinsights.com",
    "consumer-masque.cloudflareclient.com",
];

#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Install ring as the default rustls CryptoProvider (idempotent).
pub fn ensure_crypto_provider() {
    let _ = ring_provider().install_default();
}

/// Parse `--masque-sni` (`auto` or comma-separated list) into an ordered SNI candidate list.
pub fn parse_masque_sni_list(spec: &str, preferred: Option<&str>) -> Vec<String> {
    let trimmed = spec.trim();
    let mut list: Vec<String> = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        MASQUE_SNI_POOL.iter().map(|s| (*s).to_string()).collect()
    } else {
        trimmed
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    if list.is_empty() {
        list.push(MASQUE_SNI_POOL[0].to_string());
    }
    if let Some(pref) = preferred.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(pos) = list.iter().position(|s| s == pref) {
            let item = list.remove(pos);
            list.insert(0, item);
        }
    }
    list
}

/// Configuration for TLS 1.3 ClientHello fragmentation (defeats SNI-inspection TCP RST firewalls).
#[derive(Debug, Clone, Copy)]
pub struct FragmentConfig {
    pub enabled: bool,
    pub size_min: usize,
    pub size_max: usize,
    pub delay_min_ms: u64,
    pub delay_max_ms: u64,
    pub split_sni: bool,
}

impl FragmentConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            size_min: 8,
            size_max: 16,
            delay_min_ms: 2,
            delay_max_ms: 10,
            split_sni: true,
        }
    }

    pub fn from_args(enabled: bool, size_spec: &str, delay_spec: &str) -> Self {
        let (smin, smax) = parse_u64_range(size_spec, (8, 16));
        let (dmin, dmax) = parse_u64_range(delay_spec, (2, 10));
        Self {
            enabled,
            size_min: (smin as usize).max(1),
            size_max: (smax as usize).max(smin as usize).max(1),
            delay_min_ms: dmin,
            delay_max_ms: dmax.max(dmin),
            split_sni: true,
        }
    }

    pub fn forced(mut self) -> Self {
        self.enabled = true;
        self
    }

    fn pick_len(&self, remaining: usize) -> usize {
        let hi = self.size_max.min(remaining).max(1);
        let lo = self.size_min.min(hi).max(1);
        random_jitter_ms(lo as u64, hi as u64) as usize
    }

    fn pick_delay(&self) -> Duration {
        if self.delay_max_ms == 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(random_jitter_ms(self.delay_min_ms, self.delay_max_ms))
        }
    }
}

fn parse_u64_range(spec: &str, default: (u64, u64)) -> (u64, u64) {
    let s = spec.trim();
    if s.is_empty() {
        return default;
    }
    if let Some((a, b)) = s.split_once('-') {
        let lo = a.trim().parse::<u64>().unwrap_or(default.0);
        let hi = b.trim().parse::<u64>().unwrap_or(default.1);
        if hi < lo {
            (hi, lo)
        } else {
            (lo, hi)
        }
    } else {
        let v = s.parse::<u64>().unwrap_or(default.0);
        (v, v)
    }
}

/// Locate the byte range `(start, end)` of the SNI hostname inside a TLS ClientHello record.
pub fn locate_client_hello_sni(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < 48 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut off = 43usize; // 5B record + 4B handshake + 2B version + 32B random
    let sid_len = *buf.get(off)? as usize;
    off = off.checked_add(1 + sid_len)?;
    let cs_len = u16::from_be_bytes([*buf.get(off)?, *buf.get(off + 1)?]) as usize;
    off = off.checked_add(2 + cs_len)?;
    let comp_len = *buf.get(off)? as usize;
    off = off.checked_add(1 + comp_len)?;
    let ext_len = u16::from_be_bytes([*buf.get(off)?, *buf.get(off + 1)?]) as usize;
    off = off.checked_add(2)?;
    let ext_end = off.checked_add(ext_len)?.min(buf.len());

    while off + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let elen = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        let body = off + 4;
        if body + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            // server_name_list: 2B list_len + 1B name_type(0) + 2B host_len + host
            if buf[body + 2] == 0x00 {
                let hlen = u16::from_be_bytes([buf[body + 3], buf[body + 4]]) as usize;
                let hstart = body + 5;
                if hlen > 0 && hstart + hlen <= body + elen {
                    return Some((hstart, hstart + hlen));
                }
            }
        }
        off = body + elen;
    }
    None
}

/// Async stream wrapper that splits only the initial TLS ClientHello write across TCP segments,
/// then switches to zero-overhead pass-through as soon as the server sends its first byte.
pub struct FragmentingStream<S> {
    inner: S,
    cfg: FragmentConfig,
    active: bool,
    first_write: bool,
    delay: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> FragmentingStream<S> {
    pub fn new(inner: S, cfg: FragmentConfig) -> Self {
        Self {
            inner,
            active: cfg.enabled,
            cfg,
            first_write: true,
            delay: None,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragmentingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        me.active = false;
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if !me.active || buf.is_empty() {
            return Pin::new(&mut me.inner).poll_write(cx, buf);
        }
        if let Some(sleep) = me.delay.as_mut() {
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => me.delay = None,
                Poll::Pending => return Poll::Pending,
            }
        }
        let split_len = if me.first_write && me.cfg.split_sni {
            locate_client_hello_sni(buf)
                .map(|(s, e)| s + (e - s) / 2)
                .filter(|&p| p > 0 && p < buf.len())
                .unwrap_or_else(|| me.cfg.pick_len(buf.len()))
        } else {
            me.cfg.pick_len(buf.len())
        };
        match Pin::new(&mut me.inner).poll_write(cx, &buf[..split_len]) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    me.first_write = false;
                    let d = me.cfg.pick_delay();
                    if !d.is_zero() {
                        me.delay = Some(Box::pin(tokio::time::sleep(d)));
                    }
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Minimal DER TLV step returning `(tag, full_tlv_slice, value_slice, rest_slice)`.
fn der_next(input: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let tag = *input.first()?;
    let b1 = *input.get(1)?;
    let (len, hdr_len) = if (b1 & 0x80) == 0 {
        (b1 as usize, 2usize)
    } else {
        let count = (b1 & 0x7F) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return None;
        }
        let mut l = 0usize;
        for &b in &input[2..2 + count] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + count)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[..end], &input[hdr_len..end], &input[end..]))
}

/// Extract raw DER-encoded `SubjectPublicKeyInfo` from a DER X.509 certificate.
pub fn extract_cert_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let (tag, _, cert_seq, _) = der_next(cert_der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, _, mut tbs, _) = der_next(cert_seq)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version
    if tbs.first() == Some(&0xA0) {
        let (_, _, _, rest) = der_next(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject (5 fields)
    for _ in 0..5 {
        let (_, _, _, rest) = der_next(tbs)?;
        tbs = rest;
    }
    // Next field is subjectPublicKeyInfo (SEQUENCE)
    let (spki_tag, spki_full, _, _) = der_next(tbs)?;
    if spki_tag == 0x30 {
        Some(spki_full)
    } else {
        None
    }
}

/// Compute SHA-256 of an X.509 certificate's `SubjectPublicKeyInfo` DER bytes.
pub fn cert_spki_sha256(cert_der: &[u8]) -> Option<[u8; 32]> {
    let spki = extract_cert_spki_der(cert_der)?;
    let mut h = Sha256::new();
    h.update(spki);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Some(out)
}

/// Compute SHA-256 of a raw SPKI DER blob.
pub fn spki_sha256(spki_der: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(spki_der);
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

/// Custom rustls ServerCertVerifier for Cloudflare MASQUE gateways:
/// accepts certificates whose SPKI SHA-256 matches Cloudflare's known MASQUE pins (or dynamic
/// `endpoint_pub_key` pin from WARP API), or optionally validates against WebPKI roots.
#[derive(Debug)]
struct MasquePinVerifier {
    pins: Vec<[u8; 32]>,
    insecure: bool,
    provider: Arc<rustls::crypto::CryptoProvider>,
    webpki: Arc<dyn ServerCertVerifier>,
}

impl MasquePinVerifier {
    fn new(extra_pins: Vec<[u8; 32]>, insecure: bool) -> Result<Self> {
        let provider = Arc::new(ring_provider());
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::clone(&provider),
        )
        .build()
        .map_err(|e| anyhow!("webpki verifier build failed: {e}"))?;
        let mut pins: Vec<[u8; 32]> = CF_MASQUE_SPKI_PINS.to_vec();
        for p in extra_pins {
            if !pins.contains(&p) {
                pins.push(p);
            }
        }
        Ok(Self {
            pins,
            insecure,
            provider,
            webpki,
        })
    }
}

impl ServerCertVerifier for MasquePinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, TlsError> {
        if self.insecure {
            return Ok(ServerCertVerified::assertion());
        }
        if let Some(hash) = cert_spki_sha256(end_entity.as_ref()) {
            if self.pins.iter().any(|p| *p == hash) {
                return Ok(ServerCertVerified::assertion());
            }
        }
        // Fallback: if Cloudflare presents a CA-signed cert matching the SNI or cloudflareaccess.com
        if self
            .webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .is_ok()
        {
            return Ok(ServerCertVerified::assertion());
        }
        if let Ok(cf_name) = ServerName::try_from("cloudflareaccess.com") {
            if self
                .webpki
                .verify_server_cert(end_entity, intermediates, &cf_name, ocsp_response, now)
                .is_ok()
            {
                return Ok(ServerCertVerified::assertion());
            }
        }
        Err(TlsError::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Generated ECDSA P-256 keypair + self-signed X.509 certificate for Cloudflare WARP MASQUE mTLS.
#[derive(Debug, Clone)]
pub struct GeneratedMasqueCert {
    pub key_pem: String,
    pub cert_pem: String,
    pub spki_der: Vec<u8>,
}

/// Encode DER bytes as a standard 64-column PEM block.
pub fn encode_pem_der(label: &str, der: &[u8]) -> String {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let b64 = B64.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Generate a fresh ECDSA P-256 (`secp256r1`) keypair and 365-day self-signed X.509 cert (100% pure Rust).
pub fn generate_masque_cert() -> Result<GeneratedMasqueCert> {
    let secret = p256::SecretKey::random(&mut OsRng);
    let pkcs8_der = secret
        .to_pkcs8_der()
        .map_err(|e| anyhow!("p256 pkcs8 der encode failed: {e}"))?;
    let pkcs8_pem = encode_pem_der("PRIVATE KEY", pkcs8_der.as_bytes());
    let spki_doc = secret
        .public_key()
        .to_public_key_der()
        .map_err(|e| anyhow!("p256 spki der encode failed: {e}"))?;

    let pk_der = PrivatePkcs8KeyDer::from(pkcs8_der.as_bytes().to_vec());
    let rcgen_kp = KeyPair::from_pkcs8_der_and_sign_algo(&pk_der, &rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| anyhow!("rcgen keypair import failed: {e}"))?;
    let mut params = CertificateParams::default();
    params.distinguished_name = DistinguishedName::new();
    let now = SystemTime::now();
    let not_before = now.checked_sub(Duration::from_secs(3600)).unwrap_or(now);
    let not_after = now + Duration::from_secs(365 * 24 * 3600);
    params.not_before = not_before.into();
    params.not_after = not_after.into();

    let cert = params
        .self_signed(&rcgen_kp)
        .map_err(|e| anyhow!("self-signed MASQUE cert generation failed: {e}"))?;
    let cert_pem = encode_pem_der("CERTIFICATE", cert.der().as_ref());

    Ok(GeneratedMasqueCert {
        key_pem: pkcs8_pem,
        cert_pem,
        spki_der: spki_doc.as_bytes().to_vec(),
    })
}

/// Decode the first PEM block of a PEM-encoded cert/key into raw DER bytes.
pub fn decode_pem_der(pem: &str) -> Result<Vec<u8>> {
    use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
    let mut body = String::new();
    let mut inside = false;
    for line in pem.lines() {
        let t = line.trim();
        if t.starts_with("-----BEGIN ") {
            inside = true;
            continue;
        }
        if t.starts_with("-----END ") {
            break;
        }
        if inside {
            body.push_str(t);
        }
    }
    if body.is_empty() {
        return Err(anyhow!("empty or malformed PEM block"));
    }
    B64.decode(body.as_bytes())
        .context("failed to base64-decode PEM body")
}

/// Build a `rustls::ClientConfig` for Cloudflare MASQUE (mTLS P-256 client cert + SPKI pin verification).
pub fn build_masque_tls_config(
    cert_pem: &str,
    key_pem: &str,
    alpns: &[&[u8]],
    extra_pins: Vec<[u8; 32]>,
    insecure: bool,
) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let cert_der = CertificateDer::from(decode_pem_der(cert_pem)?);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(decode_pem_der(key_pem)?));
    let verifier = Arc::new(MasquePinVerifier::new(extra_pins, insecure)?);

    let provider = Arc::new(ring_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("tls protocol version config failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![cert_der], key_der)
        .map_err(|e| anyhow!("masque mTLS client cert config failed: {e}"))?;
    cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// Build a standard WebPKI `rustls::ClientConfig` (bundled Mozilla roots — works on Termux & static musl!).
pub fn build_webpki_tls_config(alpns: &[&[u8]], insecure: bool) -> Result<Arc<ClientConfig>> {
    ensure_crypto_provider();
    let provider = Arc::new(ring_provider());
    let mut cfg = if insecure {
        let verifier = Arc::new(MasquePinVerifier::new(Vec::new(), true)?);
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("tls version config failed: {e}"))?
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| anyhow!("tls version config failed: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// Resolve a hostname to IP addresses, falling back to pure-Rust direct UDP DNS (`1.1.1.1` / `8.8.8.8`)
/// when OS DNS fails (fixes Termux and static-musl Linux environments lacking `/etc/resolv.conf`).
pub async fn resolve_host_resilient(host: &str, port: u16) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Ok(Ok(iter)) =
        tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host, port))).await
    {
        let list: Vec<SocketAddr> = iter.collect();
        if !list.is_empty() {
            return Ok(list);
        }
    }
    // Fallback: direct UDP DNS query over 1.1.1.1 / 1.0.0.1 / 8.8.8.8 (no /etc/resolv.conf required)
    let resolvers = [
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(1, 0, 0, 1),
        Ipv4Addr::new(8, 8, 8, 8),
    ];
    for resolver in resolvers {
        let tx_id = (OsRng.next_u64() as u16).max(1);
        let Ok(query) = build_dns_query_a(tx_id, host) else {
            break;
        };
        let target = SocketAddr::new(IpAddr::V4(resolver), 53);
        let Ok(sock) = crate::sysprofile::bind_tokio_udp_for(target) else {
            continue;
        };
        if sock.connect(target).await.is_err() || sock.send(&query).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(2), sock.recv(&mut buf)).await {
            if let Some(ip) = parse_dns_response_a(&buf[..n], tx_id) {
                return Ok(vec![SocketAddr::new(IpAddr::V4(ip), port)]);
            }
        }
    }
    Err(anyhow!("failed to resolve host '{host}' (system + fallback DNS)"))
}

/// Parsed upstream SOCKS5 proxy specification (`socks5://[user:pass@]host:port`).
#[derive(Debug, Clone)]
pub struct UpstreamSocks {
    pub addr: SocketAddr,
    pub auth: Option<(String, String)>,
}

impl UpstreamSocks {
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        let rest = trimmed
            .strip_prefix("socks5h://")
            .or_else(|| trimmed.strip_prefix("socks5://"))
            .or_else(|| trimmed.strip_prefix("socks://"))
            .unwrap_or(trimmed);
        let rest = rest.trim_end_matches('/');
        let (auth, hostport) = if let Some((cred, hp)) = rest.rsplit_once('@') {
            let (u, p) = cred.split_once(':').unwrap_or((cred, ""));
            (Some((u.to_string(), p.to_string())), hp)
        } else {
            (None, rest)
        };
        let addr: SocketAddr = hostport
            .parse()
            .with_context(|| format!("invalid upstream SOCKS5 address '{raw}' (expected ip:port)"))?;
        Ok(Self { addr, auth })
    }

    /// Connect to `target_host:target_port` through this SOCKS5 proxy (RFC 1928).
    pub async fn connect(&self, target_host: &str, target_port: u16) -> Result<TcpStream> {
        let mut stream = tcp_connect_marked(self.addr)
            .await
            .with_context(|| format!("connect to upstream SOCKS5 {}", self.addr))?;

        if let Some((ref user, ref pass)) = self.auth {
            stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
            let mut rep = [0u8; 2];
            stream.read_exact(&mut rep).await?;
            if rep[0] != 0x05 {
                return Err(anyhow!("invalid upstream SOCKS5 greeting"));
            }
            if rep[1] == 0x02 {
                let u = user.as_bytes();
                let p = pass.as_bytes();
                let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
                auth_req.push(0x01);
                auth_req.push(u.len().min(255) as u8);
                auth_req.extend_from_slice(&u[..u.len().min(255)]);
                auth_req.push(p.len().min(255) as u8);
                auth_req.extend_from_slice(&p[..p.len().min(255)]);
                stream.write_all(&auth_req).await?;
                let mut a_rep = [0u8; 2];
                stream.read_exact(&mut a_rep).await?;
                if a_rep[1] != 0x00 {
                    return Err(anyhow!("upstream SOCKS5 auth rejected"));
                }
            } else if rep[1] != 0x00 {
                return Err(anyhow!("upstream SOCKS5 unsupported auth method {}", rep[1]));
            }
        } else {
            stream.write_all(&[0x05, 0x01, 0x00]).await?;
            let mut rep = [0u8; 2];
            stream.read_exact(&mut rep).await?;
            if rep != [0x05, 0x00] {
                return Err(anyhow!("upstream SOCKS5 rejected NO_AUTH: {rep:?}"));
            }
        }

        let mut req = Vec::with_capacity(target_host.len() + 10);
        req.extend_from_slice(&[0x05, 0x01, 0x00]);
        let clean = target_host.trim_matches(['[', ']']);
        if let Ok(ip) = clean.parse::<IpAddr>() {
            match ip {
                IpAddr::V4(v4) => {
                    req.push(0x01);
                    req.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    req.push(0x04);
                    req.extend_from_slice(&v6.octets());
                }
            }
        } else {
            let hb = clean.as_bytes();
            if hb.len() > 255 {
                return Err(anyhow!("SOCKS5 target hostname too long"));
            }
            req.push(0x03);
            req.push(hb.len() as u8);
            req.extend_from_slice(hb);
        }
        req.extend_from_slice(&target_port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(anyhow!("upstream SOCKS5 CONNECT failed (rep={})", hdr[1]));
        }
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut l = [0u8; 1];
                stream.read_exact(&mut l).await?;
                let mut skip = vec![0u8; l[0] as usize + 2];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            other => return Err(anyhow!("upstream SOCKS5 invalid reply ATYP {other}")),
        }
        Ok(stream)
    }
}

/// Dial TCP directly (with `SO_MARK` + resilient DNS) or via an optional upstream SOCKS5 proxy.
pub async fn dial_tcp_or_socks5(
    host: &str,
    port: u16,
    upstream: Option<&UpstreamSocks>,
    timeout: Duration,
) -> Result<TcpStream> {
    if let Some(proxy) = upstream {
        return tokio::time::timeout(timeout, proxy.connect(host, port))
            .await
            .map_err(|_| anyhow!("upstream SOCKS5 connect timeout to {host}:{port}"))?;
    }
    let addrs = resolve_host_resilient(host, port).await?;
    let mut last_err = None;
    for addr in addrs {
        match tokio::time::timeout(timeout, tcp_connect_marked(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last_err = Some(anyhow!("connect {addr}: {e}")),
            Err(_) => last_err = Some(anyhow!("connect {addr}: timeout")),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("no reachable address for {host}:{port}")))
}

pub struct SimpleHttpResponse {
    pub status: u16,
    pub retry_after_secs: Option<u64>,
    pub body: Vec<u8>,
}

/// Perform a single pure-Rust HTTPS/1.1 request with decoupled `connect_target`, TLS `sni`,
/// HTTP `host`, optional ClientHello fragmentation, and optional upstream SOCKS5 proxy.
#[allow(clippy::too_many_arguments)]
pub async fn https_request(
    method: &str,
    connect_target: &str,
    port: u16,
    sni: &str,
    http_host: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    fragment: FragmentConfig,
    upstream: Option<&UpstreamSocks>,
    insecure: bool,
    timeout: Duration,
) -> Result<SimpleHttpResponse> {
    tokio::time::timeout(timeout, async {
        let tcp = dial_tcp_or_socks5(connect_target, port, upstream, timeout).await?;
        let tls_cfg = build_webpki_tls_config(&[b"http/1.1"], insecure)?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| anyhow!("invalid TLS SNI '{sni}'"))?;
        let frag_stream = FragmentingStream::new(tcp, fragment);
        let mut tls = connector
            .connect(server_name, frag_stream)
            .await
            .with_context(|| format!("TLS handshake to {connect_target}:{port} (sni={sni})"))?;

        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {http_host}\r\nConnection: close\r\n"
        );
        for (k, v) in headers {
            req.push_str(k);
            req.push_str(": ");
            req.push_str(v);
            req.push_str("\r\n");
        }
        if let Some(b) = body {
            req.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        req.push_str("\r\n");
        tls.write_all(req.as_bytes()).await?;
        if let Some(b) = body {
            tls.write_all(b).await?;
        }
        tls.flush().await?;

        let mut raw = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        loop {
            match tls.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    raw.extend_from_slice(&chunk[..n]);
                    if raw.len() > 512 * 1024 {
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw.is_empty() => break,
                Err(e) => return Err(anyhow!("HTTPS read error: {e}")),
            }
        }
        parse_http1_response(&raw)
    })
    .await
    .map_err(|_| anyhow!("HTTPS request timeout ({http_host}{path})"))?
}

fn parse_http1_response(raw: &[u8]) -> Result<SimpleHttpResponse> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("malformed HTTP response (missing header separator)"))?;
    let head = std::str::from_utf8(&raw[..sep]).context("non-UTF8 HTTP response headers")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP response"))?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid HTTP status line: {status_line}"))?;

    let mut chunked = false;
    let mut retry_after_secs = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if k.eq_ignore_ascii_case("retry-after") {
                retry_after_secs = v.trim().parse::<u64>().ok();
            }
        }
    }
    let body_raw = &raw[sep + 4..];
    let body = if chunked {
        decode_chunked(body_raw)
    } else {
        body_raw.to_vec()
    };
    Ok(SimpleHttpResponse {
        status,
        retry_after_secs,
        body,
    })
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = std::str::from_utf8(&data[..pos]).unwrap_or("").trim();
        let hex_only = size_str.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex_only, 16) else {
            break;
        };
        data = &data[pos + 2..];
        if len == 0 || len > data.len() {
            break;
        }
        out.extend_from_slice(&data[..len]);
        data = &data[len..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_masque_cert_produces_valid_spki_and_cert_match() {
        let gen = generate_masque_cert().unwrap();
        let cert_der = decode_pem_der(&gen.cert_pem).unwrap();
        let key_der = decode_pem_der(&gen.key_pem).unwrap();
        assert!(!key_der.is_empty());
        let extracted_spki = extract_cert_spki_der(&cert_der).expect("spki extracted");
        assert_eq!(extracted_spki, gen.spki_der.as_slice());
        assert_eq!(
            cert_spki_sha256(&cert_der).unwrap(),
            spki_sha256(&gen.spki_der)
        );
    }

    #[test]
    fn locate_sni_finds_exact_hostname_range() {
        let host = "api.cloudflareclient.com";
        let mut sni = vec![0x00];
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host.as_bytes());
        let mut list = (sni.len() as u16).to_be_bytes().to_vec();
        list.extend_from_slice(&sni);
        let mut ext = vec![0x00, 0x00];
        ext.extend_from_slice(&(list.len() as u16).to_be_bytes());
        ext.extend_from_slice(&list);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        let (s, e) = locate_client_hello_sni(&rec).unwrap();
        assert_eq!(&rec[s..e], host.as_bytes());
    }

    #[test]
    fn chunked_decoder_reassembles_body() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let parsed = parse_http1_response(raw).unwrap();
        assert_eq!(parsed.status, 200);
        assert_eq!(parsed.body, b"hello world");
    }
}
