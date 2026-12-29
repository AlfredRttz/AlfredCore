//! Resilient Cloudflare WARP identity management (WireGuard X25519 + MASQUE ECDSA P-256).
//!
//! Designed to register reliably even on censored networks and Android/Termux without `/etc/resolv.conf`:
//! - Rotates across `api.devices.cloudflare.com`, `api.cloudflareclient.com`, and direct Cloudflare edge IPs
//!   (`104.24.4.6`, `104.18.0.6`) with automatic TLS ClientHello SNI fragmentation retry.
//! - Uses bundled WebPKI roots (never fails due to missing OS CA certs on Termux or static musl).
//! - Supports registering an inner identity through an active local SOCKS5 tunnel (`--wow`/`--gool`/`--mim`).

use crate::crypto::generate_keypair;
use crate::obfuscate::random_jitter_ms;
use crate::tls_util::{
    decode_pem_der, generate_masque_cert, https_request, spki_sha256, FragmentConfig, UpstreamSocks,
};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const API_VERSION: &str = "v0a4471";
const API_HOST_PRIMARY: &str = "api.devices.cloudflare.com";
const API_HOST_FALLBACK: &str = "api.cloudflareclient.com";
const API_FRONT_EDGES: &[&str] = &["104.24.4.6", "104.18.0.6"];
const IDENTITY_FILE: &str = "wg.json";
const MASQUE_CERT_MAX_AGE_SECS: u64 = 300 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WarpIdentity {
    pub device_id: String,
    pub token: String,
    pub private_key: String,
    pub public_key: String,
    pub peer_public_key: String,
    pub ipv4: String,
    pub ipv6: String,
    pub endpoint: String,
    pub reserved: [u8; 3],
    /// Optional enrolled ECDSA P-256 self-signed client cert PEM (for MASQUE H2/H3 mTLS).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub masque_cert_pem: String,
    /// Optional enrolled ECDSA P-256 PKCS#8 private key PEM (for MASQUE H2/H3 mTLS).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub masque_key_pem: String,
    /// Unix epoch seconds when `masque_cert_pem` was issued.
    #[serde(default)]
    pub masque_cert_issued_at: u64,
    /// Optional server SPKI pin (base64 DER or PEM) returned during MASQUE enrollment.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub masque_endpoint_pub_key: String,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn random_serial_hex() -> String {
    let mut b = [0u8; 8];
    OsRng.fill_bytes(&mut b);
    let mut s = String::with_capacity(16);
    for byte in b {
        use std::fmt::Write;
        let _ = write!(&mut s, "{byte:02x}");
    }
    s
}

impl WarpIdentity {
    pub fn is_valid(&self) -> bool {
        let priv_ok = B64
            .decode(self.private_key.trim())
            .map(|b| b.len() == 32)
            .unwrap_or(false);
        let peer_ok = B64
            .decode(self.peer_public_key.trim())
            .map(|b| b.len() == 32)
            .unwrap_or(false);
        let ip_ok = self
            .ipv4
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .parse::<Ipv4Addr>()
            .is_ok();
        priv_ok && peer_ok && ip_ok
    }

    pub fn has_usable_masque_cert(&self) -> bool {
        if self.masque_cert_pem.trim().is_empty() || self.masque_key_pem.trim().is_empty() {
            return false;
        }
        if self.masque_cert_issued_at > 0
            && unix_now().saturating_sub(self.masque_cert_issued_at) >= MASQUE_CERT_MAX_AGE_SECS
        {
            return false;
        }
        decode_pem_der(&self.masque_cert_pem).is_ok() && decode_pem_der(&self.masque_key_pem).is_ok()
    }

    /// Return extra SPKI SHA-256 pin derived from `masque_endpoint_pub_key` if present.
    pub fn extra_masque_pins(&self) -> Vec<[u8; 32]> {
        let raw = self.masque_endpoint_pub_key.trim();
        if raw.is_empty() {
            return Vec::new();
        }
        if raw.contains("BEGIN PUBLIC KEY") {
            if let Ok(der) = decode_pem_der(raw) {
                return vec![spki_sha256(&der)];
            }
        }
        if let Ok(der) = B64.decode(raw.as_bytes()) {
            if !der.is_empty() {
                return vec![spki_sha256(&der)];
            }
        }
        Vec::new()
    }

    pub fn load_named(work_dir: &Path, filename: &str) -> Option<Self> {
        let path = work_dir.join(filename);
        let parsed: Self = std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())?;
        if parsed.is_valid() {
            Some(parsed)
        } else {
            eprintln!("[alfredcore] ignoring corrupt or incomplete {}", path.display());
            None
        }
    }

    pub fn load(work_dir: &Path) -> Option<Self> {
        Self::load_named(work_dir, IDENTITY_FILE)
    }

    /// Write identity JSON atomically with owner-only `0600` permissions on Unix.
    pub fn save_named(&self, work_dir: &Path, filename: &str) -> Result<()> {
        std::fs::create_dir_all(work_dir)
            .with_context(|| format!("cannot create --work-dir '{}'", work_dir.display()))?;
        let path = work_dir.join(filename);
        let tmp = work_dir.join(format!("{filename}.tmp"));
        std::fs::write(&tmp, serde_json::to_string_pretty(self)?)
            .with_context(|| format!("cannot write '{}' (pass a writable --work-dir)", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
        }
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    pub fn save(&self, work_dir: &Path) -> Result<()> {
        self.save_named(work_dir, IDENTITY_FILE)
    }

    /// Decode Cloudflare's base64 `client_id` into the 3-byte WireGuard reserved header.
    pub fn parse_reserved(client_id_b64: &str) -> [u8; 3] {
        match B64.decode(client_id_b64) {
            Ok(b) if b.len() >= 3 => [b[0], b[1], b[2]],
            _ => [0, 0, 0],
        }
    }
}

struct ApiRoute {
    connect_target: &'static str,
    sni: &'static str,
    http_host: &'static str,
    fragment: bool,
}

fn api_routes(default_frag: bool) -> Vec<ApiRoute> {
    vec![
        ApiRoute {
            connect_target: API_HOST_PRIMARY,
            sni: API_HOST_PRIMARY,
            http_host: API_HOST_PRIMARY,
            fragment: default_frag,
        },
        ApiRoute {
            connect_target: API_HOST_FALLBACK,
            sni: API_HOST_FALLBACK,
            http_host: API_HOST_FALLBACK,
            fragment: default_frag,
        },
        // Automatic TLS ClientHello SNI fragmentation against Iranian DPI resets
        ApiRoute {
            connect_target: API_FRONT_EDGES[0],
            sni: API_HOST_PRIMARY,
            http_host: API_HOST_PRIMARY,
            fragment: true,
        },
        ApiRoute {
            connect_target: API_FRONT_EDGES[1],
            sni: API_HOST_FALLBACK,
            http_host: API_HOST_FALLBACK,
            fragment: true,
        },
    ]
}

async fn warp_api_json(
    method: &str,
    path: &str,
    payload: &Value,
    bearer: Option<&str>,
    frag_cfg: FragmentConfig,
    upstream: Option<&UpstreamSocks>,
    insecure: bool,
) -> Result<Value> {
    let body_bytes = serde_json::to_vec(payload)?;
    let routes = api_routes(frag_cfg.enabled);
    let mut last_err: Option<anyhow::Error> = None;

    for (idx, route) in routes.iter().enumerate() {
        if idx > 0 {
            tokio::time::sleep(Duration::from_millis(300 + random_jitter_ms(0, 250))).await;
        }
        let auth_hdr = bearer.map(|t| format!("Bearer {t}"));
        let mut headers: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json; charset=UTF-8"),
            ("Accept", "application/json"),
            ("User-Agent", "WARP for Android"),
            ("CF-Client-Version", "a-6.35-4471"),
        ];
        if let Some(ref a) = auth_hdr {
            headers.push(("Authorization", a.as_str()));
        }
        let route_frag = if route.fragment {
            frag_cfg.forced()
        } else {
            frag_cfg
        };
        match https_request(
            method,
            route.connect_target,
            443,
            route.sni,
            route.http_host,
            path,
            &headers,
            Some(&body_bytes),
            route_frag,
            upstream,
            insecure,
            Duration::from_secs(15),
        )
        .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {
                let parsed: Value = serde_json::from_slice(&resp.body)
                    .context("invalid JSON in WARP API response")?;
                return Ok(parsed);
            }
            Ok(resp) => {
                let snippet = String::from_utf8_lossy(&resp.body);
                let short: String = snippet.chars().take(180).collect();
                if resp.status == 429 {
                    if let Some(ra) = resp.retry_after_secs {
                        let wait = ra.min(10);
                        tokio::time::sleep(Duration::from_secs(wait)).await;
                    }
                }
                eprintln!(
                    "[alfredcore/warp] API {} via {} returned HTTP {} ({short}); trying next route",
                    path, route.connect_target, resp.status
                );
                last_err = Some(anyhow!("WARP API HTTP {}: {short}", resp.status));
            }
            Err(err) => {
                eprintln!(
                    "[alfredcore/warp] API {} via {} failed ({err:#}); trying next route",
                    path, route.connect_target
                );
                last_err = Some(err);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("WARP API request failed on all routes")))
}

/// Load existing WARP identity from `work_dir/wg.json`, or register a fresh X25519 identity.
pub async fn ensure_identity(work_dir: &Path) -> Result<WarpIdentity> {
    ensure_identity_opts(work_dir, IDENTITY_FILE, FragmentConfig::disabled(), None, false).await
}

/// Load or register a WARP identity at a specific filename (used for WARP-in-WARP `wg_inner.json`).
pub async fn ensure_identity_at(work_dir: &Path, filename: &str) -> Result<WarpIdentity> {
    ensure_identity_opts(work_dir, filename, FragmentConfig::disabled(), None, false).await
}

/// Load or register a WARP identity with custom fragmentation, upstream SOCKS5 proxy, and TLS options.
pub async fn ensure_identity_opts(
    work_dir: &Path,
    filename: &str,
    frag_cfg: FragmentConfig,
    upstream: Option<&UpstreamSocks>,
    insecure: bool,
) -> Result<WarpIdentity> {
    if let Some(existing) = WarpIdentity::load_named(work_dir, filename) {
        return Ok(existing);
    }

    let kp = generate_keypair();
    let payload = json!({
        "key": kp.public_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": "2026-01-01T00:00:00.000+00:00",
        "model": "PC",
        "serial_number": random_serial_hex(),
        "os_version": "",
        "key_type": "curve25519",
        "tunnel_type": "wireguard",
        "locale": "en_US",
    });

    let path = format!("/{API_VERSION}/reg");
    let v = warp_api_json("POST", &path, &payload, None, frag_cfg, upstream, insecure).await?;
    let device_id = v
        .get("id")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    let token = v
        .get("token")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    let cfg = v
        .get("config")
        .ok_or_else(|| anyhow!("missing 'config' in WARP response"))?;

    let client_id = cfg
        .get("client_id")
        .and_then(|x| x.as_str())
        .unwrap_or_default();
    let peer = cfg
        .get("peers")
        .and_then(|x| x.as_array())
        .and_then(|a| a.first());
    let peer_public_key = peer
        .and_then(|p| p.get("public_key"))
        .and_then(|x| x.as_str())
        .unwrap_or("bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=")
        .to_string();
    let endpoint = peer
        .and_then(|p| p.get("endpoint"))
        .and_then(|e| e.get("host"))
        .and_then(|x| x.as_str())
        .unwrap_or("engage.cloudflareclient.com:2408")
        .to_string();
    let addrs = cfg.get("interface").and_then(|i| i.get("addresses"));
    let ipv4 = addrs
        .and_then(|a| a.get("v4"))
        .and_then(|x| x.as_str())
        .unwrap_or("172.16.0.2")
        .split('/')
        .next()
        .unwrap_or("172.16.0.2")
        .trim()
        .to_string();
    let ipv6 = addrs
        .and_then(|a| a.get("v6"))
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();

    // Best-effort enable WARP flag on the new device record.
    if !device_id.is_empty() && !token.is_empty() {
        let enable_path = format!("/{API_VERSION}/reg/{device_id}");
        let _ = warp_api_json(
            "PATCH",
            &enable_path,
            &json!({ "warp_enabled": true }),
            Some(&token),
            frag_cfg,
            upstream,
            insecure,
        )
        .await;
    }

    let identity = WarpIdentity {
        device_id,
        token,
        private_key: kp.private_b64,
        public_key: kp.public_b64,
        peer_public_key,
        ipv4,
        ipv6,
        endpoint,
        reserved: WarpIdentity::parse_reserved(client_id),
        masque_cert_pem: String::new(),
        masque_key_pem: String::new(),
        masque_cert_issued_at: 0,
        masque_endpoint_pub_key: String::new(),
    };
    identity.save_named(work_dir, filename)?;
    Ok(identity)
}

/// Ensure a WARP identity at `filename` (e.g. `masque.json` or `masque_inner.json`) exists AND has
/// an enrolled ECDSA P-256 (`secp256r1`) key + self-signed X.509 mTLS certificate registered with Cloudflare MASQUE.
pub async fn ensure_masque_identity_at(
    work_dir: &Path,
    filename: &str,
    frag_cfg: FragmentConfig,
    upstream: Option<&UpstreamSocks>,
    insecure: bool,
) -> Result<WarpIdentity> {
    let mut id = ensure_identity_opts(work_dir, filename, frag_cfg, upstream, insecure).await?;
    if id.has_usable_masque_cert() {
        return Ok(id);
    }
    if id.device_id.is_empty() || id.token.is_empty() {
        // Re-register fresh device if an older imported file lacked device_id/token.
        let _ = std::fs::remove_file(work_dir.join(filename));
        id = ensure_identity_opts(work_dir, filename, frag_cfg, upstream, insecure).await?;
    }

    eprintln!(
        "[alfredcore/masque] enrolling ECDSA P-256 mTLS key for device {} ({filename})...",
        id.device_id
    );
    let generated = generate_masque_cert()?;
    let enroll_path = format!("/{API_VERSION}/reg/{}", id.device_id);
    let body = json!({
        "key": B64.encode(&generated.spki_der),
        "key_type": "secp256r1",
        "tunnel_type": "masque",
    });

    let resp = warp_api_json(
        "PATCH",
        &enroll_path,
        &body,
        Some(&id.token),
        frag_cfg,
        upstream,
        insecure,
    )
    .await
    .context("Cloudflare MASQUE P-256 key enrollment failed")?;

    // Extract updated addresses and optional server endpoint public key if returned.
    if let Some(cfg) = resp.get("config") {
        if let Some(v4) = cfg
            .get("interface")
            .and_then(|i| i.get("addresses"))
            .and_then(|a| a.get("v4"))
            .and_then(|x| x.as_str())
        {
            let clean = v4.split('/').next().unwrap_or(v4).trim();
            if !clean.is_empty() {
                id.ipv4 = clean.to_string();
            }
        }
        if let Some(v6) = cfg
            .get("interface")
            .and_then(|i| i.get("addresses"))
            .and_then(|a| a.get("v6"))
            .and_then(|x| x.as_str())
        {
            if !v6.trim().is_empty() {
                id.ipv6 = v6.trim().to_string();
            }
        }
        if let Some(ep_key) = cfg
            .get("peers")
            .and_then(|p| p.as_array())
            .and_then(|a| a.first())
            .and_then(|p| p.get("public_key"))
            .and_then(|x| x.as_str())
        {
            if ep_key.contains("BEGIN PUBLIC KEY") || ep_key.len() > 60 {
                id.masque_endpoint_pub_key = ep_key.trim().to_string();
            }
        }
    }

    id.masque_cert_pem = generated.cert_pem;
    id.masque_key_pem = generated.key_pem;
    id.masque_cert_issued_at = unix_now();
    id.save_named(work_dir, filename)?;
    eprintln!(
        "[alfredcore/masque] mTLS enrollment complete: ipv4={} ipv6={}",
        id.ipv4,
        if id.ipv6.is_empty() { "none" } else { &id.ipv6 }
    );
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_decodes_three_bytes() {
        let encoded = B64.encode([42u8, 99u8, 7u8]);
        assert_eq!(WarpIdentity::parse_reserved(&encoded), [42, 99, 7]);
        assert_eq!(WarpIdentity::parse_reserved("bad"), [0, 0, 0]);
    }

    #[test]
    fn validation_rejects_bad_keys() {
        let bad = WarpIdentity {
            device_id: "x".into(),
            token: "t".into(),
            private_key: "short".into(),
            public_key: "short".into(),
            peer_public_key: "short".into(),
            ipv4: "".into(),
            ipv6: "".into(),
            endpoint: "".into(),
            reserved: [0, 0, 0],
            masque_cert_pem: String::new(),
            masque_key_pem: String::new(),
            masque_cert_issued_at: 0,
            masque_endpoint_pub_key: String::new(),
        };
        assert!(!bad.is_valid());
        assert!(!bad.has_usable_masque_cert());
    }
}
