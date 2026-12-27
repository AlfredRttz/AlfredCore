use crate::crypto::generate_keypair;
use crate::obfuscate::random_jitter_ms;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;

const WARP_REG_URL: &str = "https://api.cloudflareclient.com/v0a2158/reg";
const IDENTITY_FILE: &str = "wg.json";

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
}

impl WarpIdentity {
    pub fn is_valid(&self) -> bool {
        let priv_ok = B64.decode(self.private_key.trim()).map(|b| b.len() == 32).unwrap_or(false);
        let peer_ok = B64.decode(self.peer_public_key.trim()).map(|b| b.len() == 32).unwrap_or(false);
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

    /// Write identity JSON atomically with owner-only permissions on Unix so crashes cannot corrupt it.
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

/// Load existing WARP identity from `work_dir/wg.json`, or register a fresh X25519 identity.
pub async fn ensure_identity(work_dir: &Path) -> Result<WarpIdentity> {
    ensure_identity_at(work_dir, IDENTITY_FILE).await
}

/// Load or register a WARP identity at a specific filename (used for WARP-in-WARP `wg_inner.json`).
pub async fn ensure_identity_at(work_dir: &Path, filename: &str) -> Result<WarpIdentity> {
    if let Some(existing) = WarpIdentity::load_named(work_dir, filename) {
        return Ok(existing);
    }

    let kp = generate_keypair();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("okhttp/3.12.1")
        .build()?;

    let payload = json!({
        "key": kp.public_key_b64(),
        "install_id": "",
        "fcm_token": "",
        "tos": "2026-01-01T00:00:00.000+00:00",
        "model": "Android",
        "type": "Android",
        "locale": "en_US",
    });

    let mut last_err: Option<anyhow::Error> = None;
    let mut reg_json: Option<Value> = None;
    let mut next_delay_ms: Option<u64> = None;
    for (idx, default_delay_ms) in [0u64, 500, 1200].into_iter().enumerate() {
        let wait_ms = next_delay_ms.take().unwrap_or(default_delay_ms);
        if wait_ms > 0 {
            tokio::time::sleep(Duration::from_millis(wait_ms + random_jitter_ms(0, 200))).await;
        }
        match client
            .post(WARP_REG_URL)
            .header("CF-Client-Version", "a-6.11-2223")
            .json(&payload)
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.json::<Value>().await {
                Ok(v) => {
                    reg_json = Some(v);
                    break;
                }
                Err(err) => {
                    last_err = Some(anyhow::Error::from(err).context("invalid JSON from WARP registration"));
                }
            },
            Ok(resp) => {
                let code = resp.status();
                if code.as_u16() == 429 {
                    if let Some(ra) = resp
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                    {
                        next_delay_ms = Some((ra.min(10)) * 1000);
                    }
                }
                let body = resp.text().await.unwrap_or_default();
                let err = anyhow!(
                    "WARP registration HTTP {code}: {}",
                    body.chars().take(200).collect::<String>()
                );
                if code.is_client_error() && code.as_u16() != 429 {
                    return Err(err);
                }
                eprintln!("[alfredcore/warp] registration attempt {} failed ({code}); retrying", idx + 1);
                last_err = Some(err);
            }
            Err(err) => {
                eprintln!("[alfredcore/warp] registration attempt {} network error; retrying", idx + 1);
                last_err = Some(anyhow::Error::from(err).context("WARP registration request failed"));
            }
        }
    }

    let v = match reg_json {
        Some(v) => v,
        None => return Err(last_err.unwrap_or_else(|| anyhow!("WARP registration failed"))),
    };
    let device_id = v.get("id").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let token = v.get("token").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    let cfg = v.get("config").ok_or_else(|| anyhow!("missing 'config' in WARP response"))?;

    let client_id = cfg.get("client_id").and_then(|x| x.as_str()).unwrap_or_default();
    let peer = cfg.get("peers").and_then(|x| x.as_array()).and_then(|a| a.first());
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
    let ipv6 = addrs.and_then(|a| a.get("v6")).and_then(|x| x.as_str()).unwrap_or_default().to_string();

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
    };
    identity.save_named(work_dir, filename)?;
    Ok(identity)
}

trait KpExt {
    fn public_key_b64(&self) -> &str;
}

impl KpExt for crate::crypto::WireGuardKeypair {
    fn public_key_b64(&self) -> &str {
        &self.public_b64
    }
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
        };
        assert!(!bad.is_valid());
    }
}
