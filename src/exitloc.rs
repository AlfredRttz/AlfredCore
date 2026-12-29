//! Exit-country verification & enforcement via Cloudflare `/cdn-cgi/trace`.
//!
//! Supports allow-lists (`DE,NL,GB`), deny-lists (`!IR,AZ,RU`), one-shot exit reporting,
//! and periodic background enforcement that triggers automatic tunnel rotation on policy drift.

use crate::netstack::TunnelRequest;
use crate::tls_util::UpstreamSocks;
use anyhow::{anyhow, Result};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

const TRACE_HOST: &str = "www.cloudflare.com";
const TRACE_PATH: &str = "/cdn-cgi/trace";
const TRACE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
pub struct ExitPolicy {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub check_interval: Duration,
}

impl ExitPolicy {
    pub fn parse(raw: &str, interval_secs: u64) -> Option<Self> {
        let s = raw.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("any") || s.eq_ignore_ascii_case("off") {
            return None;
        }
        let negated = s.trim_start_matches('=').starts_with('!');
        let clean = s
            .trim_start_matches('!')
            .trim_start_matches('=')
            .trim_start_matches('!');
        let codes: Vec<String> = clean
            .split(',')
            .map(|c| c.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
            .collect();
        if codes.is_empty() {
            return None;
        }
        let (allow, deny) = if negated {
            (Vec::new(), codes)
        } else {
            (codes, Vec::new())
        };
        Some(Self {
            allow,
            deny,
            check_interval: Duration::from_secs(interval_secs.clamp(10, 86_400)),
        })
    }

    pub fn accepts(&self, country: &str) -> bool {
        let cc = country.trim().to_ascii_uppercase();
        if self.deny.contains(&cc) {
            return false;
        }
        self.allow.is_empty() || self.allow.contains(&cc)
    }

    pub fn describe(&self) -> String {
        if self.deny.is_empty() {
            format!("allow=[{}]", self.allow.join(","))
        } else {
            format!("deny=[{}]", self.deny.join(","))
        }
    }
}

#[derive(Debug, Clone)]
pub struct ExitInfo {
    pub ip: Option<String>,
    pub country: Option<String>,
    pub colo: Option<String>,
    pub warp_on: bool,
    pub rtt_ms: u64,
}

impl ExitInfo {
    pub fn parse(body: &str, rtt_ms: u64) -> Self {
        let get = |k: &str| -> Option<String> {
            let pfx = format!("{k}=");
            body.lines()
                .find_map(|l| l.strip_prefix(&pfx))
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            ip: get("ip"),
            country: get("loc").map(|c| c.to_ascii_uppercase()),
            colo: get("colo"),
            warp_on: get("warp").as_deref() == Some("on"),
            rtt_ms,
        }
    }

    pub fn summary(&self) -> String {
        let ip = self.ip.as_deref().unwrap_or("?");
        let cc = self.country.as_deref().unwrap_or("??");
        let colo = self.colo.as_deref().unwrap_or("?");
        let warp = if self.warp_on { "warp=on" } else { "warp=off" };
        format!("ip={ip} loc={cc} colo={colo} rtt={}ms {warp}", self.rtt_ms)
    }
}

/// Query `/cdn-cgi/trace` directly through the live `smoltcp` tunnel stack.
pub async fn probe_exit_via_stack(
    dialer: &mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
) -> Result<ExitInfo> {
    tokio::time::timeout(TRACE_TIMEOUT, async {
        let started = Instant::now();
        // Resolve www.cloudflare.com via tunnel DNS (fallback to 1.1.1.1 which also serves /cdn-cgi/trace)
        let target_ip = {
            let (tx, rx) = oneshot::channel();
            if dialer
                .send(TunnelRequest::ResolveA {
                    domain: TRACE_HOST.to_string(),
                    dns_server,
                    reply: tx,
                })
                .await
                .is_ok()
            {
                match tokio::time::timeout(Duration::from_secs(4), rx).await {
                    Ok(Ok(Ok(ip))) => ip,
                    _ => Ipv4Addr::new(1, 1, 1, 1),
                }
            } else {
                Ipv4Addr::new(1, 1, 1, 1)
            }
        };

        let (tx, rx) = oneshot::channel();
        dialer
            .send(TunnelRequest::DialTcp {
                target: IpAddr::V4(target_ip),
                port: 80,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow!("netstack dialer closed"))?;
        let mut stream = rx.await.map_err(|_| anyhow!("trace dial dropped"))??;
        let req = format!(
            "GET {TRACE_PATH} HTTP/1.1\r\nHost: {TRACE_HOST}\r\nConnection: close\r\nUser-Agent: alfredcore\r\n\r\n"
        );
        stream
            .tx
            .send(req.into_bytes())
            .await
            .map_err(|_| anyhow!("trace send closed"))?;
        stream.wake.notify_one();

        let mut buf = Vec::with_capacity(2048);
        while let Some(chunk) = stream.rx.recv().await {
            buf.extend_from_slice(&chunk);
            if buf.len() > 8192 {
                break;
            }
            let text = String::from_utf8_lossy(&buf);
            if text.contains("loc=") && text.contains("colo=") {
                break;
            }
        }
        let body = String::from_utf8_lossy(&buf);
        let info = ExitInfo::parse(&body, started.elapsed().as_millis() as u64);
        if info.country.is_none() && info.ip.is_none() {
            return Err(anyhow!("trace returned no location"));
        }
        Ok(info)
    })
    .await
    .map_err(|_| anyhow!("exit trace timed out"))?
}

/// Query `/cdn-cgi/trace` through a local SOCKS5 proxy (used to report Psiphon exit IP/country).
pub async fn probe_exit_via_socks(proxy_addr: SocketAddr) -> Result<ExitInfo> {
    tokio::time::timeout(TRACE_TIMEOUT, async {
        let started = Instant::now();
        let socks = UpstreamSocks {
            addr: proxy_addr,
            auth: None,
        };
        let mut stream = socks.connect(TRACE_HOST, 80).await?;
        let req = format!(
            "GET {TRACE_PATH} HTTP/1.1\r\nHost: {TRACE_HOST}\r\nConnection: close\r\nUser-Agent: alfredcore\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        let mut buf = Vec::with_capacity(2048);
        let mut tmp = [0u8; 1024];
        loop {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.len() > 8192 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let body = String::from_utf8_lossy(&buf);
        let info = ExitInfo::parse(&body, started.elapsed().as_millis() as u64);
        if info.country.is_none() && info.ip.is_none() {
            return Err(anyhow!("trace via SOCKS5 returned no location"));
        }
        Ok(info)
    })
    .await
    .map_err(|_| anyhow!("SOCKS5 exit trace timed out"))?
}

/// Perform an HTTP/1.1 `GET /generate_204` check through a live `smoltcp` stack (for `--ironclad` scan).
pub async fn ironclad_http_204_probe(
    dialer: &mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
) -> Result<u64> {
    tokio::time::timeout(Duration::from_secs(7), async {
        let started = Instant::now();
        let (tx, rx) = oneshot::channel();
        dialer
            .send(TunnelRequest::ResolveA {
                domain: "www.gstatic.com".to_string(),
                dns_server,
                reply: tx,
            })
            .await
            .map_err(|_| anyhow!("netstack closed"))?;
        let ip = rx.await??;

        let (dtx, drx) = oneshot::channel();
        dialer
            .send(TunnelRequest::DialTcp {
                target: IpAddr::V4(ip),
                port: 80,
                reply: dtx,
            })
            .await
            .map_err(|_| anyhow!("netstack closed"))?;
        let mut stream = drx.await??;
        let req = b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n";
        stream.tx.send(req.to_vec()).await.map_err(|_| anyhow!("send closed"))?;
        stream.wake.notify_one();

        let mut buf = Vec::with_capacity(256);
        while let Some(chunk) = stream.rx.recv().await {
            buf.extend_from_slice(&chunk);
            if buf.windows(2).any(|w| w == b"\r\n") || buf.len() >= 128 {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let status_line = text.lines().next().unwrap_or("");
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok());
        if code == Some(204) {
            Ok(started.elapsed().as_millis() as u64)
        } else {
            Err(anyhow!("unexpected ironclad status: '{status_line}'"))
        }
    })
    .await
    .map_err(|_| anyhow!("ironclad HTTP 204 probe timeout"))?
}

/// Spawn a background watcher that reports the active tunnel exit on every ready transition
/// and triggers `reconnect_tx` whenever `--exit-loc` policy is violated.
pub fn spawn_exit_watcher(
    dialer: mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
    mut ready_rx: tokio::sync::watch::Receiver<bool>,
    policy: Option<ExitPolicy>,
    reconnect_tx: Option<mpsc::Sender<()>>,
    label: &'static str,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let interval = policy
            .as_ref()
            .map(|p| p.check_interval)
            .unwrap_or(Duration::from_secs(300));
        loop {
            while !*ready_rx.borrow() {
                if ready_rx.changed().await.is_err() {
                    return;
                }
            }
            // Brief settle pause right after tunnel ready
            tokio::time::sleep(Duration::from_millis(250)).await;
            match probe_exit_via_stack(&dialer, dns_server).await {
                Ok(info) => {
                    eprintln!("[alfredcore/exit] {label}: {}", info.summary());
                    if let Some(ref pol) = policy {
                        let accepted = info
                            .country
                            .as_deref()
                            .map(|c| pol.accepts(c))
                            .unwrap_or(false);
                        if !accepted {
                            eprintln!(
                                "[alfredcore/exit] REJECTED loc={} ({}); triggering reconnect!",
                                info.country.as_deref().unwrap_or("??"),
                                pol.describe()
                            );
                            if let Some(ref rtx) = reconnect_tx {
                                let _ = rtx.try_send(());
                            }
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            continue;
                        }
                    }
                }
                Err(err) => {
                    if policy.is_some() {
                        eprintln!("[alfredcore/exit] {label} trace failed ({err:#})");
                    }
                }
            }
            if policy.is_none() {
                // Without a policy, only re-report when tunnel drops and comes back up.
                while *ready_rx.borrow() {
                    if ready_rx.changed().await.is_err() {
                        return;
                    }
                }
            } else {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    res = ready_rx.changed() => {
                        if res.is_err() {
                            return;
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_policy_parses_allow_and_deny() {
        let deny = ExitPolicy::parse("!IR,AZ,RU", 60).unwrap();
        assert!(!deny.accepts("IR"));
        assert!(!deny.accepts("az"));
        assert!(deny.accepts("DE"));

        let allow = ExitPolicy::parse("DE,NL", 30).unwrap();
        assert!(allow.accepts("de"));
        assert!(allow.accepts("NL"));
        assert!(!allow.accepts("IR"));
        assert!(ExitPolicy::parse("off", 60).is_none());
    }

    #[test]
    fn exit_info_parses_cloudflare_trace() {
        let body = "fl=1f\nh=www.cloudflare.com\nip=104.28.246.167\ncolo=FRA\nloc=DE\nwarp=on\n";
        let info = ExitInfo::parse(body, 42);
        assert_eq!(info.ip.as_deref(), Some("104.28.246.167"));
        assert_eq!(info.country.as_deref(), Some("DE"));
        assert_eq!(info.colo.as_deref(), Some("FRA"));
        assert!(info.warp_on);
    }
}
