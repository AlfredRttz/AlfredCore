use crate::warp::WarpIdentity;
use crate::wg_udp::{apply_reserved, build_tunnel, strip_reserved};
use boringtun::noise::TunnResult;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Well-known Cloudflare WARP / Anycast IPv4 prefixes.
const CF_PREFIXES: &[[u8; 3]] = &[
    [162, 159, 192],
    [162, 159, 193],
    [162, 159, 195],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
];

/// Real WireGuard UDP ports for Cloudflare WARP (never TCP-only 443).
const WARP_PORTS: &[u16] = &[2408, 500, 4500, 1701, 854, 864, 880, 908, 1074, 3476];

/// Diverse fallback endpoints spread across prefixes and UDP ports for maximum DPI resilience.
pub const FALLBACK_ENDPOINTS: &[&str] = &[
    "162.159.192.1:2408",
    "162.159.193.1:500",
    "188.114.96.1:4500",
    "162.159.195.1:2408",
    "188.114.97.1:1701",
    "162.159.192.2:500",
    "162.159.193.2:4500",
    "188.114.96.2:2408",
    "162.159.192.5:854",
    "188.114.98.1:2408",
    "188.114.99.1:864",
    "162.159.195.3:908",
];

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub addr: SocketAddr,
    pub latency_ms: u64,
    pub verified: bool,
}

/// Return parsed fallback WARP UDP endpoints.
pub fn fallback_endpoints() -> Vec<SocketAddr> {
    FALLBACK_ENDPOINTS
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .collect()
}

/// Build a deduplicated list of candidate UDP endpoints, starting with `preferred` (if any) and known defaults.
pub fn build_candidates(mode: &str, preferred: Option<SocketAddr>) -> Vec<SocketAddr> {
    let is_turbo = mode.eq_ignore_ascii_case("turbo");
    let hosts_per_prefix: usize = if is_turbo { 5 } else { 12 };
    let ports: &[u16] = if is_turbo { &WARP_PORTS[..4] } else { WARP_PORTS };

    let mut out = Vec::new();
    if let Some(p) = preferred {
        if p.port() != 443 {
            out.push(p);
        }
    }
    for fb in fallback_endpoints() {
        if !out.contains(&fb) {
            out.push(fb);
        }
    }
    for (pi, p) in CF_PREFIXES.iter().enumerate() {
        for hi in 0..hosts_per_prefix {
            let last = ((pi * 37 + hi * 41 + 11) % 250 + 1) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], last));
            let port = ports[(pi + hi) % ports.len()];
            let addr = SocketAddr::new(ip, port);
            if !out.contains(&addr) {
                out.push(addr);
            }
        }
    }
    out
}

/// Probe candidate UDP endpoints concurrently using **real** `boringtun` WireGuard handshake
/// initiation packets (with Cloudflare `reserved` header bytes) when `identity` is provided.
/// In `turbo` mode, returns early once 3 verified low-latency endpoints respond.
pub async fn scan_endpoints(
    mode: &str,
    timeout: Duration,
    max_results: usize,
    identity: Option<Arc<WarpIdentity>>,
    preferred: Option<SocketAddr>,
) -> Vec<ScanResult> {
    let mut results = Vec::new();
    let is_turbo = mode.eq_ignore_ascii_case("turbo");

    if let Some(id) = identity {
        let candidates = build_candidates(mode, preferred);
        let concurrency = if is_turbo { 16 } else { 12 };
        let sem = Arc::new(Semaphore::new(concurrency));
        let mut set = JoinSet::new();

        for (idx, addr) in candidates.into_iter().enumerate() {
            let permit = Arc::clone(&sem);
            let id_ref = Arc::clone(&id);
            set.spawn(async move {
                let _p = permit.acquire_owned().await.ok()?;
                let mut tunn = build_tunnel(&id_ref, 0, idx as u32 + 1).ok()?;
                let mut init_buf = [0u8; 256];
                let pkt = match tunn.format_handshake_initiation(&mut init_buf, true) {
                    TunnResult::WriteToNetwork(p) => {
                        let mut out = p.to_vec();
                        apply_reserved(&mut out, id_ref.reserved);
                        out
                    }
                    _ => return None,
                };

                let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
                sock.connect(addr).await.ok()?;
                let start = Instant::now();
                sock.send(&pkt).await.ok()?;

                let mut resp = [0u8; 256];
                let mut scratch = [0u8; 256];
                match tokio::time::timeout(timeout, sock.recv(&mut resp)).await {
                    Ok(Ok(n)) if n >= 92 && resp[0] == 2 => {
                        strip_reserved(&mut resp[..n]);
                        match tunn.decapsulate(None, &resp[..n], &mut scratch) {
                            TunnResult::WriteToNetwork(_) | TunnResult::Done => Some(ScanResult {
                                addr,
                                latency_ms: start.elapsed().as_millis() as u64,
                                verified: true,
                            }),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            });
        }

        while let Some(res) = set.join_next().await {
            if let Ok(Some(item)) = res {
                results.push(item);
                if is_turbo && results.len() >= 3 {
                    set.abort_all();
                    break;
                }
            }
        }
        results.sort_by_key(|r| r.latency_ms);
    } else {
        eprintln!("[alfredcore/scan] no WARP identity available; returning unverified fallback endpoints");
    }

    if results.is_empty() {
        if let Some(p) = preferred {
            if p.port() != 443 {
                results.push(ScanResult {
                    addr: p,
                    latency_ms: 0,
                    verified: false,
                });
            }
        }
        for addr in fallback_endpoints() {
            if !results.iter().any(|r| r.addr == addr) {
                results.push(ScanResult {
                    addr,
                    latency_ms: 0,
                    verified: false,
                });
            }
        }
    }
    results.truncate(max_results.max(1));
    results
}

/// Build a deduplicated endpoint rotation list starting with `primary`.
pub fn merge_with_fallbacks(primary: SocketAddr, scanned: &[ScanResult]) -> Vec<SocketAddr> {
    let mut out = vec![primary];
    for r in scanned {
        if !out.contains(&r.addr) {
            out.push(r.addr);
        }
    }
    for fb in fallback_endpoints() {
        if !out.contains(&fb) {
            out.push(fb);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turbo_candidates_are_non_empty_and_udp_ports() {
        let p: SocketAddr = "162.159.195.9:500".parse().unwrap();
        let c = build_candidates("turbo", Some(p));
        assert!(!c.is_empty());
        assert_eq!(c[0], p);
        assert!(c.iter().all(|a| a.port() != 443 && a.port() > 0));
    }

    #[test]
    fn merge_keeps_primary_first_and_deduplicates() {
        let p: SocketAddr = "162.159.193.1:500".parse().unwrap();
        let list = merge_with_fallbacks(p, &[]);
        assert_eq!(list[0], p);
        assert_eq!(list.iter().filter(|&&a| a == p).count(), 1);
        assert!(list.len() >= 8);
    }
}
