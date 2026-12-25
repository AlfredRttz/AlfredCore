use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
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

/// WireGuard UDP ports commonly reachable for Cloudflare WARP across mobile operators (do not include TCP-only 443).
const WARP_PORTS: &[u16] = &[2408, 500, 4500, 1701, 854, 864, 880, 908, 1074, 3476];

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub addr: SocketAddr,
    pub latency_ms: u64,
}

/// Build a deterministic spread of candidate endpoints without needing an external RNG crate.
pub fn build_candidates(mode: &str) -> Vec<SocketAddr> {
    let is_turbo = mode.eq_ignore_ascii_case("turbo");
    let hosts_per_prefix: usize = if is_turbo { 6 } else { 14 };
    let ports: &[u16] = if is_turbo { &WARP_PORTS[..4] } else { WARP_PORTS };

    let mut out = Vec::with_capacity(CF_PREFIXES.len() * hosts_per_prefix * ports.len());
    for (pi, p) in CF_PREFIXES.iter().enumerate() {
        for hi in 0..hosts_per_prefix {
            let last = ((pi * 37 + hi * 41 + 11) % 250 + 1) as u8;
            let ip = IpAddr::V4(Ipv4Addr::new(p[0], p[1], p[2], last));
            let port = ports[(pi + hi) % ports.len()];
            out.push(SocketAddr::new(ip, port));
        }
    }
    out
}

/// Probe candidate endpoints concurrently and return reachable results sorted by latency.
pub async fn scan_endpoints(mode: &str, timeout: Duration, max_results: usize) -> Vec<ScanResult> {
    let candidates = build_candidates(mode);
    let concurrency = if mode.eq_ignore_ascii_case("turbo") { 32 } else { 20 };
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();

    for addr in candidates {
        let permit = Arc::clone(&sem);
        set.spawn(async move {
            let _p = permit.acquire_owned().await.ok()?;
            let start = Instant::now();
            match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
                Ok(Ok(_stream)) => {
                    let ms = start.elapsed().as_millis() as u64;
                    Some(ScanResult { addr, latency_ms: ms })
                }
                _ => None,
            }
        });
    }

    let mut results = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            results.push(item);
        }
    }
    results.sort_by_key(|r| r.latency_ms);
    results.truncate(max_results);
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turbo_candidates_are_non_empty() {
        let c = build_candidates("turbo");
        assert!(!c.is_empty());
        assert!(c.iter().all(|a| a.port() > 0));
    }
}
