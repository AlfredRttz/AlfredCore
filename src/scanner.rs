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

/// Reliable default fallback endpoints if UDP probing receives no ICMP/echo reply.
const FALLBACK_ENDPOINTS: &[&str] = &[
    "162.159.192.1:2408",
    "162.159.193.1:2408",
    "188.114.96.1:2408",
];

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub addr: SocketAddr,
    pub latency_ms: u64,
}

/// Build a deterministic spread of candidate UDP endpoints.
pub fn build_candidates(mode: &str) -> Vec<SocketAddr> {
    let is_turbo = mode.eq_ignore_ascii_case("turbo");
    let hosts_per_prefix: usize = if is_turbo { 6 } else { 14 };
    let ports: &[u16] = if is_turbo { &WARP_PORTS[..4] } else { WARP_PORTS };

    let mut out = Vec::with_capacity(CF_PREFIXES.len() * hosts_per_prefix);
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

/// Probe candidate UDP endpoints concurrently using a lightweight WireGuard-sized datagram.
/// Note: stateless UDP peers may silently drop unauthenticated probes, so if no peer replies
/// we fall back to known-good Cloudflare WARP UDP endpoints rather than returning empty.
pub async fn scan_endpoints(mode: &str, timeout: Duration, max_results: usize) -> Vec<ScanResult> {
    let candidates = build_candidates(mode);
    let concurrency = if mode.eq_ignore_ascii_case("turbo") { 24 } else { 16 };
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();

    for addr in candidates {
        let permit = Arc::clone(&sem);
        set.spawn(async move {
            let _p = permit.acquire_owned().await.ok()?;
            let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
            sock.connect(addr).await.ok()?;
            let start = Instant::now();
            // Send a small probe datagram; if peer replies or ICMP rejects with latency, record RTT.
            let probe = [0x01u8; 32];
            sock.send(&probe).await.ok()?;
            let mut buf = [0u8; 64];
            match tokio::time::timeout(timeout, sock.recv(&mut buf)).await {
                Ok(Ok(_)) => Some(ScanResult {
                    addr,
                    latency_ms: start.elapsed().as_millis() as u64,
                }),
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
    if results.is_empty() {
        for raw in FALLBACK_ENDPOINTS {
            if let Ok(addr) = raw.parse() {
                results.push(ScanResult { addr, latency_ms: 0 });
            }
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
    fn turbo_candidates_are_non_empty_and_udp_ports() {
        let c = build_candidates("turbo");
        assert!(!c.is_empty());
        assert!(c.iter().all(|a| a.port() != 443 && a.port() > 0));
    }
}
