use crate::masque::build_masque_candidates;
use crate::masque_h2::probe_h2_endpoint;
use crate::masque_h3::probe_h3_endpoint;
use crate::obfuscate::{ObfsMode, UdpOpener};
use crate::sysprofile::cap_concurrency;
use crate::tls_util::{FragmentConfig, UpstreamSocks};
use crate::warp::WarpIdentity;
use crate::wg_udp::{apply_reserved, bind_udp_for, build_tunnel, strip_reserved};
use boringtun::noise::TunnResult;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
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

/// Real WireGuard UDP ports for Cloudflare WARP (never TCP-only 443), including
/// Iran mobile-carrier-friendly (MCI / Irancell / Rightel) non-standard ports.
const WARP_PORTS: &[u16] = &[
    2408, 500, 4500, 1701, 854, 859, 864, 878, 880, 890, 891, 894, 908, 928, 934, 939, 942, 943,
    945, 955, 968, 987, 988, 1002, 1010, 1014, 1018, 1070, 1074, 1180, 1387, 1843, 2371, 2506,
    3138, 3476, 3581, 3854, 4177, 4198, 4233, 5279, 5956, 7103, 7152, 7156, 7281, 7559, 8319,
    8742, 8854, 8886,
];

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
    "188.114.98.1:894",
    "188.114.99.1:864",
    "162.159.195.3:908",
    "162.159.193.5:1074",
    "188.114.97.5:3476",
    "162.159.192.7:4198",
    "188.114.96.7:7559",
];

/// Cloudflare WARP IPv6 UDP endpoints (used when `--ip v6` or `--ip both`).
pub const FALLBACK_ENDPOINTS_V6: &[&str] = &[
    "[2606:4700:d0::a29f:c001]:2408",
    "[2606:4700:d0::a29f:c101]:500",
    "[2606:4700:d1::a29f:c001]:4500",
    "[2606:4700:d0::a29f:c301]:2408",
];

pub fn fallback_endpoints_v6() -> Vec<SocketAddr> {
    FALLBACK_ENDPOINTS_V6
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .collect()
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub addr: SocketAddr,
    pub latency_ms: u64,
    pub verified: bool,
}

pub fn fallback_endpoints() -> Vec<SocketAddr> {
    FALLBACK_ENDPOINTS
        .iter()
        .filter_map(|raw| raw.parse().ok())
        .collect()
}

pub fn build_candidates(mode: &str, preferred: Option<SocketAddr>) -> Vec<SocketAddr> {
    build_candidates_for_ip(mode, "v4", preferred)
}

pub fn build_candidates_for_ip(
    mode: &str,
    ip_pref: &str,
    preferred: Option<SocketAddr>,
) -> Vec<SocketAddr> {
    let hosts_per_prefix: usize = match mode.trim().to_ascii_lowercase().as_str() {
        "thorough" => 20,
        "balanced" | "ironclad" => 10,
        "verified" => 6,
        _ => 5, // turbo
    };
    let ports: &[u16] = if mode.eq_ignore_ascii_case("turbo") {
        &WARP_PORTS[..12]
    } else {
        WARP_PORTS
    };
    let v6_only = ip_pref.eq_ignore_ascii_case("v6");
    let include_v6 = v6_only || ip_pref.eq_ignore_ascii_case("both");

    let mut out = Vec::new();
    if let Some(p) = preferred {
        if p.port() != 443 {
            out.push(p);
        }
    }
    if v6_only {
        for fb in fallback_endpoints_v6() {
            if !out.contains(&fb) {
                out.push(fb);
            }
        }
    }
    for (idx, fb) in fallback_endpoints().into_iter().enumerate() {
        if !out.contains(&fb) {
            out.push(fb);
        }
        if include_v6 && !v6_only && idx == 3 {
            for v6 in fallback_endpoints_v6() {
                if !out.contains(&v6) {
                    out.push(v6);
                }
            }
        }
    }
    if !v6_only {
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
    }
    out
}

pub async fn scan_endpoints(
    mode: &str,
    timeout: Duration,
    max_results: usize,
    identity: Option<Arc<WarpIdentity>>,
    preferred: Option<SocketAddr>,
) -> Vec<ScanResult> {
    scan_endpoints_for_ip(mode, "v4", timeout, max_results, identity, preferred).await
}

/// Probe WireGuard UDP endpoints concurrently using real `boringtun 0.7` handshake initiations.
pub async fn scan_endpoints_for_ip(
    mode: &str,
    ip_pref: &str,
    timeout: Duration,
    max_results: usize,
    identity: Option<Arc<WarpIdentity>>,
    preferred: Option<SocketAddr>,
) -> Vec<ScanResult> {
    let mut results = Vec::new();
    let is_turbo = mode.eq_ignore_ascii_case("turbo");

    if let Some(id) = identity {
        let candidates = build_candidates_for_ip(mode, ip_pref, preferred);
        let concurrency = cap_concurrency(if is_turbo { 32 } else { 20 });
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

                let sock = bind_udp_for(addr).await.ok()?;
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

        let grace_after_first = if is_turbo {
            Duration::from_millis(240)
        } else {
            Duration::from_millis(600)
        };
        let mut first_hit_at: Option<Instant> = None;
        loop {
            let next_res = if let Some(hit_at) = first_hit_at {
                let rem = grace_after_first.saturating_sub(hit_at.elapsed());
                if rem.is_zero() {
                    set.abort_all();
                    break;
                }
                match tokio::time::timeout(rem, set.join_next()).await {
                    Ok(opt) => opt,
                    Err(_) => {
                        set.abort_all();
                        break;
                    }
                }
            } else {
                set.join_next().await
            };
            let Some(res) = next_res else {
                break;
            };
            if let Ok(Some(item)) = res {
                results.push(item);
                if first_hit_at.is_none() {
                    first_hit_at = Some(Instant::now());
                }
                if is_turbo && results.len() >= 3 {
                    set.abort_all();
                    break;
                }
            }
        }
        results.sort_by_key(|r| r.latency_ms);
    } else {
        eprintln!("[alfredcore/scan] no WARP identity available; returning fallback endpoints");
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

/// Probe Cloudflare MASQUE (HTTP/3 QUIC or HTTP/2 TLS 1.3) gateways concurrently with real
/// mTLS CONNECT-IP + data-plane DNS verification (`--protocol masque/masque-h2/masque-h3 --scan-only`).
#[allow(clippy::too_many_arguments)]
pub async fn scan_masque_endpoints(
    mode: &str,
    ip_pref: &str,
    is_h2: bool,
    identity: Arc<WarpIdentity>,
    sni: &str,
    opener: UdpOpener,
    obfs: ObfsMode,
    fragment: FragmentConfig,
    upstream: Option<UpstreamSocks>,
    insecure: bool,
    data_check: bool,
    preferred: Option<SocketAddr>,
    max_results: usize,
) -> Vec<ScanResult> {
    let candidates = build_masque_candidates(mode, ip_pref, is_h2, preferred, None);
    let is_turbo = mode.eq_ignore_ascii_case("turbo");
    let concurrency = cap_concurrency(if is_turbo { 12 } else { 8 });
    let per_probe_timeout = if is_h2 {
        Duration::from_secs(4)
    } else {
        Duration::from_millis(3200)
    };
    let sem = Arc::new(Semaphore::new(concurrency));
    let mut set = JoinSet::new();

    for addr in candidates {
        let permit = Arc::clone(&sem);
        let id = Arc::clone(&identity);
        let sni_owned = sni.to_string();
        let up = upstream.clone();
        set.spawn(async move {
            let _p = permit.acquire_owned().await.ok()?;
            let rtt = if is_h2 {
                probe_h2_endpoint(
                    &id,
                    addr,
                    &sni_owned,
                    fragment,
                    up.as_ref(),
                    insecure,
                    data_check,
                    per_probe_timeout,
                )
                .await?
            } else {
                probe_h3_endpoint(
                    &id,
                    addr,
                    &sni_owned,
                    opener,
                    obfs,
                    insecure,
                    data_check,
                    per_probe_timeout,
                )
                .await?
            };
            Some(ScanResult {
                addr,
                latency_ms: rtt,
                verified: true,
            })
        });
    }

    let mut results = Vec::new();
    let grace = if is_turbo {
        Duration::from_millis(500)
    } else {
        Duration::from_secs(2)
    };
    let mut first_hit: Option<Instant> = None;
    loop {
        let next = if let Some(hit) = first_hit {
            let rem = grace.saturating_sub(hit.elapsed());
            if rem.is_zero() {
                set.abort_all();
                break;
            }
            match tokio::time::timeout(rem, set.join_next()).await {
                Ok(o) => o,
                Err(_) => {
                    set.abort_all();
                    break;
                }
            }
        } else {
            set.join_next().await
        };
        let Some(res) = next else {
            break;
        };
        if let Ok(Some(item)) = res {
            results.push(item);
            if first_hit.is_none() {
                first_hit = Some(Instant::now());
            }
            if is_turbo && results.len() >= 3 {
                set.abort_all();
                break;
            }
        }
    }
    results.sort_by_key(|r| r.latency_ms);
    results.truncate(max_results.max(1));
    results
}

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
