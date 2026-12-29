//! WARP-in-WARP / Gool (`--wow` / `--gool`): runs an inner `boringtun 0.7` WireGuard session
//! over a large `smoltcp` UDP socket inside an outer WARP (WireGuard or MASQUE) tunnel.
//!
//! Enhanced with optional IPv6 NAT64 exit-country shifting (`--nat64 auto|NL|GB|FI|US|<prefix/96>`):
//! - Automatically probes European/US public NAT64 gateways over the outer tunnel's IPv6 interface
//! - Dials the inner Cloudflare WireGuard hop through the fastest reachable NAT64, moving the exit IP
//!   out of Iran/local PoPs at full native speed + full UDP with zero Psiphon overhead
//! - Seamlessly falls back to direct IPv4 inner hops if NAT64 is disabled or unreachable.

use crate::nat64::{self, Nat64Prefix};
use crate::netstack::TunnelUdpSocket;
use crate::obfuscate::random_keepalive_secs;
use crate::warp::WarpIdentity;
use crate::wg_udp::{apply_reserved, build_tunnel, strip_reserved};
use anyhow::{anyhow, Result};
use boringtun::noise::TunnResult;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const MAX_PACKET: usize = 2048;
const INNER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const INNER_ACTIVE_TX_PROBE_AFTER: Duration = Duration::from_secs(14);
const INNER_IDLE_PROBE_AFTER: Duration = Duration::from_secs(60);
const INNER_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const BATCH_SIZE: usize = 64;
const WARN_INTERVAL: Duration = Duration::from_secs(5);

/// Diverse Cloudflare WARP endpoints for the inner hop (proven active ports & prefixes first).
pub const INNER_ENDPOINTS: &[&str] = &[
    "162.159.192.2:500",
    "188.114.96.1:4500",
    "162.159.192.1:2408",
    "162.159.192.6:2408",
    "188.114.97.1:500",
    "162.159.193.2:4500",
    "162.159.195.1:2408",
];

#[derive(Debug, Clone, Copy)]
pub struct InnerHopRoute {
    pub dial: SocketAddr,
    pub nat64: Option<Nat64Prefix>,
}

fn parse_inner_endpoints() -> Vec<SocketAddr> {
    INNER_ENDPOINTS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Build an ordered route plan: pinned/NAT64-embedded IPv6 routes first, then direct IPv4 fallbacks.
pub fn build_inner_routes(
    pinned_inner: Option<SocketAddr>,
    nat64_prefixes: &[Nat64Prefix],
    allow_direct_fallback: bool,
) -> Vec<InnerHopRoute> {
    let mut base_v4: Vec<SocketAddr> = Vec::new();
    if let Some(p) = pinned_inner {
        base_v4.push(p);
    }
    for ep in parse_inner_endpoints() {
        if !base_v4.contains(&ep) {
            base_v4.push(ep);
        }
    }

    let mut routes = Vec::new();
    let v4_edges: Vec<(Ipv4Addr, u16)> = base_v4
        .iter()
        .filter_map(|sa| match sa.ip() {
            IpAddr::V4(v4) => Some((v4, sa.port())),
            IpAddr::V6(_) => None,
        })
        .take(2)
        .collect();
    for &(v4, port) in &v4_edges {
        for &prefix in nat64_prefixes {
            let v6 = prefix.embed(v4);
            routes.push(InnerHopRoute {
                dial: SocketAddr::new(IpAddr::V6(v6), port),
                nat64: Some(prefix),
            });
        }
    }
    if routes.is_empty() || allow_direct_fallback {
        for ep in base_v4 {
            routes.push(InnerHopRoute {
                dial: ep,
                nat64: None,
            });
        }
    }
    routes
}

/// Backward-compatible inner WireGuard bridge over outer UDP socket.
pub async fn run_inner_wg_over_outer_udp(
    inner_id: Arc<WarpIdentity>,
    outer_udp: TunnelUdpSocket,
    tx_from_inner_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_inner_stack: mpsc::Sender<Vec<u8>>,
    outer_ready: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let routes = build_inner_routes(None, &[], true);
    run_inner_wg_with_routes(
        inner_id,
        routes,
        outer_udp,
        tx_from_inner_stack,
        rx_to_inner_stack,
        outer_ready,
        None,
        None,
    )
    .await
}

/// Full-featured inner WireGuard bridge supporting NAT64 IPv6 routes, readiness watch, and policy rotation.
#[allow(clippy::too_many_arguments)]
pub async fn run_inner_wg_with_routes(
    inner_id: Arc<WarpIdentity>,
    routes: Vec<InnerHopRoute>,
    mut outer_udp: TunnelUdpSocket,
    mut tx_from_inner_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_inner_stack: mpsc::Sender<Vec<u8>>,
    mut outer_ready: tokio::sync::watch::Receiver<bool>,
    inner_ready_tx: Option<tokio::sync::watch::Sender<bool>>,
    mut reconnect_rx: Option<mpsc::Receiver<()>>,
) -> Result<()> {
    if routes.is_empty() {
        return Err(anyhow!("no inner WARP routes configured"));
    }

    let mut attempt: usize = 0;
    let mut stick_once = false;
    let mut dst = vec![0u8; MAX_PACKET];
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        while !*outer_ready.borrow() {
            if outer_ready.changed().await.is_err() {
                return Err(anyhow!("outer tunnel readiness channel closed"));
            }
        }
        let route = routes[attempt % routes.len()];
        let ep = route.dial;
        let ka = random_keepalive_secs(14, 19);
        let mut tunn = build_tunnel(&inner_id, ka, 1001u32.wrapping_add(attempt as u32))?;
        let mut established = false;
        let started_at = Instant::now();
        let mut last_rx = Instant::now();
        let mut unanswered_tx_since = Option::<Instant>::None;
        let mut probe_sent_at = Option::<Instant>::None;
        let mut outer_drops: u64 = 0;
        let mut inner_drops: u64 = 0;
        let mut last_warn: Option<Instant> = None;

        if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut dst, false) {
            apply_reserved(pkt, inner_id.reserved);
            if outer_udp
                .tx
                .send((ep.ip(), ep.port(), pkt.to_vec()))
                .await
                .is_err()
            {
                return Err(anyhow!("outer UDP relay closed"));
            }
            outer_udp.wake.notify_one();
            match route.nat64 {
                Some(p) => eprintln!(
                    "[alfredcore/gool] inner handshake sent -> {ep} via NAT64 {p}"
                ),
                None => eprintln!(
                    "[alfredcore/gool] inner handshake sent -> {ep} (direct over outer tunnel)"
                ),
            }
        }

        let mut rotate = false;
        while !rotate {
            tokio::select! {
                Some(()) = async {
                    match reconnect_rx.as_mut() {
                        Some(rx) => rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    eprintln!("[alfredcore/gool] exit-loc policy triggered inner hop rotation");
                    rotate = true;
                }
                changed = outer_ready.changed() => {
                    if changed.is_err() {
                        return Err(anyhow!("outer readiness channel closed"));
                    }
                    if !*outer_ready.borrow() {
                        if let Some(ref tx) = inner_ready_tx {
                            let _ = tx.send(false);
                        }
                        while !*outer_ready.borrow() {
                            if outer_ready.changed().await.is_err() {
                                return Err(anyhow!("outer readiness channel closed"));
                            }
                        }
                        eprintln!("[alfredcore/gool] outer tunnel recovered; probing inner -> {ep}");
                        if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut dst, true) {
                            apply_reserved(pkt, inner_id.reserved);
                            if outer_udp.tx.try_send((ep.ip(), ep.port(), pkt.to_vec())).is_ok() {
                                outer_udp.wake.notify_one();
                            }
                            probe_sent_at = Some(Instant::now());
                            last_rx = Instant::now();
                            unanswered_tx_since = None;
                        }
                    }
                }
                maybe_pkt = tx_from_inner_stack.recv() => {
                    let Some(first_pkt) = maybe_pkt else {
                        return Ok(());
                    };
                    if unanswered_tx_since.is_none() {
                        unanswered_tx_since = Some(Instant::now());
                    }
                    let mut cur = Some(first_pkt);
                    let mut sent_any = false;
                    for _ in 0..BATCH_SIZE {
                        let Some(ip_pkt) = cur.take() else { break; };
                        match tunn.encapsulate(&ip_pkt, &mut dst) {
                            TunnResult::WriteToNetwork(pkt) => {
                                apply_reserved(pkt, inner_id.reserved);
                                match outer_udp.tx.try_send((ep.ip(), ep.port(), pkt.to_vec())) {
                                    Ok(()) => sent_any = true,
                                    Err(mpsc::error::TrySendError::Full(_)) => outer_drops += 1,
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        return Err(anyhow!("outer UDP relay closed"));
                                    }
                                }
                            }
                            TunnResult::Err(_) => {}
                            _ => {}
                        }
                        cur = tx_from_inner_stack.try_recv().ok();
                    }
                    if sent_any {
                        outer_udp.wake.notify_one();
                    }
                }
                maybe_in = outer_udp.rx.recv() => {
                    let Some(first_item) = maybe_in else {
                        return Err(anyhow!("outer UDP relay closed"));
                    };
                    let mut cur = Some(first_item);
                    let mut sent_any = false;
                    for _ in 0..BATCH_SIZE {
                        let Some((_src_ip, _src_port, mut pkt)) = cur.take() else { break; };
                        if !pkt.is_empty() {
                            strip_reserved(&mut pkt);
                            match tunn.decapsulate(None, &pkt, &mut dst) {
                                TunnResult::WriteToNetwork(reply) => {
                                    last_rx = Instant::now();
                                    unanswered_tx_since = None;
                                    probe_sent_at = None;
                                    apply_reserved(reply, inner_id.reserved);
                                    if outer_udp.tx.try_send((ep.ip(), ep.port(), reply.to_vec())).is_ok() {
                                        sent_any = true;
                                    } else {
                                        outer_drops += 1;
                                    }
                                    if !established {
                                        established = true;
                                        if let Some(p) = route.nat64 {
                                            nat64::remember_working(p);
                                        }
                                        if let Some(ref tx) = inner_ready_tx {
                                            let _ = tx.send(true);
                                        }
                                        eprintln!(
                                            "[alfredcore/gool] inner WARP established -> {ep} (inner IP: {})",
                                            inner_id.ipv4
                                        );
                                    }
                                    while let TunnResult::WriteToNetwork(q) = tunn.decapsulate(None, &[], &mut dst) {
                                        apply_reserved(q, inner_id.reserved);
                                        if outer_udp.tx.try_send((ep.ip(), ep.port(), q.to_vec())).is_ok() {
                                            sent_any = true;
                                        } else {
                                            outer_drops += 1;
                                        }
                                    }
                                }
                                TunnResult::WriteToTunnelV4(ip_pkt, _)
                                | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                    last_rx = Instant::now();
                                    unanswered_tx_since = None;
                                    probe_sent_at = None;
                                    if !established {
                                        established = true;
                                        if let Some(p) = route.nat64 {
                                            nat64::remember_working(p);
                                        }
                                        if let Some(ref tx) = inner_ready_tx {
                                            let _ = tx.send(true);
                                        }
                                        eprintln!("[alfredcore/gool] inner WARP active -> {ep}");
                                    }
                                    match rx_to_inner_stack.try_send(ip_pkt.to_vec()) {
                                        Ok(()) => {}
                                        Err(mpsc::error::TrySendError::Full(_)) => inner_drops += 1,
                                        Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                                    }
                                }
                                TunnResult::Done => {
                                    last_rx = Instant::now();
                                    unanswered_tx_since = None;
                                    probe_sent_at = None;
                                }
                                TunnResult::Err(_) => {}
                            }
                        }
                        match outer_udp.rx.try_recv() {
                            Ok(next) => cur = Some(next),
                            Err(_) => break,
                        }
                    }
                    if sent_any {
                        outer_udp.wake.notify_one();
                    }
                }
                _ = timer.tick() => {
                    if !established && started_at.elapsed() >= INNER_HANDSHAKE_TIMEOUT {
                        eprintln!("[alfredcore/gool] inner handshake timeout on {ep}; rotating");
                        rotate = true;
                        continue;
                    }
                    if established {
                        if let Some(sent_at) = probe_sent_at {
                            if last_rx > sent_at {
                                probe_sent_at = None;
                            } else if sent_at.elapsed() >= INNER_PROBE_TIMEOUT {
                                eprintln!("[alfredcore/gool] inner liveness probe timeout on {ep}; rotating");
                                rotate = true;
                                continue;
                            }
                        } else {
                            let tx_stalled = unanswered_tx_since
                                .is_some_and(|t| t.elapsed() >= INNER_ACTIVE_TX_PROBE_AFTER);
                            let need_probe = tx_stalled || last_rx.elapsed() >= INNER_IDLE_PROBE_AFTER;
                            if need_probe {
                                if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut dst, true) {
                                    apply_reserved(pkt, inner_id.reserved);
                                    if outer_udp.tx.try_send((ep.ip(), ep.port(), pkt.to_vec())).is_ok() {
                                        outer_udp.wake.notify_one();
                                    } else if outer_udp.tx.is_closed() {
                                        return Err(anyhow!("outer UDP relay closed"));
                                    } else {
                                        outer_drops += 1;
                                    }
                                    probe_sent_at = Some(Instant::now());
                                }
                            }
                        }
                    }
                    if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut dst) {
                        apply_reserved(pkt, inner_id.reserved);
                        match outer_udp.tx.try_send((ep.ip(), ep.port(), pkt.to_vec())) {
                            Ok(()) => outer_udp.wake.notify_one(),
                            Err(mpsc::error::TrySendError::Full(_)) => outer_drops += 1,
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                return Err(anyhow!("outer UDP relay closed"));
                            }
                        }
                    }
                    if (outer_drops > 0 || inner_drops > 0)
                        && last_warn.is_none_or(|t| t.elapsed() >= WARN_INTERVAL)
                    {
                        eprintln!(
                            "[alfredcore/gool] stats warning: outer_drops={outer_drops} inner_drops={inner_drops}"
                        );
                        outer_drops = 0;
                        inner_drops = 0;
                        last_warn = Some(Instant::now());
                    }
                }
            }
        }
        if let Some(ref tx) = inner_ready_tx {
            let _ = tx.send(false);
        }
        if established && started_at.elapsed() >= Duration::from_secs(30) && !stick_once {
            stick_once = true;
        } else {
            stick_once = false;
            attempt = attempt.wrapping_add(1);
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

#[allow(dead_code)]
pub fn default_inner_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(162, 159, 193, 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inner_endpoints_valid_and_non_443() {
        let eps = parse_inner_endpoints();
        assert!(eps.len() >= 4);
        assert!(eps.iter().all(|e| e.port() != 443 && e.port() > 0));
    }

    #[test]
    fn nat64_routes_precede_direct_fallbacks() {
        let routes = build_inner_routes(None, &nat64::PUBLIC_NAT64[..2], true);
        assert!(routes[0].nat64.is_some());
        assert!(routes[0].dial.is_ipv6());
        assert!(routes[1].nat64.is_some());
        assert!(routes[2].nat64.is_some());
        assert!(routes[3].nat64.is_some());
        assert!(routes[4].nat64.is_none());
        assert!(routes[4].dial.is_ipv4());
    }
}
