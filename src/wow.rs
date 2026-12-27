//! WARP-in-WARP (`--wow` / `--gool`): runs a second `boringtun` WireGuard session
//! over a large `smoltcp` UDP socket inside the outer WARP tunnel.
//!
//! Benefits over Psiphon chaining:
//! - Full speed (no Psiphon SSH/Meek overhead)
//! - Full native UDP (Telegram calls, WhatsApp, Discord, games, QUIC)
//! - Zero extra binary size
//! - Often exits on a non-Iran Cloudflare PoP (though not guaranteed for every IP).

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
const INNER_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const INNER_ACTIVE_TX_PROBE_AFTER: Duration = Duration::from_secs(20);
const INNER_IDLE_PROBE_AFTER: Duration = Duration::from_secs(75);
const INNER_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const BATCH_SIZE: usize = 64;
const WARN_INTERVAL: Duration = Duration::from_secs(5);

/// Diverse Cloudflare WARP endpoints for the inner hop (different from typical outer PoP entry).
pub const INNER_ENDPOINTS: &[&str] = &[
    "162.159.193.1:2408",
    "162.159.195.1:2408",
    "188.114.96.1:2408",
    "162.159.192.1:2408",
    "188.114.97.1:500",
    "162.159.193.2:4500",
];

fn parse_inner_endpoints() -> Vec<SocketAddr> {
    INNER_ENDPOINTS
        .iter()
        .filter_map(|s| s.parse().ok())
        .collect()
}

/// Bridge an inner WireGuard tunnel over the outer tunnel's `smoltcp` UDP socket.
pub async fn run_inner_wg_over_outer_udp(
    inner_id: Arc<WarpIdentity>,
    mut outer_udp: TunnelUdpSocket,
    mut tx_from_inner_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_inner_stack: mpsc::Sender<Vec<u8>>,
    mut outer_ready: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let endpoints = parse_inner_endpoints();
    if endpoints.is_empty() {
        return Err(anyhow!("no inner WARP endpoints configured"));
    }

    let mut attempt: usize = 0;
    let mut stick_once = false;
    let mut dst = vec![0u8; MAX_PACKET];
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // Wait for the outer WARP handshake to establish so inner handshakes never waste a 5s timeout.
        while !*outer_ready.borrow() {
            if outer_ready.changed().await.is_err() {
                return Err(anyhow!("outer WARP readiness channel closed"));
            }
        }
        let ep = endpoints[attempt % endpoints.len()];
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
            if outer_udp.tx.send((ep.ip(), ep.port(), pkt.to_vec())).await.is_err() {
                return Err(anyhow!("outer UDP relay closed"));
            }
            outer_udp.wake.notify_one();
            eprintln!("[alfredcore/wow] inner handshake sent -> {ep} (via outer WARP)");
        }

        let mut rotate = false;
        while !rotate {
            tokio::select! {
                changed = outer_ready.changed() => {
                    if changed.is_err() {
                        return Err(anyhow!("outer WARP readiness channel closed"));
                    }
                    if !*outer_ready.borrow() {
                        // Outer tunnel dropped: pause inner timeout and wait for outer recovery
                        // instead of spuriously rotating healthy inner endpoints.
                        while !*outer_ready.borrow() {
                            if outer_ready.changed().await.is_err() {
                                return Err(anyhow!("outer WARP readiness channel closed"));
                            }
                        }
                        eprintln!("[alfredcore/wow] outer WARP recovered; probing inner -> {ep}");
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
                            TunnResult::Err(err) => {
                                eprintln!("[alfredcore/wow] inner encap error: {err:?}");
                            }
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
                                        eprintln!(
                                            "[alfredcore/wow] inner WARP established -> {ep} (inner IP: {})",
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
                                        eprintln!("[alfredcore/wow] inner WARP active -> {ep}");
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
                        eprintln!("[alfredcore/wow] inner handshake timeout on {ep}; rotating");
                        rotate = true;
                        continue;
                    }
                    if established {
                        if let Some(sent_at) = probe_sent_at {
                            if last_rx > sent_at {
                                probe_sent_at = None;
                            } else if sent_at.elapsed() >= INNER_PROBE_TIMEOUT {
                                eprintln!("[alfredcore/wow] inner liveness probe timeout on {ep}; rotating");
                                rotate = true;
                                continue;
                            }
                        } else {
                            let tx_stalled = unanswered_tx_since.is_some_and(|t| t.elapsed() >= INNER_ACTIVE_TX_PROBE_AFTER);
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
                            "[alfredcore/wow] stats warning: outer_drops={outer_drops} inner_drops={inner_drops}"
                        );
                        outer_drops = 0;
                        inner_drops = 0;
                        last_warn = Some(Instant::now());
                    }
                }
            }
        }
        if established && started_at.elapsed() >= Duration::from_secs(30) && !stick_once {
            // Give a long-lived healthy inner endpoint one immediate retry before rotating.
            stick_once = true;
        } else {
            stick_once = false;
            attempt = attempt.wrapping_add(1);
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
}

/// Ensure helper type check compiles cleanly.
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
}
