//! WARP-in-WARP (`--wow` / `--gool`): runs a second `boringtun` WireGuard session
//! over a `smoltcp` UDP socket inside the outer WARP tunnel.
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
const INNER_IDLE_RECONNECT: Duration = Duration::from_secs(24);
const INNER_IDLE_SILENT_TIMEOUT: Duration = Duration::from_secs(90);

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
) -> Result<()> {
    let endpoints = parse_inner_endpoints();
    if endpoints.is_empty() {
        return Err(anyhow!("no inner WARP endpoints configured"));
    }

    let mut attempt: usize = 0;
    let mut dst = vec![0u8; MAX_PACKET];
    let mut timer = tokio::time::interval(Duration::from_secs(1));

    loop {
        let ep = endpoints[attempt % endpoints.len()];
        let ka = random_keepalive_secs(15, 22);
        let mut tunn = build_tunnel(&inner_id, ka, 1001u32.wrapping_add(attempt as u32))?;
        let mut established = false;
        let started_at = Instant::now();
        let mut last_rx = Instant::now();
        let mut last_tx_data = Option::<Instant>::None;

        if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut dst, false) {
            let mut out = pkt.to_vec();
            apply_reserved(&mut out, inner_id.reserved);
            if outer_udp.tx.send((ep.ip(), ep.port(), out)).await.is_err() {
                return Err(anyhow!("outer UDP relay closed"));
            }
            eprintln!("[alfredcore/wow] inner handshake sent -> {ep} (via outer WARP)");
        }

        let mut rotate = false;
        while !rotate {
            tokio::select! {
                maybe_pkt = tx_from_inner_stack.recv() => {
                    let Some(first_pkt) = maybe_pkt else {
                        return Ok(());
                    };
                    last_tx_data = Some(Instant::now());
                    let mut cur = Some(first_pkt);
                    for _ in 0..32 {
                        let Some(ip_pkt) = cur.take() else { break; };
                        match tunn.encapsulate(&ip_pkt, &mut dst) {
                            TunnResult::WriteToNetwork(pkt) => {
                                let mut out = pkt.to_vec();
                                apply_reserved(&mut out, inner_id.reserved);
                                if outer_udp.tx.try_send((ep.ip(), ep.port(), out)).is_err()
                                    && outer_udp.tx.is_closed()
                                {
                                    return Err(anyhow!("outer UDP relay closed"));
                                }
                            }
                            TunnResult::Err(err) => {
                                eprintln!("[alfredcore/wow] inner encap error: {err:?}");
                            }
                            _ => {}
                        }
                        cur = tx_from_inner_stack.try_recv().ok();
                    }
                }
                maybe_in = outer_udp.rx.recv() => {
                    let Some((_src_ip, _src_port, mut pkt)) = maybe_in else {
                        return Err(anyhow!("outer UDP relay closed"));
                    };
                    if pkt.is_empty() {
                        continue;
                    }
                    strip_reserved(&mut pkt);
                    match tunn.decapsulate(None, &pkt, &mut dst) {
                        TunnResult::WriteToNetwork(reply) => {
                            last_rx = Instant::now();
                            let mut out = reply.to_vec();
                            apply_reserved(&mut out, inner_id.reserved);
                            let _ = outer_udp.tx.try_send((ep.ip(), ep.port(), out));
                            if !established {
                                established = true;
                                eprintln!(
                                    "[alfredcore/wow] inner WARP established -> {ep} (inner IP: {})",
                                    inner_id.ipv4
                                );
                            }
                            while let TunnResult::WriteToNetwork(q) = tunn.decapsulate(None, &[], &mut dst) {
                                let mut qout = q.to_vec();
                                apply_reserved(&mut qout, inner_id.reserved);
                                let _ = outer_udp.tx.try_send((ep.ip(), ep.port(), qout));
                            }
                        }
                        TunnResult::WriteToTunnelV4(ip_pkt, _)
                        | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                            last_rx = Instant::now();
                            if !established {
                                established = true;
                                eprintln!("[alfredcore/wow] inner WARP active -> {ep}");
                            }
                            match rx_to_inner_stack.try_send(ip_pkt.to_vec()) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(_)) => {}
                                Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                            }
                        }
                        TunnResult::Done => {
                            last_rx = Instant::now();
                        }
                        TunnResult::Err(_) => {}
                    }
                }
                _ = timer.tick() => {
                    if !established && started_at.elapsed() >= INNER_HANDSHAKE_TIMEOUT {
                        eprintln!("[alfredcore/wow] inner handshake timeout on {ep}; rotating");
                        rotate = true;
                        continue;
                    }
                    if established {
                        let active_tx = last_tx_data.is_some_and(|t| t.elapsed() < INNER_IDLE_RECONNECT);
                        if active_tx && last_rx.elapsed() >= INNER_IDLE_RECONNECT {
                            eprintln!("[alfredcore/wow] inner tunnel stalled on {ep}; rotating");
                            rotate = true;
                            continue;
                        }
                        if last_rx.elapsed() >= INNER_IDLE_SILENT_TIMEOUT {
                            eprintln!("[alfredcore/wow] inner idle liveness timeout (90s no RX) on {ep}; rotating");
                            rotate = true;
                            continue;
                        }
                    }
                    if let TunnResult::WriteToNetwork(pkt) = tunn.update_timers(&mut dst) {
                        let mut out = pkt.to_vec();
                        apply_reserved(&mut out, inner_id.reserved);
                        if outer_udp.tx.try_send((ep.ip(), ep.port(), out)).is_err()
                            && outer_udp.tx.is_closed()
                        {
                            return Err(anyhow!("outer UDP relay closed"));
                        }
                    }
                }
            }
        }
        attempt = attempt.wrapping_add(1);
        tokio::time::sleep(Duration::from_millis(200)).await;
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
