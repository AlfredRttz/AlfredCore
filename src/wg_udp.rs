use crate::obfuscate::{build_junk_burst, ObfsMode};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const MAX_PACKET: usize = 2048;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);
const IDLE_RECONNECT_TIMEOUT: Duration = Duration::from_secs(25);

/// Inject Cloudflare WARP's 3-byte `reserved` client_id into WireGuard message header bytes [1..4].
pub fn apply_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 {
        packet[1] = reserved[0];
        packet[2] = reserved[1];
        packet[3] = reserved[2];
    }
}

/// Clear WireGuard reserved bytes [1..4] back to zero before passing to boringtun.
pub fn strip_reserved(packet: &mut [u8]) {
    if packet.len() >= 4 {
        packet[1] = 0;
        packet[2] = 0;
        packet[3] = 0;
    }
}

/// Decode a WireGuard base64 key into 32 raw bytes.
fn decode_key(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(b64.trim())
        .with_context(|| format!("invalid base64 in {label}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

/// Build a `boringtun::noise::Tunn` from a registered Cloudflare WARP identity.
pub fn build_tunnel(identity: &WarpIdentity, keepalive_secs: u16, index: u32) -> Result<Tunn> {
    let priv_bytes = decode_key(&identity.private_key, "private_key")?;
    let peer_bytes = decode_key(&identity.peer_public_key, "peer_public_key")?;
    let secret = StaticSecret::from(priv_bytes);
    let peer = PublicKey::from(peer_bytes);
    let keepalive = if keepalive_secs > 0 {
        Some(keepalive_secs)
    } else {
        None
    };
    Tunn::new(secret, peer, None, keepalive, index, None)
        .map_err(|e| anyhow!("boringtun init failed: {e}"))
}

enum SessionOutcome {
    Rotate,
    Stopped,
}

/// Run the real WireGuard (Noise_IKpsk2) UDP transport against Cloudflare WARP with
/// automatic endpoint rotation:
/// - Rotates through `endpoints` if a handshake times out (~4s) or gets ICMP-rejected
/// - Tries junk burst when `--obfs` requests it on the first pass, then falls back to clean
///   WireGuard packets on subsequent passes in case a middlebox drops unknown UDP flows
/// - Injects Cloudflare `reserved` header bytes on every outgoing packet
/// - Drains queued follow-up packets right after handshake completion
pub async fn run_udp_session(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    keepalive_secs: u16,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    if endpoints.is_empty() {
        return Err(anyhow!("no WireGuard UDP endpoints provided"));
    }

    if obfs.uses_padding() || obfs.uses_quic_mimic() {
        eprintln!(
            "[alfredcore/wg] note: standard Cloudflare WARP only supports junk+reserved obfuscation (obfs={obfs:?})"
        );
    }

    let mut attempt: usize = 0;
    loop {
        let ep = endpoints[attempt % endpoints.len()];
        let pass = attempt / endpoints.len();
        let use_junk = obfs.uses_junk() && pass % 2 == 0;
        let idx = (attempt as u32).wrapping_add(1);

        match run_single_endpoint(
            &identity,
            ep,
            idx,
            use_junk,
            keepalive_secs,
            &mut tx_from_stack,
            &rx_to_stack,
        )
        .await
        {
            Ok(SessionOutcome::Stopped) => return Ok(()),
            Ok(SessionOutcome::Rotate) => {
                attempt = attempt.wrapping_add(1);
                let next_ep = endpoints[attempt % endpoints.len()];
                eprintln!("[alfredcore/wg] rotating endpoint {ep} -> {next_ep} (attempt #{})", attempt + 1);
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(err) => {
                eprintln!("[alfredcore/wg] endpoint {ep} error: {err:#}");
                attempt = attempt.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        }
    }
}

async fn run_single_endpoint(
    identity: &WarpIdentity,
    endpoint: SocketAddr,
    index: u32,
    use_junk: bool,
    keepalive_secs: u16,
    tx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    rx_to_stack: &mpsc::Sender<Vec<u8>>,
) -> Result<SessionOutcome> {
    let mut tunn = build_tunnel(identity, keepalive_secs, index)?;
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("failed to bind local UDP socket")?;
    socket
        .connect(endpoint)
        .await
        .with_context(|| format!("failed to connect UDP socket to {endpoint}"))?;

    if use_junk {
        let burst = build_junk_burst(2, 32, 80);
        for junk in burst {
            let _ = socket.send(&junk).await;
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        eprintln!("[alfredcore/wg] sent pre-handshake junk burst -> {endpoint}");
    }

    let mut dst = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut established = false;
    let started_at = Instant::now();
    let mut last_rx = Instant::now();
    let mut last_tx_data = Option::<Instant>::None;
    let mut consecutive_udp_errs: u32 = 0;

    if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut dst, false) {
        let mut out = pkt.to_vec();
        apply_reserved(&mut out, identity.reserved);
        if let Err(err) = socket.send(&out).await {
            eprintln!("[alfredcore/wg] initial send failed -> {endpoint}: {err}");
            return Ok(SessionOutcome::Rotate);
        }
        eprintln!("[alfredcore/wg] handshake initiation sent -> {endpoint} (junk={use_junk})");
    }

    let mut timer = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            maybe_pkt = tx_from_stack.recv() => {
                let Some(ip_pkt) = maybe_pkt else {
                    return Ok(SessionOutcome::Stopped);
                };
                last_tx_data = Some(Instant::now());
                match tunn.encapsulate(&ip_pkt, &mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let mut out = pkt.to_vec();
                        apply_reserved(&mut out, identity.reserved);
                        if let Err(err) = socket.send(&out).await {
                            eprintln!("[alfredcore/wg] encap send error: {err}");
                            if matches!(err.kind(), ErrorKind::NetworkUnreachable | ErrorKind::ConnectionRefused) {
                                return Ok(SessionOutcome::Rotate);
                            }
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[alfredcore/wg] encap error: {err:?}");
                    }
                    _ => {}
                }
            }
            _ = timer.tick() => {
                if !established && started_at.elapsed() >= HANDSHAKE_TIMEOUT {
                    eprintln!("[alfredcore/wg] handshake timeout on {endpoint} after {:?}", HANDSHAKE_TIMEOUT);
                    return Ok(SessionOutcome::Rotate);
                }
                if established {
                    let active_tx = last_tx_data.is_some_and(|t| t.elapsed() < IDLE_RECONNECT_TIMEOUT);
                    if active_tx && last_rx.elapsed() >= IDLE_RECONNECT_TIMEOUT {
                        eprintln!("[alfredcore/wg] tunnel stalled on {endpoint} (no RX for {:?})", last_rx.elapsed());
                        return Ok(SessionOutcome::Rotate);
                    }
                }
                match tunn.update_timers(&mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let mut out = pkt.to_vec();
                        apply_reserved(&mut out, identity.reserved);
                        if let Err(err) = socket.send(&out).await {
                            eprintln!("[alfredcore/wg] timer send error: {err}");
                            if matches!(err.kind(), ErrorKind::NetworkUnreachable | ErrorKind::ConnectionRefused) {
                                return Ok(SessionOutcome::Rotate);
                            }
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[alfredcore/wg] timer error: {err:?}");
                    }
                    _ => {}
                }
            }
            res = socket.recv(&mut recv_buf) => {
                match res {
                    Ok(n) if n > 0 => {
                        consecutive_udp_errs = 0;
                        let pkt = &mut recv_buf[..n];
                        strip_reserved(pkt);
                        match tunn.decapsulate(None, pkt, &mut dst) {
                            TunnResult::WriteToNetwork(reply) => {
                                last_rx = Instant::now();
                                let mut out = reply.to_vec();
                                apply_reserved(&mut out, identity.reserved);
                                let _ = socket.send(&out).await;
                                if !established {
                                    established = true;
                                    eprintln!("[alfredcore/wg] handshake established with {endpoint} (tunnel IP: {})", identity.ipv4);
                                }
                                // Drain follow-up packets queued by boringtun after handshake completion.
                                while let TunnResult::WriteToNetwork(queued) = tunn.decapsulate(None, &[], &mut dst) {
                                    let mut qout = queued.to_vec();
                                    apply_reserved(&mut qout, identity.reserved);
                                    let _ = socket.send(&qout).await;
                                }
                            }
                            TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                last_rx = Instant::now();
                                if !established {
                                    established = true;
                                    eprintln!("[alfredcore/wg] tunnel active (IPv4 pkt {} bytes)", ip_pkt.len());
                                }
                                match rx_to_stack.try_send(ip_pkt.to_vec()) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(_)) => {
                                        eprintln!("[alfredcore/wg] warning: netstack RX queue full, dropped packet");
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => {
                                        return Ok(SessionOutcome::Stopped);
                                    }
                                }
                            }
                            TunnResult::WriteToTunnelV6(_ip_pkt, _) => {
                                last_rx = Instant::now();
                                if !established {
                                    established = true;
                                    eprintln!("[alfredcore/wg] tunnel active (IPv6 packet received)");
                                }
                            }
                            TunnResult::Err(err) => {
                                eprintln!("[alfredcore/wg] decap error: {err:?}");
                            }
                            TunnResult::Done => {
                                last_rx = Instant::now();
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        consecutive_udp_errs += 1;
                        eprintln!("[alfredcore/wg] UDP recv error on {endpoint}: {err}");
                        if matches!(err.kind(), ErrorKind::ConnectionRefused | ErrorKind::NetworkUnreachable)
                            || consecutive_udp_errs >= 3
                        {
                            return Ok(SessionOutcome::Rotate);
                        }
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_header_apply_and_strip() {
        let mut pkt = [0x01u8, 0x00, 0x00, 0x00, 0xDE, 0xAD];
        apply_reserved(&mut pkt, [11, 22, 33]);
        assert_eq!(&pkt[1..4], &[11, 22, 33]);
        strip_reserved(&mut pkt);
        assert_eq!(&pkt[1..4], &[0, 0, 0]);
    }
}
