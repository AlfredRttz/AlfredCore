use crate::config::CoreState;
use crate::obfuscate::{build_decoy_burst, random_jitter_ms, random_keepalive_secs, DecoyKind, ObfsMode};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const MAX_PACKET: usize = 2048;
const RACE_GROUP_SIZE: usize = 3;
const RACE_TIMEOUT: Duration = Duration::from_millis(3500);
const IDLE_RECONNECT_TIMEOUT: Duration = Duration::from_secs(22);
const IDLE_SILENT_REKEY_TIMEOUT: Duration = Duration::from_secs(90);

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

struct HandshakeWinner {
    endpoint: SocketAddr,
    tunn: Tunn,
    socket: UdpSocket,
    initial_replies: Vec<Vec<u8>>,
    rtt_ms: u64,
    decoy_label: &'static str,
}

fn decoy_for_wave(obfs: ObfsMode, wave: usize) -> (Option<DecoyKind>, &'static str) {
    if obfs == ObfsMode::Off {
        return (None, "clean");
    }
    if obfs == ObfsMode::MimicQuic {
        return (Some(DecoyKind::QuicLike), "quic-decoy");
    }
    if obfs == ObfsMode::Stun {
        return (Some(DecoyKind::StunLike), "stun-decoy");
    }
    match wave % 5 {
        0 => (Some(DecoyKind::Random), "junk"),
        1 => (Some(DecoyKind::StunLike), "stun-decoy"),
        2 => (None, "clean"),
        3 => (Some(DecoyKind::QuicLike), "quic-decoy"),
        _ => (Some(DecoyKind::DtlsLike), "dtls-decoy"),
    }
}

async fn attempt_handshake(
    identity: Arc<WarpIdentity>,
    endpoint: SocketAddr,
    index: u32,
    keepalive_secs: u16,
    decoy: Option<DecoyKind>,
    decoy_label: &'static str,
) -> Option<HandshakeWinner> {
    let mut tunn = build_tunnel(&identity, keepalive_secs, index).ok()?;
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(endpoint).await.ok()?;

    // Standards-compatible pre-handshake decoy burst with jittered spacing (breaks static first-packet DPI).
    if let Some(kind) = decoy {
        let count = random_jitter_ms(3, 5) as usize;
        let burst = build_decoy_burst(kind, count);
        for pkt in burst {
            let _ = socket.send(&pkt).await;
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(4, 24))).await;
        }
        tokio::time::sleep(Duration::from_millis(random_jitter_ms(6, 22))).await;
    }

    let mut dst = vec![0u8; MAX_PACKET];
    let init = match tunn.format_handshake_initiation(&mut dst, false) {
        TunnResult::WriteToNetwork(p) => {
            let mut out = p.to_vec();
            apply_reserved(&mut out, identity.reserved);
            out
        }
        _ => return None,
    };

    let start = Instant::now();
    socket.send(&init).await.ok()?;

    let mut recv_buf = vec![0u8; MAX_PACKET];
    let deadline = Instant::now() + RACE_TIMEOUT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return None;
        }
        match tokio::time::timeout(remaining, socket.recv(&mut recv_buf)).await {
            Ok(Ok(n)) if n >= 92 => {
                let pkt = &mut recv_buf[..n];
                strip_reserved(pkt);
                match tunn.decapsulate(None, pkt, &mut dst) {
                    TunnResult::WriteToNetwork(reply) => {
                        let mut initial_replies = Vec::new();
                        let mut first = reply.to_vec();
                        apply_reserved(&mut first, identity.reserved);
                        initial_replies.push(first);
                        while let TunnResult::WriteToNetwork(q) = tunn.decapsulate(None, &[], &mut dst) {
                            let mut qout = q.to_vec();
                            apply_reserved(&mut qout, identity.reserved);
                            initial_replies.push(qout);
                        }
                        return Some(HandshakeWinner {
                            endpoint,
                            tunn,
                            socket,
                            initial_replies,
                            rtt_ms: start.elapsed().as_millis() as u64,
                            decoy_label,
                        });
                    }
                    TunnResult::Done => {
                        return Some(HandshakeWinner {
                            endpoint,
                            tunn,
                            socket,
                            initial_replies: Vec::new(),
                            rtt_ms: start.elapsed().as_millis() as u64,
                            decoy_label,
                        });
                    }
                    _ => {}
                }
            }
            Ok(Ok(_)) => continue,
            _ => return None,
        }
    }
}

/// Race a wave of up to 3 candidate endpoints concurrently (Happy Eyeballs) and return the first verified winner.
async fn race_wave(
    identity: &Arc<WarpIdentity>,
    candidates: &[SocketAddr],
    base_index: u32,
    keepalive_secs: u16,
    decoy: Option<DecoyKind>,
    decoy_label: &'static str,
) -> Option<HandshakeWinner> {
    let mut set = JoinSet::new();
    for (i, &ep) in candidates.iter().enumerate() {
        let id_clone = Arc::clone(identity);
        let idx = base_index.wrapping_add(i as u32 + 1);
        set.spawn(async move {
            attempt_handshake(id_clone, ep, idx, keepalive_secs, decoy, decoy_label).await
        });
    }
    while let Some(res) = set.join_next().await {
        if let Ok(Some(winner)) = res {
            set.abort_all();
            return Some(winner);
        }
    }
    None
}

/// Run the real WireGuard (Noise_IKpsk2) UDP transport against Cloudflare WARP:
/// - Parallel Happy Eyeballs racing (3 endpoints at once) for 3x-5x faster connects
/// - Fresh ephemeral source port per race (avoids per-5-tuple throttling)
/// - Rotating anti-DPI decoy strategy (`junk` -> `clean` -> `quic-decoy` -> `dtls-decoy`)
/// - Jittered keepalive (15..22s) to defeat periodic keepalive fingerprinting
/// - Caches winning endpoint to `alfredcore_state.json` for fast future connects
pub async fn run_udp_session(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    work_dir: PathBuf,
    protocol: String,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    if endpoints.is_empty() {
        return Err(anyhow!("no WireGuard UDP endpoints provided"));
    }

    if obfs.uses_padding() || obfs.uses_quic_mimic() {
        eprintln!(
            "[alfredcore/wg] anti-DPI active (obfs={obfs:?}: rotating decoy bursts + reserved bytes + jittered keepalive + fresh ports)"
        );
    }

    let mut wave: usize = 0;
    let mut idx_counter: u32 = 1;
    loop {
        let (decoy, decoy_label) = decoy_for_wave(obfs, wave);
        let start = (wave * RACE_GROUP_SIZE) % endpoints.len();
        let mut group = Vec::with_capacity(RACE_GROUP_SIZE);
        for offset in 0..RACE_GROUP_SIZE.min(endpoints.len()) {
            let ep = endpoints[(start + offset) % endpoints.len()];
            if !group.contains(&ep) {
                group.push(ep);
            }
        }
        let keepalive_secs = random_keepalive_secs(15, 22);
        eprintln!(
            "[alfredcore/wg] racing {} endpoints (wave={}, mode={decoy_label}, ka={keepalive_secs}s): {:?}",
            group.len(),
            wave + 1,
            group
        );

        let winner = race_wave(&identity, &group, idx_counter, keepalive_secs, decoy, decoy_label).await;
        idx_counter = idx_counter.wrapping_add(16);

        let Some(winner) = winner else {
            wave = wave.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(120, 320))).await;
            continue;
        };

        eprintln!(
            "[alfredcore/wg] handshake established -> {} ({} ms, mode={}, tunnel IP: {})",
            winner.endpoint, winner.rtt_ms, winner.decoy_label, identity.ipv4
        );
        // Persist winning endpoint so next startup tries it first.
        let mut st = CoreState::load(&work_dir);
        st.last_endpoint = Some(winner.endpoint.to_string());
        st.last_latency_ms = Some(winner.rtt_ms);
        st.protocol = Some(protocol.clone());
        st.save(&work_dir);

        match run_established(
            &identity,
            winner,
            &mut tx_from_stack,
            &rx_to_stack,
        )
        .await
        {
            SessionEnd::Stopped => return Ok(()),
            SessionEnd::Reconnect(reason) => {
                eprintln!("[alfredcore/wg] reconnecting ({reason})");
                wave = wave.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(random_jitter_ms(100, 250))).await;
            }
        }
    }
}

enum SessionEnd {
    Stopped,
    Reconnect(&'static str),
}

async fn run_established(
    identity: &WarpIdentity,
    mut w: HandshakeWinner,
    tx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    rx_to_stack: &mpsc::Sender<Vec<u8>>,
) -> SessionEnd {
    for pkt in w.initial_replies.drain(..) {
        if let Err(err) = w.socket.send(&pkt).await {
            eprintln!("[alfredcore/wg] initial reply send error: {err}");
            return SessionEnd::Reconnect("initial reply send error");
        }
    }

    let mut dst = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut last_rx = Instant::now();
    let mut last_tx_data = Option::<Instant>::None;
    let mut consecutive_udp_errs: u32 = 0;
    let mut timer = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            maybe_pkt = tx_from_stack.recv() => {
                let Some(first_pkt) = maybe_pkt else {
                    return SessionEnd::Stopped;
                };
                last_tx_data = Some(Instant::now());
                let mut cur = Some(first_pkt);
                for _ in 0..32 {
                    let Some(ip_pkt) = cur.take() else { break; };
                    match w.tunn.encapsulate(&ip_pkt, &mut dst) {
                        TunnResult::WriteToNetwork(pkt) => {
                            let mut out = pkt.to_vec();
                            apply_reserved(&mut out, identity.reserved);
                            if let Err(err) = w.socket.send(&out).await {
                                if matches!(err.kind(), ErrorKind::NetworkUnreachable | ErrorKind::ConnectionRefused) {
                                    return SessionEnd::Reconnect("UDP path unreachable");
                                }
                            }
                        }
                        TunnResult::Err(err) => {
                            eprintln!("[alfredcore/wg] encap error: {err:?}");
                        }
                        _ => {}
                    }
                    cur = tx_from_stack.try_recv().ok();
                }
            }
            _ = timer.tick() => {
                let active_tx = last_tx_data.is_some_and(|t| t.elapsed() < IDLE_RECONNECT_TIMEOUT);
                if active_tx && last_rx.elapsed() >= IDLE_RECONNECT_TIMEOUT {
                    return SessionEnd::Reconnect("tunnel stalled (no RX)");
                }
                // Even while idle (screen off for hours / Wi-Fi <-> 4G switch / carrier NAT drop),
                // proactively re-handshake if nothing has been received for 90s.
                if last_rx.elapsed() >= IDLE_SILENT_REKEY_TIMEOUT {
                    return SessionEnd::Reconnect("idle liveness timeout (90s no RX)");
                }
                match w.tunn.update_timers(&mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let mut out = pkt.to_vec();
                        apply_reserved(&mut out, identity.reserved);
                        if let Err(err) = w.socket.send(&out).await {
                            if matches!(err.kind(), ErrorKind::NetworkUnreachable | ErrorKind::ConnectionRefused) {
                                return SessionEnd::Reconnect("timer UDP unreachable");
                            }
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[alfredcore/wg] timer error: {err:?}");
                        return SessionEnd::Reconnect("wireguard timer error");
                    }
                    _ => {}
                }
            }
            res = w.socket.recv(&mut recv_buf) => {
                match res {
                    Ok(first_n) if first_n > 0 => {
                        consecutive_udp_errs = 0;
                        let mut batch_n = Some(first_n);
                        for _ in 0..32 {
                            let Some(n) = batch_n.take() else { break; };
                            if n > 0 {
                                let pkt = &mut recv_buf[..n];
                                strip_reserved(pkt);
                                match w.tunn.decapsulate(None, pkt, &mut dst) {
                                    TunnResult::WriteToNetwork(reply) => {
                                        last_rx = Instant::now();
                                        let mut out = reply.to_vec();
                                        apply_reserved(&mut out, identity.reserved);
                                        let _ = w.socket.send(&out).await;
                                        while let TunnResult::WriteToNetwork(q) = w.tunn.decapsulate(None, &[], &mut dst) {
                                            let mut qout = q.to_vec();
                                            apply_reserved(&mut qout, identity.reserved);
                                            let _ = w.socket.send(&qout).await;
                                        }
                                    }
                                    TunnResult::WriteToTunnelV4(ip_pkt, _)
                                    | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                        last_rx = Instant::now();
                                        match rx_to_stack.try_send(ip_pkt.to_vec()) {
                                            Ok(()) => {}
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                eprintln!("[alfredcore/wg] warning: netstack RX queue full");
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                return SessionEnd::Stopped;
                                            }
                                        }
                                    }
                                    TunnResult::Done => {
                                        last_rx = Instant::now();
                                    }
                                    TunnResult::Err(err) => {
                                        eprintln!("[alfredcore/wg] decap error: {err:?}");
                                    }
                                }
                            }
                            match w.socket.try_recv(&mut recv_buf) {
                                Ok(next_n) => batch_n = Some(next_n),
                                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        consecutive_udp_errs += 1;
                        if matches!(err.kind(), ErrorKind::ConnectionRefused | ErrorKind::NetworkUnreachable)
                            || consecutive_udp_errs >= 3
                        {
                            return SessionEnd::Reconnect("repeated UDP recv error");
                        }
                        tokio::time::sleep(Duration::from_millis(150)).await;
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

    #[test]
    fn decoy_rotation_cycles_clean_and_stealth_modes() {
        assert_eq!(decoy_for_wave(ObfsMode::Off, 0).0, None);
        assert_eq!(decoy_for_wave(ObfsMode::Stun, 0).0, Some(DecoyKind::StunLike));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 0).0, Some(DecoyKind::Random));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 1).0, Some(DecoyKind::StunLike));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 2).0, None);
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 3).0, Some(DecoyKind::QuicLike));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 4).0, Some(DecoyKind::DtlsLike));
    }
}
