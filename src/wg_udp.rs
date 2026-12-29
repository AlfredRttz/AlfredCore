use crate::config::CoreState;
use crate::masque::build_dataplane_dns_probe;
use crate::obfuscate::{
    build_decoy_burst, build_ice_stun_packet, random_jitter_ms, random_keepalive_secs, DecoyKind,
    ObfsMode,
};
use crate::sysprofile::{bind_tokio_udp_for, is_transient_net_err, profile};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

const MAX_PACKET: usize = 2048;
const RACE_GROUP_SIZE: usize = 6;
const RACE_TIMEOUT_FAST: Duration = Duration::from_millis(1600);
const RACE_TIMEOUT_SLOW: Duration = Duration::from_millis(2400);
const ACTIVE_TX_PROBE_AFTER: Duration = Duration::from_secs(12);
const IDLE_PROBE_AFTER: Duration = Duration::from_secs(60);
const PROBE_REPLY_TIMEOUT: Duration = Duration::from_secs(4);
const STUN_IDLE_REFRESH_AFTER: Duration = Duration::from_secs(15);
const BLACKHOLE_COOLDOWN: Duration = Duration::from_secs(75);
const BATCH_SIZE: usize = 64;
const WARN_INTERVAL: Duration = Duration::from_secs(5);
const MAX_TRANSIENT_UDP_ERRS: u32 = 32;

#[cfg(any(target_os = "linux", target_os = "android"))]
const ENOBUFS_ERRNO: i32 = 105;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd"
))]
const ENOBUFS_ERRNO: i32 = 55;
#[cfg(target_os = "windows")]
const ENOBUFS_ERRNO: i32 = 10055;
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "windows",
)))]
const ENOBUFS_ERRNO: i32 = 105;

/// Bind a tuned UDP socket matching `endpoint`'s IP family with adaptive buffers + `SO_MARK`.
pub async fn bind_udp_for(endpoint: SocketAddr) -> std::io::Result<UdpSocket> {
    bind_tokio_udp_for(endpoint)
}

/// Raise OS `SO_RCVBUF`/`SO_SNDBUF` on a UDP socket via `socket2` (cross-platform).
pub fn tune_udp_socket(sock: &UdpSocket, buf_bytes: usize) {
    let sref = socket2::SockRef::from(sock);
    let _ = sref.set_recv_buffer_size(buf_bytes);
    let _ = sref.set_send_buffer_size(buf_bytes);
    let _ = crate::sysprofile::apply_mark(sref);
}

async fn send_udp_resilient(sock: &UdpSocket, pkt: &[u8]) -> std::io::Result<()> {
    match sock.send(pkt).await {
        Ok(_) => Ok(()),
        Err(err)
            if err.kind() == ErrorKind::WouldBlock || err.raw_os_error() == Some(ENOBUFS_ERRNO) =>
        {
            tokio::time::sleep(Duration::from_millis(2)).await;
            sock.send(pkt).await.map(|_| ())
        }
        Err(err) => Err(err),
    }
}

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

fn decode_key(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(b64.trim())
        .with_context(|| format!("invalid base64 in {label}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

/// Build a `boringtun 0.7` `Tunn` from a registered Cloudflare WARP identity.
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
    Ok(Tunn::new(secret, peer, None, keepalive, index, None))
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
        return if wave % 2 == 0 {
            (Some(DecoyKind::QuicV2Bait), "quic-v2-bait")
        } else {
            (Some(DecoyKind::QuicInitialLike), "quic-v1-initial")
        };
    }
    if obfs == ObfsMode::Stun {
        return (Some(DecoyKind::StunLike), "stun-ice");
    }
    if matches!(obfs, ObfsMode::Gfw | ObfsMode::Aggressive | ObfsMode::Firewall) {
        return match wave % 4 {
            0 => (Some(DecoyKind::IkeV2Like), "ikev2-cps"),
            1 => (Some(DecoyKind::StunLike), "stun-ice"),
            2 => (Some(DecoyKind::QuicV2Bait), "quic-v2-bait"),
            _ => (Some(DecoyKind::Random), "junk"),
        };
    }
    match wave % 6 {
        0 => (Some(DecoyKind::StunLike), "stun-ice"),
        1 => (Some(DecoyKind::IkeV2Like), "ikev2-cps"),
        2 => (Some(DecoyKind::Random), "junk"),
        3 => (None, "clean"),
        4 => (Some(DecoyKind::QuicV2Bait), "quic-v2-bait"),
        _ => (Some(DecoyKind::DtlsLike), "dtls-decoy"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn attempt_handshake(
    identity: Arc<WarpIdentity>,
    endpoint: SocketAddr,
    index: u32,
    keepalive_secs: u16,
    decoy: Option<DecoyKind>,
    decoy_label: &'static str,
    race_timeout: Duration,
    verify_dataplane: bool,
) -> Option<HandshakeWinner> {
    let mut tunn = build_tunnel(&identity, keepalive_secs, index).ok()?;
    let socket = bind_udp_for(endpoint).await.ok()?;
    tune_udp_socket(&socket, profile().udp_sock_buf);
    socket.connect(endpoint).await.ok()?;

    if let Some(kind) = decoy {
        let count = match kind {
            DecoyKind::QuicInitialLike | DecoyKind::QuicV2Bait => 1,
            DecoyKind::StunLike | DecoyKind::IkeV2Like => 2,
            _ => random_jitter_ms(2, 3) as usize,
        };
        for pkt in build_decoy_burst(kind, count) {
            let _ = socket.send(&pkt).await;
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(2, 6))).await;
        }
        tokio::time::sleep(Duration::from_millis(random_jitter_ms(2, 5))).await;
    }

    let mut dst = vec![0u8; MAX_PACKET];
    let init = match tunn.format_handshake_initiation(&mut dst, false) {
        TunnResult::WriteToNetwork(p) => {
            apply_reserved(p, identity.reserved);
            p.to_vec()
        }
        _ => return None,
    };

    let start = Instant::now();
    send_udp_resilient(&socket, &init).await.ok()?;

    let mut recv_buf = vec![0u8; MAX_PACKET];
    let deadline = Instant::now() + race_timeout;
    let mut initial_replies = Vec::new();
    let mut handshake_done = false;

    while !handshake_done {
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
                        apply_reserved(reply, identity.reserved);
                        initial_replies.push(reply.to_vec());
                        while let TunnResult::WriteToNetwork(q) =
                            tunn.decapsulate(None, &[], &mut dst)
                        {
                            apply_reserved(q, identity.reserved);
                            initial_replies.push(q.to_vec());
                        }
                        handshake_done = true;
                    }
                    TunnResult::Done => {
                        handshake_done = true;
                    }
                    _ => {}
                }
            }
            Ok(Ok(_)) => continue,
            _ => return None,
        }
    }

    let rtt_ms = start.elapsed().as_millis() as u64;

    // Optional live end-to-end encrypted DNS data-plane check: catches Iranian DPI that allows
    // the 2-packet WireGuard handshake but drops subsequent Type-4 data packets!
    if verify_dataplane {
        for pkt in initial_replies.drain(..) {
            send_udp_resilient(&socket, &pkt).await.ok()?;
        }
        let local_v4: Ipv4Addr = identity
            .ipv4
            .split('/')
            .next()
            .unwrap_or("172.16.0.2")
            .trim()
            .parse()
            .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
        let dns_probe = build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 1, 1, 1));
        if let TunnResult::WriteToNetwork(enc) = tunn.encapsulate(&dns_probe, &mut dst) {
            apply_reserved(enc, identity.reserved);
            send_udp_resilient(&socket, enc).await.ok()?;
        }
        let data_deadline = Instant::now() + Duration::from_millis(1800);
        let mut got_data = false;
        while Instant::now() < data_deadline {
            let rem = data_deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, socket.recv(&mut recv_buf)).await {
                Ok(Ok(n)) if n >= 32 => {
                    let pkt = &mut recv_buf[..n];
                    strip_reserved(pkt);
                    match tunn.decapsulate(None, pkt, &mut dst) {
                        TunnResult::WriteToTunnelV4(_, _) | TunnResult::WriteToTunnelV6(_, _) => {
                            got_data = true;
                            break;
                        }
                        TunnResult::WriteToNetwork(r) => {
                            apply_reserved(r, identity.reserved);
                            let _ = send_udp_resilient(&socket, r).await;
                        }
                        _ => {}
                    }
                }
                Ok(Ok(_)) => continue,
                _ => break,
            }
        }
        if !got_data {
            return None;
        }
    }

    Some(HandshakeWinner {
        endpoint,
        tunn,
        socket,
        initial_replies,
        rtt_ms,
        decoy_label,
    })
}

#[allow(clippy::too_many_arguments)]
async fn race_wave(
    identity: &Arc<WarpIdentity>,
    candidates: &[SocketAddr],
    base_index: u32,
    keepalive_secs: u16,
    decoy: Option<DecoyKind>,
    decoy_label: &'static str,
    race_timeout: Duration,
    mix_auto_wave0: bool,
    verify_dataplane: bool,
) -> Option<HandshakeWinner> {
    let mut set = JoinSet::new();
    for (i, &ep) in candidates.iter().enumerate() {
        let id_clone = Arc::clone(identity);
        let idx = base_index.wrapping_add(i as u32 + 1);
        let (ep_decoy, ep_label) = if mix_auto_wave0 {
            match i % 6 {
                0 | 3 => (Some(DecoyKind::StunLike), "stun-ice"),
                1 => (Some(DecoyKind::IkeV2Like), "ikev2-cps"),
                2 => (Some(DecoyKind::Random), "junk"),
                4 => (Some(DecoyKind::QuicV2Bait), "quic-v2-bait"),
                _ => (None, "clean"),
            }
        } else {
            (decoy, decoy_label)
        };
        set.spawn(async move {
            attempt_handshake(
                id_clone,
                ep,
                idx,
                keepalive_secs,
                ep_decoy,
                ep_label,
                race_timeout,
                verify_dataplane,
            )
            .await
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

/// Backward-compatible WireGuard UDP session runner.
pub async fn run_udp_session(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    work_dir: PathBuf,
    protocol: String,
    tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    run_udp_session_ext(
        identity,
        endpoints,
        obfs,
        work_dir,
        protocol,
        tx_from_stack,
        rx_to_stack,
        None,
        None,
        true,
    )
    .await
}

/// Backward-compatible WireGuard UDP session runner with `ready_tx`.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_session_with_ready(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    work_dir: PathBuf,
    protocol: String,
    tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
    ready_tx: Option<tokio::sync::watch::Sender<bool>>,
) -> Result<()> {
    run_udp_session_ext(
        identity,
        endpoints,
        obfs,
        work_dir,
        protocol,
        tx_from_stack,
        rx_to_stack,
        ready_tx,
        None,
        true,
    )
    .await
}

/// Full-featured WireGuard UDP session with data-plane verification, idle STUN pinhole refresh,
/// transient mobile socket error resilience, and `--exit-loc` rotation channel.
#[allow(clippy::too_many_arguments)]
pub async fn run_udp_session_ext(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    work_dir: PathBuf,
    protocol: String,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
    ready_tx: Option<tokio::sync::watch::Sender<bool>>,
    mut reconnect_rx: Option<mpsc::Receiver<()>>,
    verify_dataplane: bool,
) -> Result<()> {
    if endpoints.is_empty() {
        return Err(anyhow!("no WireGuard UDP endpoints provided"));
    }

    if obfs != ObfsMode::Off {
        eprintln!(
            "[alfredcore/wg] anti-DPI active (obfs={obfs:?}: ICE STUN + IKEv2 CPS + QUIC-v2 bait + data-plane check + adaptive UDP buffers)"
        );
    }

    let mut wave: usize = 0;
    let mut idx_counter: u32 = 1;
    let mut last_good: Option<SocketAddr> = None;
    let mut cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
    let local_v4: Ipv4Addr = identity
        .ipv4
        .split('/')
        .next()
        .unwrap_or("172.16.0.2")
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

    loop {
        let now = Instant::now();
        cooldowns.retain(|_, exp| *exp > now);
        let (decoy, decoy_label) = decoy_for_wave(obfs, wave);
        let mut group = Vec::with_capacity(RACE_GROUP_SIZE);
        if let Some(prev) = last_good.take() {
            if !cooldowns.contains_key(&prev) {
                group.push(prev);
            }
        }
        let start = (wave * RACE_GROUP_SIZE) % endpoints.len();
        for skip_cooled in [true, false] {
            for offset in 0..endpoints.len() {
                if group.len() >= RACE_GROUP_SIZE {
                    break;
                }
                let ep = endpoints[(start + offset) % endpoints.len()];
                if skip_cooled && cooldowns.contains_key(&ep) {
                    continue;
                }
                if !group.contains(&ep) {
                    group.push(ep);
                }
            }
        }
        let keepalive_secs = random_keepalive_secs(12, 17);
        eprintln!(
            "[alfredcore/wg] racing {} endpoints (wave={}, mode={decoy_label}, ka={keepalive_secs}s): {:?}",
            group.len(),
            wave + 1,
            group
        );

        let race_timeout = if wave < 2 {
            RACE_TIMEOUT_FAST
        } else {
            RACE_TIMEOUT_SLOW
        };
        let mix_auto_wave0 = obfs == ObfsMode::Auto && wave == 0;
        let winner = race_wave(
            &identity,
            &group,
            idx_counter,
            keepalive_secs,
            decoy,
            decoy_label,
            race_timeout,
            mix_auto_wave0,
            verify_dataplane,
        )
        .await;
        idx_counter = idx_counter.wrapping_add(16);

        let Some(winner) = winner else {
            wave = wave.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(40, 120))).await;
            continue;
        };

        let win_ep = winner.endpoint;
        eprintln!(
            "[alfredcore/wg] handshake established -> {} ({} ms, mode={}, data_check={}, tunnel IP: {})",
            win_ep, winner.rtt_ms, winner.decoy_label, verify_dataplane, identity.ipv4
        );

        let mut st = CoreState::load(&work_dir);
        st.last_endpoint = Some(win_ep.to_string());
        st.last_latency_ms = Some(winner.rtt_ms);
        st.protocol = Some(protocol.clone());
        st.save(&work_dir);

        if let Some(ref tx) = ready_tx {
            let _ = tx.send(true);
        }
        let established_at = Instant::now();
        let rekey_decoy = if obfs == ObfsMode::Auto {
            Some(DecoyKind::StunLike)
        } else {
            decoy
        };
        let outcome = run_established(
            &identity,
            local_v4,
            winner,
            rekey_decoy,
            obfs != ObfsMode::Off,
            &mut tx_from_stack,
            &rx_to_stack,
            &mut reconnect_rx,
        )
        .await;
        if let Some(ref tx) = ready_tx {
            let _ = tx.send(false);
        }
        match outcome {
            SessionEnd::Stopped => return Ok(()),
            SessionEnd::Reconnect(reason) => {
                let is_blackhole = reason.contains("probe")
                    || reason.contains("policy")
                    || reason.contains("unreachable");
                if is_blackhole {
                    cooldowns.insert(win_ep, Instant::now() + BLACKHOLE_COOLDOWN);
                } else if established_at.elapsed() >= Duration::from_secs(30) {
                    last_good = Some(win_ep);
                }
                eprintln!("[alfredcore/wg] reconnecting ({reason})");
                wave = wave.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(random_jitter_ms(40, 120))).await;
            }
        }
    }
}

enum SessionEnd {
    Stopped,
    Reconnect(&'static str),
}

#[allow(clippy::too_many_arguments)]
async fn run_established(
    identity: &WarpIdentity,
    local_v4: Ipv4Addr,
    mut w: HandshakeWinner,
    rekey_decoy: Option<DecoyKind>,
    stun_idle_refresh: bool,
    tx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    rx_to_stack: &mpsc::Sender<Vec<u8>>,
    reconnect_rx: &mut Option<mpsc::Receiver<()>>,
) -> SessionEnd {
    for pkt in w.initial_replies.drain(..) {
        if let Err(err) = send_udp_resilient(&w.socket, &pkt).await {
            eprintln!("[alfredcore/wg] initial reply send error: {err}");
            return SessionEnd::Reconnect("initial reply send error");
        }
    }

    let mut dst = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut last_rx = Instant::now();
    let mut last_tx = Instant::now();
    let mut unanswered_tx_since = Option::<Instant>::None;
    let mut probe_sent_at = Option::<Instant>::None;
    let mut consecutive_udp_errs: u32 = 0;
    let mut decap_errs: u64 = 0;
    let mut encap_errs: u64 = 0;
    let mut last_warn: Option<Instant> = None;
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            Some(()) = async {
                match reconnect_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                return SessionEnd::Reconnect("exit-loc policy rotation");
            }
            maybe_pkt = tx_from_stack.recv() => {
                let Some(first_pkt) = maybe_pkt else {
                    return SessionEnd::Stopped;
                };
                // Refresh carrier NAT pinhole with a stealth ICE STUN packet after 15s idle
                if stun_idle_refresh && last_tx.elapsed() >= STUN_IDLE_REFRESH_AFTER {
                    let stun = build_ice_stun_packet();
                    let _ = w.socket.send(&stun).await;
                }
                last_tx = Instant::now();
                if unanswered_tx_since.is_none() {
                    unanswered_tx_since = Some(Instant::now());
                }
                let mut cur = Some(first_pkt);
                for _ in 0..BATCH_SIZE {
                    let Some(ip_pkt) = cur.take() else { break; };
                    match w.tunn.encapsulate(&ip_pkt, &mut dst) {
                        TunnResult::WriteToNetwork(pkt) => {
                            apply_reserved(pkt, identity.reserved);
                            if let Err(err) = send_udp_resilient(&w.socket, pkt).await {
                                if is_transient_net_err(&err) {
                                    consecutive_udp_errs += 1;
                                    if consecutive_udp_errs >= MAX_TRANSIENT_UDP_ERRS {
                                        return SessionEnd::Reconnect("sustained UDP send error");
                                    }
                                } else {
                                    return SessionEnd::Reconnect("UDP send fatal error");
                                }
                            } else {
                                consecutive_udp_errs = 0;
                            }
                        }
                        TunnResult::Err(_) => {
                            encap_errs += 1;
                        }
                        _ => {}
                    }
                    cur = tx_from_stack.try_recv().ok();
                }
            }
            _ = timer.tick() => {
                if let Some(sent_at) = probe_sent_at {
                    if last_rx > sent_at {
                        probe_sent_at = None;
                    } else if sent_at.elapsed() >= PROBE_REPLY_TIMEOUT {
                        return SessionEnd::Reconnect("liveness probe timeout");
                    }
                } else {
                    let tx_stalled = unanswered_tx_since
                        .is_some_and(|t| t.elapsed() >= ACTIVE_TX_PROBE_AFTER);
                    let need_probe = tx_stalled || last_rx.elapsed() >= IDLE_PROBE_AFTER;
                    if need_probe {
                        if let Some(kind) = rekey_decoy {
                            if let Some(cover) = build_decoy_burst(kind, 1).into_iter().next() {
                                let _ = w.socket.send(&cover).await;
                            }
                        }
                        // Send BOTH a 2-way handshake initiation AND an encrypted DNS dataplane ping
                        // so healthy peers reply immediately even if rekey is rate-limited.
                        let dns_ping = build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 1, 1, 1));
                        if let TunnResult::WriteToNetwork(enc) = w.tunn.encapsulate(&dns_ping, &mut dst) {
                            apply_reserved(enc, identity.reserved);
                            let _ = send_udp_resilient(&w.socket, enc).await;
                        }
                        if let TunnResult::WriteToNetwork(pkt) =
                            w.tunn.format_handshake_initiation(&mut dst, true)
                        {
                            apply_reserved(pkt, identity.reserved);
                            let _ = send_udp_resilient(&w.socket, pkt).await;
                        }
                        probe_sent_at = Some(Instant::now());
                    }
                }

                match w.tunn.update_timers(&mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        apply_reserved(pkt, identity.reserved);
                        let _ = send_udp_resilient(&w.socket, pkt).await;
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[alfredcore/wg] timer error: {err:?}");
                        return SessionEnd::Reconnect("wireguard timer error");
                    }
                    _ => {}
                }

                if (decap_errs > 0 || encap_errs > 0)
                    && last_warn.is_none_or(|t| t.elapsed() >= WARN_INTERVAL)
                {
                    eprintln!(
                        "[alfredcore/wg] stats warning: decap_err={decap_errs} encap_err={encap_errs}"
                    );
                    decap_errs = 0;
                    encap_errs = 0;
                    last_warn = Some(Instant::now());
                }
            }
            res = w.socket.recv(&mut recv_buf) => {
                match res {
                    Ok(first_n) if first_n > 0 => {
                        consecutive_udp_errs = 0;
                        let mut batch_n = Some(first_n);
                        for _ in 0..BATCH_SIZE {
                            let Some(n) = batch_n.take() else { break; };
                            if n > 0 {
                                let pkt = &mut recv_buf[..n];
                                strip_reserved(pkt);
                                match w.tunn.decapsulate(None, pkt, &mut dst) {
                                    TunnResult::WriteToNetwork(reply) => {
                                        last_rx = Instant::now();
                                        unanswered_tx_since = None;
                                        probe_sent_at = None;
                                        apply_reserved(reply, identity.reserved);
                                        let _ = send_udp_resilient(&w.socket, reply).await;
                                        while let TunnResult::WriteToNetwork(q) =
                                            w.tunn.decapsulate(None, &[], &mut dst)
                                        {
                                            apply_reserved(q, identity.reserved);
                                            let _ = send_udp_resilient(&w.socket, q).await;
                                        }
                                    }
                                    TunnResult::WriteToTunnelV4(ip_pkt, _)
                                    | TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                        last_rx = Instant::now();
                                        unanswered_tx_since = None;
                                        probe_sent_at = None;
                                        match rx_to_stack.try_send(ip_pkt.to_vec()) {
                                            Ok(()) => {}
                                            Err(mpsc::error::TrySendError::Full(p)) => {
                                                // Backpressure instead of silent drop during fast downloads
                                                if rx_to_stack.send(p).await.is_err() {
                                                    return SessionEnd::Stopped;
                                                }
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                return SessionEnd::Stopped;
                                            }
                                        }
                                    }
                                    TunnResult::Done => {
                                        last_rx = Instant::now();
                                        unanswered_tx_since = None;
                                        probe_sent_at = None;
                                    }
                                    TunnResult::Err(_) => {
                                        decap_errs += 1;
                                    }
                                }
                            }
                            match w.socket.try_recv(&mut recv_buf) {
                                Ok(next_n) => batch_n = Some(next_n),
                                Err(_) => break,
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                            continue;
                        }
                        if is_transient_net_err(&err) {
                            consecutive_udp_errs += 1;
                            if consecutive_udp_errs >= MAX_TRANSIENT_UDP_ERRS {
                                return SessionEnd::Reconnect("repeated transient UDP recv errors");
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        } else {
                            return SessionEnd::Reconnect("fatal UDP recv error");
                        }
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
        assert_eq!(decoy_for_wave(ObfsMode::Gfw, 0).0, Some(DecoyKind::IkeV2Like));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 0).0, Some(DecoyKind::StunLike));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 3).0, None);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn tune_udp_socket_succeeds_and_raises_buffer() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tune_udp_socket(&sock, 1024 * 1024);
        let sz = socket2::SockRef::from(&sock).recv_buffer_size().unwrap();
        assert!(sz >= 128 * 1024, "unexpected SO_RCVBUF={sz}");
    }
}
