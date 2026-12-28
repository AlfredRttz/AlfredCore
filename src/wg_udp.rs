use crate::config::CoreState;
use crate::obfuscate::{build_decoy_burst, random_jitter_ms, random_keepalive_secs, DecoyKind, ObfsMode};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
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
const ACTIVE_TX_PROBE_AFTER: Duration = Duration::from_secs(20);
const IDLE_PROBE_AFTER: Duration = Duration::from_secs(75);
const PROBE_REPLY_TIMEOUT: Duration = Duration::from_secs(5);
const BLACKHOLE_COOLDOWN: Duration = Duration::from_secs(90);
const WG_UDP_BUF_BYTES: usize = 2 * 1024 * 1024;
const BATCH_SIZE: usize = 64;
const WARN_INTERVAL: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "android"))]
const ENOBUFS_ERRNO: i32 = 105;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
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

/// Bind a UDP socket matching the address family of `endpoint` (supports both IPv4 and IPv6 peers).
pub async fn bind_udp_for(endpoint: SocketAddr) -> std::io::Result<UdpSocket> {
    if endpoint.is_ipv6() {
        UdpSocket::bind("[::]:0").await
    } else {
        UdpSocket::bind("0.0.0.0:0").await
    }
}

/// Raise OS `SO_RCVBUF`/`SO_SNDBUF` on Linux, Android, macOS/BSD, and Windows UDP sockets
/// to prevent burst packet drops, and disable Windows `SIO_UDP_CONNRESET` (10054).
pub fn tune_udp_socket(sock: &UdpSocket, buf_bytes: usize) {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::ffi::c_void;
        use std::os::unix::io::AsRawFd;
        const SOL_SOCKET: i32 = 1;
        const SO_SNDBUF: i32 = 7;
        const SO_RCVBUF: i32 = 8;
        extern "C" {
            fn setsockopt(
                socket: i32,
                level: i32,
                name: i32,
                value: *const c_void,
                option_len: u32,
            ) -> i32;
        }
        let fd = sock.as_raw_fd();
        let val = buf_bytes.min(i32::MAX as usize) as i32;
        let len = std::mem::size_of::<i32>() as u32;
        unsafe {
            let _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val as *const i32 as *const c_void, len);
            let _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val as *const i32 as *const c_void, len);
        }
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    {
        use std::ffi::c_void;
        use std::os::unix::io::AsRawFd;
        const SOL_SOCKET: i32 = 0xffff;
        const SO_SNDBUF: i32 = 0x1001;
        const SO_RCVBUF: i32 = 0x1002;
        extern "C" {
            fn setsockopt(
                socket: i32,
                level: i32,
                name: i32,
                value: *const c_void,
                option_len: u32,
            ) -> i32;
        }
        let fd = sock.as_raw_fd();
        let val = buf_bytes.min(i32::MAX as usize) as i32;
        let len = std::mem::size_of::<i32>() as u32;
        unsafe {
            let _ = setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &val as *const i32 as *const c_void, len);
            let _ = setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val as *const i32 as *const c_void, len);
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawSocket;
        const SOL_SOCKET: i32 = 0xffff;
        const SO_SNDBUF: i32 = 0x1001;
        const SO_RCVBUF: i32 = 0x1002;
        const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
        #[link(name = "ws2_32")]
        extern "system" {
            fn setsockopt(
                s: usize,
                level: i32,
                optname: i32,
                optval: *const c_void,
                optlen: i32,
            ) -> i32;
            fn WSAIoctl(
                s: usize,
                dw_io_control_code: u32,
                lpv_in_buffer: *const c_void,
                cb_in_buffer: u32,
                lpv_out_buffer: *mut c_void,
                cb_out_buffer: u32,
                lpcb_bytes_returned: *mut u32,
                lp_overlapped: *mut c_void,
                lp_completion_routine: *mut c_void,
            ) -> i32;
        }
        let s = sock.as_raw_socket() as usize;
        let val = buf_bytes.min(i32::MAX as usize) as i32;
        let len = std::mem::size_of::<i32>() as i32;
        let mut disable_reset: u32 = 0;
        let mut bytes_returned: u32 = 0;
        unsafe {
            let _ = setsockopt(s, SOL_SOCKET, SO_RCVBUF, &val as *const i32 as *const c_void, len);
            let _ = setsockopt(s, SOL_SOCKET, SO_SNDBUF, &val as *const i32 as *const c_void, len);
            let _ = WSAIoctl(
                s,
                SIO_UDP_CONNRESET,
                &mut disable_reset as *mut u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_returned,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }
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
    {
        let _ = (sock, buf_bytes);
    }
}

async fn send_udp_resilient(sock: &UdpSocket, pkt: &[u8]) -> std::io::Result<()> {
    match sock.send(pkt).await {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == ErrorKind::WouldBlock || err.raw_os_error() == Some(ENOBUFS_ERRNO) => {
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
        return if wave % 2 == 0 {
            (Some(DecoyKind::QuicInitialLike), "quic-v1-initial")
        } else {
            (Some(DecoyKind::QuicLike), "quic-decoy")
        };
    }
    if obfs == ObfsMode::Stun {
        return (Some(DecoyKind::StunLike), "stun-decoy");
    }
    match wave % 6 {
        0 => (Some(DecoyKind::Random), "junk"),
        1 => (Some(DecoyKind::StunLike), "stun-decoy"),
        2 => (None, "clean"),
        3 => (Some(DecoyKind::QuicLike), "quic-decoy"),
        4 => (Some(DecoyKind::QuicInitialLike), "quic-v1-initial"),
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
    race_timeout: Duration,
) -> Option<HandshakeWinner> {
    let mut tunn = build_tunnel(&identity, keepalive_secs, index).ok()?;
    let socket = bind_udp_for(endpoint).await.ok()?;
    tune_udp_socket(&socket, WG_UDP_BUF_BYTES);
    socket.connect(endpoint).await.ok()?;

    // Compact, low-latency pre-handshake decoy burst (breaks static first-packet DPI
    // in ~10-20ms instead of 80-140ms).
    if let Some(kind) = decoy {
        let count = if kind == DecoyKind::QuicInitialLike {
            random_jitter_ms(1, 2) as usize
        } else {
            random_jitter_ms(2, 3) as usize
        };
        let burst = build_decoy_burst(kind, count);
        for pkt in burst {
            let _ = socket.send(&pkt).await;
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(2, 8))).await;
        }
        tokio::time::sleep(Duration::from_millis(random_jitter_ms(2, 6))).await;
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
                        apply_reserved(reply, identity.reserved);
                        initial_replies.push(reply.to_vec());
                        while let TunnResult::WriteToNetwork(q) = tunn.decapsulate(None, &[], &mut dst) {
                            apply_reserved(q, identity.reserved);
                            initial_replies.push(q.to_vec());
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

/// Race a wave of up to 6 candidate endpoints concurrently (Happy Eyeballs) and return the first verified winner.
/// When `mix_auto_wave0` is true (`--obfs auto`, wave 0), pairs `junk`, `stun-decoy`, and `clean`
/// across the 6 parallel sockets so whichever strategy the network allows wins immediately on wave 0.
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
) -> Option<HandshakeWinner> {
    let mut set = JoinSet::new();
    for (i, &ep) in candidates.iter().enumerate() {
        let id_clone = Arc::clone(identity);
        let idx = base_index.wrapping_add(i as u32 + 1);
        let (ep_decoy, ep_label) = if mix_auto_wave0 {
            match i % 6 {
                0 | 3 => (Some(DecoyKind::StunLike), "stun-decoy"),
                1 | 4 => (Some(DecoyKind::Random), "junk"),
                2 => (Some(DecoyKind::DtlsLike), "dtls-decoy"),
                _ => (None, "clean"),
            }
        } else {
            (decoy, decoy_label)
        };
        set.spawn(async move {
            attempt_handshake(id_clone, ep, idx, keepalive_secs, ep_decoy, ep_label, race_timeout).await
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
/// - Parallel Happy Eyeballs racing (4 endpoints at once across diverse ports/prefixes)
/// - Tuned 2 MB OS UDP socket buffers + ENOBUFS retry + zero-alloc in-place TX headers
/// - In-place 2-way handshake liveness probe before abandoning a healthy endpoint
/// - Rotating anti-DPI decoy bursts (`junk` -> `stun-decoy` -> `clean` -> `quic-decoy` -> `dtls-decoy`)
/// - Jittered keepalive (14..=19s) to keep carrier CGNAT pinholes alive without periodic fingerprints
/// - Caches winning endpoint to `alfredcore_state.json` for fast future connects
pub async fn run_udp_session(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    work_dir: PathBuf,
    protocol: String,
    tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    run_udp_session_with_ready(
        identity,
        endpoints,
        obfs,
        work_dir,
        protocol,
        tx_from_stack,
        rx_to_stack,
        None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_udp_session_with_ready(
    identity: Arc<WarpIdentity>,
    endpoints: Vec<SocketAddr>,
    obfs: ObfsMode,
    work_dir: PathBuf,
    protocol: String,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
    ready_tx: Option<tokio::sync::watch::Sender<bool>>,
) -> Result<()> {
    if endpoints.is_empty() {
        return Err(anyhow!("no WireGuard UDP endpoints provided"));
    }

    if obfs.uses_padding() || obfs.uses_quic_mimic() {
        eprintln!(
            "[alfredcore/wg] anti-DPI active (obfs={obfs:?}: rotating decoy bursts + reserved bytes + jittered keepalive + tuned UDP buffers)"
        );
    }

    let mut wave: usize = 0;
    let mut idx_counter: u32 = 1;
    let mut last_good: Option<SocketAddr> = None;
    let mut cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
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
        // Prefer endpoints NOT in blackhole cooldown first; fall back to all if every one cooled down.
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
        let keepalive_secs = random_keepalive_secs(14, 19);
        eprintln!(
            "[alfredcore/wg] racing {} endpoints (wave={}, mode={decoy_label}, ka={keepalive_secs}s): {:?}",
            group.len(),
            wave + 1,
            group
        );

        let race_timeout = if wave < 2 { RACE_TIMEOUT_FAST } else { RACE_TIMEOUT_SLOW };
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
        )
        .await;
        idx_counter = idx_counter.wrapping_add(16);

        let Some(winner) = winner else {
            wave = wave.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(40, 100))).await;
            continue;
        };

        let win_ep = winner.endpoint;
        eprintln!(
            "[alfredcore/wg] handshake established -> {} ({} ms, mode={}, tunnel IP: {})",
            win_ep, winner.rtt_ms, winner.decoy_label, identity.ipv4
        );
        // Persist winning endpoint so next startup tries it first.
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
            // WebRTC/STUN Binding Request cover blends in best on Iranian mobile carriers during rekeys.
            Some(DecoyKind::StunLike)
        } else {
            decoy
        };
        let outcome = run_established(
            &identity,
            winner,
            rekey_decoy,
            &mut tx_from_stack,
            &rx_to_stack,
        )
        .await;
        if let Some(ref tx) = ready_tx {
            let _ = tx.send(false);
        }
        match outcome {
            SessionEnd::Stopped => return Ok(()),
            SessionEnd::Reconnect(reason) => {
                let is_blackhole = reason.contains("probe") || reason.contains("unreachable");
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

async fn run_established(
    identity: &WarpIdentity,
    mut w: HandshakeWinner,
    rekey_decoy: Option<DecoyKind>,
    tx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    rx_to_stack: &mpsc::Sender<Vec<u8>>,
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
    let mut unanswered_tx_since = Option::<Instant>::None;
    let mut probe_sent_at = Option::<Instant>::None;
    let mut consecutive_udp_errs: u32 = 0;
    let mut rx_queue_drops: u64 = 0;
    let mut decap_errs: u64 = 0;
    let mut encap_errs: u64 = 0;
    let mut last_warn: Option<Instant> = None;
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            maybe_pkt = tx_from_stack.recv() => {
                let Some(first_pkt) = maybe_pkt else {
                    return SessionEnd::Stopped;
                };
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
                                if matches!(err.kind(), ErrorKind::NetworkUnreachable | ErrorKind::ConnectionRefused) {
                                    return SessionEnd::Reconnect("UDP path unreachable");
                                }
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
                    let tx_stalled = unanswered_tx_since.is_some_and(|t| t.elapsed() >= ACTIVE_TX_PROBE_AFTER);
                    let need_probe = tx_stalled || last_rx.elapsed() >= IDLE_PROBE_AFTER;
                    if need_probe {
                        // Mask periodic 148-byte WireGuard rekey probes with 1 stealth decoy packet.
                        if let Some(kind) = rekey_decoy {
                            if let Some(cover) = build_decoy_burst(kind, 1).into_iter().next() {
                                let _ = w.socket.send(&cover).await;
                            }
                        }
                        // WireGuard persistent keepalive is one-way; send a real 2-way handshake
                        // initiation on the same socket before giving up on a healthy endpoint.
                        if let TunnResult::WriteToNetwork(pkt) = w.tunn.format_handshake_initiation(&mut dst, true) {
                            apply_reserved(pkt, identity.reserved);
                            if let Err(err) = send_udp_resilient(&w.socket, pkt).await {
                                if matches!(err.kind(), ErrorKind::NetworkUnreachable | ErrorKind::ConnectionRefused) {
                                    return SessionEnd::Reconnect("liveness probe UDP unreachable");
                                }
                            }
                            probe_sent_at = Some(Instant::now());
                        }
                    }
                }

                match w.tunn.update_timers(&mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        apply_reserved(pkt, identity.reserved);
                        if let Err(err) = send_udp_resilient(&w.socket, pkt).await {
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

                if (rx_queue_drops > 0 || decap_errs > 0 || encap_errs > 0)
                    && last_warn.is_none_or(|t| t.elapsed() >= WARN_INTERVAL)
                {
                    eprintln!(
                        "[alfredcore/wg] stats warning: rx_drops={rx_queue_drops} decap_err={decap_errs} encap_err={encap_errs}"
                    );
                    rx_queue_drops = 0;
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
                                        while let TunnResult::WriteToNetwork(q) = w.tunn.decapsulate(None, &[], &mut dst) {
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
                                            Err(mpsc::error::TrySendError::Full(_)) => {
                                                rx_queue_drops += 1;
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
                                Err(ref e) if e.kind() == ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) {
                            continue;
                        }
                        consecutive_udp_errs += 1;
                        if matches!(err.kind(), ErrorKind::ConnectionRefused | ErrorKind::NetworkUnreachable)
                            || consecutive_udp_errs >= 5
                        {
                            return SessionEnd::Reconnect("repeated UDP recv error");
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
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
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 4).0, Some(DecoyKind::QuicInitialLike));
        assert_eq!(decoy_for_wave(ObfsMode::Auto, 5).0, Some(DecoyKind::DtlsLike));
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn tune_udp_socket_succeeds_and_raises_buffer() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tune_udp_socket(&sock, 1024 * 1024);
        use std::ffi::c_void;
        use std::os::unix::io::AsRawFd;
        extern "C" {
            fn getsockopt(
                socket: i32,
                level: i32,
                name: i32,
                value: *mut c_void,
                option_len: *mut u32,
            ) -> i32;
        }
        let mut val: i32 = 0;
        let mut len: u32 = std::mem::size_of::<i32>() as u32;
        let rc = unsafe { getsockopt(sock.as_raw_fd(), 1, 8, &mut val as *mut i32 as *mut c_void, &mut len) };
        assert_eq!(rc, 0);
        assert!(val >= 128 * 1024, "unexpected SO_RCVBUF={val}");
    }
}
