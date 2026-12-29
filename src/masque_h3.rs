//! Pure-Rust high-speed Cloudflare WARP MASQUE over HTTP/3 (QUIC v1 + BBR congestion control
//! + RFC 9221 Datagrams + RFC 9484 CONNECT-IP + ICE STUN / QUIC-v2 anti-DPI opener).
//!
//! Advantages:
//! - 100% pure Rust (`quinn` + `rustls` ring) — zero CMake/BoringSSL cross-compile failures on Termux/Android/musl
//! - BBR congestion control outperforms Cubic on packet-lossy mobile networks
//! - Native Linux/Android UDP GSO/GRO + `sendmmsg`/`recvmmsg` batching via `quinn-udp`
//! - Pre-handshake ICE STUN + Noize + QUIC-v2 bait on the exact same 5-tuple before QUIC Initial
//! - 2-RTT end-to-end DNS data-plane verification rejects DPI-blackholed edges automatically
//! - Supports automatic seamless fallback to MASQUE HTTP/2 when UDP/QUIC is completely blocked

use crate::config::CoreState;
use crate::masque::{
    build_dataplane_dns_probe, build_h3_connect_ip_frame, build_h3_control_stream_bytes,
    decode_h3_ip_datagram, decode_varint, encode_h3_ip_datagram,
    extract_ip_from_capsule_datagram, parse_h3_response_status, AssignedAddr, Capsule,
    CapsuleStream, CF_CONNECT_AUTHORITY,
};
use crate::masque_h2::{run_h2_session, MasqueH2Config};
use crate::obfuscate::{random_jitter_ms, send_udp_opener_std, ObfsMode, UdpOpener};
use crate::sysprofile::{bind_std_udp, profile};
use crate::tls_util::{build_masque_tls_config, FragmentConfig};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use quinn::congestion::BbrConfig;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig as QuinnClientConfig, Endpoint, EndpointConfig, TransportConfig};
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

const DATA_PROBE_RESEND: Duration = Duration::from_millis(600);
const DATA_VALIDATE_TIMEOUT: Duration = Duration::from_secs(7);
const DATA_VALIDATE_HITS: u32 = 2;
const COOLDOWN_DURATION: Duration = Duration::from_secs(60);
const H3_DATAGRAM_BUF_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone)]
pub struct MasqueH3Config {
    pub identity: Arc<WarpIdentity>,
    pub endpoints: Vec<SocketAddr>,
    pub sni_list: Vec<String>,
    pub opener: UdpOpener,
    pub obfs: ObfsMode,
    pub data_check: bool,
    pub insecure: bool,
    pub work_dir: PathBuf,
    pub save_state: bool,
    /// When true (default for `--protocol masque`), automatically falls back to MASQUE H2
    /// if multiple H3 waves fail (e.g. UDP/QUIC blocked by carrier).
    pub fallback_to_h2: bool,
    pub h2_endpoints: Vec<SocketAddr>,
    pub fragment: FragmentConfig,
}

fn build_quinn_config(identity: &WarpIdentity, insecure: bool) -> Result<QuinnClientConfig> {
    let tls_cfg = build_masque_tls_config(
        &identity.masque_cert_pem,
        &identity.masque_key_pem,
        &[b"h3"],
        identity.extra_masque_pins(),
        insecure,
    )?;
    let quic_crypto = QuicClientConfig::try_from(tls_cfg)
        .map_err(|e| anyhow!("quinn rustls config failed: {e}"))?;

    let mut transport = TransportConfig::default();
    transport.congestion_controller_factory(Arc::new(BbrConfig::default()));
    transport.datagram_receive_buffer_size(Some(H3_DATAGRAM_BUF_BYTES));
    transport.datagram_send_buffer_size(H3_DATAGRAM_BUF_BYTES);
    // 1350B UDP payload fits cleanly inside both LTE (1420B) and Ethernet (1500B) while giving
    // ~1310B QUIC datagram headroom (well above our 1220B tunnel MTU + 2B H3 context header).
    transport.initial_mtu(1350);
    transport.min_mtu(1200);
    let mut mtu_disc = quinn::MtuDiscoveryConfig::default();
    mtu_disc.upper_bound(1420);
    transport.mtu_discovery_config(Some(mtu_disc));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    if let Ok(idle) = Duration::from_secs(45).try_into() {
        transport.max_idle_timeout(Some(idle));
    }

    let mut client_cfg = QuinnClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

async fn read_quic_varint(recv: &mut quinn::RecvStream) -> Result<u64> {
    let mut b0 = [0u8; 1];
    recv.read_exact(&mut b0)
        .await
        .map_err(|e| anyhow!("h3 varint read failed: {e}"))?;
    let len = 1usize << (b0[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = b0[0];
    if len > 1 {
        recv.read_exact(&mut buf[1..len])
            .await
            .map_err(|e| anyhow!("h3 varint tail read failed: {e}"))?;
    }
    decode_varint(&buf[..len])
        .map(|(v, _)| v)
        .ok_or_else(|| anyhow!("invalid h3 varint"))
}

struct H3Connection {
    peer: SocketAddr,
    sni: String,
    rtt_ms: u64,
    stream_id: u64,
    endpoint: Endpoint,
    conn: quinn::Connection,
    _ctrl_send: quinn::SendStream,
    _req_send: quinn::SendStream,
    req_recv: quinn::RecvStream,
}

async fn connect_one_h3(
    identity: &WarpIdentity,
    peer: SocketAddr,
    sni: &str,
    opener: UdpOpener,
    obfs: ObfsMode,
    insecure: bool,
    timeout: Duration,
) -> Result<H3Connection> {
    let started = Instant::now();
    let client_cfg = build_quinn_config(identity, insecure)?;
    let bind_addr: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let std_sock = bind_std_udp(bind_addr, profile().udp_sock_buf)
        .context("failed to bind UDP socket for MASQUE H3")?;

    tokio::time::timeout(timeout, async move {
        // Send ICE STUN + Noize + QUIC-v2 bait on this EXACT UDP socket (same 5-tuple) before QUIC Initial.
        if opener != UdpOpener::OFF || obfs != ObfsMode::Off {
            send_udp_opener_std(&std_sock, peer, opener, obfs).await;
        }

        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            None,
            std_sock,
            Arc::new(quinn::TokioRuntime),
        )
        .context("quinn endpoint creation failed")?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(peer, sni)
            .map_err(|e| anyhow!("quinn connect start failed: {e}"))?
            .await
            .with_context(|| format!("MASQUE H3 QUIC handshake failed on {peer} (sni={sni})"))?;

        // 1. Open HTTP/3 unidirectional Control Stream & send SETTINGS (must stay open!)
        let mut ctrl_send = conn
            .open_uni()
            .await
            .map_err(|e| anyhow!("open H3 control stream failed: {e}"))?;
        let settings_bytes = build_h3_control_stream_bytes();
        ctrl_send
            .write_all(&settings_bytes)
            .await
            .map_err(|e| anyhow!("write H3 SETTINGS failed: {e}"))?;

        // 2. Open HTTP/3 bidirectional CONNECT-IP request stream
        let (mut req_send, mut req_recv) = conn
            .open_bi()
            .await
            .map_err(|e| anyhow!("open H3 CONNECT-IP stream failed: {e}"))?;
        let stream_id = u64::from(req_send.id());
        let headers_frame = build_h3_connect_ip_frame(CF_CONNECT_AUTHORITY, "/");
        req_send
            .write_all(&headers_frame)
            .await
            .map_err(|e| anyhow!("write H3 CONNECT-IP headers failed: {e}"))?;

        // 3. Read server HTTP/3 response frames until HEADERS (frame type 0x01) arrives
        let status = loop {
            let ftype = read_quic_varint(&mut req_recv).await?;
            let flen = read_quic_varint(&mut req_recv).await? as usize;
            if flen > 64 * 1024 {
                return Err(anyhow!("oversized H3 response frame: {flen}"));
            }
            let mut payload = vec![0u8; flen];
            if flen > 0 {
                req_recv
                    .read_exact(&mut payload)
                    .await
                    .map_err(|e| anyhow!("read H3 frame payload failed: {e}"))?;
            }
            if ftype == 0x01 {
                break parse_h3_response_status(&payload)?;
            }
        };
        if !(200..300).contains(&status) {
            conn.close(0u32.into(), b"rejected");
            return Err(anyhow!("MASQUE H3 CONNECT-IP refused on {peer}: HTTP {status}"));
        }

        Ok(H3Connection {
            peer,
            sni: sni.to_string(),
            rtt_ms: started.elapsed().as_millis() as u64,
            stream_id,
            endpoint,
            conn,
            _ctrl_send: ctrl_send,
            _req_send: req_send,
            req_recv,
        })
    })
    .await
    .map_err(|_| anyhow!("MASQUE H3 connect timeout on {peer}"))?
}

/// Probe a single MASQUE H3 candidate (for `--scan-only`), optionally verifying real datagrams.
pub async fn probe_h3_endpoint(
    identity: &WarpIdentity,
    peer: SocketAddr,
    sni: &str,
    opener: UdpOpener,
    obfs: ObfsMode,
    insecure: bool,
    data_check: bool,
    timeout: Duration,
) -> Option<u64> {
    let conn = connect_one_h3(identity, peer, sni, opener, obfs, insecure, timeout)
        .await
        .ok()?;
    if !data_check {
        let rtt = conn.rtt_ms;
        conn.conn.close(0u32.into(), b"probe done");
        return Some(rtt);
    }
    let local_v4: Ipv4Addr = identity
        .ipv4
        .split('/')
        .next()
        .unwrap_or("172.16.0.2")
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
    let probe = encode_h3_ip_datagram(
        conn.stream_id,
        &build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 1, 1, 1)),
    );
    if conn.conn.send_datagram(Bytes::from(probe)).is_err() {
        return None;
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(3));
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, conn.conn.read_datagram()).await {
            Ok(Ok(dg)) => {
                if decode_h3_ip_datagram(&dg, conn.stream_id).is_some() {
                    let rtt = conn.rtt_ms;
                    conn.conn.close(0u32.into(), b"probe ok");
                    return Some(rtt);
                }
            }
            _ => return None,
        }
    }
    None
}

async fn race_h3_wave(
    cfg: &MasqueH3Config,
    candidates: &[SocketAddr],
    wave: usize,
) -> Option<H3Connection> {
    let mut set = JoinSet::new();
    let timeout = if wave == 0 {
        Duration::from_millis(3200)
    } else {
        Duration::from_millis(4500)
    };
    for (i, &ep) in candidates.iter().enumerate() {
        let id = Arc::clone(&cfg.identity);
        let sni = cfg.sni_list[(wave + i) % cfg.sni_list.len()].clone();
        // Mix configured opener + STUN-only + clean on wave 0 for fastest first-hit across networks
        let opener = if cfg.opener == UdpOpener::OFF {
            UdpOpener::OFF
        } else if wave == 0 && i == 3 {
            UdpOpener::OFF
        } else if wave == 0 && i == 2 {
            UdpOpener {
                stun: true,
                quic_v2: false,
            }
        } else {
            cfg.opener
        };
        let obfs = cfg.obfs;
        let insecure = cfg.insecure;
        set.spawn(async move {
            connect_one_h3(&id, ep, &sni, opener, obfs, insecure, timeout)
                .await
                .ok()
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

enum H3End {
    Stopped,
    ValidatedDrop(&'static str),
    Blackholed(&'static str),
}

/// Run a persistent, self-healing MASQUE over HTTP/3 (QUIC BBR) session.
/// If `cfg.fallback_to_h2` is enabled and 3 consecutive H3 waves fail to validate (e.g. carrier blocks UDP),
/// automatically transitions seamlessly to MASQUE over HTTP/2 TCP TLS 1.3!
pub async fn run_h3_session(
    cfg: MasqueH3Config,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<watch::Sender<bool>>,
    mut reconnect_rx: Option<mpsc::Receiver<()>>,
) -> Result<()> {
    if cfg.endpoints.is_empty() {
        return Err(anyhow!("no MASQUE HTTP/3 endpoints configured"));
    }
    let local_v4: Ipv4Addr = cfg
        .identity
        .ipv4
        .split('/')
        .next()
        .unwrap_or("172.16.0.2")
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

    let mut wave: usize = 0;
    let mut consecutive_h3_fails: u32 = 0;
    let mut cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut last_good: Option<SocketAddr> = None;

    loop {
        if cfg.fallback_to_h2 && consecutive_h3_fails >= 3 {
            eprintln!(
                "[alfredcore/masque] HTTP/3 QUIC blocked or blackholed after {} attempts; switching seamlessly to MASQUE HTTP/2 (TCP TLS 1.3 + SNI fragment)!",
                consecutive_h3_fails
            );
            let h2_cfg = MasqueH2Config {
                identity: Arc::clone(&cfg.identity),
                endpoints: if cfg.h2_endpoints.is_empty() {
                    cfg.endpoints.clone()
                } else {
                    cfg.h2_endpoints.clone()
                },
                sni_list: cfg.sni_list.clone(),
                fragment: cfg.fragment,
                upstream: None,
                data_check: cfg.data_check,
                insecure: cfg.insecure,
                work_dir: cfg.work_dir.clone(),
                save_state: cfg.save_state,
            };
            return run_h2_session(
                h2_cfg,
                tx_from_stack,
                rx_to_stack,
                addr_tx,
                ready_tx,
                reconnect_rx,
            )
            .await;
        }

        let now = Instant::now();
        cooldowns.retain(|_, exp| *exp > now);

        let group_size = 4usize;
        let mut group = Vec::with_capacity(group_size);
        if let Some(prev) = last_good.take() {
            if !cooldowns.contains_key(&prev) {
                group.push(prev);
            }
        }
        let start = (wave * group_size) % cfg.endpoints.len();
        for skip_cooled in [true, false] {
            for off in 0..cfg.endpoints.len() {
                if group.len() >= group_size {
                    break;
                }
                let ep = cfg.endpoints[(start + off) % cfg.endpoints.len()];
                if skip_cooled && cooldowns.contains_key(&ep) {
                    continue;
                }
                if !group.contains(&ep) {
                    group.push(ep);
                }
            }
        }

        eprintln!(
            "[alfredcore/masque-h3] racing {} QUIC/BBR endpoints (wave={}, opener={}): {:?}",
            group.len(),
            wave + 1,
            cfg.opener.label(),
            group
        );

        let Some(conn) = race_h3_wave(&cfg, &group, wave).await else {
            consecutive_h3_fails += 1;
            wave = wave.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(150, 450))).await;
            continue;
        };

        let peer = conn.peer;
        let sni = conn.sni.clone();
        let rtt = conn.rtt_ms;
        eprintln!(
            "[alfredcore/masque-h3] QUIC CONNECT-IP established -> {peer} ({rtt}ms, sni={sni}, cc=BBR)"
        );

        let established_at = Instant::now();
        let end = run_established_h3(
            conn,
            local_v4,
            cfg.data_check,
            cfg.save_state,
            &cfg.work_dir,
            &mut tx_from_stack,
            &rx_to_stack,
            &addr_tx,
            &ready_tx,
            &mut reconnect_rx,
        )
        .await;

        if let Some(ref rtx) = ready_tx {
            let _ = rtx.send(false);
        }

        match end {
            H3End::Stopped => return Ok(()),
            H3End::ValidatedDrop(reason) => {
                consecutive_h3_fails = 0;
                if established_at.elapsed() >= Duration::from_secs(20) {
                    last_good = Some(peer);
                }
                eprintln!("[alfredcore/masque-h3] reconnecting ({reason})");
                wave = wave.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(random_jitter_ms(120, 350))).await;
            }
            H3End::Blackholed(reason) => {
                consecutive_h3_fails += 1;
                cooldowns.insert(peer, Instant::now() + COOLDOWN_DURATION);
                eprintln!("[alfredcore/masque-h3] gateway {peer} rejected ({reason}); trying next");
                wave = wave.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(random_jitter_ms(80, 250))).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_established_h3(
    h3: H3Connection,
    local_v4: Ipv4Addr,
    data_check: bool,
    save_state: bool,
    work_dir: &PathBuf,
    tx_from_stack: &mut mpsc::Receiver<Vec<u8>>,
    rx_to_stack: &mpsc::Sender<Vec<u8>>,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: &Option<watch::Sender<bool>>,
    reconnect_rx: &mut Option<mpsc::Receiver<()>>,
) -> H3End {
    let H3Connection {
        peer,
        sni,
        rtt_ms,
        stream_id,
        endpoint,
        conn,
        _ctrl_send,
        _req_send,
        mut req_recv,
    } = h3;

    // Background capsule stream reader (handles ADDRESS_ASSIGN & fallback DATA-framed capsules)
    let cap_rx_to_stack = rx_to_stack.clone();
    let cap_addr_tx = addr_tx.clone();
    let cap_task = tokio::spawn(async move {
        let mut capsules = CapsuleStream::new();
        while let Ok(ftype) = read_quic_varint(&mut req_recv).await {
            let Ok(flen) = read_quic_varint(&mut req_recv).await else {
                break;
            };
            let flen = flen as usize;
            if flen > 256 * 1024 {
                break;
            }
            let mut payload = vec![0u8; flen];
            if flen > 0 && req_recv.read_exact(&mut payload).await.is_err() {
                break;
            }
            if ftype == 0x00 {
                // HTTP/3 DATA frame carries RFC 9297 Capsules
                capsules.push(&payload);
                while let Some(c) = capsules.next_capsule() {
                    match c {
                        Capsule::AddressAssign(addrs) => {
                            if let Some(ref atx) = cap_addr_tx {
                                for a in addrs {
                                    let _ = atx.try_send(a);
                                }
                            }
                        }
                        Capsule::Datagram(dg) => {
                            if let Some(ip_pkt) = extract_ip_from_capsule_datagram(&dg) {
                                let _ = cap_rx_to_stack.try_send(ip_pkt);
                            }
                        }
                        Capsule::Other(_) => {}
                    }
                }
            }
        }
    });

    let mut validated = !data_check;
    let mut validate_hits: u32 = 0;
    let validate_deadline = Instant::now() + DATA_VALIDATE_TIMEOUT;

    let mark_ready = |validated_flag: &mut bool| {
        if !*validated_flag {
            *validated_flag = true;
            if save_state {
                let mut st = CoreState::load(work_dir);
                st.last_masque_endpoint = Some(peer.to_string());
                st.last_masque_sni = Some(sni.clone());
                st.last_latency_ms = Some(rtt_ms);
                st.protocol = Some("masque-h3".to_string());
                st.save(work_dir);
            }
            if let Some(ref tx) = ready_tx {
                let _ = tx.send(true);
            }
            eprintln!("[alfredcore/masque-h3] data-plane VERIFIED -> {peer} (ready)");
        }
    };

    if !data_check {
        if let Some(ref tx) = ready_tx {
            let _ = tx.send(true);
        }
    } else {
        let probe = encode_h3_ip_datagram(
            stream_id,
            &build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 1, 1, 1)),
        );
        let _ = conn.send_datagram(Bytes::from(probe));
    }

    let mut probe_tick = tokio::time::interval(DATA_PROBE_RESEND);
    probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    probe_tick.tick().await;

    let mut last_rx = Instant::now();
    let mut unanswered_tx_since: Option<Instant> = None;
    let mut health_tick = tokio::time::interval(Duration::from_secs(2));
    health_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let end = loop {
        if !validated && Instant::now() >= validate_deadline {
            break H3End::Blackholed("QUIC data-plane validation timeout");
        }

        tokio::select! {
            biased;

            Some(()) = async {
                match reconnect_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                break H3End::Blackholed("exit-loc policy rotation");
            }

            _ = probe_tick.tick(), if !validated => {
                let dst = if validate_hits % 2 == 0 {
                    Ipv4Addr::new(1, 1, 1, 1)
                } else {
                    Ipv4Addr::new(1, 0, 0, 1)
                };
                let probe = encode_h3_ip_datagram(stream_id, &build_dataplane_dns_probe(local_v4, dst));
                let _ = conn.send_datagram(Bytes::from(probe));
            }

            _ = async {
                if !validated {
                    tokio::time::sleep_until(tokio::time::Instant::from_std(validate_deadline)).await
                } else {
                    std::future::pending().await
                }
            } => {}

            _ = health_tick.tick(), if validated => {
                // Active stall detection: if we have been transmitting for 10s with zero replies,
                // send an encrypted DNS probe; if still silent at 14s, reconnect immediately.
                if let Some(stalled_at) = unanswered_tx_since {
                    let elapsed = stalled_at.elapsed();
                    if elapsed >= Duration::from_secs(14) {
                        break H3End::ValidatedDrop("QUIC data-plane stalled (14s)");
                    } else if elapsed >= Duration::from_secs(9) {
                        let probe = encode_h3_ip_datagram(
                            stream_id,
                            &build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 1, 1, 1)),
                        );
                        let _ = conn.send_datagram(Bytes::from(probe));
                    }
                } else if last_rx.elapsed() >= Duration::from_secs(60) {
                    let probe = encode_h3_ip_datagram(
                        stream_id,
                        &build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 1, 1, 1)),
                    );
                    let _ = conn.send_datagram(Bytes::from(probe));
                    unanswered_tx_since = Some(Instant::now());
                }
            }

            dg = conn.read_datagram() => {
                match dg {
                    Ok(bytes) => {
                        if let Some(ip_pkt) = decode_h3_ip_datagram(&bytes, stream_id) {
                            last_rx = Instant::now();
                            unanswered_tx_since = None;
                            if !validated {
                                validate_hits += 1;
                                if validate_hits >= DATA_VALIDATE_HITS {
                                    mark_ready(&mut validated);
                                } else {
                                    let probe = encode_h3_ip_datagram(
                                        stream_id,
                                        &build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 0, 0, 1)),
                                    );
                                    let _ = conn.send_datagram(Bytes::from(probe));
                                }
                            }
                            match rx_to_stack.try_send(ip_pkt) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(pkt)) => {
                                    if rx_to_stack.send(pkt).await.is_err() {
                                        break H3End::Stopped;
                                    }
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    break H3End::Stopped;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        break if validated {
                            H3End::ValidatedDrop("QUIC connection closed")
                        } else {
                            H3End::Blackholed("QUIC closed before validation")
                        };
                    }
                }
            }

            pkt = tx_from_stack.recv() => {
                let Some(first) = pkt else {
                    break H3End::Stopped;
                };
                if unanswered_tx_since.is_none() {
                    unanswered_tx_since = Some(Instant::now());
                }
                let mut cur = Some(first);
                for _ in 0..64 {
                    let Some(ip_pkt) = cur.take() else { break; };
                    let dg = encode_h3_ip_datagram(stream_id, &ip_pkt);
                    if let Err(err) = conn.send_datagram(Bytes::from(dg)) {
                        match err {
                            quinn::SendDatagramError::ConnectionLost(_) => {
                                cap_task.abort();
                                conn.close(0u32.into(), b"lost");
                                endpoint.close(0u32.into(), b"lost");
                                return if validated {
                                    H3End::ValidatedDrop("QUIC datagram send lost")
                                } else {
                                    H3End::Blackholed("QUIC datagram lost during validation")
                                };
                            }
                            quinn::SendDatagramError::TooLarge => {
                                // Should not happen with 1220B MTU & 1350B initial_mtu; log if user forced huge --mtu.
                                eprintln!(
                                    "[alfredcore/masque-h3] dropped oversized datagram ({}B > max {:?}B); lower --mtu",
                                    ip_pkt.len() + 2,
                                    conn.max_datagram_size()
                                );
                            }
                            _ => {}
                        }
                    }
                    cur = tx_from_stack.try_recv().ok();
                }
            }
        }
    };

    cap_task.abort();
    conn.close(0u32.into(), b"reconnect");
    endpoint.close(0u32.into(), b"reconnect");
    end
}
