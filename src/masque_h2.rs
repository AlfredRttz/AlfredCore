//! Pure-Rust high-speed Cloudflare WARP MASQUE over HTTP/2 (TCP TLS 1.3 mTLS + RFC 9484 CONNECT-IP).
//!
//! Performance & reliability highlights:
//! - Wide HTTP/2 flow-control windows (4M..16M stream / 8M..32M connection) + 64 KiB max frame size
//! - Dedicated outbound pump task batching up to 32 KiB of capsules per DATA frame (zero extra channel hop)
//! - 1500B tunnel MTU (TCP carries full-size IP packets without UDP fragmentation)
//! - Automatic TLS ClientHello SNI fragmentation retry when DPI resets the initial handshake
//! - Active HTTP/2 PING/PONG keepalive (15s interval / 12s timeout) + 2-RTT end-to-end DNS data-plane check
//! - Supports optional upstream SOCKS5 proxy (for `--psiphon-reverse`, `--upstream`, and `--mim`)

use crate::config::CoreState;
use crate::masque::{
    append_datagram_capsule, build_dataplane_dns_probe, encode_datagram_capsule,
    extract_ip_from_capsule_datagram, AssignedAddr, Capsule, CapsuleStream, CF_CONNECT_AUTHORITY,
    CF_CONNECT_PROTOCOL,
};
use crate::obfuscate::random_jitter_ms;
use crate::sysprofile::profile;
use crate::tls_util::{
    build_masque_tls_config, dial_tcp_or_socks5, FragmentConfig, FragmentingStream, UpstreamSocks,
};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http::Method;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio_rustls::TlsConnector;

const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;
const H2_SEND_BATCH_BYTES: usize = 32 * 1024;
const H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(12);
const DATA_PROBE_RESEND: Duration = Duration::from_millis(650);
const DATA_VALIDATE_TIMEOUT: Duration = Duration::from_secs(8);
const DATA_VALIDATE_HITS: u32 = 2;
const COOLDOWN_DURATION: Duration = Duration::from_secs(60);

struct AbortOnDrop(AbortHandle);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
pub struct MasqueH2Config {
    pub identity: Arc<WarpIdentity>,
    pub endpoints: Vec<SocketAddr>,
    pub sni_list: Vec<String>,
    pub fragment: FragmentConfig,
    pub upstream: Option<UpstreamSocks>,
    pub data_check: bool,
    pub insecure: bool,
    pub work_dir: PathBuf,
    pub save_state: bool,
}

fn h2_client_builder() -> h2::client::Builder {
    let p = profile();
    let mut b = h2::client::Builder::new();
    b.initial_window_size(p.h2_stream_window)
        .initial_connection_window_size(p.h2_conn_window)
        .max_frame_size(H2_MAX_FRAME_SIZE)
        .enable_push(false);
    b
}

struct H2Connection {
    peer: SocketAddr,
    sni: String,
    fragmented: bool,
    rtt_ms: u64,
    recv_body: h2::RecvStream,
    send_stream: h2::SendStream<Bytes>,
    ping_pong: h2::PingPong,
    _driver: AbortOnDrop,
}

/// Dial one Cloudflare MASQUE gateway over TLS 1.3 mTLS + HTTP/2 Extended CONNECT (`cf-connect-ip`).
async fn connect_one_h2(
    identity: &WarpIdentity,
    peer: SocketAddr,
    sni: &str,
    fragment: FragmentConfig,
    upstream: Option<&UpstreamSocks>,
    insecure: bool,
    timeout: Duration,
) -> Result<H2Connection> {
    let started = Instant::now();
    let extra_pins = identity.extra_masque_pins();
    let tls_cfg = build_masque_tls_config(
        &identity.masque_cert_pem,
        &identity.masque_key_pem,
        &[b"h2"],
        extra_pins,
        insecure,
    )?;

    tokio::time::timeout(timeout, async move {
        let tcp = dial_tcp_or_socks5(&peer.ip().to_string(), peer.port(), upstream, timeout).await?;
        let connector = TlsConnector::from(tls_cfg);
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|_| anyhow!("invalid MASQUE SNI '{sni}'"))?;
        let wrapped = FragmentingStream::new(tcp, fragment);
        let tls = connector
            .connect(server_name, wrapped)
            .await
            .with_context(|| format!("MASQUE H2 TLS handshake to {peer} (sni={sni})"))?;

        let (h2_client, mut conn) = h2_client_builder()
            .handshake(tls)
            .await
            .map_err(|e| anyhow!("MASQUE H2 handshake failed on {peer}: {e}"))?;

        let ping_pong = conn
            .ping_pong()
            .ok_or_else(|| anyhow!("H2 ping_pong unavailable"))?;

        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });
        let driver_guard = AbortOnDrop(driver.abort_handle());

        let mut ready_client = h2_client
            .ready()
            .await
            .map_err(|e| anyhow!("MASQUE H2 ready failed on {peer}: {e}"))?;

        let req = http::Request::builder()
            .method(Method::CONNECT)
            .uri(format!("https://{CF_CONNECT_AUTHORITY}:443"))
            .header("cf-connect-proto", CF_CONNECT_PROTOCOL)
            .header("pq-enabled", "false")
            .header("user-agent", "")
            .body(())
            .map_err(|e| anyhow!("build CONNECT-IP request: {e}"))?;

        let (resp_fut, send_stream) = ready_client
            .send_request(req, false)
            .map_err(|e| anyhow!("H2 send_request failed: {e}"))?;
        let resp = resp_fut
            .await
            .map_err(|e| anyhow!("H2 CONNECT-IP response error on {peer}: {e}"))?;
        if !resp.status().is_success() {
            return Err(anyhow!(
                "MASQUE H2 CONNECT-IP refused on {peer}: HTTP {}",
                resp.status().as_u16()
            ));
        }

        Ok(H2Connection {
            peer,
            sni: sni.to_string(),
            fragmented: fragment.enabled,
            rtt_ms: started.elapsed().as_millis() as u64,
            recv_body: resp.into_body(),
            send_stream,
            ping_pong,
            _driver: driver_guard,
        })
    })
    .await
    .map_err(|_| anyhow!("MASQUE H2 connect timeout on {peer}"))?
}

/// Probe a single MASQUE H2 candidate (for `--scan-only`), optionally verifying real data-plane packets.
pub async fn probe_h2_endpoint(
    identity: &WarpIdentity,
    peer: SocketAddr,
    sni: &str,
    fragment: FragmentConfig,
    upstream: Option<&UpstreamSocks>,
    insecure: bool,
    data_check: bool,
    timeout: Duration,
) -> Option<u64> {
    let mut conn = connect_one_h2(identity, peer, sni, fragment, upstream, insecure, timeout)
        .await
        .ok()?;
    if !data_check {
        return Some(conn.rtt_ms);
    }
    let local_v4: Ipv4Addr = identity
        .ipv4
        .split('/')
        .next()
        .unwrap_or("172.16.0.2")
        .trim()
        .parse()
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
    let probe = Bytes::from(encode_datagram_capsule(&build_dataplane_dns_probe(
        local_v4,
        Ipv4Addr::new(1, 1, 1, 1),
    )));
    if send_h2_chunk(&mut conn.send_stream, probe).await.is_err() {
        return None;
    }
    let mut capsules = CapsuleStream::new();
    let deadline = Instant::now() + timeout.min(Duration::from_secs(4));
    while Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(Instant::now());
        match tokio::time::timeout(rem, poll_fn(|cx| conn.recv_body.poll_data(cx))).await {
            Ok(Some(Ok(chunk))) => {
                let _ = conn.recv_body.flow_control().release_capacity(chunk.len());
                capsules.push(&chunk);
                while let Some(c) = capsules.next_capsule() {
                    if let Capsule::Datagram(p) = c {
                        if extract_ip_from_capsule_datagram(&p).is_some() {
                            return Some(conn.rtt_ms);
                        }
                    }
                }
            }
            _ => return None,
        }
    }
    None
}

async fn send_h2_chunk(send: &mut h2::SendStream<Bytes>, data: Bytes) -> Result<()> {
    let len = data.len();
    if len == 0 {
        return Ok(());
    }
    send.reserve_capacity(len);
    while send.capacity() < len {
        match poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(anyhow!("h2 flow-control error: {e}")),
            None => return Err(anyhow!("h2 stream closed")),
        }
    }
    send.send_data(data, false)
        .map_err(|e| anyhow!("h2 send_data error: {e}"))?;
    Ok(())
}

enum OutboundCmd {
    Capsule(Bytes),
    Stop,
}

async fn run_outbound_pump(
    mut send: h2::SendStream<Bytes>,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    mut cmd_rx: mpsc::Receiver<OutboundCmd>,
) -> (mpsc::Receiver<Vec<u8>>, Result<bool>) {
    let mut batch = Vec::with_capacity(H2_SEND_BATCH_BYTES + 2048);
    loop {
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                match cmd {
                    Some(OutboundCmd::Capsule(bytes)) => {
                        if let Err(e) = send_h2_chunk(&mut send, bytes).await {
                            return (tx_from_stack, Err(e));
                        }
                    }
                    Some(OutboundCmd::Stop) | None => {
                        let _ = send.send_data(Bytes::new(), true);
                        return (tx_from_stack, Ok(false));
                    }
                }
            }
            pkt = tx_from_stack.recv() => {
                let Some(first) = pkt else {
                    let _ = send.send_data(Bytes::new(), true);
                    return (tx_from_stack, Ok(true)); // true => stack channel closed (clean shutdown)
                };
                batch.clear();
                append_datagram_capsule(&mut batch, &first);
                while batch.len() < H2_SEND_BATCH_BYTES {
                    match tx_from_stack.try_recv() {
                        Ok(next) => append_datagram_capsule(&mut batch, &next),
                        Err(_) => break,
                    }
                }
                let frame = Bytes::copy_from_slice(&batch);
                if let Err(e) = send_h2_chunk(&mut send, frame).await {
                    return (tx_from_stack, Err(e));
                }
            }
        }
    }
}

/// Race a wave of up to 4 MASQUE H2 endpoints concurrently (rotating SNI + auto-fragmentation on retry/alternate).
async fn race_h2_wave(
    cfg: &MasqueH2Config,
    candidates: &[SocketAddr],
    wave: usize,
) -> Option<H2Connection> {
    let mut set = JoinSet::new();
    let timeout = if cfg.upstream.is_some() {
        Duration::from_secs(12)
    } else if wave == 0 {
        Duration::from_secs(4)
    } else {
        Duration::from_secs(6)
    };
    for (i, &ep) in candidates.iter().enumerate() {
        let id = Arc::clone(&cfg.identity);
        let sni = cfg.sni_list[(wave + i) % cfg.sni_list.len()].clone();
        // Mix clean and SNI-fragmented ClientHello across wave 0, and force fragmentation on wave >= 1
        let frag = if cfg.fragment.enabled || wave > 0 || (i % 2 == 1) {
            cfg.fragment.forced()
        } else {
            cfg.fragment
        };
        let upstream = cfg.upstream.clone();
        let insecure = cfg.insecure;
        set.spawn(async move {
            connect_one_h2(&id, ep, &sni, frag, upstream.as_ref(), insecure, timeout)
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

enum H2End {
    Stopped,
    ValidatedDrop(&'static str),
    Blackholed(&'static str),
}

/// Run a persistent, self-healing MASQUE over HTTP/2 tunnel session bridging `smoltcp` IP packets.
pub async fn run_h2_session(
    cfg: MasqueH2Config,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<watch::Sender<bool>>,
    mut reconnect_rx: Option<mpsc::Receiver<()>>,
) -> Result<()> {
    if cfg.endpoints.is_empty() {
        return Err(anyhow!("no MASQUE HTTP/2 endpoints configured"));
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
    let mut cooldowns: HashMap<SocketAddr, Instant> = HashMap::new();
    let mut last_good: Option<SocketAddr> = None;

    loop {
        let now = Instant::now();
        cooldowns.retain(|_, exp| *exp > now);

        let group_size = if cfg.upstream.is_some() { 2 } else { 4 };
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
            "[alfredcore/masque-h2] racing {} endpoints (wave={}): {:?}",
            group.len(),
            wave + 1,
            group
        );
        let Some(conn) = race_h2_wave(&cfg, &group, wave).await else {
            wave = wave.wrapping_add(1);
            tokio::time::sleep(Duration::from_millis(random_jitter_ms(250, 700))).await;
            continue;
        };

        let peer = conn.peer;
        let sni = conn.sni.clone();
        let frag = conn.fragmented;
        let rtt = conn.rtt_ms;
        eprintln!(
            "[alfredcore/masque-h2] CONNECT-IP established -> {peer} ({rtt}ms, sni={sni}, frag={frag})"
        );

        let established_at = Instant::now();
        let (returned_tx, end) = run_established_h2(
            conn,
            local_v4,
            cfg.data_check,
            cfg.save_state,
            &cfg.work_dir,
            tx_from_stack,
            &rx_to_stack,
            &addr_tx,
            &ready_tx,
            &mut reconnect_rx,
        )
        .await;
        tx_from_stack = returned_tx;

        if let Some(ref rtx) = ready_tx {
            let _ = rtx.send(false);
        }

        match end {
            H2End::Stopped => return Ok(()),
            H2End::ValidatedDrop(reason) => {
                if established_at.elapsed() >= Duration::from_secs(20) {
                    last_good = Some(peer);
                }
                eprintln!("[alfredcore/masque-h2] reconnecting ({reason})");
                wave = wave.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(random_jitter_ms(200, 600))).await;
            }
            H2End::Blackholed(reason) => {
                cooldowns.insert(peer, Instant::now() + COOLDOWN_DURATION);
                eprintln!("[alfredcore/masque-h2] gateway {peer} rejected ({reason}); trying next");
                wave = wave.wrapping_add(1);
                tokio::time::sleep(Duration::from_millis(random_jitter_ms(100, 300))).await;
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_established_h2(
    conn: H2Connection,
    local_v4: Ipv4Addr,
    data_check: bool,
    save_state: bool,
    work_dir: &PathBuf,
    tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: &mpsc::Sender<Vec<u8>>,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: &Option<watch::Sender<bool>>,
    reconnect_rx: &mut Option<mpsc::Receiver<()>>,
) -> (mpsc::Receiver<Vec<u8>>, H2End) {
    let H2Connection {
        peer,
        sni,
        rtt_ms,
        mut recv_body,
        send_stream,
        mut ping_pong,
        _driver,
        ..
    } = conn;

    let (cmd_tx, cmd_rx) = mpsc::channel::<OutboundCmd>(32);
    let mut pump_task = tokio::spawn(run_outbound_pump(send_stream, tx_from_stack, cmd_rx));

    let mut capsules = CapsuleStream::new();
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
                st.protocol = Some("masque-h2".to_string());
                st.save(work_dir);
            }
            if let Some(ref tx) = ready_tx {
                let _ = tx.send(true);
            }
            eprintln!("[alfredcore/masque-h2] data-plane VERIFIED -> {peer} (ready)");
        }
    };

    if !data_check {
        if let Some(ref tx) = ready_tx {
            let _ = tx.send(true);
        }
    } else {
        let probe = Bytes::from(encode_datagram_capsule(&build_dataplane_dns_probe(
            local_v4,
            Ipv4Addr::new(1, 1, 1, 1),
        )));
        let _ = cmd_tx.send(OutboundCmd::Capsule(probe)).await;
    }

    let mut probe_tick = tokio::time::interval(DATA_PROBE_RESEND);
    probe_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    probe_tick.tick().await;

    let mut ka_tick = tokio::time::interval(H2_KEEPALIVE_INTERVAL);
    ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    ka_tick.tick().await;

    let mut awaiting_pong = false;
    let mut pong_deadline: Option<Instant> = None;

    let end_reason: H2End = loop {
        if !validated && Instant::now() >= validate_deadline {
            break H2End::Blackholed("data-plane validation timeout");
        }
        if let Some(dl) = pong_deadline {
            if Instant::now() >= dl {
                break H2End::ValidatedDrop("H2 keepalive pong timeout");
            }
        }

        let next_deadline = if !validated {
            Some(validate_deadline)
        } else {
            pong_deadline
        };

        tokio::select! {
            biased;

            Some(()) = async {
                match reconnect_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                break H2End::Blackholed("exit-loc policy rotation");
            }

            _ = probe_tick.tick(), if !validated => {
                let dns_dst = if validate_hits % 2 == 0 {
                    Ipv4Addr::new(1, 1, 1, 1)
                } else {
                    Ipv4Addr::new(1, 0, 0, 1)
                };
                let probe = Bytes::from(encode_datagram_capsule(&build_dataplane_dns_probe(local_v4, dns_dst)));
                let _ = cmd_tx.try_send(OutboundCmd::Capsule(probe));
            }

            _ = ka_tick.tick(), if validated && !awaiting_pong => {
                if ping_pong.send_ping(h2::Ping::opaque()).is_ok() {
                    awaiting_pong = true;
                    pong_deadline = Some(Instant::now() + H2_KEEPALIVE_TIMEOUT);
                } else {
                    break H2End::ValidatedDrop("H2 ping send failed");
                }
            }

            pong = poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                match pong {
                    Ok(_) => {
                        awaiting_pong = false;
                        pong_deadline = None;
                    }
                    Err(_) => break H2End::ValidatedDrop("H2 ping/pong error"),
                }
            }

            _ = async {
                match next_deadline {
                    Some(dl) => tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await,
                    None => std::future::pending().await,
                }
            } => {}

            pump_res = &mut pump_task => {
                match pump_res {
                    Ok((rx_back, Ok(true))) => return (rx_back, H2End::Stopped),
                    Ok((rx_back, Ok(false))) => return (rx_back, H2End::ValidatedDrop("outbound pump closed")),
                    Ok((rx_back, Err(_))) => {
                        let end = if validated {
                            H2End::ValidatedDrop("H2 outbound write error")
                        } else {
                            H2End::Blackholed("H2 outbound error during validation")
                        };
                        return (rx_back, end);
                    }
                    Err(_) => {
                        // Task panicked (should never happen); create closed dummy channel and stop
                        let (_t, r) = mpsc::channel(1);
                        return (r, H2End::Stopped);
                    }
                }
            }

            data = poll_fn(|cx| recv_body.poll_data(cx)) => {
                match data {
                    Some(Ok(chunk)) => {
                        let _ = recv_body.flow_control().release_capacity(chunk.len());
                        capsules.push(&chunk);
                        while let Some(c) = capsules.next_capsule() {
                            match c {
                                Capsule::Datagram(payload) => {
                                    if let Some(ip_pkt) = extract_ip_from_capsule_datagram(&payload) {
                                        if !validated {
                                            validate_hits += 1;
                                            if validate_hits >= DATA_VALIDATE_HITS {
                                                mark_ready(&mut validated);
                                            } else {
                                                let probe = Bytes::from(encode_datagram_capsule(
                                                    &build_dataplane_dns_probe(local_v4, Ipv4Addr::new(1, 0, 0, 1)),
                                                ));
                                                let _ = cmd_tx.try_send(OutboundCmd::Capsule(probe));
                                            }
                                        }
                                        match rx_to_stack.try_send(ip_pkt) {
                                            Ok(()) => {}
                                            Err(mpsc::error::TrySendError::Full(pkt)) => {
                                                if rx_to_stack.send(pkt).await.is_err() {
                                                    let _ = cmd_tx.send(OutboundCmd::Stop).await;
                                                    if let Ok((rx_back, _)) = pump_task.await {
                                                        return (rx_back, H2End::Stopped);
                                                    }
                                                    let (_t, r) = mpsc::channel(1);
                                                    return (r, H2End::Stopped);
                                                }
                                            }
                                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                                let _ = cmd_tx.send(OutboundCmd::Stop).await;
                                                if let Ok((rx_back, _)) = pump_task.await {
                                                    return (rx_back, H2End::Stopped);
                                                }
                                                let (_t, r) = mpsc::channel(1);
                                                return (r, H2End::Stopped);
                                            }
                                        }
                                    }
                                }
                                Capsule::AddressAssign(addrs) => {
                                    if let Some(ref atx) = addr_tx {
                                        for a in addrs {
                                            let _ = atx.try_send(a);
                                        }
                                    }
                                }
                                Capsule::Other(_) => {}
                            }
                        }
                    }
                    Some(Err(_)) => {
                        break if validated {
                            H2End::ValidatedDrop("H2 recv error")
                        } else {
                            H2End::Blackholed("H2 recv error before validation")
                        };
                    }
                    None => {
                        break if validated {
                            H2End::ValidatedDrop("H2 server closed stream")
                        } else {
                            H2End::Blackholed("H2 server closed before validation")
                        };
                    }
                }
            }
        }
    };

    // Cleanly stop outbound pump and reclaim `tx_from_stack` for the next reconnect!
    let _ = cmd_tx.send(OutboundCmd::Stop).await;
    drop(cmd_tx);
    let rx_back = match tokio::time::timeout(Duration::from_millis(500), pump_task).await {
        Ok(Ok((rx_back, _))) => rx_back,
        _ => {
            let (_t, r) = mpsc::channel(1);
            return (r, H2End::Stopped);
        }
    };
    (rx_back, end_reason)
}
