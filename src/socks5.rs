use crate::alfred_proto;
use crate::netstack::{TunnelRequest, TunnelStream};
use crate::sysprofile::LiveStats;
use crate::tls_util::UpstreamSocks;
use crate::wg_udp::tune_udp_socket;
use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const PSIPHON_READY_WAIT: Duration = Duration::from_secs(20);
const LOCAL_UDP_BUF_BYTES: usize = 2 * 1024 * 1024;
const UDP_RECV_BUF_BYTES: usize = 65_536;
const UDP_BATCH_SIZE: usize = 32;
const UDP_DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING_DNS_HOSTS: usize = 64;
const MAX_PENDING_DNS_PKTS_PER_HOST: usize = 16;
const MAX_HTTP_HDR_BYTES: usize = 16_384;
const WARN_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub enum UpstreamMode {
    WireGuard {
        dialer: mpsc::Sender<TunnelRequest>,
        dns_server: Ipv4Addr,
        has_ipv6: bool,
    },
    AlfredProto {
        server_addr: SocketAddr,
        server_pubkey: Arc<String>,
    },
    /// Forward incoming mixed SOCKS5+HTTP traffic dynamically to a supervised upstream SOCKS5
    /// backend (used by our held Psiphon listener so restarts/region-switches never drop the port!).
    DynamicSocks5 {
        backend_rx: watch::Receiver<Option<SocketAddr>>,
    },
    Direct,
}

/// Run the async mixed SOCKS5 + HTTP proxy server.
pub async fn serve(bind_addr: &str, mode: UpstreamMode) -> Result<()> {
    serve_with_ready_and_stats(bind_addr, mode, None, None).await
}

/// Same as `serve`, notifying `ready_tx` immediately after `TcpListener::bind` succeeds.
pub async fn serve_with_ready(
    bind_addr: &str,
    mode: UpstreamMode,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    serve_with_ready_and_stats(bind_addr, mode, ready_tx, None).await
}

/// Full mixed SOCKS5 + HTTP proxy listener with readiness notification and optional live stats.
pub async fn serve_with_ready_and_stats(
    bind_addr: &str,
    mode: UpstreamMode,
    ready_tx: Option<oneshot::Sender<()>>,
    stats: Option<Arc<LiveStats>>,
) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5/HTTP listener on {bind_addr}"))?;
    if let Some(tx) = ready_tx {
        let _ = tx.send(());
    }
    serve_listener(listener, mode, stats).await
}

/// Serve mixed SOCKS5 + HTTP on an already-bound `TcpListener`.
pub async fn serve_listener(
    listener: TcpListener,
    mode: UpstreamMode,
    stats: Option<Arc<LiveStats>>,
) -> Result<()> {
    let bind_addr = listener.local_addr()?;
    let label = match &mode {
        UpstreamMode::WireGuard { has_ipv6: true, .. } => "tunnel/smoltcp (dual-stack TCP+UDP)",
        UpstreamMode::WireGuard { has_ipv6: false, .. } => "tunnel/smoltcp (IPv4 TCP+UDP)",
        UpstreamMode::AlfredProto { .. } => "AlfredProto v2 (TLS 1.3 PFS TCP)",
        UpstreamMode::DynamicSocks5 { .. } => "supervised Psiphon (mixed SOCKS5+HTTP)",
        UpstreamMode::Direct => "direct (TCP)",
    };
    eprintln!("[alfredcore] SOCKS5+HTTP proxy listening on {bind_addr} (mode={label})");

    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(pair) => pair,
            Err(err) => {
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionAborted
                        | ErrorKind::ConnectionReset
                        | ErrorKind::Interrupted
                        | ErrorKind::WouldBlock
                ) {
                    continue;
                }
                eprintln!("[alfredcore] transient accept error: {err}; backing off 50ms");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let m = mode.clone();
        let st = stats.clone();
        tokio::spawn(async move {
            if let Some(ref s) = st {
                s.conn_open();
            }
            let res = handle_client(stream, peer, m).await;
            if let Some(ref s) = st {
                s.conn_close();
            }
            if let Err(err) = res {
                let msg = format!("{err:#}");
                if !msg.contains("unexpected EOF") && !msg.contains("early eof") {
                    eprintln!("[alfredcore] proxy session error: {msg}");
                }
            }
        });
    }
}

async fn resolve_via_tunnel(
    dialer: &mpsc::Sender<TunnelRequest>,
    domain: &str,
    dns_server: Ipv4Addr,
) -> Result<Ipv4Addr> {
    let (tx, rx) = oneshot::channel();
    dialer
        .send(TunnelRequest::ResolveA {
            domain: domain.to_string(),
            dns_server,
            reply: tx,
        })
        .await
        .map_err(|_| anyhow!("netstack DNS dialer stopped"))?;
    match tokio::time::timeout(Duration::from_secs(7), rx).await {
        Ok(Ok(Ok(ip))) => Ok(ip),
        Ok(Ok(Err(e))) => Err(e),
        _ => Err(anyhow!("tunnel DNS timeout for {domain}")),
    }
}

enum DecodedUdp<'a> {
    Ip(IpAddr, u16, &'a [u8]),
    Domain(&'a str, u16, &'a [u8]),
}

fn decode_socks5_udp(pkt: &[u8]) -> Option<DecodedUdp<'_>> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = IpAddr::V4(Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]));
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some(DecodedUdp::Ip(ip, port, &pkt[10..]))
        }
        0x03 => {
            if pkt.len() < 5 {
                return None;
            }
            let len = pkt[4] as usize;
            let end = 5 + len;
            if pkt.len() < end + 2 {
                return None;
            }
            let host = std::str::from_utf8(&pkt[5..end]).ok()?;
            let port = u16::from_be_bytes([pkt[end], pkt[end + 1]]);
            Some(DecodedUdp::Domain(host, port, &pkt[end + 2..]))
        }
        0x04 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets));
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            Some(DecodedUdp::Ip(ip, port, &pkt[22..]))
        }
        _ => None,
    }
}

fn encode_socks5_udp_into(out: &mut Vec<u8>, src_ip: IpAddr, src_port: u16, payload: &[u8]) {
    out.clear();
    match src_ip {
        IpAddr::V4(v4) => {
            out.reserve(10 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(payload);
        }
        IpAddr::V6(v6) => {
            out.reserve(22 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x04]);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(payload);
        }
    }
}

#[cfg(test)]
fn encode_socks5_udp(src_ip: IpAddr, src_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    encode_socks5_udp_into(&mut out, src_ip, src_port, payload);
    out
}

async fn consume_request_addr(client: &mut TcpStream, atyp: u8) -> Result<()> {
    match atyp {
        0x01 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            client.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
        }
        other => return Err(anyhow!("unsupported ATYP: {other}")),
    }
    Ok(())
}

async fn handle_udp_associate(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    atyp: u8,
    dialer: mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
    has_ipv6: bool,
) -> Result<()> {
    tokio::time::timeout(HANDSHAKE_TIMEOUT, consume_request_addr(&mut client, atyp))
        .await
        .map_err(|_| anyhow!("UDP ASSOCIATE request timeout"))??;

    let bind_ip = client
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let local_udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0))
        .await
        .context("bind local SOCKS5 UDP relay failed")?;
    tune_udp_socket(&local_udp, LOCAL_UDP_BUF_BYTES);
    let relay_addr = local_udp.local_addr()?;

    let (tx, rx) = oneshot::channel();
    dialer
        .send(TunnelRequest::OpenUdp { reply: tx })
        .await
        .map_err(|_| anyhow!("netstack UDP dialer stopped"))?;
    let mut udp_tunnel = match tokio::time::timeout(CONNECT_TIMEOUT, rx).await {
        Ok(Ok(Ok(s))) => s,
        Ok(Ok(Err(e))) => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(anyhow!("timeout opening tunnel UDP socket"));
        }
    };

    let mut reply = Vec::with_capacity(22);
    match relay_addr.ip() {
        IpAddr::V4(v4) => {
            reply.extend_from_slice(&[0x05, 0x00, 0x00, 0x01]);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.extend_from_slice(&[0x05, 0x00, 0x00, 0x04]);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&relay_addr.port().to_be_bytes());
    client.write_all(&reply).await?;

    let expected_peer_ip = peer_addr.ip();
    let allow_loopback = expected_peer_ip.is_loopback();
    let mut recv_buf = vec![0u8; UDP_RECV_BUF_BYTES];
    let mut send_buf = Vec::with_capacity(2048);
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut dns_cache: HashMap<String, (IpAddr, Instant)> = HashMap::new();
    let mut pending_dns: HashSet<String> = HashSet::new();
    let mut pending_packets: HashMap<String, VecDeque<(u16, Vec<u8>)>> = HashMap::new();
    let (dns_done_tx, mut dns_done_rx) = mpsc::channel::<(String, Option<Ipv4Addr>)>(64);
    let mut dropped_tx: u64 = 0;
    let mut last_warn: Option<Instant> = None;

    loop {
        tokio::select! {
            ctrl = client.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            Some((host, resolved)) = dns_done_rx.recv() => {
                pending_dns.remove(&host);
                let queued = pending_packets.remove(&host);
                if let Some(ip4) = resolved {
                    let ip = IpAddr::V4(ip4);
                    let now = Instant::now();
                    if dns_cache.len() >= 128 {
                        dns_cache.retain(|_, (_, exp)| *exp > now);
                        if dns_cache.len() >= 128 {
                            dns_cache.clear();
                        }
                    }
                    dns_cache.insert(host, (ip, now + UDP_DNS_CACHE_TTL));
                    if let Some(mut q) = queued {
                        let mut sent_any = false;
                        while let Some((port, data)) = q.pop_front() {
                            match udp_tunnel.tx.try_send((ip, port, data)) {
                                Ok(()) => sent_any = true,
                                Err(mpsc::error::TrySendError::Full(_)) => dropped_tx += 1,
                                Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                            }
                        }
                        if sent_any {
                            udp_tunnel.wake.notify_one();
                        }
                    }
                }
            }
            res = local_udp.recv_from(&mut recv_buf) => {
                let (first_n, first_src) = match res {
                    Ok(pair) => pair,
                    Err(err)
                        if matches!(
                            err.kind(),
                            ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::ConnectionReset
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                };
                let mut cur = Some((first_n, first_src));
                let mut sent_any = false;
                for _ in 0..UDP_BATCH_SIZE {
                    let Some((n, src)) = cur.take() else { break; };
                    let src_ok = src.ip() == expected_peer_ip || (allow_loopback && src.ip().is_loopback());
                    if src_ok {
                        client_udp_addr = Some(src);
                        if let Some(decoded) = decode_socks5_udp(&recv_buf[..n]) {
                            let target = match decoded {
                                DecodedUdp::Ip(ip, port, data) => {
                                    if ip.is_ipv6() && !has_ipv6 {
                                        None
                                    } else {
                                        Some((ip, port, data))
                                    }
                                }
                                DecodedUdp::Domain(host, port, data) => {
                                    if let Ok(parsed) = host.parse::<IpAddr>() {
                                        if parsed.is_ipv6() && !has_ipv6 {
                                            None
                                        } else {
                                            Some((parsed, port, data))
                                        }
                                    } else if let Some(&(cached, exp)) = dns_cache.get(host) {
                                        if Instant::now() < exp {
                                            if cached.is_ipv6() && !has_ipv6 {
                                                None
                                            } else {
                                                Some((cached, port, data))
                                            }
                                        } else {
                                            dns_cache.remove(host);
                                            queue_udp_dns(
                                                host,
                                                port,
                                                data,
                                                &mut pending_packets,
                                                &mut pending_dns,
                                                &dialer,
                                                dns_server,
                                                &dns_done_tx,
                                            );
                                            None
                                        }
                                    } else {
                                        queue_udp_dns(
                                            host,
                                            port,
                                            data,
                                            &mut pending_packets,
                                            &mut pending_dns,
                                            &dialer,
                                            dns_server,
                                            &dns_done_tx,
                                        );
                                        None
                                    }
                                }
                            };
                            if let Some((dst_ip, dst_port, payload)) = target {
                                match udp_tunnel.tx.try_send((dst_ip, dst_port, payload.to_vec())) {
                                    Ok(()) => sent_any = true,
                                    Err(mpsc::error::TrySendError::Full(_)) => dropped_tx += 1,
                                    Err(mpsc::error::TrySendError::Closed(_)) => return Ok(()),
                                }
                            }
                        }
                    }
                    match local_udp.try_recv_from(&mut recv_buf) {
                        Ok(next) => cur = Some(next),
                        Err(_) => break,
                    }
                }
                if sent_any {
                    udp_tunnel.wake.notify_one();
                }
                if dropped_tx > 0 && last_warn.is_none_or(|t| t.elapsed() >= WARN_INTERVAL) {
                    eprintln!("[alfredcore/socks5] UDP TX queue full, dropped {dropped_tx} packets");
                    dropped_tx = 0;
                    last_warn = Some(Instant::now());
                }
            }
            maybe_in = udp_tunnel.rx.recv() => {
                let Some(first_item) = maybe_in else {
                    break;
                };
                let mut cur = Some(first_item);
                for _ in 0..UDP_BATCH_SIZE {
                    let Some((src_ip, src_port, payload)) = cur.take() else { break; };
                    if let Some(target_addr) = client_udp_addr {
                        encode_socks5_udp_into(&mut send_buf, src_ip, src_port, &payload);
                        if let Err(err) = local_udp.try_send_to(&send_buf, target_addr) {
                            if err.kind() == ErrorKind::WouldBlock {
                                let _ = local_udp.send_to(&send_buf, target_addr).await;
                            }
                        }
                    }
                    match udp_tunnel.rx.try_recv() {
                        Ok(next) => cur = Some(next),
                        Err(_) => break,
                    }
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn queue_udp_dns(
    host: &str,
    port: u16,
    data: &[u8],
    pending_packets: &mut HashMap<String, VecDeque<(u16, Vec<u8>)>>,
    pending_dns: &mut HashSet<String>,
    dialer: &mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
    dns_done_tx: &mpsc::Sender<(String, Option<Ipv4Addr>)>,
) {
    if pending_packets.len() < MAX_PENDING_DNS_HOSTS || pending_packets.contains_key(host) {
        let q = pending_packets
            .entry(host.to_string())
            .or_insert_with(VecDeque::new);
        if q.len() < MAX_PENDING_DNS_PKTS_PER_HOST {
            q.push_back((port, data.to_vec()));
        }
        if pending_dns.insert(host.to_string()) {
            let d = dialer.clone();
            let h = host.to_string();
            let tx_done = dns_done_tx.clone();
            tokio::spawn(async move {
                let res = resolve_via_tunnel(&d, &h, dns_server).await.ok();
                let _ = tx_done.send((h, res)).await;
            });
        }
    }
}

enum ConnectedUpstream {
    WireGuard(TunnelStream),
    AlfredProto(TcpStream, alfred_proto::AlfredSessionKeys),
    Direct(TcpStream),
}

async fn wait_dynamic_socks(rx: &mut watch::Receiver<Option<SocketAddr>>) -> Result<SocketAddr> {
    if let Some(addr) = *rx.borrow() {
        return Ok(addr);
    }
    tokio::time::timeout(PSIPHON_READY_WAIT, async {
        loop {
            if let Some(addr) = *rx.borrow() {
                return Ok(addr);
            }
            if rx.changed().await.is_err() {
                return Err(anyhow!("Psiphon supervisor stopped"));
            }
        }
    })
    .await
    .map_err(|_| anyhow!("Psiphon backend not ready yet (connecting...)"))?
}

async fn dial_upstream(
    mode: &UpstreamMode,
    host: &str,
    ip_hint: Option<IpAddr>,
    port: u16,
    target_str: &str,
) -> Result<ConnectedUpstream> {
    match mode {
        UpstreamMode::AlfredProto {
            server_addr,
            server_pubkey,
        } => {
            let (remote, keys) =
                alfred_proto::dial_tunnel(*server_addr, server_pubkey, target_str).await?;
            Ok(ConnectedUpstream::AlfredProto(remote, keys))
        }
        UpstreamMode::DynamicSocks5 { backend_rx } => {
            let mut rx = backend_rx.clone();
            let backend = wait_dynamic_socks(&mut rx).await?;
            let proxy = UpstreamSocks {
                addr: backend,
                auth: None,
            };
            let remote = tokio::time::timeout(CONNECT_TIMEOUT, proxy.connect(host, port))
                .await
                .map_err(|_| anyhow!("Psiphon upstream connect timeout: {target_str}"))??;
            let _ = remote.set_nodelay(true);
            Ok(ConnectedUpstream::Direct(remote))
        }
        UpstreamMode::WireGuard {
            dialer,
            dns_server,
            has_ipv6,
        } => {
            let ip = if let Some(ip) = ip_hint {
                ip
            } else if let Ok(parsed) = host.parse::<IpAddr>() {
                parsed
            } else {
                IpAddr::V4(resolve_via_tunnel(dialer, host, *dns_server).await?)
            };
            if ip.is_ipv6() && !*has_ipv6 {
                return Err(anyhow!(
                    "IPv6 unavailable on this tunnel interface: [{ip}]:{port}"
                ));
            }
            let (reply_tx, reply_rx) = oneshot::channel();
            dialer
                .send(TunnelRequest::DialTcp {
                    target: ip,
                    port,
                    reply: reply_tx,
                })
                .await
                .map_err(|_| anyhow!("netstack dialer stopped"))?;
            let stream = match tokio::time::timeout(CONNECT_TIMEOUT, reply_rx).await {
                Ok(Ok(Ok(s))) => s,
                Ok(Ok(Err(e))) => return Err(e),
                _ => return Err(anyhow!("tunnel connect timeout: {target_str}")),
            };
            Ok(ConnectedUpstream::WireGuard(stream))
        }
        UpstreamMode::Direct => {
            let upstream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(target_str))
                .await
                .map_err(|_| anyhow!("connect timeout: {target_str}"))??;
            let _ = upstream.set_nodelay(true);
            Ok(ConnectedUpstream::Direct(upstream))
        }
    }
}

async fn relay_upstream(
    mut client: TcpStream,
    upstream: ConnectedUpstream,
    client_prefix: Vec<u8>,
) -> Result<()> {
    match upstream {
        ConnectedUpstream::WireGuard(stream) => {
            let (mut cr, mut cw) = client.into_split();
            let mut rx_from_tunnel = stream.rx;
            let tx_to_tunnel = stream.tx;
            let tcp_wake = stream.wake;

            if !client_prefix.is_empty() {
                tx_to_tunnel
                    .send(client_prefix)
                    .await
                    .map_err(|_| anyhow!("tunnel closed before initial write"))?;
                tcp_wake.notify_one();
            }

            let mut c2t = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                let mut err_exit = false;
                loop {
                    match cr.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx_to_tunnel.send(buf[..n].to_vec()).await.is_err() {
                                err_exit = true;
                                break;
                            }
                            tcp_wake.notify_one();
                        }
                        Err(_) => {
                            err_exit = true;
                            break;
                        }
                    }
                }
                drop(tx_to_tunnel);
                tcp_wake.notify_one();
                err_exit
            });
            let mut t2c = tokio::spawn(async move {
                let mut err_exit = false;
                while let Some(chunk) = rx_from_tunnel.recv().await {
                    if cw.write_all(&chunk).await.is_err() {
                        err_exit = true;
                        break;
                    }
                }
                let _ = cw.shutdown().await;
                err_exit
            });
            tokio::select! {
                res = &mut c2t => {
                    if matches!(res, Ok(true) | Err(_)) {
                        t2c.abort();
                    } else {
                        let _ = t2c.await;
                    }
                }
                res = &mut t2c => {
                    if matches!(res, Ok(true) | Err(_)) {
                        c2t.abort();
                    } else {
                        let _ = c2t.await;
                    }
                }
            }
            Ok(())
        }
        ConnectedUpstream::AlfredProto(mut remote, mut keys) => {
            if !client_prefix.is_empty() {
                alfred_proto::write_frame(&mut remote, &mut keys.tx, &client_prefix).await?;
            }
            alfred_proto::relay_tunnel(client, remote, keys).await
        }
        ConnectedUpstream::Direct(mut remote) => {
            if !client_prefix.is_empty() {
                remote.write_all(&client_prefix).await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut remote).await;
            Ok(())
        }
    }
}

async fn handle_client(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    mode: UpstreamMode,
) -> Result<()> {
    let mut first = [0u8; 1];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, client.read_exact(&mut first))
        .await
        .map_err(|_| anyhow!("proxy greeting timeout"))??;
    if first[0] == 0x05 {
        handle_socks5(client, peer_addr, mode).await
    } else if first[0].is_ascii_uppercase() {
        handle_http_proxy(client, first[0], mode).await
    } else {
        Err(anyhow!("unsupported proxy protocol byte: 0x{:02x}", first[0]))
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    peer_addr: SocketAddr,
    mode: UpstreamMode,
) -> Result<()> {
    let (cmd, atyp, host, ip_hint, port, target_str) =
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            let mut nmethods_buf = [0u8; 1];
            client.read_exact(&mut nmethods_buf).await?;
            let nmethods = nmethods_buf[0] as usize;
            let mut methods = vec![0u8; nmethods];
            client.read_exact(&mut methods).await?;
            if !methods.contains(&0x00) {
                let _ = client.write_all(&[0x05, 0xFF]).await;
                return Err(anyhow!("client does not support NO_AUTH"));
            }
            client.write_all(&[0x05, 0x00]).await?;

            let mut req = [0u8; 4];
            client.read_exact(&mut req).await?;
            if req[0] != 0x05 {
                return Err(anyhow!("invalid SOCKS5 request version: {}", req[0]));
            }
            if req[1] == 0x03 {
                return Ok((0x03u8, req[3], String::new(), None, 0u16, String::new()));
            }
            if req[1] != 0x01 {
                let _ = client
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                return Err(anyhow!("unsupported SOCKS5 command: {}", req[1]));
            }
            match req[3] {
                0x01 => {
                    let mut buf = [0u8; 4];
                    client.read_exact(&mut buf).await?;
                    let port = read_port(&mut client).await?;
                    let ip = IpAddr::V4(Ipv4Addr::from(buf));
                    Ok((
                        0x01,
                        req[3],
                        ip.to_string(),
                        Some(ip),
                        port,
                        format!("{ip}:{port}"),
                    ))
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    client.read_exact(&mut len).await?;
                    let mut domain = vec![0u8; len[0] as usize];
                    client.read_exact(&mut domain).await?;
                    let port = read_port(&mut client).await?;
                    let host = std::str::from_utf8(&domain).context("invalid domain utf8")?;
                    let parsed = host.parse::<IpAddr>().ok();
                    let target = match parsed {
                        Some(IpAddr::V6(v6)) => format!("[{v6}]:{port}"),
                        _ => format!("{host}:{port}"),
                    };
                    Ok((0x01, req[3], host.to_string(), parsed, port, target))
                }
                0x04 => {
                    let mut buf = [0u8; 16];
                    client.read_exact(&mut buf).await?;
                    let port = read_port(&mut client).await?;
                    let v6 = Ipv6Addr::from(buf);
                    Ok((
                        0x01,
                        req[3],
                        v6.to_string(),
                        Some(IpAddr::V6(v6)),
                        port,
                        format!("[{v6}]:{port}"),
                    ))
                }
                atyp => {
                    let _ = client
                        .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    Err(anyhow!("unsupported ATYP: {atyp}"))
                }
            }
        })
        .await
        .map_err(|_| anyhow!("SOCKS5 handshake timeout"))??;

    if cmd == 0x03 {
        return match mode {
            UpstreamMode::WireGuard {
                dialer,
                dns_server,
                has_ipv6,
            } => handle_udp_associate(client, peer_addr, atyp, dialer, dns_server, has_ipv6).await,
            _ => {
                let _ = client
                    .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await;
                Err(anyhow!("UDP ASSOCIATE requires WireGuard or MASQUE mode"))
            }
        };
    }

    if matches!(ip_hint, Some(IpAddr::V6(_)))
        && matches!(mode, UpstreamMode::WireGuard { has_ipv6: false, .. })
    {
        let _ = client
            .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(anyhow!(
            "IPv6 unavailable on this tunnel interface: {target_str}"
        ));
    }

    let upstream = match dial_upstream(&mode, &host, ip_hint, port, &target_str).await {
        Ok(u) => u,
        Err(err) => {
            let rep = if err.to_string().contains("DNS") {
                0x04
            } else {
                0x05
            };
            let _ = client
                .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(err);
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    relay_upstream(client, upstream, Vec::new()).await
}

fn parse_host_port(raw: &str, default_port: u16) -> Result<(String, u16, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("empty HTTP proxy target"));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("malformed IPv6 authority: {trimmed}"))?;
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().context("invalid IPv6 port")?
        } else if after.is_empty() {
            default_port
        } else {
            return Err(anyhow!("malformed IPv6 authority tail: {trimmed}"));
        };
        Ok((host.to_string(), port, format!("[{host}]:{port}")))
    } else if let Some((host, p)) = trimmed.rsplit_once(':') {
        let port = p.parse::<u16>().context("invalid HTTP target port")?;
        if host.is_empty() {
            return Err(anyhow!("empty HTTP target host"));
        }
        Ok((host.to_string(), port, format!("{host}:{port}")))
    } else {
        Ok((
            trimmed.to_string(),
            default_port,
            format!("{trimmed}:{default_port}"),
        ))
    }
}

async fn handle_http_proxy(
    mut client: TcpStream,
    first_byte: u8,
    mode: UpstreamMode,
) -> Result<()> {
    let mut raw = vec![first_byte];
    let mut tmp = [0u8; 2048];
    let hdr_end = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        loop {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok::<_, anyhow::Error>(pos + 4);
            }
            if raw.len() >= MAX_HTTP_HDR_BYTES {
                return Err(anyhow!("HTTP proxy headers too large"));
            }
            let n = client.read(&mut tmp).await?;
            if n == 0 {
                return Err(anyhow!("unexpected EOF reading HTTP proxy request"));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
    })
    .await
    .map_err(|_| anyhow!("HTTP proxy header timeout"))??;

    let leftover = raw.split_off(hdr_end);
    let hdr_text = std::str::from_utf8(&raw).context("non-UTF8 HTTP proxy headers")?;
    let mut lines = hdr_text.split("\r\n");
    let req_line = lines
        .next()
        .ok_or_else(|| anyhow!("missing HTTP request line"))?;
    let mut parts = req_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP method"))?;
    let uri = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP target"))?;
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port, target_str) = parse_host_port(uri, 443)?;
        let upstream = match dial_upstream(&mode, &host, host.parse().ok(), port, &target_str).await
        {
            Ok(u) => u,
            Err(err) => {
                let _ = client
                    .write_all(
                        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
                return Err(err);
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        return relay_upstream(client, upstream, leftover).await;
    }

    let (authority, path_part) = if let Some(rest) = uri
        .strip_prefix("http://")
        .or_else(|| uri.strip_prefix("HTTP://"))
    {
        match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        }
    } else {
        let host_hdr = lines
            .clone()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim().eq_ignore_ascii_case("host").then(|| v.trim())
            })
            .ok_or_else(|| anyhow!("HTTP proxy request missing absolute URI or Host header"))?;
        (host_hdr, uri)
    };
    let (host, port, target_str) = parse_host_port(authority, 80)?;
    let upstream = match dial_upstream(&mode, &host, host.parse().ok(), port, &target_str).await {
        Ok(u) => u,
        Err(err) => {
            let _ = client
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
            return Err(err);
        }
    };

    let mut rebuilt = String::with_capacity(raw.len());
    rebuilt.push_str(&format!("{method} {path_part} {version}\r\n"));
    let mut saw_host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, _)) = line.split_once(':') {
            let key = k.trim();
            if key.eq_ignore_ascii_case("proxy-connection")
                || key.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            if key.eq_ignore_ascii_case("host") {
                saw_host = true;
            }
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    if !saw_host {
        rebuilt.push_str(&format!("Host: {authority}\r\n"));
    }
    rebuilt.push_str("\r\n");
    let mut prefix = rebuilt.into_bytes();
    prefix.extend_from_slice(&leftover);
    relay_upstream(client, upstream, prefix).await
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut b = [0u8; 2];
    stream.read_exact(&mut b).await?;
    Ok(u16::from_be_bytes(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_v4_and_v6_encode_decode_roundtrip() {
        let v4 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let pkt4 = encode_socks5_udp(v4, 53, b"dns-query");
        match decode_socks5_udp(&pkt4).unwrap() {
            DecodedUdp::Ip(ip, port, data) => {
                assert_eq!(ip, v4);
                assert_eq!(port, 53);
                assert_eq!(data, b"dns-query");
            }
            _ => panic!("expected ipv4"),
        }

        let v6 = IpAddr::V6("2606:4700:4700::1111".parse().unwrap());
        let pkt6 = encode_socks5_udp(v6, 443, b"quic-v6");
        match decode_socks5_udp(&pkt6).unwrap() {
            DecodedUdp::Ip(ip, port, data) => {
                assert_eq!(ip, v6);
                assert_eq!(port, 443);
                assert_eq!(data, b"quic-v6");
            }
            _ => panic!("expected ipv6"),
        }
    }

    #[test]
    fn udp_domain_decode() {
        let mut pkt = vec![0x00, 0x00, 0x00, 0x03, 11];
        pkt.extend_from_slice(b"example.com");
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(b"hi");
        match decode_socks5_udp(&pkt).unwrap() {
            DecodedUdp::Domain(host, port, data) => {
                assert_eq!(host, "example.com");
                assert_eq!(port, 53);
                assert_eq!(data, b"hi");
            }
            _ => panic!("expected domain"),
        }
    }

    #[test]
    fn parse_http_host_port_handles_v4_domain_and_v6() {
        assert_eq!(
            parse_host_port("example.com:443", 80).unwrap(),
            ("example.com".into(), 443, "example.com:443".into())
        );
        assert_eq!(
            parse_host_port("example.com", 80).unwrap(),
            ("example.com".into(), 80, "example.com:80".into())
        );
        assert_eq!(
            parse_host_port("[2606:4700::1]:8443", 443).unwrap(),
            ("2606:4700::1".into(), 8443, "[2606:4700::1]:8443".into())
        );
    }

    #[tokio::test]
    async fn mixed_proxy_serves_http_connect_and_socks5_direct() {
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..2 {
                if let Ok((mut s, _)) = echo.accept().await {
                    tokio::spawn(async move {
                        let mut b = [0u8; 64];
                        if let Ok(n) = s.read(&mut b).await {
                            let _ = s.write_all(&b[..n]).await;
                        }
                    });
                }
            }
        });

        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_listener(proxy, UpstreamMode::Direct, None).await;
        });

        let mut c1 = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!("CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\n\r\n");
        c1.write_all(req.as_bytes()).await.unwrap();
        let mut resp = [0u8; 64];
        let n = c1.read(&mut resp).await.unwrap();
        assert!(std::str::from_utf8(&resp[..n]).unwrap().contains("200"));
        c1.write_all(b"ping-http").await.unwrap();
        let mut out = [0u8; 9];
        c1.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"ping-http");

        let mut c2 = TcpStream::connect(proxy_addr).await.unwrap();
        c2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut g = [0u8; 2];
        c2.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [0x05, 0x00]);
        let mut sreq = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
        sreq.extend_from_slice(&echo_addr.port().to_be_bytes());
        c2.write_all(&sreq).await.unwrap();
        let mut srep = [0u8; 10];
        c2.read_exact(&mut srep).await.unwrap();
        assert_eq!(srep[1], 0x00);
        c2.write_all(b"ping-sock").await.unwrap();
        let mut out2 = [0u8; 9];
        c2.read_exact(&mut out2).await.unwrap();
        assert_eq!(&out2, b"ping-sock");
    }
}
