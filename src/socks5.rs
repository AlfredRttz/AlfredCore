use crate::alfred_proto;
use crate::netstack::TunnelRequest;
use crate::wg_udp::tune_udp_socket;
use anyhow::{anyhow, Context, Result};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const LOCAL_UDP_BUF_BYTES: usize = 1024 * 1024;
const UDP_RECV_BUF_BYTES: usize = 65_536;
const UDP_BATCH_SIZE: usize = 32;
const MAX_PENDING_DNS_HOSTS: usize = 64;
const MAX_PENDING_DNS_PKTS_PER_HOST: usize = 16;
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
    Direct,
}

/// Run the async SOCKS5 server (`NO_AUTH`, `CONNECT` TCP + `UDP ASSOCIATE` on WireGuard).
pub async fn serve(bind_addr: &str, mode: UpstreamMode) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {bind_addr}"))?;
    let label = match &mode {
        UpstreamMode::WireGuard { has_ipv6: true, .. } => "WireGuard/smoltcp (dual-stack TCP+UDP)",
        UpstreamMode::WireGuard { has_ipv6: false, .. } => "WireGuard/smoltcp (IPv4 TCP+UDP)",
        UpstreamMode::AlfredProto { .. } => "AlfredProto v1 (encrypted anti-DPI TCP)",
        UpstreamMode::Direct => "direct (TCP)",
    };
    eprintln!("[alfredcore] SOCKS5 listening on {bind_addr} (mode={label})");

    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let m = mode.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, m).await {
                eprintln!("[alfredcore] socks5 session error: {err:#}");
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

/// Decode an RFC 1928 SOCKS5 UDP datagram header (`RSV[2], FRAG[1], ATYP[1], DST.ADDR, DST.PORT, DATA`).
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

/// Wrap an IPv4 or IPv6 UDP datagram in the RFC 1928 SOCKS5 UDP header.
fn encode_socks5_udp(src_ip: IpAddr, src_port: u16, payload: &[u8]) -> Vec<u8> {
    match src_ip {
        IpAddr::V4(v4) => {
            let mut out = Vec::with_capacity(10 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
            out.extend_from_slice(&v4.octets());
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
        IpAddr::V6(v6) => {
            let mut out = Vec::with_capacity(22 + payload.len());
            out.extend_from_slice(&[0x00, 0x00, 0x00, 0x04]);
            out.extend_from_slice(&v6.octets());
            out.extend_from_slice(&src_port.to_be_bytes());
            out.extend_from_slice(payload);
            out
        }
    }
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
    atyp: u8,
    dialer: mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
    has_ipv6: bool,
) -> Result<()> {
    consume_request_addr(&mut client, atyp).await?;

    let local_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("bind local SOCKS5 UDP relay failed")?;
    tune_udp_socket(&local_udp, LOCAL_UDP_BUF_BYTES);
    let relay_port = local_udp.local_addr()?.port();

    let (tx, rx) = oneshot::channel();
    dialer
        .send(TunnelRequest::OpenUdp { reply: tx })
        .await
        .map_err(|_| anyhow!("netstack UDP dialer stopped"))?;
    let mut udp_tunnel = match tokio::time::timeout(CONNECT_TIMEOUT, rx).await {
        Ok(Ok(Ok(s))) => s,
        Ok(Ok(Err(e))) => {
            let _ = client.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(e);
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(anyhow!("timeout opening tunnel UDP socket"));
        }
    };

    let p = relay_port.to_be_bytes();
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, p[0], p[1]])
        .await?;

    let mut recv_buf = vec![0u8; UDP_RECV_BUF_BYTES];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut dns_cache: HashMap<String, IpAddr> = HashMap::new();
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
                    if dns_cache.len() >= 128 {
                        dns_cache.clear();
                    }
                    dns_cache.insert(host, ip);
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
                let Ok((first_n, first_src)) = res else {
                    break;
                };
                let mut cur = Some((first_n, first_src));
                let mut sent_any = false;
                for _ in 0..UDP_BATCH_SIZE {
                    let Some((n, src)) = cur.take() else { break; };
                    if src.ip().is_loopback() {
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
                                    } else if let Some(&cached) = dns_cache.get(host) {
                                        if cached.is_ipv6() && !has_ipv6 {
                                            None
                                        } else {
                                            Some((cached, port, data))
                                        }
                                    } else {
                                        // Resolve asynchronously so we never block active voice/game UDP packets.
                                        if pending_packets.len() < MAX_PENDING_DNS_HOSTS
                                            || pending_packets.contains_key(host)
                                        {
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
                        let wrapped = encode_socks5_udp(src_ip, src_port, &payload);
                        if let Err(err) = local_udp.try_send_to(&wrapped, target_addr) {
                            if err.kind() == std::io::ErrorKind::WouldBlock {
                                let _ = local_udp.send_to(&wrapped, target_addr).await;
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

async fn handle_client(mut client: TcpStream, mode: UpstreamMode) -> Result<()> {
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(anyhow!("unsupported SOCKS version: {}", header[0]));
    }
    let nmethods = header[1] as usize;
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
        return match mode {
            UpstreamMode::WireGuard {
                dialer,
                dns_server,
                has_ipv6,
            } => handle_udp_associate(client, req[3], dialer, dns_server, has_ipv6).await,
            _ => {
                let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                Err(anyhow!("UDP ASSOCIATE requires WireGuard mode"))
            }
        };
    }

    if req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Err(anyhow!("unsupported SOCKS5 command: {}", req[1]));
    }

    let (target_str, target_ip, port) = match req[3] {
        0x01 => {
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            let ip = IpAddr::V4(Ipv4Addr::from(buf));
            (format!("{ip}:{port}"), Some(ip), port)
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            let port = read_port(&mut client).await?;
            let host = std::str::from_utf8(&domain).context("invalid domain utf8")?;
            let resolved_ip = match &mode {
                UpstreamMode::WireGuard { dialer, dns_server, .. } => {
                    if let Ok(ip) = host.parse::<IpAddr>() {
                        Some(ip)
                    } else {
                        match resolve_via_tunnel(dialer, host, *dns_server).await {
                            Ok(ip4) => Some(IpAddr::V4(ip4)),
                            Err(err) => {
                                let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                                return Err(anyhow!("DNS resolve failed for {host}: {err:#}"));
                            }
                        }
                    }
                }
                _ => None,
            };
            (format!("{host}:{port}"), resolved_ip, port)
        }
        0x04 => {
            let mut buf = [0u8; 16];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            let v6 = Ipv6Addr::from(buf);
            if matches!(mode, UpstreamMode::WireGuard { has_ipv6: false, .. }) {
                let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Err(anyhow!("IPv6 unavailable on this WARP interface: [{v6}]:{port}"));
            }
            (format!("[{v6}]:{port}"), Some(IpAddr::V6(v6)), port)
        }
        atyp => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(anyhow!("unsupported ATYP: {atyp}"));
        }
    };

    match mode {
        UpstreamMode::AlfredProto {
            server_addr,
            server_pubkey,
        } => {
            alfred_proto::client_connect_and_relay(client, server_addr, &server_pubkey, &target_str)
                .await
        }
        UpstreamMode::WireGuard { dialer, .. } => {
            let ip = match target_ip {
                Some(ip) => ip,
                None => {
                    let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                    return Err(anyhow!("no IP for {target_str}"));
                }
            };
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
                Ok(Ok(Err(e))) => {
                    let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                    return Err(e);
                }
                _ => {
                    let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                    return Err(anyhow!("tunnel connect timeout: {target_str}"));
                }
            };

            client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

            let (mut cr, mut cw) = client.into_split();
            let mut rx_from_tunnel = stream.rx;
            let tx_to_tunnel = stream.tx;
            let tcp_wake = stream.wake;

            let c2t = tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match cr.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if tx_to_tunnel.send(buf[..n].to_vec()).await.is_err() {
                                break;
                            }
                            tcp_wake.notify_one();
                        }
                    }
                }
                drop(tx_to_tunnel);
                tcp_wake.notify_one();
            });
            let t2c = tokio::spawn(async move {
                while let Some(chunk) = rx_from_tunnel.recv().await {
                    if cw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                let _ = cw.shutdown().await;
            });
            let _ = tokio::join!(c2t, t2c);
            Ok(())
        }
        UpstreamMode::Direct => {
            let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target_str)).await {
                Ok(Ok(s)) => {
                    let _ = s.set_nodelay(true);
                    s
                }
                _ => {
                    let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                    return Err(anyhow!("connect failed: {target_str}"));
                }
            };
            client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            Ok(())
        }
    }
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    Ok(u16::from_be_bytes(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_v4_and_v6_encode_decode_roundtrip() {
        for (ip, port, data) in [
            (IpAddr::V4(Ipv4Addr::new(149, 154, 167, 50)), 599u16, b"voice-v4".as_slice()),
            (IpAddr::V6("2001:b28:f23d:f001::a".parse().unwrap()), 1400u16, b"voice-v6".as_slice()),
        ] {
            let pkt = encode_socks5_udp(ip, port, data);
            match decode_socks5_udp(&pkt) {
                Some(DecodedUdp::Ip(got_ip, got_port, got_data)) => {
                    assert_eq!(got_ip, ip);
                    assert_eq!(got_port, port);
                    assert_eq!(got_data, data);
                }
                _ => panic!("expected IP UDP packet"),
            }
        }
    }

    #[test]
    fn udp_domain_decode() {
        let host = b"voip.example.org";
        let mut pkt = vec![0x00, 0x00, 0x00, 0x03, host.len() as u8];
        pkt.extend_from_slice(host);
        pkt.extend_from_slice(&3478u16.to_be_bytes());
        pkt.extend_from_slice(b"stun");
        match decode_socks5_udp(&pkt) {
            Some(DecodedUdp::Domain(h, port, data)) => {
                assert_eq!(h, "voip.example.org");
                assert_eq!(port, 3478);
                assert_eq!(data, b"stun");
            }
            _ => panic!("expected Domain UDP packet"),
        }
    }
}
