use crate::netstack::TunnelRequest;
use anyhow::{anyhow, Context, Result};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Run the async SOCKS5 server (`NO_AUTH`, `CONNECT` TCP + `UDP ASSOCIATE`).
/// When `tunnel_dialer` is provided, all TCP/UDP/DNS traffic MUST go through `smoltcp` → `boringtun` WireGuard
/// (never silently leaking to direct sockets on IPv6 or DNS failure).
pub async fn serve(
    bind_addr: &str,
    tunnel_dialer: Option<mpsc::Sender<TunnelRequest>>,
    dns_server: Ipv4Addr,
) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {bind_addr}"))?;
    let mode = if tunnel_dialer.is_some() {
        "WireGuard/smoltcp (TCP+UDP)"
    } else {
        "direct (TCP)"
    };
    eprintln!("[alfredcore] SOCKS5 listening on {bind_addr} (mode={mode}, dns={dns_server})");

    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let dialer = tunnel_dialer.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, dialer, dns_server).await {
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
    match tokio::time::timeout(Duration::from_secs(6), rx).await {
        Ok(Ok(Ok(ip))) => Ok(ip),
        Ok(Ok(Err(e))) => Err(e),
        _ => Err(anyhow!("tunnel DNS timeout for {domain}")),
    }
}

enum DecodedUdp<'a> {
    V4(Ipv4Addr, u16, &'a [u8]),
    Domain(&'a str, u16, &'a [u8]),
}

/// Decode an RFC 1928 SOCKS5 UDP datagram header (`RSV[2], FRAG[1], ATYP[1], DST.ADDR, DST.PORT, DATA`).
/// Returns `None` for fragmented, malformed, or unsupported (e.g. IPv6) datagrams.
fn decode_socks5_udp(pkt: &[u8]) -> Option<DecodedUdp<'_>> {
    if pkt.len() < 4 || pkt[2] != 0x00 {
        return None;
    }
    match pkt[3] {
        0x01 => {
            if pkt.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            Some(DecodedUdp::V4(ip, port, &pkt[10..]))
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
        _ => None,
    }
}

/// Wrap an IPv4 UDP datagram in the RFC 1928 SOCKS5 UDP header.
fn encode_socks5_udp_v4(src_ip: Ipv4Addr, src_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10 + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
    out.extend_from_slice(&src_ip.octets());
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(payload);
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
    atyp: u8,
    dialer: mpsc::Sender<TunnelRequest>,
    dns_server: Ipv4Addr,
) -> Result<()> {
    consume_request_addr(&mut client, atyp).await?;

    let local_udp = UdpSocket::bind("127.0.0.1:0")
        .await
        .context("bind local SOCKS5 UDP relay failed")?;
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

    let mut recv_buf = vec![0u8; 2048];
    let mut ctrl_buf = [0u8; 16];
    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut dns_cache: HashMap<String, Ipv4Addr> = HashMap::new();

    loop {
        tokio::select! {
            // Per RFC 1928, close UDP association when the TCP control connection closes.
            ctrl = client.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            res = local_udp.recv_from(&mut recv_buf) => {
                let Ok((n, src)) = res else {
                    break;
                };
                if !src.ip().is_loopback() {
                    continue;
                }
                client_udp_addr = Some(src);
                let Some(decoded) = decode_socks5_udp(&recv_buf[..n]) else {
                    continue;
                };
                let (dst_ip, dst_port, payload) = match decoded {
                    DecodedUdp::V4(ip, port, data) => (ip, port, data),
                    DecodedUdp::Domain(host, port, data) => {
                        let ip = if let Ok(parsed) = host.parse::<Ipv4Addr>() {
                            parsed
                        } else if let Some(&cached) = dns_cache.get(host) {
                            cached
                        } else {
                            match resolve_via_tunnel(&dialer, host, dns_server).await {
                                Ok(resolved) => {
                                    if dns_cache.len() >= 128 {
                                        dns_cache.clear();
                                    }
                                    dns_cache.insert(host.to_string(), resolved);
                                    resolved
                                }
                                Err(_) => continue,
                            }
                        };
                        (ip, port, data)
                    }
                };
                if udp_tunnel.tx.try_send((dst_ip, dst_port, payload.to_vec())).is_err() {
                    // Drop silently on momentary burst congestion or stop if closed.
                    if udp_tunnel.tx.is_closed() {
                        break;
                    }
                }
            }
            maybe_in = udp_tunnel.rx.recv() => {
                let Some((src_ip, src_port, payload)) = maybe_in else {
                    break;
                };
                if let Some(target_addr) = client_udp_addr {
                    let wrapped = encode_socks5_udp_v4(src_ip, src_port, &payload);
                    let _ = local_udp.send_to(&wrapped, target_addr).await;
                }
            }
        }
    }
    Ok(())
}

async fn handle_client(
    mut client: TcpStream,
    tunnel_dialer: Option<mpsc::Sender<TunnelRequest>>,
    dns_server: Ipv4Addr,
) -> Result<()> {
    // 1. Greeting: VER, NMETHODS, METHODS...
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

    // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 {
        return Err(anyhow!("invalid SOCKS5 request version: {}", req[0]));
    }

    // 2b. UDP ASSOCIATE (0x03) — VoIP, Telegram calls, Discord, games, QUIC via WireGuard/smoltcp
    if req[1] == 0x03 {
        let Some(dialer) = tunnel_dialer else {
            let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(anyhow!("UDP ASSOCIATE requires active WireGuard tunnel"));
        };
        return handle_udp_associate(client, req[3], dialer, dns_server).await;
    }

    if req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Err(anyhow!("unsupported SOCKS5 command: {}", req[1]));
    }

    let (target_str, target_v4, port) = match req[3] {
        0x01 => {
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            let ip = Ipv4Addr::from(buf);
            (format!("{ip}:{port}"), Some(ip), port)
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            let port = read_port(&mut client).await?;
            let host = std::str::from_utf8(&domain).context("invalid domain utf8")?;
            let resolved_v4 = if let Some(ref dialer) = tunnel_dialer {
                if let Ok(ip) = host.parse::<Ipv4Addr>() {
                    Some(ip)
                } else {
                    match resolve_via_tunnel(dialer, host, dns_server).await {
                        Ok(ip) => Some(ip),
                        Err(err) => {
                            let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                            return Err(anyhow!("DNS resolve failed for {host}: {err:#}"));
                        }
                    }
                }
            } else {
                None
            };
            (format!("{host}:{port}"), resolved_v4, port)
        }
        0x04 => {
            let mut buf = [0u8; 16];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            let v6 = Ipv6Addr::from(buf);
            if tunnel_dialer.is_some() {
                let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Err(anyhow!("IPv6 destination rejected in IPv4 tunnel mode: [{v6}]:{port}"));
            }
            (format!("[{v6}]:{port}"), None, port)
        }
        atyp => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(anyhow!("unsupported ATYP: {atyp}"));
        }
    };

    // 3a. Route strictly through WireGuard/smoltcp tunnel when active
    if let Some(dialer) = tunnel_dialer {
        let ipv4 = match target_v4 {
            Some(ip) => ip,
            None => {
                let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
                return Err(anyhow!("no IPv4 address for {target_str}"));
            }
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        dialer
            .send(TunnelRequest::DialTcp {
                target: ipv4,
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

        let c2t = tokio::spawn(async move {
            let mut buf = [0u8; 16384];
            loop {
                match cr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if tx_to_tunnel.send(buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                }
            }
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
        return Ok(());
    }

    // 3b. Direct relay mode (only when explicitly running without a tunnel)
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

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    Ok(u16::from_be_bytes(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_v4_encode_decode_roundtrip() {
        let ip = Ipv4Addr::new(149, 154, 167, 50);
        let payload = b"telegram-voice-rtp";
        let pkt = encode_socks5_udp_v4(ip, 599, payload);
        match decode_socks5_udp(&pkt) {
            Some(DecodedUdp::V4(got_ip, got_port, got_data)) => {
                assert_eq!(got_ip, ip);
                assert_eq!(got_port, 599);
                assert_eq!(got_data, payload);
            }
            _ => panic!("expected IPv4 UDP packet"),
        }
        // Fragmented packets must be rejected
        let mut frag = pkt.clone();
        frag[2] = 0x01;
        assert!(decode_socks5_udp(&frag).is_none());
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
