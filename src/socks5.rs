use crate::netstack::TunnelDialRequest;
use anyhow::{anyhow, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Run the async SOCKS5 server (`NO_AUTH`, `CONNECT`).
/// When `tunnel_dialer` is provided, IPv4 targets are routed through `smoltcp` → `boringtun` WireGuard.
pub async fn serve(bind_addr: &str, tunnel_dialer: Option<mpsc::Sender<TunnelDialRequest>>) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {bind_addr}"))?;
    let mode = if tunnel_dialer.is_some() { "WireGuard/smoltcp" } else { "direct" };
    eprintln!("[alfredcore] SOCKS5 listening on {bind_addr} (mode={mode})");

    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let dialer = tunnel_dialer.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream, dialer).await {
                eprintln!("[alfredcore] socks5 session error: {err:#}");
            }
        });
    }
}

async fn handle_client(
    mut client: TcpStream,
    tunnel_dialer: Option<mpsc::Sender<TunnelDialRequest>>,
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
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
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
            let resolved_v4 = if tunnel_dialer.is_some() {
                tokio::net::lookup_host((host, port))
                    .await
                    .ok()
                    .and_then(|mut it| it.find_map(|sa| match sa.ip() {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    }))
            } else {
                None
            };
            (format!("{host}:{port}"), resolved_v4, port)
        }
        0x04 => {
            let mut buf = [0u8; 16];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            (format!("[{}]:{port}", Ipv6Addr::from(buf)), None, port)
        }
        atyp => return Err(anyhow!("unsupported ATYP: {atyp}")),
    };

    // 3a. Route through WireGuard/smoltcp tunnel when available
    if let (Some(dialer), Some(ipv4)) = (tunnel_dialer, target_v4) {
        let (reply_tx, reply_rx) = oneshot::channel();
        dialer
            .send(TunnelDialRequest {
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
        });
        let _ = tokio::join!(c2t, t2c);
        return Ok(());
    }

    // 3b. Direct relay fallback (when no WireGuard identity/endpoint is active)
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

    let _local: Option<SocketAddr> = upstream.local_addr().ok();
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    Ok(u16::from_be_bytes(p))
}
