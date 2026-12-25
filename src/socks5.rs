use anyhow::{anyhow, Context, Result};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(12);

/// Run a minimal, zero-overhead async SOCKS5 server (NO_AUTH, CONNECT only).
pub async fn serve(bind_addr: &str) -> Result<()> {
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind SOCKS5 listener on {bind_addr}"))?;
    eprintln!("[alfredcore] SOCKS5 listening on {bind_addr}");

    loop {
        let (stream, _peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        tokio::spawn(async move {
            if let Err(err) = handle_client(stream).await {
                eprintln!("[alfredcore] socks5 session error: {err:#}");
            }
        });
    }
}

async fn handle_client(mut client: TcpStream) -> Result<()> {
    // 1. Greeting: VER, NMETHODS, METHODS...
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Err(anyhow!("unsupported SOCKS version: {}", header[0]));
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    // Reply: SOCKS5, NO AUTH (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Err(anyhow!("unsupported SOCKS5 command: {}", req[1]));
    }

    let target = match req[3] {
        0x01 => {
            let mut buf = [0u8; 4];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            format!("{}:{port}", Ipv4Addr::from(buf))
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            let port = read_port(&mut client).await?;
            let host = std::str::from_utf8(&domain).context("invalid domain utf8")?;
            format!("{host}:{port}")
        }
        0x04 => {
            let mut buf = [0u8; 16];
            client.read_exact(&mut buf).await?;
            let port = read_port(&mut client).await?;
            format!("[{}]:{port}", Ipv6Addr::from(buf))
        }
        atyp => return Err(anyhow!("unsupported ATYP: {atyp}")),
    };

    let mut upstream = match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&target)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            s
        }
        _ => {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(anyhow!("connect failed: {target}"));
        }
    };

    // Success reply with bound address 0.0.0.0:0
    let _local: Option<SocketAddr> = upstream.local_addr().ok();
    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

    // 3. Bidirectional relay
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn read_port(stream: &mut TcpStream) -> Result<u16> {
    let mut p = [0u8; 2];
    stream.read_exact(&mut p).await?;
    Ok(u16::from_be_bytes(p))
}
