use alfredcore::alfred_proto::{decode_target, read_frame, server_handshake, write_frame};
use alfredcore::crypto::generate_keypair;
use anyhow::{Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Parser, Debug)]
#[command(name = "alfredcore-server", version, about = "Companion encrypted anti-DPI TCP server for AlfredCore")]
struct Args {
    /// Listen address (e.g. 0.0.0.0:8443)
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,

    /// Directory to store generated server X25519 keypair (server_key.json)
    #[arg(long, default_value = ".")]
    work_dir: PathBuf,
}

#[derive(Debug, Serialize, Deserialize)]
struct ServerKeys {
    private_key: String,
    public_key: String,
}

fn load_or_create_keys(dir: &PathBuf) -> Result<ServerKeys> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("server_key.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(keys) = serde_json::from_str::<ServerKeys>(&raw) {
            return Ok(keys);
        }
    }
    let kp = generate_keypair();
    let keys = ServerKeys {
        private_key: kp.private_b64,
        public_key: kp.public_b64,
    };
    std::fs::write(&path, serde_json::to_string_pretty(&keys)?)?;
    Ok(keys)
}

async fn handle_conn(mut client: TcpStream, priv_key: Arc<String>) -> Result<()> {
    let keys = server_handshake(&mut client, &priv_key).await?;
    let mut rx_ctr = keys.rx_expected_ctr;
    let first = read_frame(&mut client, &keys.rx, &mut rx_ctr, &keys.mask, keys.reserved)
        .await?
        .context("empty target frame")?;
    let target = decode_target(&first)?;

    let upstream = match tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(&target)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            write_frame(&mut client, &keys.tx, &keys.mask, keys.reserved, &[0x00]).await?;
            s
        }
        _ => {
            let _ = write_frame(&mut client, &keys.tx, &keys.mask, keys.reserved, &[0x01]).await;
            return Err(anyhow::anyhow!("upstream connect failed: {target}"));
        }
    };

    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let tx_cipher = Arc::new(keys.tx);
    let rx_cipher = Arc::new(keys.rx);
    let mask = keys.mask;
    let reserved = keys.reserved;

    let c2u = tokio::spawn(async move {
        let mut ctr = rx_ctr;
        loop {
            match read_frame(&mut cr, &rx_cipher, &mut ctr, &mask, reserved).await {
                Ok(Some(chunk)) => {
                    if uw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = uw.shutdown().await;
    });
    let u2c = tokio::spawn(async move {
        let mut buf = [0u8; 1200];
        loop {
            match ur.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if write_frame(&mut cw, &tx_cipher, &mask, reserved, &buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    });
    let _ = tokio::join!(c2u, u2c);
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let keys = load_or_create_keys(&args.work_dir)?;
    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("failed to bind {}", args.listen))?;

    println!("[alfredcore-server] v{} listening on {}", env!("CARGO_PKG_VERSION"), args.listen);
    println!("[alfredcore-server] client --server-pubkey {}", keys.public_key);

    let priv_key = Arc::new(keys.private_key);
    loop {
        let (stream, peer) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let pk = Arc::clone(&priv_key);
        tokio::spawn(async move {
            if let Err(err) = handle_conn(stream, pk).await {
                eprintln!("[alfredcore-server] {peer}: {err:#}");
            }
        });
    }
}
