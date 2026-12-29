use alfredcore::alfred_proto::{
    decode_target, read_frame, read_frame_into, server_handshake_with_key, write_frame,
    write_frame_with_buf, ReplayGuard, ServerStaticKey, MAX_PAYLOAD_CHUNK,
};
use alfredcore::crypto::generate_keypair;
use anyhow::{Context, Result};
use clap::Parser;
use serde::{Deserialize, Serialize};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

const TARGET_READ_TIMEOUT: Duration = Duration::from_secs(10);
const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(12);
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);

#[derive(Parser, Debug)]
#[command(name = "alfredcore-server", version, about = "Companion TLS 1.3-camouflaged PFS anti-DPI TCP server for AlfredCore")]
struct Args {
    /// Listen address (e.g. 0.0.0.0:443, 0.0.0.0:8443, or [::]:8443)
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,

    /// Directory to store generated server X25519 keypair (server_key.json)
    #[arg(long, default_value = ".")]
    work_dir: PathBuf,

    /// Maximum concurrent client connections (protects VPS FDs and memory)
    #[arg(long, default_value_t = 1024)]
    max_conns: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct ServerKeys {
    private_key: String,
    public_key: String,
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

fn write_secret_file(path: &PathBuf, content: &[u8]) -> Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

fn load_or_create_keys(dir: &PathBuf) -> Result<ServerKeys> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join("server_key.json");
    if let Ok(raw) = std::fs::read_to_string(&path) {
        if let Ok(keys) = serde_json::from_str::<ServerKeys>(&raw) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
            return Ok(keys);
        }
    }
    let kp = generate_keypair();
    let keys = ServerKeys {
        private_key: kp.private_b64,
        public_key: kp.public_b64,
    };
    write_secret_file(&path, serde_json::to_string_pretty(&keys)?.as_bytes())?;
    Ok(keys)
}

async fn handle_conn(
    mut client: TcpStream,
    server_key: Arc<ServerStaticKey>,
    replay_guard: Arc<ReplayGuard>,
) -> Result<()> {
    let mut keys = server_handshake_with_key(&mut client, &server_key, Some(&replay_guard)).await?;
    let first = tokio::time::timeout(TARGET_READ_TIMEOUT, read_frame(&mut client, &mut keys.rx))
        .await
        .map_err(|_| anyhow::anyhow!("target frame timeout"))??
        .context("empty target frame")?;
    let target = decode_target(&first)?;

    let upstream = match tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&target)).await {
        Ok(Ok(s)) => {
            let _ = s.set_nodelay(true);
            write_frame(&mut client, &mut keys.tx, &[0x00]).await?;
            s
        }
        _ => {
            let _ = write_frame(&mut client, &mut keys.tx, &[0x01]).await;
            return Err(anyhow::anyhow!("upstream connect failed: {target}"));
        }
    };

    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let mut tx_cipher = keys.tx;
    let mut rx_cipher = keys.rx;

    let mut c2u = tokio::spawn(async move {
        let mut rx_buf = Vec::with_capacity(MAX_PAYLOAD_CHUNK + 256);
        let mut write_err = false;
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, read_frame_into(&mut cr, &mut rx_cipher, &mut rx_buf)).await {
                Ok(Ok(Some((s, e)))) => {
                    if uw.write_all(&rx_buf[s..e]).await.is_err() {
                        write_err = true;
                        break;
                    }
                }
                Ok(Ok(None)) => break,
                _ => {
                    write_err = true;
                    break;
                }
            }
        }
        let _ = uw.shutdown().await;
        write_err
    });
    let mut u2c = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_PAYLOAD_CHUNK];
        let mut wire = Vec::with_capacity(5 + 3 + MAX_PAYLOAD_CHUNK + 80);
        let mut write_err = false;
        loop {
            match tokio::time::timeout(IDLE_TIMEOUT, ur.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    if write_frame_with_buf(&mut cw, &mut tx_cipher, &buf[..n], &mut wire)
                        .await
                        .is_err()
                    {
                        write_err = true;
                        break;
                    }
                }
                _ => {
                    write_err = true;
                    break;
                }
            }
        }
        let _ = cw.shutdown().await;
        write_err
    });

    tokio::select! {
        res = &mut c2u => {
            if matches!(res, Ok(true) | Err(_)) {
                u2c.abort();
            } else {
                let _ = u2c.await;
            }
        }
        res = &mut u2c => {
            if matches!(res, Ok(true) | Err(_)) {
                c2u.abort();
            } else {
                let _ = c2u.await;
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    alfredcore::sysprofile::raise_fd_limit();
    let args = Args::parse();
    let keys = load_or_create_keys(&args.work_dir)?;
    let static_key = Arc::new(ServerStaticKey::from_base64(&keys.private_key)?);
    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("failed to bind {}", args.listen))?;
    let max_conns = args.max_conns.max(1);
    let conn_limit = Arc::new(Semaphore::new(max_conns));

    println!(
        "[alfredcore-server] v{} (AlfredProto v2 TLS 1.3 PFS) listening on {} (max_conns={})",
        env!("CARGO_PKG_VERSION"),
        args.listen,
        max_conns
    );
    println!("[alfredcore-server] client --server-pubkey {}", keys.public_key);

    let replay_guard = Arc::new(ReplayGuard::new());
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                eprintln!("[alfredcore-server] shutting down...");
                return Ok(());
            }
            res = listener.accept() => {
                let (stream, peer) = match res {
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
                        eprintln!("[alfredcore-server] transient accept error: {err}; backing off 50ms");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let _ = stream.set_nodelay(true);
                let sk = Arc::clone(&static_key);
                let rg = Arc::clone(&replay_guard);
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(err) = handle_conn(stream, sk, rg).await {
                        eprintln!("[alfredcore-server] {peer}: {err:#}");
                    }
                });
            }
        }
    }
}
