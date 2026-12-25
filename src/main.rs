mod config;
mod crypto;
mod netstack;
mod obfuscate;
mod psiphon;
mod scanner;
mod socks5;
mod warp;
mod wg_udp;

use anyhow::{Context, Result};
use clap::Parser;
use config::{Cli, CoreState};
use obfuscate::ObfsMode;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.work_dir).ok();
    let mut state = CoreState::load(&cli.work_dir);

    let obfs = ObfsMode::parse(&cli.obfs);
    let mtu = cli.mtu.clamp(576, 1420);
    eprintln!(
        "[alfredcore] v{} starting (protocol={}, scan={}, ip={}, obfs={:?}, mtu={}, dns={})",
        env!("CARGO_PKG_VERSION"),
        cli.protocol,
        cli.scan,
        cli.ip,
        obfs,
        mtu,
        cli.dns.as_deref().unwrap_or("default")
    );

    // 0. Ensure WARP X25519 identity (load existing wg.json or register free Cloudflare WARP account)
    let mut warp_identity: Option<Arc<warp::WarpIdentity>> = None;
    if !cli.psiphon_only && !cli.scan_only {
        match warp::ensure_identity(&cli.work_dir).await {
            Ok(id) => {
                eprintln!(
                    "[alfredcore] identity ready: device={} ipv4={} reserved={:?}",
                    id.device_id, id.ipv4, id.reserved
                );
                if cli.show_keys {
                    println!("{}", serde_json::to_string_pretty(&id)?);
                    return Ok(());
                }
                warp_identity = Some(Arc::new(id));
            }
            Err(err) => {
                eprintln!("[alfredcore] WARP identity warning: {err:#}");
                if cli.show_keys {
                    return Err(err);
                }
            }
        }
    } else if cli.show_keys {
        let id = warp::ensure_identity(&cli.work_dir).await?;
        println!("{}", serde_json::to_string_pretty(&id)?);
        return Ok(());
    }

    // 1. Endpoint scan (unless --psiphon-only or explicit --peer is given)
    let mut selected_endpoint: Option<SocketAddr> = None;
    if !cli.psiphon_only {
        if let Some(peer) = &cli.peer {
            eprintln!("[alfredcore] using pinned endpoint: {peer}");
            selected_endpoint = peer.parse().ok();
            state.last_endpoint = Some(peer.clone());
            state.protocol = Some(cli.protocol.clone());
            state.save(&cli.work_dir);
        } else {
            let timeout = if cli.scan.eq_ignore_ascii_case("turbo") {
                Duration::from_millis(1200)
            } else {
                Duration::from_millis(2000)
            };
            let results = scanner::scan_endpoints(&cli.scan, timeout, 5).await;
            if let Some(best) = results.first() {
                eprintln!(
                    "[alfredcore] best endpoint: {} ({} ms, {} reachable)",
                    best.addr,
                    best.latency_ms,
                    results.len()
                );
                selected_endpoint = Some(best.addr);
                state.last_endpoint = Some(best.addr.to_string());
                state.last_latency_ms = Some(best.latency_ms);
                state.protocol = Some(cli.protocol.clone());
                state.save(&cli.work_dir);
                if cli.scan_only {
                    println!("{}", best.addr);
                    return Ok(());
                }
            } else {
                eprintln!("[alfredcore] scan found no reachable endpoints");
                if cli.scan_only {
                    std::process::exit(1);
                }
            }
        }
    }

    // 2. Psiphon-only mode
    if cli.psiphon_only {
        let addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;
        let mut child = psiphon::spawn_psiphon(
            &cli.work_dir,
            addr.port(),
            None,
            cli.psiphon_region.as_deref(),
            cli.psiphon_server_entries.as_deref(),
            cli.dns.as_deref(),
        )?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                eprintln!("[alfredcore] shutting down Psiphon...");
                let _ = child.kill().await;
            }
            status = child.wait() => {
                eprintln!("[alfredcore] Psiphon exited: {status:?}");
            }
        }
        return Ok(());
    }

    // 3. Chain mode (AlfredCore SOCKS5 -> Psiphon UpstreamProxyURL)
    let mut psiphon_child = if cli.psiphon {
        let pbind = cli.psiphon_bind.as_deref().unwrap_or("127.0.0.1:10808");
        let paddr: SocketAddr = pbind.parse().context("invalid --psiphon-bind address")?;
        let upstream_url = format!("socks5://{}", cli.bind);
        Some(psiphon::spawn_psiphon(
            &cli.work_dir,
            paddr.port(),
            Some(&upstream_url),
            cli.psiphon_region.as_deref(),
            cli.psiphon_server_entries.as_deref(),
            cli.dns.as_deref(),
        )?)
    } else {
        None
    };

    // 3b. Spawn WireGuard (boringtun) UDP + smoltcp TCP bridge when identity + endpoint are ready
    let mut bg_tasks = Vec::new();
    let mut tunnel_dialer: Option<tokio::sync::mpsc::Sender<netstack::TunnelDialRequest>> = None;
    if let (Some(id), Some(ep)) = (warp_identity, selected_endpoint) {
        let (tx_stack_to_wg, rx_stack_to_wg) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let (tx_wg_to_stack, rx_wg_to_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
        let (dial_tx, dial_rx) = tokio::sync::mpsc::channel::<netstack::TunnelDialRequest>(128);
        tunnel_dialer = Some(dial_tx);
        let ipv4 = id.ipv4.clone();
        bg_tasks.push(tokio::spawn(async move {
            if let Err(err) = wg_udp::run_udp_session(id, ep, obfs, 20, rx_stack_to_wg, tx_wg_to_stack).await {
                eprintln!("[alfredcore/wg] session stopped: {err:#}");
            }
        }));
        bg_tasks.push(tokio::spawn(async move {
            if let Err(err) = netstack::run_stack_loop(ipv4, mtu, rx_wg_to_stack, tx_stack_to_wg, dial_rx).await {
                eprintln!("[alfredcore/netstack] stopped: {err:#}");
            }
        }));
    }

    // 4. Run local SOCKS5 listener until Ctrl-C
    tokio::select! {
        res = socks5::serve(&cli.bind, tunnel_dialer) => {
            if let Err(err) = res {
                eprintln!("[alfredcore] listener error: {err:#}");
            }
        }
        _ = tokio::signal::ctrl_c() => {
            eprintln!("[alfredcore] shutting down...");
        }
    }

    for task in bg_tasks {
        task.abort();
    }
    if let Some(ref mut child) = psiphon_child {
        let _ = child.kill().await;
    }
    Ok(())
}
