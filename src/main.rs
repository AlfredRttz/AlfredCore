mod config;
mod crypto;
mod netstack;
mod obfuscate;
mod psiphon;
mod scanner;
mod socks5;
mod warp;
mod wg_udp;

use anyhow::{anyhow, Context, Result};
use clap::Parser;
use config::{Cli, CoreState};
use obfuscate::ObfsMode;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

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

fn parse_dns_ipv4(dns: Option<&str>) -> Ipv4Addr {
    dns.and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
        .unwrap_or_else(|| Ipv4Addr::new(1, 1, 1, 1))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.work_dir).ok();
    let mut state = CoreState::load(&cli.work_dir);

    let obfs = ObfsMode::parse(&cli.obfs);
    let mtu = cli.mtu.clamp(576, 1420);
    let dns_v4 = parse_dns_ipv4(cli.dns.as_deref());
    eprintln!(
        "[alfredcore] v{} starting (protocol={}, scan={}, ip={}, obfs={:?}, mtu={}, dns={})",
        env!("CARGO_PKG_VERSION"),
        cli.protocol,
        cli.scan,
        cli.ip,
        obfs,
        mtu,
        dns_v4
    );

    if cli.psiphon && cli.psiphon_only {
        return Err(anyhow!("cannot combine --psiphon and --psiphon-only"));
    }

    // 0. Ensure WARP X25519 identity (load existing wg.json or register free Cloudflare WARP account).
    // Also fetch/load identity in --scan-only so the scanner can send real WireGuard handshakes.
    let mut warp_identity: Option<Arc<warp::WarpIdentity>> = None;
    if !cli.psiphon_only {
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
                eprintln!("[alfredcore] WARP identity error: {err:#}");
                if cli.show_keys || !cli.scan_only {
                    return Err(err.context("failed to initialize WARP identity (refusing silent direct fallback)"));
                }
            }
        }
    } else if cli.show_keys {
        let id = warp::ensure_identity(&cli.work_dir).await?;
        println!("{}", serde_json::to_string_pretty(&id)?);
        return Ok(());
    }

    // 1. Endpoint selection & real WireGuard handshake scan
    let mut endpoint_list: Vec<SocketAddr> = Vec::new();
    if !cli.psiphon_only {
        if let Some(peer) = &cli.peer {
            match peer.parse::<SocketAddr>() {
                Ok(addr) if addr.port() == 443 && !cli.protocol.eq_ignore_ascii_case("masque") => {
                    eprintln!("[alfredcore] ignoring TCP-only pinned port 443 ({peer}) for WireGuard; running UDP scan");
                }
                Ok(addr) => {
                    eprintln!("[alfredcore] using pinned endpoint: {addr} (with automatic fallback rotation)");
                    endpoint_list = scanner::merge_with_fallbacks(addr, &[]);
                    state.last_endpoint = Some(addr.to_string());
                    state.protocol = Some(cli.protocol.clone());
                    state.save(&cli.work_dir);
                }
                Err(err) => {
                    eprintln!("[alfredcore] invalid --peer '{peer}' ({err}); running UDP scan");
                }
            }
        }

        if endpoint_list.is_empty() {
            let timeout = if cli.scan.eq_ignore_ascii_case("turbo") {
                Duration::from_millis(1500)
            } else {
                Duration::from_millis(2500)
            };
            let results = scanner::scan_endpoints(&cli.scan, timeout, 8, warp_identity.clone()).await;
            if let Some(best) = results.first() {
                if best.verified {
                    eprintln!(
                        "[alfredcore] best verified endpoint: {} ({} ms, {} reachable)",
                        best.addr,
                        best.latency_ms,
                        results.len()
                    );
                } else {
                    eprintln!(
                        "[alfredcore] no endpoint answered scan probe; will rotate {} fallback endpoints starting with {}",
                        results.len(),
                        best.addr
                    );
                }
                endpoint_list = scanner::merge_with_fallbacks(best.addr, &results);
                state.last_endpoint = Some(best.addr.to_string());
                state.last_latency_ms = Some(best.latency_ms);
                state.protocol = Some(cli.protocol.clone());
                state.save(&cli.work_dir);
                if cli.scan_only {
                    println!("{}", best.addr);
                    return Ok(());
                }
            } else {
                eprintln!("[alfredcore] scan found no endpoints");
                if cli.scan_only {
                    std::process::exit(1);
                }
                return Err(anyhow!("no WARP UDP endpoints available"));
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
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down Psiphon...");
                let _ = child.kill().await;
            }
            status = child.wait() => {
                eprintln!("[alfredcore] Psiphon exited: {status:?}");
            }
        }
        return Ok(());
    }

    let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;

    // 3. Chain mode (AlfredCore SOCKS5 -> Psiphon UpstreamProxyURL)
    let mut psiphon_child = if cli.psiphon {
        let pbind = cli.psiphon_bind.as_deref().unwrap_or("127.0.0.1:10808");
        let paddr: SocketAddr = pbind.parse().context("invalid --psiphon-bind address")?;
        if paddr.port() == bind_addr.port() {
            return Err(anyhow!(
                "--bind ({}) and --psiphon-bind ({}) cannot share port {}",
                cli.bind,
                pbind,
                bind_addr.port()
            ));
        }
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

    // 3b. Spawn WireGuard (boringtun) UDP + smoltcp TCP/DNS bridge
    let id = warp_identity.ok_or_else(|| anyhow!("missing WARP identity"))?;
    let (tx_stack_to_wg, rx_stack_to_wg) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let (tx_wg_to_stack, rx_wg_to_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(1024);
    let (req_tx, req_rx) = tokio::sync::mpsc::channel::<netstack::TunnelRequest>(128);
    let ipv4 = id.ipv4.clone();

    let mut wg_task = tokio::spawn(async move {
        if let Err(err) = wg_udp::run_udp_session(id, endpoint_list, obfs, 20, rx_stack_to_wg, tx_wg_to_stack).await {
            eprintln!("[alfredcore/wg] session stopped: {err:#}");
        }
    });
    let mut stack_task = tokio::spawn(async move {
        if let Err(err) = netstack::run_stack_loop(ipv4, mtu, rx_wg_to_stack, tx_stack_to_wg, req_rx).await {
            eprintln!("[alfredcore/netstack] stopped: {err:#}");
        }
    });

    // 4. Run local SOCKS5 listener and monitor child processes & tunnel tasks
    let exit_code: Result<()> = tokio::select! {
        res = socks5::serve(&cli.bind, Some(req_tx), dns_v4) => {
            if let Err(ref err) = res {
                eprintln!("[alfredcore] listener error: {err:#}");
            }
            res
        }
        status = async {
            match psiphon_child.as_mut() {
                Some(child) => child.wait().await,
                None => std::future::pending().await,
            }
        } => {
            eprintln!("[alfredcore/psiphon] child exited unexpectedly: {status:?}");
            Err(anyhow!("Psiphon exited: {status:?}"))
        }
        _ = &mut wg_task => {
            eprintln!("[alfredcore/wg] WireGuard task exited unexpectedly");
            Err(anyhow!("WireGuard task exited"))
        }
        _ = &mut stack_task => {
            eprintln!("[alfredcore/netstack] netstack task exited unexpectedly");
            Err(anyhow!("netstack task exited"))
        }
        _ = shutdown_signal() => {
            eprintln!("[alfredcore] shutting down...");
            Ok(())
        }
    };

    wg_task.abort();
    stack_task.abort();
    if let Some(ref mut child) = psiphon_child {
        let _ = child.kill().await;
    }
    exit_code
}
