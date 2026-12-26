use alfredcore::config::{Cli, CoreState};
use alfredcore::netstack;
use alfredcore::obfuscate::ObfsMode;
use alfredcore::psiphon;
use alfredcore::scanner;
use alfredcore::socks5::{self, UpstreamMode};
use alfredcore::warp;
use alfredcore::wg_udp;
use alfredcore::wow;
use anyhow::{anyhow, Context, Result};
use clap::Parser;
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

fn spawn_psiphon_supervisor(
    work_dir: std::path::PathBuf,
    socks_port: u16,
    upstream_socks: Option<String>,
    region: Option<String>,
    entries_path: Option<std::path::PathBuf>,
    dns: Option<String>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff_secs: u64 = 1;
        loop {
            if *stop_rx.borrow() {
                break;
            }
            let started = std::time::Instant::now();
            match psiphon::spawn_psiphon(
                &work_dir,
                socks_port,
                upstream_socks.as_deref(),
                region.as_deref(),
                entries_path.as_deref(),
                dns.as_deref(),
            ) {
                Ok(mut child) => {
                    tokio::select! {
                        _ = stop_rx.changed() => {
                            let _ = child.kill().await;
                            break;
                        }
                        status = child.wait() => {
                            if started.elapsed() >= Duration::from_secs(30) {
                                backoff_secs = 1;
                            }
                            eprintln!(
                                "[alfredcore/psiphon] exited ({status:?}); auto-restarting in {backoff_secs}s to stay alive"
                            );
                        }
                    }
                }
                Err(err) => {
                    eprintln!(
                        "[alfredcore/psiphon] spawn error: {err:#}; retrying in {backoff_secs}s"
                    );
                }
            }
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
            }
            backoff_secs = match backoff_secs {
                1 => 2,
                2 => 5,
                _ => 10,
            };
        }
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.work_dir).ok();
    let mut state = CoreState::load(&cli.work_dir);

    let obfs = ObfsMode::parse(&cli.obfs);
    let mtu = cli.mtu.clamp(576, 1420);
    let dns_v4 = parse_dns_ipv4(cli.dns.as_deref());
    let cached_ep: Option<SocketAddr> = state
        .last_endpoint
        .as_deref()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .filter(|a| a.port() != 443);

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
    if cli.wow && cli.psiphon_only {
        return Err(anyhow!("cannot combine --wow and --psiphon-only"));
    }

    // 1. Custom AlfredProto v1 encrypted anti-DPI TCP tunnel (works when UDP is completely blocked!)
    if cli.protocol.eq_ignore_ascii_case("alfred") {
        let peer = cli
            .peer
            .as_deref()
            .ok_or_else(|| anyhow!("--protocol alfred requires --peer <VPS_IP:PORT>"))?;
        let server_addr: SocketAddr = peer.parse().context("invalid --peer address for AlfredProto")?;
        let server_pubkey = cli
            .server_pubkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("--protocol alfred requires --server-pubkey <BASE64_KEY>"))?;

        let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;
        let mut psiphon_child = if cli.psiphon {
            let pbind = cli.psiphon_bind.as_deref().unwrap_or("127.0.0.1:10808");
            let paddr: SocketAddr = pbind.parse().context("invalid --psiphon-bind address")?;
            if paddr.port() == bind_addr.port() {
                return Err(anyhow!("--bind and --psiphon-bind cannot share port {}", bind_addr.port()));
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

        let mode = UpstreamMode::AlfredProto {
            server_addr,
            server_pubkey: Arc::new(server_pubkey),
        };
        let exit_code: Result<()> = tokio::select! {
            res = socks5::serve(&cli.bind, mode) => res,
            status = async {
                match psiphon_child.as_mut() {
                    Some(child) => child.wait().await,
                    None => std::future::pending().await,
                }
            } => Err(anyhow!("Psiphon exited: {status:?}")),
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down...");
                Ok(())
            }
        };
        if let Some(ref mut child) = psiphon_child {
            let _ = child.kill().await;
        }
        return exit_code;
    }

    // 2. Ensure WARP X25519 identity
    let mut warp_identity: Option<Arc<warp::WarpIdentity>> = None;
    if !cli.psiphon_only {
        match warp::ensure_identity(&cli.work_dir).await {
            Ok(id) => {
                eprintln!(
                    "[alfredcore] identity ready: device={} ipv4={} ipv6={} reserved={:?}",
                    id.device_id,
                    id.ipv4,
                    if id.ipv6.is_empty() { "none" } else { &id.ipv6 },
                    id.reserved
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

    // 3. Endpoint list selection / scan
    let mut endpoint_list: Vec<SocketAddr> = Vec::new();
    if !cli.psiphon_only {
        if cli.protocol.eq_ignore_ascii_case("masque") {
            eprintln!("[alfredcore] note: Cloudflare consumer MASQUE requires HTTP/3 + mTLS enrollment; using WARP WireGuard UDP (or use --protocol alfred for encrypted TCP)");
        }
        if let Some(peer) = &cli.peer {
            match peer.parse::<SocketAddr>() {
                Ok(addr) if addr.port() == 443 => {
                    eprintln!("[alfredcore] ignoring TCP-only pinned port 443 ({peer}) for WireGuard; racing UDP endpoints");
                }
                Ok(addr) => {
                    eprintln!("[alfredcore] prioritizing pinned endpoint: {addr} (with Happy Eyeballs fallbacks)");
                    endpoint_list = scanner::merge_with_fallbacks(addr, &[]);
                    state.last_endpoint = Some(addr.to_string());
                    state.protocol = Some(cli.protocol.clone());
                    state.save(&cli.work_dir);
                }
                Err(err) => {
                    eprintln!("[alfredcore] invalid --peer '{peer}' ({err}); using Happy Eyeballs endpoints");
                }
            }
        }

        if endpoint_list.is_empty() {
            if cli.scan_only {
                let timeout = if cli.scan.eq_ignore_ascii_case("turbo") {
                    Duration::from_millis(1400)
                } else {
                    Duration::from_millis(2400)
                };
                let results = scanner::scan_endpoints(&cli.scan, timeout, 8, warp_identity.clone(), cached_ep).await;
                if let Some(best) = results.first() {
                    if best.verified {
                        eprintln!(
                            "[alfredcore] best verified endpoint: {} ({} ms, {} reachable)",
                            best.addr, best.latency_ms, results.len()
                        );
                    } else {
                        eprintln!("[alfredcore] no endpoint answered scan probe; fallback {}", best.addr);
                    }
                    state.last_endpoint = Some(best.addr.to_string());
                    state.last_latency_ms = Some(best.latency_ms);
                    state.protocol = Some(cli.protocol.clone());
                    state.save(&cli.work_dir);
                    println!("{}", best.addr);
                    return Ok(());
                } else {
                    eprintln!("[alfredcore] scan found no endpoints");
                    std::process::exit(1);
                }
            } else {
                endpoint_list = scanner::build_candidates(&cli.scan, cached_ep);
                eprintln!(
                    "[alfredcore] prepared {} UDP candidates for Happy Eyeballs racing (cached={})",
                    endpoint_list.len(),
                    cached_ep.map(|a| a.to_string()).unwrap_or_else(|| "none".into())
                );
            }
        }
    }

    // 4. Psiphon-only mode (with forever-alive auto-respawn supervisor)
    if cli.psiphon_only {
        let addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let sup = spawn_psiphon_supervisor(
            cli.work_dir.clone(),
            addr.port(),
            None,
            cli.psiphon_region.clone(),
            cli.psiphon_server_entries.clone(),
            cli.dns.clone(),
            stop_rx,
        );
        shutdown_signal().await;
        eprintln!("[alfredcore] shutting down Psiphon...");
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        return Ok(());
    }

    let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;

    // 5. Chain mode (AlfredCore SOCKS5 TCP+UDP on --bind, supervised Psiphon TCP on --psiphon-bind)
    let (psiphon_stop_tx, psiphon_sup) = if cli.psiphon {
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
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let sup = spawn_psiphon_supervisor(
            cli.work_dir.clone(),
            paddr.port(),
            Some(upstream_url),
            cli.psiphon_region.clone(),
            cli.psiphon_server_entries.clone(),
            cli.dns.clone(),
            stop_rx,
        );
        (Some(stop_tx), Some(sup))
    } else {
        (None, None)
    };

    // 6. WireGuard (boringtun) UDP + dual-stack smoltcp TCP/UDP/DNS bridge (or WARP-in-WARP when --wow)
    let id = warp_identity.ok_or_else(|| anyhow!("missing WARP identity"))?;

    if cli.wow {
        let inner_id = Arc::new(
            warp::ensure_identity_at(&cli.work_dir, "wg_inner.json")
                .await
                .context("failed to initialize inner WARP identity for --wow")?,
        );
        eprintln!(
            "[alfredcore/wow] double-WARP active: outer={} -> inner={} (outer_mtu=1320, inner_mtu=1220)",
            id.ipv4, inner_id.ipv4
        );

        let outer_mtu = 1320usize;
        let inner_mtu = 1220usize;

        let (tx_outer_stack_to_wg, rx_outer_stack_to_wg) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
        let (tx_outer_wg_to_stack, rx_outer_wg_to_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
        let (outer_req_tx, outer_req_rx) = tokio::sync::mpsc::channel::<netstack::TunnelRequest>(64);
        let outer_ipv4 = id.ipv4.clone();
        let work_dir = cli.work_dir.clone();
        let protocol = cli.protocol.clone();

        let (outer_ready_tx, outer_ready_rx) = tokio::sync::watch::channel(false);
        let mut outer_wg_task = tokio::spawn(async move {
            if let Err(err) = wg_udp::run_udp_session_with_ready(
                id,
                endpoint_list,
                obfs,
                work_dir,
                protocol,
                rx_outer_stack_to_wg,
                tx_outer_wg_to_stack,
                Some(outer_ready_tx),
            )
            .await
            {
                eprintln!("[alfredcore/wow-outer-wg] stopped: {err:#}");
            }
        });
        let mut outer_stack_task = tokio::spawn(async move {
            if let Err(err) = netstack::run_stack_loop(
                outer_ipv4,
                None,
                outer_mtu,
                rx_outer_wg_to_stack,
                tx_outer_stack_to_wg,
                outer_req_rx,
            )
            .await
            {
                eprintln!("[alfredcore/wow-outer-stack] stopped: {err:#}");
            }
        });

        let (udp_reply_tx, udp_reply_rx) = tokio::sync::oneshot::channel();
        outer_req_tx
            .send(netstack::TunnelRequest::OpenUdpLarge { reply: udp_reply_tx })
            .await
            .map_err(|_| anyhow!("outer netstack failed to accept OpenUdpLarge"))?;
        let outer_udp = tokio::time::timeout(Duration::from_secs(5), udp_reply_rx)
            .await
            .map_err(|_| anyhow!("timeout opening outer UDP relay"))??
            .map_err(|e| anyhow!("outer UDP relay error: {e:#}"))?;

        let (tx_inner_stack_to_wg, rx_inner_stack_to_wg) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
        let (tx_inner_wg_to_stack, rx_inner_wg_to_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
        let (inner_req_tx, inner_req_rx) = tokio::sync::mpsc::channel::<netstack::TunnelRequest>(256);
        let inner_ipv4 = inner_id.ipv4.clone();

        let mut inner_wg_task = tokio::spawn(async move {
            if let Err(err) = wow::run_inner_wg_over_outer_udp(
                inner_id,
                outer_udp,
                rx_inner_stack_to_wg,
                tx_inner_wg_to_stack,
                outer_ready_rx,
            )
            .await
            {
                eprintln!("[alfredcore/wow-inner-wg] stopped: {err:#}");
            }
        });
        let mut inner_stack_task = tokio::spawn(async move {
            if let Err(err) = netstack::run_stack_loop(
                inner_ipv4,
                None,
                inner_mtu,
                rx_inner_wg_to_stack,
                tx_inner_stack_to_wg,
                inner_req_rx,
            )
            .await
            {
                eprintln!("[alfredcore/wow-inner-stack] stopped: {err:#}");
            }
        });

        let mode = UpstreamMode::WireGuard {
            dialer: inner_req_tx,
            dns_server: dns_v4,
            has_ipv6: false,
        };
        let exit_code: Result<()> = tokio::select! {
            res = socks5::serve(&cli.bind, mode) => res,
            _ = &mut outer_wg_task => Err(anyhow!("outer WARP task exited")),
            _ = &mut outer_stack_task => Err(anyhow!("outer netstack task exited")),
            _ = &mut inner_wg_task => Err(anyhow!("inner WARP task exited")),
            _ = &mut inner_stack_task => Err(anyhow!("inner netstack task exited")),
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down...");
                Ok(())
            }
        };
        drop(outer_req_tx);

        outer_wg_task.abort();
        outer_stack_task.abort();
        inner_wg_task.abort();
        inner_stack_task.abort();
        if let Some(tx) = psiphon_stop_tx {
            let _ = tx.send(true);
        }
        if let Some(sup) = psiphon_sup {
            let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        }
        return exit_code;
    }

    let (tx_stack_to_wg, rx_stack_to_wg) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
    let (tx_wg_to_stack, rx_wg_to_stack) = tokio::sync::mpsc::channel::<Vec<u8>>(4096);
    let (req_tx, req_rx) = tokio::sync::mpsc::channel::<netstack::TunnelRequest>(256);
    let ipv4 = id.ipv4.clone();
    let allow_v6 = !cli.ip.eq_ignore_ascii_case("v4") && !id.ipv6.trim().is_empty();
    let ipv6 = if allow_v6 { Some(id.ipv6.clone()) } else { None };
    let work_dir = cli.work_dir.clone();
    let protocol = cli.protocol.clone();

    let mut wg_task = tokio::spawn(async move {
        if let Err(err) = wg_udp::run_udp_session(id, endpoint_list, obfs, work_dir, protocol, rx_stack_to_wg, tx_wg_to_stack).await {
            eprintln!("[alfredcore/wg] session stopped: {err:#}");
        }
    });
    let mut stack_task = tokio::spawn(async move {
        if let Err(err) = netstack::run_stack_loop(ipv4, ipv6, mtu, rx_wg_to_stack, tx_stack_to_wg, req_rx).await {
            eprintln!("[alfredcore/netstack] stopped: {err:#}");
        }
    });

    let mode = UpstreamMode::WireGuard {
        dialer: req_tx,
        dns_server: dns_v4,
        has_ipv6: allow_v6,
    };
    let exit_code: Result<()> = tokio::select! {
        res = socks5::serve(&cli.bind, mode) => {
            if let Err(ref err) = res {
                eprintln!("[alfredcore] listener error: {err:#}");
            }
            res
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
    if let Some(tx) = psiphon_stop_tx {
        let _ = tx.send(true);
    }
    if let Some(sup) = psiphon_sup {
        let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
    }
    exit_code
}
