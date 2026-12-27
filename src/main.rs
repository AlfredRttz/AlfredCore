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
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, BufReader};

const SELF_PID_FILE: &str = "alfredcore.pid";

struct PidFileGuard(std::path::PathBuf);

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Ok(raw) = std::fs::read_to_string(&self.0) {
            if raw.trim().parse::<u32>().ok() == Some(std::process::id()) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
    }
}

fn write_self_pid(work_dir: &Path) -> PidFileGuard {
    let path = work_dir.join(SELF_PID_FILE);
    let tmp = work_dir.join("alfredcore.pid.tmp");
    if std::fs::write(&tmp, std::process::id().to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
    PidFileGuard(path)
}

/// Optional parent-process watchdog activated ONLY when launched by Android/Throne
/// (`ALFRED_PARENT_PID` or `PATTNG_AETHER_OWNER`). Ensures `alfredcore` + `psiphon` exit
/// cleanly whenever the Android `:bg` service process dies or is swiped away.
async fn parent_gone_signal() {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        extern "C" {
            fn getppid() -> i32;
        }
        let has_owner_env = std::env::var("ALFRED_PARENT_PID")
            .or_else(|_| std::env::var("PATTNG_AETHER_OWNER"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .is_some();
        if !has_owner_env {
            std::future::pending::<()>().await;
            return;
        }
        let initial_ppid = unsafe { getppid() };
        if initial_ppid <= 1 {
            std::future::pending::<()>().await;
            return;
        }
        let mut tick = tokio::time::interval(Duration::from_millis(500));
        loop {
            tick.tick().await;
            if unsafe { getppid() } != initial_ppid {
                eprintln!("[alfredcore] parent process exited; shutting down cleanly");
                return;
            }
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        std::future::pending::<()>().await;
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
                _ = parent_gone_signal() => {}
            }
            return;
        }
    }
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = parent_gone_signal() => {}
    }
}

fn parse_dns_ipv4(dns: Option<&str>) -> Ipv4Addr {
    dns.and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
        .unwrap_or_else(|| Ipv4Addr::new(1, 1, 1, 1))
}

async fn resolve_peer_addr(peer: &str, ip_pref: &str) -> Result<SocketAddr> {
    if let Ok(addr) = peer.parse::<SocketAddr>() {
        return Ok(addr);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(peer)
        .await
        .with_context(|| format!("failed to resolve --peer '{peer}'"))?
        .collect();
    if addrs.is_empty() {
        return Err(anyhow!("--peer '{peer}' resolved to no addresses"));
    }
    let prefer_v6 = ip_pref.eq_ignore_ascii_case("v6");
    if let Some(preferred) = addrs.iter().copied().find(|a| a.is_ipv6() == prefer_v6) {
        return Ok(preferred);
    }
    Ok(addrs[0])
}

fn format_wireguard_conf(id: &warp::WarpIdentity, endpoint: &str, mtu: usize, dns: Ipv4Addr) -> String {
    let mut addrs = format!("{}/32", id.ipv4.split('/').next().unwrap_or(&id.ipv4));
    if !id.ipv6.trim().is_empty() {
        let v6 = id.ipv6.split('/').next().unwrap_or(&id.ipv6).trim();
        addrs.push_str(&format!(", {v6}/128"));
    }
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = {addrs}\nDNS = {dns}\nMTU = {mtu}\n# reserved = [{}, {}, {}]\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\nPersistentKeepalive = 15\n",
        id.private_key, id.reserved[0], id.reserved[1], id.reserved[2], id.peer_public_key
    )
}

fn format_singbox_export(id: &warp::WarpIdentity, bind: &str, endpoint: &str, mtu: usize) -> Result<String> {
    let bind_addr: SocketAddr = bind.parse().unwrap_or_else(|_| "127.0.0.1:10808".parse().unwrap());
    let (ep_host, ep_port) = endpoint
        .parse::<SocketAddr>()
        .map(|sa| (sa.ip().to_string(), sa.port()))
        .unwrap_or_else(|_| {
            endpoint
                .rsplit_once(':')
                .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h.trim_matches(['[', ']']).to_string(), port)))
                .unwrap_or_else(|| ("162.159.192.1".to_string(), 2408))
        });
    let mut local_addr = vec![format!("{}/32", id.ipv4.split('/').next().unwrap_or(&id.ipv4))];
    if !id.ipv6.trim().is_empty() {
        let v6 = id.ipv6.split('/').next().unwrap_or(&id.ipv6).trim();
        local_addr.push(format!("{v6}/128"));
    }
    let out = serde_json::json!({
        "alfredcore_socks_outbound": {
            "type": "socks",
            "tag": "alfredcore",
            "server": bind_addr.ip().to_string(),
            "server_port": bind_addr.port(),
            "version": "5"
        },
        "native_wireguard_endpoint": {
            "type": "wireguard",
            "tag": "warp-alfredcore",
            "address": local_addr,
            "private_key": id.private_key,
            "mtu": mtu,
            "peers": [
                {
                    "address": ep_host,
                    "port": ep_port,
                    "public_key": id.peer_public_key,
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "reserved": id.reserved
                }
            ]
        }
    });
    Ok(serde_json::to_string_pretty(&out)?)
}

fn upstream_socks_url(bind_addr: SocketAddr, raw_bind: &str) -> String {
    let host = if bind_addr.ip().is_unspecified() {
        if bind_addr.is_ipv6() {
            format!("[::1]:{}", bind_addr.port())
        } else {
            format!("127.0.0.1:{}", bind_addr.port())
        }
    } else {
        raw_bind.to_string()
    };
    format!("socks5://{host}")
}

#[allow(clippy::too_many_arguments)]
fn spawn_psiphon_supervisor(
    work_dir: std::path::PathBuf,
    socks_port: u16,
    upstream_socks: Option<String>,
    region: Option<String>,
    entries_path: Option<std::path::PathBuf>,
    dns: Option<String>,
    mut stop_rx: tokio::sync::watch::Receiver<bool>,
    upstream_ready: Option<tokio::sync::oneshot::Receiver<()>>,
    mut wg_ready_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Some(rx) = upstream_ready {
            tokio::select! {
                _ = stop_rx.changed() => return,
                _ = tokio::time::timeout(Duration::from_secs(5), rx) => {}
            }
        }
        // In WireGuard+Psiphon chain mode, wait briefly (up to 3s) for the outer WireGuard
        // handshake to win so Psiphon's VERY FIRST dial batch succeeds immediately instead of
        // hitting a blackhole and sleeping 5-10s before retrying.
        if let Some(ref mut wg_rx) = wg_ready_rx {
            if !*wg_rx.borrow() {
                eprintln!("[alfredcore/psiphon] waiting for WireGuard handshake (max 3s)...");
                let _ = tokio::time::timeout(Duration::from_secs(3), async {
                    while !*wg_rx.borrow() {
                        if wg_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            }
        }

        let is_chained = upstream_socks.is_some();
        let mut backoff_ms: u64 = 400;
        let mut stuck_attempts: u32 = 0;
        let mut force_disable_replay = false;
        let mut prefer_fast_protocols = is_chained;
        loop {
            if *stop_rx.borrow() {
                break;
            }
            let started = std::time::Instant::now();
            match psiphon::spawn_psiphon_tuned(
                &work_dir,
                socks_port,
                upstream_socks.as_deref(),
                region.as_deref(),
                entries_path.as_deref(),
                dns.as_deref(),
                force_disable_replay,
                true,
                prefer_fast_protocols,
            ) {
                Ok(mut child) => {
                    let child_pid = child.id();
                    let (notice_tx, mut notice_rx) = tokio::sync::mpsc::channel::<Result<u64, ()>>(64);
                    if let Some(stdout) = child.stdout.take() {
                        let tx = notice_tx.clone();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stdout).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                eprintln!("{line}");
                                if let Some(cnt) = psiphon::parse_tunnel_count_notice(&line) {
                                    let _ = tx.try_send(Ok(cnt));
                                } else if psiphon::is_no_matching_server_notice(&line) {
                                    let _ = tx.try_send(Err(()));
                                }
                            }
                        });
                    }
                    if let Some(stderr) = child.stderr.take() {
                        let tx = notice_tx.clone();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stderr).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                eprintln!("{line}");
                                if let Some(cnt) = psiphon::parse_tunnel_count_notice(&line) {
                                    let _ = tx.try_send(Ok(cnt));
                                } else if psiphon::is_no_matching_server_notice(&line) {
                                    let _ = tx.try_send(Err(()));
                                }
                            }
                        });
                    }
                    drop(notice_tx);

                    let mut tunnel_up = false;
                    let mut zero_since = Some(std::time::Instant::now());
                    let mut watchdog = tokio::time::interval(Duration::from_secs(1));
                    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    let mut restart_reason: Option<&'static str> = None;

                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => {
                                psiphon::graceful_stop_child(&mut child, &work_dir).await;
                                return;
                            }
                            Some(ev) = notice_rx.recv() => {
                                match ev {
                                    Ok(cnt) if cnt > 0 => {
                                        if !tunnel_up {
                                            eprintln!("[alfredcore/psiphon] tunnel ESTABLISHED (count={cnt})");
                                        }
                                        tunnel_up = true;
                                        zero_since = None;
                                        stuck_attempts = 0;
                                        force_disable_replay = false;
                                        backoff_ms = 400;
                                    }
                                    Ok(_) => {
                                        if tunnel_up {
                                            eprintln!("[alfredcore/psiphon] tunnel dropped (count=0); monitoring recovery");
                                        }
                                        tunnel_up = false;
                                        if zero_since.is_none() {
                                            zero_since = Some(std::time::Instant::now());
                                        }
                                    }
                                    Err(()) => {
                                        if !tunnel_up && prefer_fast_protocols {
                                            restart_reason = Some("no viable fast-protocol servers");
                                            break;
                                        }
                                    }
                                }
                            }
                            status = child.wait() => {
                                psiphon::clear_psiphon_pid(&work_dir, child_pid);
                                if started.elapsed() >= Duration::from_secs(30) && tunnel_up {
                                    backoff_ms = 400;
                                } else if prefer_fast_protocols {
                                    // Immediately widen to all protocols (incl. MEEK) if fast-only attempt failed.
                                    prefer_fast_protocols = false;
                                    force_disable_replay = true;
                                    backoff_ms = 200;
                                    eprintln!("[alfredcore/psiphon] fast protocols unavailable; falling back to all protocols");
                                    break;
                                } else {
                                    stuck_attempts = stuck_attempts.saturating_add(1);
                                    force_disable_replay = true;
                                }
                                eprintln!(
                                    "[alfredcore/psiphon] exited ({status:?}); auto-restarting in {}ms",
                                    backoff_ms
                                );
                                break;
                            }
                            _ = watchdog.tick() => {
                                let wg_ok = wg_ready_rx.as_ref().map(|r| *r.borrow()).unwrap_or(true);
                                if !tunnel_up && wg_ok {
                                    // Give fast-only (TLS-OSSH/OSSH/SSH) 8s before automatically widening to all protocols.
                                    let limit = if prefer_fast_protocols {
                                        Duration::from_secs(8)
                                    } else if started.elapsed() < Duration::from_secs(30) {
                                        Duration::from_secs(18)
                                    } else {
                                        Duration::from_secs(20)
                                    };
                                    if zero_since.is_some_and(|t| t.elapsed() >= limit) {
                                        restart_reason = if prefer_fast_protocols {
                                            Some("fast-protocol timeout")
                                        } else {
                                            Some("tunnel stuck at count=0")
                                        };
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if let Some(reason) = restart_reason {
                        if prefer_fast_protocols {
                            prefer_fast_protocols = false;
                            force_disable_replay = true;
                            backoff_ms = 200;
                            eprintln!(
                                "[alfredcore/psiphon] {reason}; falling back seamlessly to all protocols (incl. MEEK)"
                            );
                            psiphon::graceful_stop_child(&mut child, &work_dir).await;
                        } else {
                            stuck_attempts = stuck_attempts.saturating_add(1);
                            force_disable_replay = true;
                            eprintln!(
                                "[alfredcore/psiphon] watchdog restart ({reason}, attempt={stuck_attempts}); switching to fresh dial"
                            );
                            psiphon::graceful_stop_child(&mut child, &work_dir).await;
                            if stuck_attempts >= 2 {
                                psiphon::reset_psiphon_datastore(&work_dir);
                                stuck_attempts = 0;
                            }
                        }
                    }
                }
                Err(err) => {
                    if prefer_fast_protocols {
                        prefer_fast_protocols = false;
                    }
                    stuck_attempts = stuck_attempts.saturating_add(1);
                    force_disable_replay = true;
                    eprintln!(
                        "[alfredcore/psiphon] spawn error: {err:#}; retrying in {}ms",
                        backoff_ms
                    );
                }
            }
            tokio::select! {
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
            }
            backoff_ms = match backoff_ms {
                0..=400 => 800,
                401..=800 => 1500,
                _ => 3000,
            };
        }
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    std::fs::create_dir_all(&cli.work_dir).ok();
    // Reap any orphaned alfredcore/psiphon left behind by an abrupt previous kill (non-scan modes).
    let _pid_guard = if !cli.scan_only && !cli.show_keys && !cli.export_wg && !cli.export_singbox {
        psiphon::cleanup_stale_pid_file(&cli.work_dir, SELF_PID_FILE, "alfredcore");
        psiphon::cleanup_stale_psiphon(&cli.work_dir);
        Some(write_self_pid(&cli.work_dir))
    } else {
        None
    };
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
    if cli.wow && cli.protocol.eq_ignore_ascii_case("alfred") {
        return Err(anyhow!("cannot combine --wow and --protocol alfred"));
    }

    // 1. Custom AlfredProto v2 encrypted anti-DPI TCP tunnel (works when UDP is completely blocked!)
    if cli.protocol.eq_ignore_ascii_case("alfred") {
        let peer = cli
            .peer
            .as_deref()
            .ok_or_else(|| anyhow!("--protocol alfred requires --peer <VPS_HOST:PORT>"))?;
        let server_addr = resolve_peer_addr(peer, &cli.ip).await?;
        let server_pubkey = cli
            .server_pubkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("--protocol alfred requires --server-pubkey <BASE64_KEY>"))?;

        let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;
        let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
        let (psiphon_stop_tx, psiphon_sup) = if cli.psiphon {
            let pbind = cli.psiphon_bind.as_deref().unwrap_or("127.0.0.1:10808");
            let paddr: SocketAddr = pbind.parse().context("invalid --psiphon-bind address")?;
            if paddr.port() == bind_addr.port() {
                return Err(anyhow!("--bind and --psiphon-bind cannot share port {}", bind_addr.port()));
            }
            let upstream_url = upstream_socks_url(bind_addr, &cli.bind);
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let sup = spawn_psiphon_supervisor(
                cli.work_dir.clone(),
                paddr.port(),
                Some(upstream_url),
                cli.psiphon_region.clone(),
                cli.psiphon_server_entries.clone(),
                cli.dns.clone(),
                stop_rx,
                Some(bound_rx),
                None,
            );
            (Some(stop_tx), Some(sup))
        } else {
            drop(bound_rx);
            (None, None)
        };

        let mode = UpstreamMode::AlfredProto {
            server_addr,
            server_pubkey: Arc::new(server_pubkey),
        };
        let exit_code: Result<()> = tokio::select! {
            res = socks5::serve_with_ready(&cli.bind, mode, Some(bound_tx)) => res,
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down...");
                Ok(())
            }
        };
        if let Some(tx) = psiphon_stop_tx {
            let _ = tx.send(true);
        }
        if let Some(sup) = psiphon_sup {
            let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        }
        return exit_code;
    }

    // 2. Ensure WARP X25519 identity
    let export_mode = cli.show_keys || cli.export_wg || cli.export_singbox;
    let mut warp_identity: Option<Arc<warp::WarpIdentity>> = None;
    if !cli.psiphon_only || export_mode {
        match warp::ensure_identity(&cli.work_dir).await {
            Ok(id) => {
                eprintln!(
                    "[alfredcore] identity ready: device={} ipv4={} ipv6={} reserved={:?}",
                    id.device_id,
                    id.ipv4,
                    if id.ipv6.is_empty() { "none" } else { &id.ipv6 },
                    id.reserved
                );
                if export_mode {
                    let ep = cli
                        .peer
                        .as_deref()
                        .or(state.last_endpoint.as_deref())
                        .unwrap_or("162.159.192.1:2408");
                    if cli.export_wg {
                        print!("{}", format_wireguard_conf(&id, ep, mtu, dns_v4));
                    } else if cli.export_singbox {
                        println!("{}", format_singbox_export(&id, &cli.bind, ep, mtu)?);
                    } else {
                        println!("{}", serde_json::to_string_pretty(&id)?);
                    }
                    return Ok(());
                }
                warp_identity = Some(Arc::new(id));
            }
            Err(err) => {
                eprintln!("[alfredcore] WARP identity error: {err:#}");
                if export_mode || !cli.scan_only {
                    return Err(err.context("failed to initialize WARP identity (refusing silent direct fallback)"));
                }
            }
        }
    }

    // 3. Endpoint list selection / scan
    let mut endpoint_list: Vec<SocketAddr> = Vec::new();
    if !cli.psiphon_only {
        if cli.protocol.eq_ignore_ascii_case("masque") {
            eprintln!("[alfredcore] note: Cloudflare consumer MASQUE requires HTTP/3 + mTLS enrollment; using WARP WireGuard UDP (or use --protocol alfred for encrypted TCP)");
        }
        if let Some(peer) = &cli.peer {
            match resolve_peer_addr(peer, &cli.ip).await {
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
                    Duration::from_millis(1000)
                } else {
                    Duration::from_millis(1800)
                };
                let results = scanner::scan_endpoints_for_ip(
                    &cli.scan,
                    &cli.ip,
                    timeout,
                    8,
                    warp_identity.clone(),
                    cached_ep,
                )
                .await;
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
                endpoint_list = scanner::build_candidates_for_ip(&cli.scan, &cli.ip, cached_ep);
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
            None,
            None,
        );
        shutdown_signal().await;
        eprintln!("[alfredcore] shutting down Psiphon...");
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        return Ok(());
    }

    let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;

    // 5. Chain mode (AlfredCore SOCKS5 TCP+UDP on --bind, supervised Psiphon TCP on --psiphon-bind)
    let (wg_ready_tx, wg_ready_rx) = tokio::sync::watch::channel(false);
    let (bound_tx, bound_rx) = tokio::sync::oneshot::channel();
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
        let upstream_url = upstream_socks_url(bind_addr, &cli.bind);
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let sup = spawn_psiphon_supervisor(
            cli.work_dir.clone(),
            paddr.port(),
            Some(upstream_url),
            cli.psiphon_region.clone(),
            cli.psiphon_server_entries.clone(),
            cli.dns.clone(),
            stop_rx,
            Some(bound_rx),
            Some(wg_ready_rx),
        );
        (Some(stop_tx), Some(sup))
    } else {
        drop(bound_rx);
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
        let outer_mtu = if mtu <= 1280 { 1280 } else { mtu.min(1380) };
        let inner_mtu = (((outer_mtu.saturating_sub(60)) / 16) * 16).max(576);
        eprintln!(
            "[alfredcore/wow] double-WARP active: outer={} -> inner={} (outer_mtu={outer_mtu}, inner_mtu={inner_mtu})",
            id.ipv4, inner_id.ipv4
        );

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
            res = socks5::serve_with_ready(&cli.bind, mode, Some(bound_tx)) => res,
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
        if let Err(err) = wg_udp::run_udp_session_with_ready(
            id,
            endpoint_list,
            obfs,
            work_dir,
            protocol,
            rx_stack_to_wg,
            tx_wg_to_stack,
            Some(wg_ready_tx),
        )
        .await
        {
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
        res = socks5::serve_with_ready(&cli.bind, mode, Some(bound_tx)) => {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_id() -> warp::WarpIdentity {
        warp::WarpIdentity {
            device_id: "dev-1".into(),
            token: "tok".into(),
            private_key: "AAAA".into(),
            public_key: "BBBB".into(),
            peer_public_key: "CCCC".into(),
            ipv4: "172.16.0.2".into(),
            ipv6: "2606:4700:110::2/128".into(),
            endpoint: "engage.cloudflareclient.com:2408".into(),
            reserved: [10, 20, 30],
        }
    }

    #[test]
    fn wireguard_and_singbox_exports_are_valid() {
        let id = sample_id();
        let conf = format_wireguard_conf(&id, "162.159.192.1:2408", 1280, Ipv4Addr::new(1, 1, 1, 1));
        assert!(conf.contains("PrivateKey = AAAA"));
        assert!(conf.contains("Address = 172.16.0.2/32, 2606:4700:110::2/128"));
        assert!(conf.contains("# reserved = [10, 20, 30]"));
        assert!(conf.contains("Endpoint = 162.159.192.1:2408"));

        let sb = format_singbox_export(&id, "127.0.0.1:10808", "162.159.192.1:2408", 1280).unwrap();
        let val: serde_json::Value = serde_json::from_str(&sb).unwrap();
        assert_eq!(val["alfredcore_socks_outbound"]["server_port"], 10808);
        assert_eq!(val["native_wireguard_endpoint"]["peers"][0]["reserved"], serde_json::json!([10, 20, 30]));
    }

    #[test]
    fn upstream_socks_url_rewrites_unspecified_bind() {
        assert_eq!(
            upstream_socks_url("0.0.0.0:10809".parse().unwrap(), "0.0.0.0:10809"),
            "socks5://127.0.0.1:10809"
        );
        assert_eq!(
            upstream_socks_url("[::]:10809".parse().unwrap(), "[::]:10809"),
            "socks5://[::1]:10809"
        );
        assert_eq!(
            upstream_socks_url("127.0.0.1:10809".parse().unwrap(), "127.0.0.1:10809"),
            "socks5://127.0.0.1:10809"
        );
    }
}
