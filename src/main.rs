use alfredcore::config::{Cli, CoreState};
use alfredcore::exitloc::{self, ExitPolicy};
use alfredcore::masque::{self, AssignedAddr};
use alfredcore::masque_h2::{self, MasqueH2Config};
use alfredcore::masque_h3::{self, MasqueH3Config};
use alfredcore::nat64::{self, Nat64Setting};
use alfredcore::netstack;
use alfredcore::obfuscate::{ObfsMode, UdpOpener};
use alfredcore::psiphon::{self, PsiphonOptions, PsiphonShape};
use alfredcore::scanner;
use alfredcore::socks5::{self, UpstreamMode};
use alfredcore::sysprofile::{self, LiveStats};
use alfredcore::tls_util::{self, FragmentConfig, UpstreamSocks};
use alfredcore::warp;
use alfredcore::wg_udp;
use alfredcore::wow;
use anyhow::{anyhow, Context, Result};
use clap::Parser;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};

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

/// Optional parent-process watchdog activated ONLY when launched by Android/Threat
/// (`ALFRED_PARENT_PID` or `PATTNG_AETHER_OWNER`).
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
    let (host, port) = peer
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|prt| (h.trim_matches(['[', ']']), prt)))
        .ok_or_else(|| anyhow!("invalid --peer '{peer}' (expected host:port or ip:port)"))?;
    let addrs = tls_util::resolve_host_resilient(host, port).await?;
    let prefer_v6 = ip_pref.eq_ignore_ascii_case("v6");
    if let Some(preferred) = addrs.iter().copied().find(|a| a.is_ipv6() == prefer_v6) {
        return Ok(preferred);
    }
    Ok(addrs[0])
}

fn format_wireguard_conf(
    id: &warp::WarpIdentity,
    endpoint: &str,
    mtu: usize,
    dns: Ipv4Addr,
) -> String {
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

fn format_singbox_export(
    id: &warp::WarpIdentity,
    bind: &str,
    endpoint: &str,
    mtu: usize,
) -> Result<String> {
    let bind_addr: SocketAddr = bind
        .parse()
        .unwrap_or_else(|_| "127.0.0.1:10808".parse().unwrap());
    let (ep_host, ep_port) = endpoint
        .parse::<SocketAddr>()
        .map(|sa| (sa.ip().to_string(), sa.port()))
        .unwrap_or_else(|_| {
            endpoint
                .rsplit_once(':')
                .and_then(|(h, p)| {
                    p.parse::<u16>()
                        .ok()
                        .map(|port| (h.trim_matches(['[', ']']).to_string(), port))
                })
                .unwrap_or_else(|| ("162.159.192.1".to_string(), 2408))
        });
    let mut local_addr = vec![format!(
        "{}/32",
        id.ipv4.split('/').next().unwrap_or(&id.ipv4)
    )];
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

fn build_psiphon_opts(
    cli: &Cli,
    work_dir: &Path,
    socks_port: u16,
    upstream: Option<String>,
) -> PsiphonOptions {
    PsiphonOptions {
        work_dir: work_dir.to_path_buf(),
        socks_port,
        upstream_socks: upstream,
        region: cli.psiphon_region.clone(),
        mode: PsiphonShape::parse(&cli.psiphon_mode),
        entries_path: cli.psiphon_server_entries.clone(),
        custom_config: cli.psiphon_config.clone(),
        cdn_ips: cli.psiphon_cdn_ips.clone(),
        cdn_sni: cli.psiphon_cdn_sni.clone(),
        cdn_sets: cli.psiphon_cdn_sets.clone(),
        custom_dns: cli.dns.clone(),
    }
}

/// Spawn a held mixed SOCKS5+HTTP proxy listener on `bind_addr` backed by our Psiphon supervisor
/// (running on dynamic loopback port 0 -> zero `EADDRINUSE` races across restarts/region changes!).
async fn spawn_held_psiphon_stack(
    bind_addr: &str,
    opts: PsiphonOptions,
    upstream_ready: Option<oneshot::Receiver<()>>,
    tunnel_ready_rx: Option<watch::Receiver<bool>>,
    stats: Option<Arc<LiveStats>>,
) -> Result<(
    watch::Sender<bool>,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
)> {
    // Fail fast if psiphon binary is missing before binding or waiting on tunnel.
    let _ = psiphon::find_psiphon_bin()?;
    let listener = TcpListener::bind(bind_addr)
        .await
        .with_context(|| format!("failed to bind Psiphon proxy listener on {bind_addr}"))?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let (backend_tx, backend_rx) = watch::channel::<Option<SocketAddr>>(None);

    let sup = psiphon::spawn_supervisor(opts, stop_rx, upstream_ready, tunnel_ready_rx, backend_tx);
    let mode = UpstreamMode::DynamicSocks5 { backend_rx };
    let proxy_task = tokio::spawn(async move {
        if let Err(err) = socks5::serve_listener(listener, mode, stats).await {
            eprintln!("[alfredcore/psiphon] held listener stopped: {err:#}");
        }
    });
    Ok((stop_tx, sup, proxy_task))
}

fn spawn_optional_http_proxy(
    http_bind: Option<&str>,
    mode: UpstreamMode,
    stats: Option<Arc<LiveStats>>,
) -> Option<tokio::task::JoinHandle<()>> {
    let bind = http_bind?.trim().to_string();
    if bind.is_empty() {
        return None;
    }
    Some(tokio::spawn(async move {
        if let Err(err) = socks5::serve_with_ready_and_stats(&bind, mode, None, stats).await {
            eprintln!("[alfredcore] secondary HTTP proxy on {bind} stopped: {err:#}");
        }
    }))
}

#[tokio::main]
async fn main() -> Result<()> {
    tls_util::ensure_crypto_provider();
    let cli = Cli::parse();
    let work_dir = cli.resolved_work_dir();
    std::fs::create_dir_all(&work_dir).ok();

    let fwmark = cli
        .mark
        .as_deref()
        .and_then(sysprofile::parse_fwmark)
        .or_else(|| {
            std::env::var("ALFRED_MARK")
                .ok()
                .and_then(|v| sysprofile::parse_fwmark(&v))
        });
    sysprofile::init_runtime(cli.perf_profile.as_deref(), fwmark)?;

    let export_mode = cli.show_keys || cli.export_wg || cli.export_singbox;
    let _pid_guard = if !cli.scan_only && !export_mode {
        psiphon::cleanup_stale_pid_file(&work_dir, SELF_PID_FILE, "alfredcore");
        psiphon::cleanup_stale_psiphon(&work_dir);
        Some(write_self_pid(&work_dir))
    } else {
        None
    };

    let state = CoreState::load(&work_dir);
    let proto = cli.effective_protocol();
    let ip_pref = cli.effective_ip();
    let scan_mode = cli.effective_scan();
    let obfs = ObfsMode::parse(&cli.obfs);
    let opener = UdpOpener::parse(&cli.opener);
    let frag_cfg = FragmentConfig::from_args(cli.fragment, &cli.fragment_size, &cli.fragment_delay);
    let dns_v4 = parse_dns_ipv4(cli.dns.as_deref());
    let exit_policy = cli
        .exit_loc
        .as_deref()
        .and_then(|s| ExitPolicy::parse(s, cli.exit_loc_secs));
    let nat64_setting = Nat64Setting::parse(&cli.nat64)?;
    let upstream_socks = match cli.upstream.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(UpstreamSocks::parse(raw)?),
        _ => None,
    };
    let stats = if cli.stats {
        let s = Arc::new(LiveStats::new());
        let _rep = s.spawn_reporter(cli.stats_secs);
        Some(s)
    } else {
        None
    };

    let data_check = !cli.no_data_check;

    eprintln!(
        "[alfredcore] v{} starting (protocol={proto}, scan={scan_mode}, ip={ip_pref}, obfs={obfs:?}, opener={}, mtu={}, dns={dns_v4})",
        env!("CARGO_PKG_VERSION"),
        opener.label(),
        cli.mtu
    );
    if let Some(ref pol) = exit_policy {
        eprintln!("[alfredcore/exit] policy active: {}", pol.describe());
    }

    if cli.psiphon && cli.psiphon_only {
        return Err(anyhow!("cannot combine --psiphon and --psiphon-only"));
    }
    if cli.psiphon_reverse && (cli.psiphon || cli.psiphon_only) {
        return Err(anyhow!("cannot combine --psiphon-reverse with --psiphon or --psiphon-only"));
    }
    if cli.wow && cli.psiphon_only {
        return Err(anyhow!("cannot combine --wow/--gool and --psiphon-only"));
    }
    if cli.wow && proto == "alfred" {
        return Err(anyhow!("cannot combine --wow and --protocol alfred"));
    }

    // -----------------------------------------------------------------------
    // 1. Psiphon-only mode (held mixed SOCKS5+HTTP listener + forever-alive supervisor)
    // -----------------------------------------------------------------------
    if cli.psiphon_only {
        let opts = build_psiphon_opts(&cli, &work_dir, 0, cli.upstream.clone());
        let (stop_tx, sup, proxy_task) =
            spawn_held_psiphon_stack(&cli.bind, opts, None, None, stats.clone()).await?;
        shutdown_signal().await;
        eprintln!("[alfredcore] shutting down Psiphon...");
        proxy_task.abort();
        let _ = stop_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        return Ok(());
    }

    // -----------------------------------------------------------------------
    // 2. Custom AlfredProto v2 encrypted anti-DPI TCP tunnel (own VPS)
    // -----------------------------------------------------------------------
    if proto == "alfred" {
        let peer = cli
            .peer
            .as_deref()
            .ok_or_else(|| anyhow!("--protocol alfred requires --peer <VPS_HOST:PORT>"))?;
        let server_addr = resolve_peer_addr(peer, &ip_pref).await?;
        let server_pubkey = cli
            .server_pubkey
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("--protocol alfred requires --server-pubkey <BASE64_KEY>"))?;

        let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;
        let (bound_tx, bound_rx) = oneshot::channel();
        let psiphon_bundle = if cli.psiphon {
            let pbind = cli.psiphon_bind.as_deref().unwrap_or("127.0.0.1:10808");
            let paddr: SocketAddr = pbind.parse().context("invalid --psiphon-bind address")?;
            if paddr.port() == bind_addr.port() {
                return Err(anyhow!(
                    "--bind and --psiphon-bind cannot share port {}",
                    bind_addr.port()
                ));
            }
            let up_url = upstream_socks_url(bind_addr, &cli.bind);
            let opts = build_psiphon_opts(&cli, &work_dir, 0, Some(up_url));
            Some(
                spawn_held_psiphon_stack(pbind, opts, Some(bound_rx), None, stats.clone()).await?,
            )
        } else {
            drop(bound_rx);
            None
        };

        let mode = UpstreamMode::AlfredProto {
            server_addr,
            server_pubkey: Arc::new(server_pubkey),
        };
        let _http2 = spawn_optional_http_proxy(cli.http_proxy.as_deref(), mode.clone(), stats.clone());
        let exit_code: Result<()> = tokio::select! {
            res = socks5::serve_with_ready_and_stats(&cli.bind, mode, Some(bound_tx), stats) => res,
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down...");
                Ok(())
            }
        };
        if let Some((stop_tx, sup, ptask)) = psiphon_bundle {
            ptask.abort();
            let _ = stop_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        }
        return exit_code;
    }

    // -----------------------------------------------------------------------
    // 3. Reverse Psiphon carrier (`--psiphon-reverse`): start Psiphon first, then dial MASQUE H2 through it!
    // -----------------------------------------------------------------------
    let (reverse_carrier, effective_upstream) = if cli.psiphon_reverse {
        let _ = psiphon::find_psiphon_bin()?;
        let opts = build_psiphon_opts(&cli, &work_dir, 0, cli.upstream.clone());
        let (stop_tx, stop_rx) = watch::channel(false);
        let (backend_tx, mut backend_rx) = watch::channel::<Option<SocketAddr>>(None);
        let sup = psiphon::spawn_supervisor(opts, stop_rx, None, None, backend_tx);
        eprintln!("[alfredcore/psiphon-reverse] waiting for Psiphon tunnel to establish...");
        let psi_addr = tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                if let Some(a) = *backend_rx.borrow() {
                    return Ok::<SocketAddr, anyhow::Error>(a);
                }
                if backend_rx.changed().await.is_err() {
                    return Err(anyhow!("Psiphon supervisor exited before ready"));
                }
            }
        })
        .await
        .map_err(|_| anyhow!("timed out waiting for --psiphon-reverse to connect"))??;
        eprintln!("[alfredcore/psiphon-reverse] Psiphon ready at {psi_addr}; dialing MASQUE H2 through it");
        (
            Some((stop_tx, sup)),
            Some(UpstreamSocks {
                addr: psi_addr,
                auth: None,
            }),
        )
    } else {
        (None, upstream_socks)
    };

    // Determine effective transport family:
    // - `--protocol wg` -> WireGuard UDP (100% Threat APK compatible!)
    // - `--protocol masque-h2` / `--h2` / `--psiphon-reverse` -> MASQUE H2 TCP TLS 1.3
    // - `--protocol masque-h3` / `--h3` -> MASQUE H3 QUIC BBR
    // - `--protocol mim` / `--mim` -> MASQUE-in-MASQUE double hop
    // - `--protocol masque` / `--protocol auto` -> MASQUE H3 QUIC BBR with auto H2 fallback (or WG if exporting)
    let use_masque = if cli.psiphon_reverse {
        true
    } else if export_mode && proto == "auto" {
        false
    } else if cli.wow && (proto == "wg" || cli.gool_classic) {
        false
    } else {
        matches!(
            proto.as_str(),
            "auto" | "masque" | "masque-h3" | "masque-h2" | "mim" | "gool"
        )
    };
    let force_h2 = proto == "masque-h2" || cli.psiphon_reverse || effective_upstream.is_some();
    let force_h3_only = proto == "masque-h3";
    let is_mim = proto == "mim";

    // -----------------------------------------------------------------------
    // 4. Export / Key-show mode (`--show-keys`, `--export-wg`, `--export-singbox`)
    // -----------------------------------------------------------------------
    if export_mode {
        let id = warp::ensure_identity_opts(
            &work_dir,
            "wg.json",
            frag_cfg,
            effective_upstream.as_ref(),
            cli.insecure,
        )
        .await?;
        let ep = cli
            .peer
            .as_deref()
            .or(state.last_endpoint.as_deref())
            .unwrap_or("162.159.192.1:2408");
        let mtu = cli.mtu.clamp(576, 1420);
        if cli.export_wg {
            print!("{}", format_wireguard_conf(&id, ep, mtu, dns_v4));
        } else if cli.export_singbox {
            println!("{}", format_singbox_export(&id, &cli.bind, ep, mtu)?);
        } else {
            println!("{}", serde_json::to_string_pretty(&id)?);
        }
        return Ok(());
    }

    // -----------------------------------------------------------------------
    // 5. Scan-only mode (`--scan-only`) for both WireGuard AND MASQUE H3/H2
    // -----------------------------------------------------------------------
    if cli.scan_only {
        if use_masque {
            let id = Arc::new(
                warp::ensure_masque_identity_at(
                    &work_dir,
                    "masque.json",
                    frag_cfg,
                    effective_upstream.as_ref(),
                    cli.insecure,
                )
                .await?,
            );
            let sni_list =
                tls_util::parse_masque_sni_list(&cli.masque_sni, state.last_masque_sni.as_deref());
            let cached_m: Option<SocketAddr> = state
                .last_masque_endpoint
                .as_deref()
                .and_then(|s| s.parse().ok());
            let results = scanner::scan_masque_endpoints(
                &scan_mode,
                &ip_pref,
                force_h2,
                id,
                &sni_list[0],
                opener,
                obfs,
                frag_cfg,
                effective_upstream,
                cli.insecure,
                data_check,
                cached_m,
                8,
            )
            .await;
            if let Some(best) = results.first() {
                eprintln!(
                    "[alfredcore/scan] best verified MASQUE {} endpoint: {} ({} ms, {} reachable)",
                    if force_h2 { "H2" } else { "H3" },
                    best.addr,
                    best.latency_ms,
                    results.len()
                );
                let mut st = CoreState::load(&work_dir);
                st.last_masque_endpoint = Some(best.addr.to_string());
                st.last_latency_ms = Some(best.latency_ms);
                st.save(&work_dir);
                println!("{}", best.addr);
                return Ok(());
            }
            eprintln!("[alfredcore/scan] no MASQUE endpoints answered scan");
            std::process::exit(1);
        } else {
            let id = warp::ensure_identity_opts(
                &work_dir,
                "wg.json",
                frag_cfg,
                effective_upstream.as_ref(),
                cli.insecure,
            )
            .await
            .ok()
            .map(Arc::new);
            let cached_ep: Option<SocketAddr> = state
                .last_endpoint
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok())
                .filter(|a| a.port() != 443);
            let timeout = if scan_mode == "turbo" {
                Duration::from_millis(1000)
            } else {
                Duration::from_millis(1800)
            };
            let results =
                scanner::scan_endpoints_for_ip(&scan_mode, &ip_pref, timeout, 8, id, cached_ep)
                    .await;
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
                        "[alfredcore] no endpoint answered scan probe; fallback {}",
                        best.addr
                    );
                }
                let mut st = CoreState::load(&work_dir);
                st.last_endpoint = Some(best.addr.to_string());
                st.last_latency_ms = Some(best.latency_ms);
                st.protocol = Some(proto);
                st.save(&work_dir);
                println!("{}", best.addr);
                return Ok(());
            }
            eprintln!("[alfredcore] scan found no endpoints");
            std::process::exit(1);
        }
    }

    let bind_addr: SocketAddr = cli.bind.parse().context("invalid --bind address")?;

    // -----------------------------------------------------------------------
    // 6. MASQUE-in-MASQUE (`--mim` / `--protocol mim`): Double-hop MASQUE H2
    // -----------------------------------------------------------------------
    if is_mim {
        let outer_id = Arc::new(
            warp::ensure_masque_identity_at(
                &work_dir,
                "masque.json",
                frag_cfg,
                effective_upstream.as_ref(),
                cli.insecure,
            )
            .await
            .context("failed to enroll outer MASQUE identity")?,
        );
        let sni_list =
            tls_util::parse_masque_sni_list(&cli.masque_sni, state.last_masque_sni.as_deref());
        let outer_pinned = match &cli.peer {
            Some(p) => Some(resolve_peer_addr(p, &ip_pref).await?),
            None => state
                .last_masque_endpoint
                .as_deref()
                .and_then(|s| s.parse().ok()),
        };
        let outer_eps = masque::build_masque_candidates(&scan_mode, &ip_pref, true, outer_pinned, None);

        // Bind an internal ephemeral SOCKS5 proxy for the outer MASQUE tunnel so the inner MASQUE H2
        // hop can register its own key AND dial through the outer hop cleanly!
        let outer_listener = TcpListener::bind("127.0.0.1:0").await?;
        let outer_socks_addr = outer_listener.local_addr()?;

        let chan_cap = sysprofile::profile().channel_cap;
        let (tx_o_s2m, rx_o_s2m) = mpsc::channel::<Vec<u8>>(chan_cap);
        let (tx_o_m2s, rx_o_m2s) = mpsc::channel::<Vec<u8>>(chan_cap);
        let (o_req_tx, o_req_rx) = mpsc::channel::<netstack::TunnelRequest>(256);
        let (o_addr_tx, o_addr_rx) = mpsc::channel::<AssignedAddr>(16);
        let (o_ready_tx, mut o_ready_rx) = watch::channel(false);

        let outer_cfg = MasqueH2Config {
            identity: Arc::clone(&outer_id),
            endpoints: outer_eps.clone(),
            sni_list: sni_list.clone(),
            fragment: frag_cfg,
            upstream: effective_upstream.clone(),
            data_check,
            insecure: cli.insecure,
            work_dir: work_dir.clone(),
            save_state: true,
        };
        let mut outer_m_task = tokio::spawn(async move {
            let _ = masque_h2::run_h2_session(
                outer_cfg,
                rx_o_s2m,
                tx_o_m2s,
                Some(o_addr_tx),
                Some(o_ready_tx),
                None,
            )
            .await;
        });
        let o_v4 = outer_id.ipv4.clone();
        let o_v6 = (!outer_id.ipv6.trim().is_empty()).then(|| outer_id.ipv6.clone());
        let mut outer_stack_task = tokio::spawn(async move {
            let _ = netstack::run_stack_loop_ext(
                o_v4,
                o_v6,
                1500,
                rx_o_m2s,
                tx_o_s2m,
                o_req_rx,
                Some(o_addr_rx),
                None,
            )
            .await;
        });
        let outer_proxy_mode = UpstreamMode::WireGuard {
            dialer: o_req_tx,
            dns_server: dns_v4,
            has_ipv6: !outer_id.ipv6.trim().is_empty(),
        };
        let mut outer_socks_task = tokio::spawn(async move {
            let _ = socks5::serve_listener(outer_listener, outer_proxy_mode, None).await;
        });

        eprintln!("[alfredcore/mim] waiting for outer MASQUE H2 tunnel to validate...");
        let _ = tokio::time::timeout(Duration::from_secs(20), async {
            while !*o_ready_rx.borrow() {
                if o_ready_rx.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;

        let inner_upstream = UpstreamSocks {
            addr: outer_socks_addr,
            auth: None,
        };
        let inner_id = Arc::new(
            warp::ensure_masque_identity_at(
                &work_dir,
                "masque_inner.json",
                frag_cfg,
                Some(&inner_upstream),
                cli.insecure,
            )
            .await
            .context("failed to enroll inner MASQUE identity via outer tunnel")?,
        );
        let exclude_ip = outer_eps.first().map(|a| a.ip());
        let inner_pinned = match &cli.inner_peer {
            Some(p) => Some(resolve_peer_addr(p, &ip_pref).await?),
            None => None,
        };
        let inner_eps =
            masque::build_masque_candidates(&scan_mode, &ip_pref, true, inner_pinned, exclude_ip);

        let (tx_i_s2m, rx_i_s2m) = mpsc::channel::<Vec<u8>>(chan_cap);
        let (tx_i_m2s, rx_i_m2s) = mpsc::channel::<Vec<u8>>(chan_cap);
        let (i_req_tx, i_req_rx) = mpsc::channel::<netstack::TunnelRequest>(256);
        let (i_addr_tx, i_addr_rx) = mpsc::channel::<AssignedAddr>(16);
        let (i_ready_tx, i_ready_rx) = watch::channel(false);
        let (reconn_tx, reconn_rx) = mpsc::channel::<()>(4);

        let inner_cfg = MasqueH2Config {
            identity: Arc::clone(&inner_id),
            endpoints: inner_eps,
            sni_list,
            fragment: FragmentConfig::disabled(),
            upstream: Some(inner_upstream),
            data_check,
            insecure: cli.insecure,
            work_dir: work_dir.clone(),
            save_state: false,
        };
        let mut inner_m_task = tokio::spawn(async move {
            let _ = masque_h2::run_h2_session(
                inner_cfg,
                rx_i_s2m,
                tx_i_m2s,
                Some(i_addr_tx),
                Some(i_ready_tx),
                Some(reconn_rx),
            )
            .await;
        });
        let i_v4 = inner_id.ipv4.clone();
        let i_v6 = (!inner_id.ipv6.trim().is_empty()).then(|| inner_id.ipv6.clone());
        let st_clone = stats.clone();
        let mut inner_stack_task = tokio::spawn(async move {
            let _ = netstack::run_stack_loop_ext(
                i_v4,
                i_v6,
                1400,
                rx_i_m2s,
                tx_i_s2m,
                i_req_rx,
                Some(i_addr_rx),
                st_clone,
            )
            .await;
        });

        let exit_watcher = exitloc::spawn_exit_watcher(
            i_req_tx.clone(),
            dns_v4,
            i_ready_rx.clone(),
            exit_policy,
            Some(reconn_tx),
            "masque-in-masque",
        );

        let mode = UpstreamMode::WireGuard {
            dialer: i_req_tx,
            dns_server: dns_v4,
            has_ipv6: !inner_id.ipv6.trim().is_empty(),
        };
        let _http2 = spawn_optional_http_proxy(cli.http_proxy.as_deref(), mode.clone(), stats.clone());
        let res = tokio::select! {
            r = socks5::serve_with_ready_and_stats(&cli.bind, mode, None, stats) => r,
            _ = &mut outer_m_task => Err(anyhow!("outer MASQUE task exited")),
            _ = &mut outer_stack_task => Err(anyhow!("outer stack exited")),
            _ = &mut outer_socks_task => Err(anyhow!("outer proxy exited")),
            _ = &mut inner_m_task => Err(anyhow!("inner MASQUE task exited")),
            _ = &mut inner_stack_task => Err(anyhow!("inner stack exited")),
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down MASQUE-in-MASQUE...");
                Ok(())
            }
        };
        exit_watcher.abort();
        outer_m_task.abort();
        outer_stack_task.abort();
        outer_socks_task.abort();
        inner_m_task.abort();
        inner_stack_task.abort();
        if let Some((tx, sup)) = reverse_carrier {
            let _ = tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        }
        return res;
    }

    // -----------------------------------------------------------------------
    // 7. Chain Psiphon setup (`--psiphon`): held mixed listener + supervisor
    // -----------------------------------------------------------------------
    let (tunnel_ready_tx, tunnel_ready_rx) = watch::channel(false);
    let (bound_tx, bound_rx) = oneshot::channel();
    let psiphon_bundle = if cli.psiphon {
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
        let up_url = upstream_socks_url(bind_addr, &cli.bind);
        let opts = build_psiphon_opts(&cli, &work_dir, 0, Some(up_url));
        Some(
            spawn_held_psiphon_stack(
                pbind,
                opts,
                Some(bound_rx),
                Some(tunnel_ready_rx.clone()),
                stats.clone(),
            )
            .await?,
        )
    } else {
        drop(bound_rx);
        None
    };

    // -----------------------------------------------------------------------
    // 8. Primary Tunnel Session (MASQUE H3/H2 OR WireGuard Turbo) + Optional Gool/WoW+NAT64
    // -----------------------------------------------------------------------
    let chan_cap = sysprofile::profile().channel_cap;
    let (tx_stack_to_tun, rx_stack_to_tun) = mpsc::channel::<Vec<u8>>(chan_cap);
    let (tx_tun_to_stack, rx_tun_to_stack) = mpsc::channel::<Vec<u8>>(chan_cap);
    let (req_tx, req_rx) = mpsc::channel::<netstack::TunnelRequest>(256);
    let (addr_tx, addr_rx) = mpsc::channel::<AssignedAddr>(16);
    let (reconn_tx, reconn_rx) = mpsc::channel::<()>(4);

    let (outer_id, outer_mtu, mut outer_tun_task, outer_label): (
        Arc<warp::WarpIdentity>,
        usize,
        tokio::task::JoinHandle<()>,
        &'static str,
    ) = if use_masque {
        let id = Arc::new(
            warp::ensure_masque_identity_at(
                &work_dir,
                "masque.json",
                frag_cfg,
                effective_upstream.as_ref(),
                cli.insecure,
            )
            .await
            .context("failed to initialize MASQUE identity")?,
        );
        let sni_list =
            tls_util::parse_masque_sni_list(&cli.masque_sni, state.last_masque_sni.as_deref());
        let pinned = match &cli.peer {
            Some(p) => Some(resolve_peer_addr(p, &ip_pref).await?),
            None => state
                .last_masque_endpoint
                .as_deref()
                .and_then(|s| s.parse().ok()),
        };
        let h2_eps = masque::build_masque_candidates(&scan_mode, &ip_pref, true, pinned, None);
        let h3_eps = masque::build_masque_candidates(&scan_mode, &ip_pref, false, pinned, None);

        if force_h2 {
            let eff_mtu = if cli.mtu == 1280 {
                1500
            } else {
                cli.mtu.clamp(576, 1500)
            };
            let h2_cfg = MasqueH2Config {
                identity: Arc::clone(&id),
                endpoints: h2_eps,
                sni_list,
                fragment: frag_cfg,
                upstream: effective_upstream.clone(),
                data_check,
                insecure: cli.insecure,
                work_dir: work_dir.clone(),
                save_state: true,
            };
            let rtx = if cli.wow {
                None
            } else {
                Some(reconn_rx)
            };
            let ready_sender = tunnel_ready_tx.clone();
            let task = tokio::spawn(async move {
                if let Err(err) = masque_h2::run_h2_session(
                    h2_cfg,
                    rx_stack_to_tun,
                    tx_tun_to_stack,
                    Some(addr_tx),
                    Some(ready_sender),
                    rtx,
                )
                .await
                {
                    eprintln!("[alfredcore/masque-h2] stopped: {err:#}");
                }
            });
            (id, eff_mtu, task, "masque-h2")
        } else {
            // Keep H3 tunnel MTU <= 1220 by default so inner IP packets + 2B H3 context ID
            // always fit inside QUIC DATAGRAM frames (1350B initial / 1280B fallback path MTU).
            let eff_mtu = if cli.mtu == 1280 {
                1220
            } else {
                cli.mtu.clamp(576, 1280)
            };
            let h3_cfg = MasqueH3Config {
                identity: Arc::clone(&id),
                endpoints: h3_eps,
                sni_list,
                opener,
                obfs,
                data_check,
                insecure: cli.insecure,
                work_dir: work_dir.clone(),
                save_state: true,
                fallback_to_h2: !force_h3_only,
                h2_endpoints: h2_eps,
                fragment: frag_cfg,
            };
            let rtx = if cli.wow {
                None
            } else {
                Some(reconn_rx)
            };
            let ready_sender = tunnel_ready_tx.clone();
            let task = tokio::spawn(async move {
                if let Err(err) = masque_h3::run_h3_session(
                    h3_cfg,
                    rx_stack_to_tun,
                    tx_tun_to_stack,
                    Some(addr_tx),
                    Some(ready_sender),
                    rtx,
                )
                .await
                {
                    eprintln!("[alfredcore/masque-h3] stopped: {err:#}");
                }
            });
            (id, eff_mtu, task, "masque-h3")
        }
    } else {
        let id = Arc::new(
            warp::ensure_identity_opts(
                &work_dir,
                "wg.json",
                frag_cfg,
                effective_upstream.as_ref(),
                cli.insecure,
            )
            .await
            .context("failed to initialize WARP WireGuard identity")?,
        );
        let cached_ep: Option<SocketAddr> = state
            .last_endpoint
            .as_deref()
            .and_then(|s| s.parse::<SocketAddr>().ok())
            .filter(|a| a.port() != 443);
        let endpoint_list = if let Some(peer) = &cli.peer {
            match resolve_peer_addr(peer, &ip_pref).await {
                Ok(addr) if addr.port() == 443 => {
                    eprintln!("[alfredcore] ignoring port 443 ({peer}) for WireGuard; racing UDP endpoints");
                    scanner::build_candidates_for_ip(&scan_mode, &ip_pref, cached_ep)
                }
                Ok(addr) => scanner::merge_with_fallbacks(addr, &[]),
                Err(_) => scanner::build_candidates_for_ip(&scan_mode, &ip_pref, cached_ep),
            }
        } else {
            scanner::build_candidates_for_ip(&scan_mode, &ip_pref, cached_ep)
        };
        let eff_mtu = cli.mtu.clamp(576, 1420);
        let wd = work_dir.clone();
        let pr = proto.clone();
        let rtx = if cli.wow { None } else { Some(reconn_rx) };
        let ready_sender = tunnel_ready_tx.clone();
        let id_c = Arc::clone(&id);
        let task = tokio::spawn(async move {
            if let Err(err) = wg_udp::run_udp_session_ext(
                id_c,
                endpoint_list,
                obfs,
                wd,
                pr,
                rx_stack_to_tun,
                tx_tun_to_stack,
                Some(ready_sender),
                rtx,
                data_check,
            )
            .await
            {
                eprintln!("[alfredcore/wg] session stopped: {err:#}");
            }
        });
        drop(addr_tx);
        (id, eff_mtu, task, "wireguard")
    };

    // Enable IPv6 on outer stack whenever identity has IPv6 (essential for NAT64 in `--wow`/`--gool`!)
    let outer_has_v6 = !outer_id.ipv6.trim().is_empty()
        && (cli.wow || !ip_pref.eq_ignore_ascii_case("v4"));
    let outer_v6 = outer_has_v6.then(|| outer_id.ipv6.clone());
    let outer_v4 = outer_id.ipv4.clone();
    let stack_stats = if cli.wow { None } else { stats.clone() };
    let mut outer_stack_task = tokio::spawn(async move {
        if let Err(err) = netstack::run_stack_loop_ext(
            outer_v4,
            outer_v6,
            outer_mtu,
            rx_tun_to_stack,
            tx_stack_to_tun,
            req_rx,
            Some(addr_rx),
            stack_stats,
        )
        .await
        {
            eprintln!("[alfredcore/netstack] stopped: {err:#}");
        }
    });

    // -----------------------------------------------------------------------
    // 9. Double-Hop Mode: Gool (WG-in-MASQUE+NAT64) OR Classic WARP-in-WARP (WG-in-WG+NAT64)
    // -----------------------------------------------------------------------
    if cli.wow {
        // Wait briefly for outer tunnel to validate before probing NAT64 / registering inner key
        let mut wait_outer = tunnel_ready_rx.clone();
        eprintln!("[alfredcore/gool] waiting for outer {outer_label} tunnel...");
        let _ = tokio::time::timeout(Duration::from_secs(15), async {
            while !*wait_outer.borrow() {
                if wait_outer.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;

        // If wg_inner.json doesn't exist yet, register it THROUGH our live outer tunnel first
        // (avoids back-to-back same-IP WARP registration throttling and works behind local DPI),
        // falling back to direct registration only if outer proxy registration fails.
        let inner_id = match warp::WarpIdentity::load_named(&work_dir, "wg_inner.json") {
            Some(existing) => Arc::new(existing),
            None => {
                let tmp_l = TcpListener::bind("127.0.0.1:0").await?;
                let tmp_addr = tmp_l.local_addr()?;
                let tmp_mode = UpstreamMode::WireGuard {
                    dialer: req_tx.clone(),
                    dns_server: dns_v4,
                    has_ipv6: outer_has_v6,
                };
                let tmp_srv = tokio::spawn(async move {
                    let _ = socks5::serve_listener(tmp_l, tmp_mode, None).await;
                });
                let via_outer = UpstreamSocks {
                    addr: tmp_addr,
                    auth: None,
                };
                let via_res = warp::ensure_identity_opts(
                    &work_dir,
                    "wg_inner.json",
                    FragmentConfig::disabled(),
                    Some(&via_outer),
                    cli.insecure,
                )
                .await;
                tmp_srv.abort();
                match via_res {
                    Ok(id) => Arc::new(id),
                    Err(_) => Arc::new(
                        warp::ensure_identity_opts(
                            &work_dir,
                            "wg_inner.json",
                            frag_cfg,
                            effective_upstream.as_ref(),
                            cli.insecure,
                        )
                        .await
                        .context("failed to register inner WARP identity for --wow/--gool")?,
                    ),
                }
            }
        };

        // Probe European/US public NAT64 gateways over outer IPv6 if enabled!
        let nat64_prefixes = if outer_has_v6 && nat64_setting != Nat64Setting::Off {
            let candidates = nat64_setting.candidates(exit_policy.as_ref());
            if !candidates.is_empty() {
                eprintln!(
                    "[alfredcore/nat64] probing {} IPv6 NAT64 exit gateways over outer {outer_label}...",
                    candidates.len()
                );
                let live = nat64::probe_reachable_nat64(&req_tx, candidates).await;
                if live.is_empty() {
                    eprintln!("[alfredcore/nat64] no public NAT64 answered; falling back to direct inner WARP");
                } else {
                    eprintln!(
                        "[alfredcore/nat64] reachable NAT64 gateways: {}",
                        live.iter()
                            .map(|p| p.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                live
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let pinned_inner = match &cli.inner_peer {
            Some(p) => resolve_peer_addr(p, "v4").await.ok(),
            None => None,
        };
        let allow_direct_fb = matches!(nat64_setting, Nat64Setting::Auto | Nat64Setting::Off);
        let inner_routes = wow::build_inner_routes(pinned_inner, &nat64_prefixes, allow_direct_fb);
        let inner_mtu = (((outer_mtu.saturating_sub(68)) / 16) * 16).clamp(576, 1340);

        let (udp_tx, udp_rx) = oneshot::channel();
        req_tx
            .send(netstack::TunnelRequest::OpenUdpLarge { reply: udp_tx })
            .await
            .map_err(|_| anyhow!("outer netstack failed to accept OpenUdpLarge"))?;
        let outer_udp = tokio::time::timeout(Duration::from_secs(5), udp_rx)
            .await
            .map_err(|_| anyhow!("timeout opening outer UDP relay"))??
            .map_err(|e| anyhow!("outer UDP relay error: {e:#}"))?;

        let (tx_i_s2w, rx_i_s2w) = mpsc::channel::<Vec<u8>>(chan_cap);
        let (tx_i_w2s, rx_i_w2s) = mpsc::channel::<Vec<u8>>(chan_cap);
        let (inner_req_tx, inner_req_rx) = mpsc::channel::<netstack::TunnelRequest>(256);
        let (inner_ready_tx, inner_ready_rx) = watch::channel(false);
        let (inner_reconn_tx, inner_reconn_rx) = mpsc::channel::<()>(4);

        let inner_v4 = inner_id.ipv4.clone();
        let inner_v6 = (!inner_id.ipv6.trim().is_empty()).then(|| inner_id.ipv6.clone());
        let inner_has_v6 = inner_v6.is_some();
        let mut inner_wg_task = tokio::spawn(async move {
            if let Err(err) = wow::run_inner_wg_with_routes(
                inner_id,
                inner_routes,
                outer_udp,
                rx_i_s2w,
                tx_i_w2s,
                tunnel_ready_rx,
                Some(inner_ready_tx),
                Some(inner_reconn_rx),
            )
            .await
            {
                eprintln!("[alfredcore/gool] inner WireGuard stopped: {err:#}");
            }
        });
        let st_c = stats.clone();
        let mut inner_stack_task = tokio::spawn(async move {
            if let Err(err) = netstack::run_stack_loop_ext(
                inner_v4,
                inner_v6,
                inner_mtu,
                rx_i_w2s,
                tx_i_s2w,
                inner_req_rx,
                None,
                st_c,
            )
            .await
            {
                eprintln!("[alfredcore/gool-stack] stopped: {err:#}");
            }
        });

        let exit_watcher = exitloc::spawn_exit_watcher(
            inner_req_tx.clone(),
            dns_v4,
            inner_ready_rx,
            exit_policy,
            Some(inner_reconn_tx),
            "gool/wow",
        );

        let mode = UpstreamMode::WireGuard {
            dialer: inner_req_tx,
            dns_server: dns_v4,
            has_ipv6: inner_has_v6,
        };
        let _http2 = spawn_optional_http_proxy(cli.http_proxy.as_deref(), mode.clone(), stats.clone());
        let exit_code: Result<()> = tokio::select! {
            res = socks5::serve_with_ready_and_stats(&cli.bind, mode, Some(bound_tx), stats) => res,
            _ = &mut outer_tun_task => Err(anyhow!("outer {outer_label} task exited")),
            _ = &mut outer_stack_task => Err(anyhow!("outer netstack exited")),
            _ = &mut inner_wg_task => Err(anyhow!("inner WireGuard task exited")),
            _ = &mut inner_stack_task => Err(anyhow!("inner netstack exited")),
            _ = shutdown_signal() => {
                eprintln!("[alfredcore] shutting down...");
                Ok(())
            }
        };
        drop(req_tx);
        exit_watcher.abort();
        outer_tun_task.abort();
        outer_stack_task.abort();
        inner_wg_task.abort();
        inner_stack_task.abort();
        if let Some((tx, sup, ptask)) = psiphon_bundle {
            ptask.abort();
            let _ = tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        }
        if let Some((tx, sup)) = reverse_carrier {
            let _ = tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
        }
        return exit_code;
    }

    // -----------------------------------------------------------------------
    // 10. Single-hop serving (MASQUE H3/H2 or WireGuard Turbo) + Exit Watcher + Optional Psiphon Chain
    // -----------------------------------------------------------------------
    let exit_watcher = exitloc::spawn_exit_watcher(
        req_tx.clone(),
        dns_v4,
        tunnel_ready_rx,
        exit_policy,
        Some(reconn_tx),
        outer_label,
    );

    let mode = UpstreamMode::WireGuard {
        dialer: req_tx,
        dns_server: dns_v4,
        has_ipv6: outer_has_v6,
    };
    let _http2 = spawn_optional_http_proxy(cli.http_proxy.as_deref(), mode.clone(), stats.clone());
    let exit_code: Result<()> = tokio::select! {
        res = socks5::serve_with_ready_and_stats(&cli.bind, mode, Some(bound_tx), stats) => {
            if let Err(ref err) = res {
                eprintln!("[alfredcore] listener error: {err:#}");
            }
            res
        }
        _ = &mut outer_tun_task => {
            eprintln!("[alfredcore] {outer_label} task exited unexpectedly");
            Err(anyhow!("{outer_label} task exited"))
        }
        _ = &mut outer_stack_task => {
            eprintln!("[alfredcore/netstack] task exited unexpectedly");
            Err(anyhow!("netstack task exited"))
        }
        _ = shutdown_signal() => {
            eprintln!("[alfredcore] shutting down...");
            Ok(())
        }
    };

    exit_watcher.abort();
    outer_tun_task.abort();
    outer_stack_task.abort();
    if let Some((tx, sup, ptask)) = psiphon_bundle {
        ptask.abort();
        let _ = tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(3), sup).await;
    }
    if let Some((tx, sup)) = reverse_carrier {
        let _ = tx.send(true);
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
            masque_cert_pem: String::new(),
            masque_key_pem: String::new(),
            masque_cert_issued_at: 0,
            masque_endpoint_pub_key: String::new(),
        }
    }

    #[test]
    fn wireguard_and_singbox_exports_are_valid() {
        let id = sample_id();
        let conf = format_wireguard_conf(
            &id,
            "162.159.192.1:2408",
            1280,
            Ipv4Addr::new(1, 1, 1, 1),
        );
        assert!(conf.contains("PrivateKey = AAAA"));
        assert!(conf.contains("Address = 172.16.0.2/32, 2606:4700:110::2/128"));
        assert!(conf.contains("# reserved = [10, 20, 30]"));
        assert!(conf.contains("Endpoint = 162.159.192.1:2408"));

        let sb = format_singbox_export(&id, "127.0.0.1:10808", "162.159.192.1:2408", 1280).unwrap();
        let val: serde_json::Value = serde_json::from_str(&sb).unwrap();
        assert_eq!(val["alfredcore_socks_outbound"]["server_port"], 10808);
        assert_eq!(
            val["native_wireguard_endpoint"]["peers"][0]["reserved"],
            serde_json::json!([10, 20, 30])
        );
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
