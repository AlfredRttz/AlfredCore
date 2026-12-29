//! Hardened, region-reliable Psiphon supervisor for Android (Threat APK), Termux, Linux, Windows, and macOS.
//!
//! Key fixes over v0.9.13:
//! - Includes official `RemoteServerListURLs` (Base64) + `RemoteServerListSignaturePublicKey`,
//!   so requesting ANY country (`--psiphon-region DE/NL/GB/US/JP/SG/CA/...`) fetches fresh regional
//!   servers even when `--psiphon-server-entries` is omitted or stale!
//! - Disables dead `Inproxy` WebRTC brokers (`InproxyTunnelProtocolPreferProbability: 0.0`) and
//!   restricts chained sessions to TCP-only protocols + `DisableTactics: true` (since SOCKS5
//!   `UpstreamProxyURL` cannot carry QUIC/UDP).
//! - Properly implements `--psiphon-mode auto|cdn|direct`, `--psiphon-config` (JSON5 overlay),
//!   and `--psiphon-cdn-ips` / `--psiphon-cdn-sni` / `--psiphon-cdn-sets`.
//! - Tracks region changes in `CoreState` and automatically sets `DisableReplay: true` when switching
//!   countries so cached servers from another country never stall connection.
//! - Parses `ListeningSocksProxyPort`, `Tunnels`, `AvailableEgressRegions`, and `ConnectedServer` notices
//!   and publishes the live internal port to our held mixed SOCKS5+HTTP listener (zero `EADDRINUSE` races!).
//! - Smart Termux/Android/Linux CA store detection (`$PREFIX/etc/tls/cert.pem`, never clobbers user env).

use crate::config::CoreState;
use crate::exitloc;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use flate2::read::ZlibDecoder;
use serde_json::{json, Map, Value};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::{oneshot, watch};

const PSIPHON_PID_FILE: &str = "psiphon.pid";
const DEFAULT_PROPAGATION_ID: &str = "FFFFFFFFFFFFFFFF";
const DEFAULT_SPONSOR_ID: &str = "FFFFFFFFFFFFFFFF";
const DEFAULT_REMOTE_SERVER_LIST_URL: &str =
    "https://s3.amazonaws.com//psiphon/web/mjr4-p23r-puwl/server_list_compressed";
const DEFAULT_REMOTE_LIST_SIG_KEY: &str = concat!(
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH",
    "5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5",
    "OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42Kcot",
    "LFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6",
    "/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7G",
    "stZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1O",
    "geF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8",
    "u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz",
    "31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xal",
    "KxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=",
);

// Official upstream Psiphon-Labs/psiphon-tunnel-core protocol identifiers (verified against protocol.go).
const FAST_TCP_PROTOS: &[&str] = &[
    "TLS-OSSH",
    "OSSH",
    "SSH",
    "SHADOWSOCKS-OSSH",
];

const CDN_PROTOS_ALL: &[&str] = &[
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
];

const CDN_PROTOS_TCP: &[&str] = &[
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
];

const NON_INPROXY_ALL: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "SHADOWSOCKS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "QUIC-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
];

const CHAINED_TCP_PROTOS: &[&str] = &[
    "SSH",
    "OSSH",
    "TLS-OSSH",
    "SHADOWSOCKS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-SESSION-TICKET-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
];

#[cfg(unix)]
extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

#[cfg(any(target_os = "linux", target_os = "android"))]
extern "C" {
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
    fn getppid() -> i32;
}

#[cfg(unix)]
const SIGTERM: i32 = 15;
#[cfg(unix)]
const SIGKILL: i32 = 9;
#[cfg(any(target_os = "linux", target_os = "android"))]
const PR_SET_PDEATHSIG: i32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsiphonShape {
    Auto,
    Cdn,
    Direct,
}

impl PsiphonShape {
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "cdn" | "fronted" => Self::Cdn,
            "direct" | "plain" | "unfronted" => Self::Direct,
            _ => Self::Auto,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PsiphonOptions {
    pub work_dir: PathBuf,
    /// When `0`, Psiphon picks an ephemeral loopback port and reports it via `ListeningSocksProxyPort`.
    pub socks_port: u16,
    pub upstream_socks: Option<String>,
    pub region: Option<String>,
    pub mode: PsiphonShape,
    pub entries_path: Option<PathBuf>,
    pub custom_config: Option<PathBuf>,
    pub cdn_ips: Option<String>,
    pub cdn_sni: Option<String>,
    pub cdn_sets: Option<String>,
    pub custom_dns: Option<String>,
}

fn write_file_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Normalize an ISO 3166-1 alpha-2 country code (e.g. "de" -> Some("DE"), "AUTO" -> None).
pub fn normalize_region(raw: Option<&str>) -> Option<String> {
    let r = raw?.trim();
    if r.is_empty() || r.eq_ignore_ascii_case("AUTO") || r.eq_ignore_ascii_case("ALL") {
        return None;
    }
    let up = r.to_ascii_uppercase();
    if up.len() == 2 && up.bytes().all(|b| b.is_ascii_alphabetic()) {
        Some(up)
    } else {
        eprintln!(
            "[alfredcore/psiphon] warning: ignoring invalid --psiphon-region '{r}' (expected 2-letter ISO code like DE, NL, GB, US, JP)"
        );
        None
    }
}

/// Terminate any orphaned process previously recorded in `work_dir/<pid_file>`.
pub fn cleanup_stale_pid_file(work_dir: &Path, pid_file: &str, needle: &str) {
    let pid_path = work_dir.join(pid_file);
    let Ok(raw) = std::fs::read_to_string(&pid_path) else {
        return;
    };
    let _ = std::fs::remove_file(&pid_path);
    let Ok(pid) = raw.trim().parse::<i32>() else {
        return;
    };
    if pid <= 1 || pid == std::process::id() as i32 {
        return;
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let cmdline_path = format!("/proc/{pid}/cmdline");
        let Ok(cmd) = std::fs::read_to_string(&cmdline_path) else {
            return;
        };
        if !cmd.to_ascii_lowercase().contains(&needle.to_ascii_lowercase()) {
            return;
        }
        eprintln!("[alfredcore] reaping stale {needle} pid={pid}");
        unsafe {
            let _ = kill(pid, SIGTERM);
        }
        for _ in 0..24 {
            if !Path::new(&cmdline_path).exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        unsafe {
            let _ = kill(pid, SIGKILL);
        }
        for _ in 0..10 {
            if !Path::new(&cmdline_path).exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = (pid, needle);
    }
}

pub fn cleanup_stale_psiphon(work_dir: &Path) {
    cleanup_stale_pid_file(work_dir, PSIPHON_PID_FILE, "psiphon");
}

pub fn clear_psiphon_pid(work_dir: &Path, expected_pid: Option<u32>) {
    let pid_path = work_dir.join(PSIPHON_PID_FILE);
    if let Some(pid) = expected_pid {
        if let Ok(raw) = std::fs::read_to_string(&pid_path) {
            if raw.trim().parse::<u32>().ok() == Some(pid) {
                let _ = std::fs::remove_file(&pid_path);
            }
        }
    }
}

/// Self-heal a corrupted or poisoned Psiphon BoltDB datastore without touching `psiphon-servers.txt`.
pub fn reset_psiphon_datastore(work_dir: &Path) {
    let state_dir = work_dir.join("psiphon");
    for name in ["psiphon.boltdb", "psiphon.boltdb.lock"] {
        let p = state_dir.join(name);
        if p.exists() {
            let _ = std::fs::remove_file(&p);
        }
    }
    if let Ok(entries) = std::fs::read_dir(&state_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("boltdb")
                || path.extension().and_then(|e| e.to_str()) == Some("lock")
            {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    eprintln!(
        "[alfredcore/psiphon] reset stale datastore in {} for clean reconnect",
        state_dir.display()
    );
}

/// Parsed diagnostic event from Psiphon's JSON notice stream.
#[derive(Debug, Clone)]
pub enum PsiphonNotice {
    ListeningSocksPort(u16),
    Tunnels(u64),
    AvailableRegions(Vec<String>),
    ConnectedServer { ip: String, region: String, protocol: String },
    NoViableServers,
    Error(String),
}

/// Parse one line of Psiphon's JSON diagnostic output.
pub fn parse_notice_line(line: &str) -> Option<PsiphonNotice> {
    let trimmed = line.trim();
    if !trimmed.starts_with('{') {
        if is_no_matching_server_notice(trimmed) {
            return Some(PsiphonNotice::NoViableServers);
        }
        return None;
    }
    let v: Value = serde_json::from_str(trimmed).ok()?;
    let ntype = v.get("noticeType").and_then(|x| x.as_str())?;
    let data = v.get("data").unwrap_or(&Value::Null);
    match ntype {
        "ListeningSocksProxyPort" => {
            let port = data.get("port")?.as_u64()? as u16;
            Some(PsiphonNotice::ListeningSocksPort(port))
        }
        "Tunnels" => {
            let cnt = data.get("count")?.as_u64()?;
            Some(PsiphonNotice::Tunnels(cnt))
        }
        "AvailableEgressRegions" => {
            let list = data
                .get("regions")?
                .as_array()?
                .iter()
                .filter_map(|r| r.as_str().map(|s| s.to_ascii_uppercase()))
                .collect::<Vec<_>>();
            Some(PsiphonNotice::AvailableRegions(list))
        }
        "ConnectedServer" => {
            let ip = data
                .get("ipAddress")
                .and_then(|x| x.as_str())
                .unwrap_or("?")
                .to_string();
            let region = data
                .get("region")
                .and_then(|x| x.as_str())
                .unwrap_or("?")
                .to_string();
            let protocol = data
                .get("protocol")
                .and_then(|x| x.as_str())
                .unwrap_or("?")
                .to_string();
            Some(PsiphonNotice::ConnectedServer {
                ip,
                region,
                protocol,
            })
        }
        "Alert" | "Error" | "InternalError" | "Warning" => {
            let msg = data
                .get("message")
                .and_then(|x| x.as_str())
                .unwrap_or_default();
            if is_no_matching_server_notice(msg) {
                return Some(PsiphonNotice::NoViableServers);
            }
            if is_harmless_notice(msg) {
                return None;
            }
            if !msg.is_empty() {
                Some(PsiphonNotice::Error(msg.to_string()))
            } else {
                None
            }
        }
        _ => {
            if is_no_matching_server_notice(trimmed) {
                Some(PsiphonNotice::NoViableServers)
            } else {
                None
            }
        }
    }
}

fn is_harmless_notice(msg: &str) -> bool {
    msg.contains("DSL fetch failed")
        || msg.contains("no broker specs")
        || msg.contains("tactics request aborted: no capable servers")
}

pub fn parse_tunnel_count_notice(line: &str) -> Option<u64> {
    match parse_notice_line(line) {
        Some(PsiphonNotice::Tunnels(c)) => Some(c),
        _ => None,
    }
}

pub fn is_no_matching_server_notice(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("no viable")
        || lower.contains("no matching server")
        || lower.contains("available server entries: 0")
        || lower.contains("candidate servers: 0")
}

pub async fn graceful_stop_child(child: &mut Child, work_dir: &Path) {
    let pid = child.id();
    #[cfg(unix)]
    if let Some(p) = pid {
        unsafe {
            let _ = kill(p as i32, SIGTERM);
        }
        if tokio::time::timeout(Duration::from_millis(1200), child.wait())
            .await
            .is_ok()
        {
            clear_psiphon_pid(work_dir, pid);
            return;
        }
    }
    let _ = child.kill().await;
    let _ = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
    clear_psiphon_pid(work_dir, pid);
}

/// Unpack a zlib-compressed Psiphon server list (`.dat`) into plain entries (`.txt`).
pub fn prepare_server_entries(src: &Path, work_dir: &Path) -> Result<PathBuf> {
    let raw = std::fs::read(src).with_context(|| format!("read {}", src.display()))?;
    let out = work_dir.join("psiphon-servers.txt");

    let mut decoder = ZlibDecoder::new(raw.as_slice());
    let mut unpacked = String::new();
    let entries = if decoder.read_to_string(&mut unpacked).is_ok() {
        let v: Value = serde_json::from_str(&unpacked)
            .context("invalid JSON inside zlib psiphon_servers.dat")?;
        v.get("data")
            .and_then(|d| d.as_str())
            .ok_or_else(|| anyhow!("missing 'data' field in psiphon_servers.dat"))?
            .to_string()
    } else {
        String::from_utf8(raw).context("server entries file is neither zlib JSON nor UTF-8 text")?
    };

    let normalized = entries.replace("\r\n", "\n");
    let trimmed = normalized.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("Psiphon server entries list is empty"));
    }
    let line_count = trimmed.lines().filter(|l| !l.trim().is_empty()).count();
    let mut final_text = String::with_capacity(trimmed.len() + 1);
    final_text.push_str(trimmed);
    final_text.push('\n');

    let same_content = std::fs::read_to_string(&out)
        .map(|existing| existing == final_text)
        .unwrap_or(false);
    if !same_content {
        write_file_atomic(&out, final_text.as_bytes())?;
    }
    eprintln!(
        "[alfredcore/psiphon] prepared {line_count} server entries -> {}",
        out.display()
    );
    Ok(out)
}

fn strip_json_comments(text: &str) -> Result<Value> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut in_str = false;
    let mut esc = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if esc {
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => {
                in_str = true;
                out.push(c);
            }
            '/' if chars.peek() == Some(&'/') => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut prev = '\0';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
                out.push(' ');
            }
            _ => out.push(c),
        }
    }
    serde_json::from_str(&out).context("failed to parse Psiphon JSON/JSON5 overlay config")
}

fn split_list(raw: &str) -> Vec<String> {
    raw.split([' ', '\t', '\n', '\r', ',', ';'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn client_platform() -> &'static str {
    if cfg!(target_os = "android") {
        "Android"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else if cfg!(target_os = "macos") {
        "macOS"
    } else {
        "Linux"
    }
}

/// Detect the right TLS CA store for Go's `psiphon-tunnel-core` without breaking Termux or Android 14+.
fn detect_ca_store_env() -> Option<(&'static str, String)> {
    if std::env::var_os("SSL_CERT_FILE").is_some() || std::env::var_os("SSL_CERT_DIR").is_some() {
        return None;
    }
    let mut files = Vec::new();
    if let Some(prefix) = std::env::var_os("PREFIX") {
        files.push(PathBuf::from(prefix).join("etc/tls/cert.pem"));
    }
    for path in [
        "/data/data/com.termux/files/usr/etc/tls/cert.pem",
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        files.push(PathBuf::from(path));
    }
    if let Some(found) = files.into_iter().find(|p| p.is_file()) {
        return Some(("SSL_CERT_FILE", found.to_string_lossy().into_owned()));
    }
    let dirs: Vec<&str> = [
        "/apex/com.android.conscrypt/cacerts",
        "/system/etc/security/cacerts",
    ]
    .into_iter()
    .filter(|d| Path::new(d).is_dir())
    .collect();
    if dirs.is_empty() {
        None
    } else {
        Some(("SSL_CERT_DIR", dirs.join(":")))
    }
}

pub fn find_psiphon_bin() -> Result<String> {
    if let Ok(bin) =
        std::env::var("ALFRED_PSIPHON_BIN").or_else(|_| std::env::var("AETHER_PSIPHON_BIN"))
    {
        if !bin.trim().is_empty() && Path::new(bin.trim()).is_file() {
            return Ok(bin.trim().to_string());
        }
    }
    if let Ok(native_dir) = std::env::var("ALFRED_NATIVE_LIB_DIR")
        .or_else(|_| std::env::var("AETHER_NATIVE_LIB_DIR"))
    {
        let dir = PathBuf::from(native_dir.trim());
        if !native_dir.trim().is_empty() {
            for name in [
                "libpsiphon-tunnel-core.so",
                "libpsiphon.so",
                "psiphon-tunnel-core",
            ] {
                let p = dir.join(name);
                if p.is_file() {
                    return Ok(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    let candidates: &[&str] = if cfg!(target_os = "windows") {
        &["psiphon-tunnel-core.exe", "psiphon.exe", "psiphon-tunnel-core"]
    } else {
        &[
            "psiphon-tunnel-core",
            "psiphon",
            "libpsiphon-tunnel-core.so",
            "libpsiphon.so",
        ]
    };

    let mut search_dirs = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            search_dirs.push(dir.to_path_buf());
            search_dirs.push(dir.join("pt"));
        }
    }
    if let Some(prefix) = std::env::var_os("PREFIX") {
        let p = PathBuf::from(prefix);
        search_dirs.push(p.join("bin/pt"));
        search_dirs.push(p.join("bin"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        search_dirs.extend(std::env::split_paths(&path_var));
    }

    for dir in search_dirs {
        for name in candidates {
            let p = dir.join(name);
            if p.is_file() {
                return Ok(p.to_string_lossy().into_owned());
            }
        }
    }
    Err(anyhow!(
        "psiphon-tunnel-core not found; install via install-termux.sh, place it in ./pt/ beside alfredcore, or set ALFRED_PSIPHON_BIN"
    ))
}

/// Build the complete Psiphon JSON config with remote server list, region, TCP-safe chaining,
/// CDN fronting, DNS resolvers, and optional JSON5 user overlay.
pub fn build_psiphon_config(
    opts: &PsiphonOptions,
    state_dir: &Path,
    force_disable_replay: bool,
) -> Result<Value> {
    let mut map = Map::new();

    let prop_id = std::env::var("ALFRED_PSIPHON_PROPAGATION_CHANNEL_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PROPAGATION_ID.to_string());
    let sponsor_id = std::env::var("ALFRED_PSIPHON_SPONSOR_ID")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_SPONSOR_ID.to_string());
    let list_url = std::env::var("ALFRED_PSIPHON_SERVER_LIST")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_REMOTE_SERVER_LIST_URL.to_string());

    map.insert("PropagationChannelId".into(), json!(prop_id));
    map.insert("SponsorId".into(), json!(sponsor_id));
    map.insert("ClientPlatform".into(), json!(client_platform()));
    map.insert("ClientVersion".into(), json!("1"));

    // Always supply RemoteServerListURLs + SignaturePublicKey so Psiphon can fetch
    // fresh regional servers for ANY requested EgressRegion!
    map.insert(
        "RemoteServerListURLs".into(),
        json!([{ "URL": B64.encode(list_url.as_bytes()) }]),
    );
    map.insert(
        "RemoteServerListSignaturePublicKey".into(),
        json!(DEFAULT_REMOTE_LIST_SIG_KEY),
    );

    // Disable dead/unreliable Inproxy WebRTC broker attempts
    map.insert("InproxyTunnelProtocolPreferProbability".into(), json!(0.0));
    map.insert("InproxyTunnelProtocolSelectionProbability".into(), json!(0.0));

    // DNS fallback servers
    let mut dns_list: Vec<String> = Vec::with_capacity(5);
    if let Some(d) = opts.custom_dns.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        dns_list.push(d.to_string());
    }
    for s in ["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"] {
        if !dns_list.iter().any(|x| x == s) {
            dns_list.push(s.to_string());
        }
    }
    map.insert("DNSResolverAlternateServers".into(), json!(dns_list));

    // Optional custom CDN fronting parameters (only emit when user explicitly supplies them)
    let cdn_ips = opts
        .cdn_ips
        .as_deref()
        .map(split_list)
        .unwrap_or_default();
    let cdn_sni = opts
        .cdn_sni
        .as_deref()
        .map(split_list)
        .unwrap_or_default();
    let cdn_sets = opts
        .cdn_sets
        .as_deref()
        .map(split_list)
        .unwrap_or_default();
    if !cdn_ips.is_empty() {
        let mut spec = Map::new();
        spec.insert("IPCandidates".into(), json!(cdn_ips));
        if !cdn_sni.is_empty() {
            spec.insert("SNIServerNames".into(), json!(cdn_sni));
        }
        map.insert("FrontedMeekCDNScanSpec".into(), Value::Object(spec));
    }
    if !cdn_sets.is_empty() {
        map.insert("FrontedMeekCDNScanUseBuiltInSpec".into(), json!(true));
        map.insert("FrontedMeekCDNScanBuiltInSets".into(), json!(cdn_sets));
    }

    // Protocol selection: NEVER offer QUIC/INPROXY over a TCP-only SOCKS5 upstream!
    // In chained Auto mode, use Psiphon's native InitialLimitTunnelProtocols to prefer fast
    // direct-SSH/OSSH/TLS-OSSH/SS protocols for the first 8 candidates before seamlessly widening to MEEK!
    let is_chained = opts.upstream_socks.is_some();
    match (is_chained, opts.mode) {
        (true, PsiphonShape::Cdn) => {
            map.insert("LimitTunnelProtocols".into(), json!(CDN_PROTOS_TCP));
            map.insert("DisableTactics".into(), json!(true));
        }
        (true, PsiphonShape::Direct) => {
            let direct_tcp: Vec<&str> = CHAINED_TCP_PROTOS
                .iter()
                .copied()
                .filter(|p| !p.starts_with("FRONTED"))
                .collect();
            map.insert("LimitTunnelProtocols".into(), json!(direct_tcp));
            map.insert("DisableTactics".into(), json!(true));
        }
        (true, PsiphonShape::Auto) => {
            map.insert("InitialLimitTunnelProtocols".into(), json!(FAST_TCP_PROTOS));
            map.insert("InitialLimitTunnelProtocolsCandidateCount".into(), json!(8));
            map.insert("LimitTunnelProtocols".into(), json!(CHAINED_TCP_PROTOS));
            map.insert("DisableTactics".into(), json!(true));
        }
        (false, PsiphonShape::Cdn) => {
            map.insert("LimitTunnelProtocols".into(), json!(CDN_PROTOS_ALL));
            map.insert("DisableTactics".into(), json!(true));
        }
        (false, PsiphonShape::Direct) => {
            let direct_all: Vec<&str> = NON_INPROXY_ALL
                .iter()
                .copied()
                .filter(|p| !p.starts_with("FRONTED"))
                .collect();
            map.insert("LimitTunnelProtocols".into(), json!(direct_all));
            map.insert("DisableTactics".into(), json!(true));
        }
        (false, PsiphonShape::Auto) => {
            map.insert("LimitTunnelProtocols".into(), json!(NON_INPROXY_ALL));
        }
    }

    // Optional user JSON/JSON5 overlay config (from --psiphon-config or ALFRED_PSIPHON_CONFIG / AETHER_PSIPHON_CONFIG)
    let overlay_path = opts.custom_config.clone().or_else(|| {
        std::env::var("ALFRED_PSIPHON_CONFIG")
            .or_else(|_| std::env::var("AETHER_PSIPHON_CONFIG"))
            .ok()
            .map(PathBuf::from)
            .filter(|p| p.is_file())
    });
    if let Some(ov_path) = overlay_path {
        if let Ok(raw) = std::fs::read_to_string(&ov_path) {
            if let Ok(Value::Object(ov_map)) = strip_json_comments(&raw) {
                for (k, v) in ov_map {
                    // Never allow overlay to bind a conflicting ListenInterface when behind our held listener
                    if !k.eq_ignore_ascii_case("ListenInterface") {
                        map.insert(k, v);
                    }
                }
            }
        }
    }

    // Core-managed mandatory keys always take precedence
    map.insert(
        "DataRootDirectory".into(),
        json!(state_dir.to_string_lossy().to_string()),
    );
    map.insert("LocalSocksProxyPort".into(), json!(opts.socks_port));
    map.insert("DisableLocalHTTPProxy".into(), json!(true));
    map.insert("EmitDiagnosticNotices".into(), json!(true));
    map.insert("EmitServerAlerts".into(), json!(true));
    map.insert("EmitBytesTransferred".into(), json!(false));
    map.insert("DisableReplay".into(), json!(force_disable_replay));

    if let Some(ref up) = opts.upstream_socks {
        map.insert("UpstreamProxyURL".into(), json!(up));
    }
    if let Some(cc) = normalize_region(opts.region.as_deref()) {
        map.insert("EgressRegion".into(), json!(cc));
    }

    Ok(Value::Object(map))
}

/// Spawn `psiphon-tunnel-core` with full options.
pub fn spawn_psiphon_with_opts(
    opts: &PsiphonOptions,
    force_disable_replay: bool,
    pipe_notices: bool,
) -> Result<Child> {
    let bin = find_psiphon_bin()?;
    cleanup_stale_psiphon(&opts.work_dir);

    let state_dir = opts.work_dir.join("psiphon");
    std::fs::create_dir_all(&state_dir)?;

    let cfg = build_psiphon_config(opts, &state_dir, force_disable_replay)?;
    let cfg_path = opts.work_dir.join("psiphon-config.json");
    write_file_atomic(&cfg_path, serde_json::to_string_pretty(&cfg)?.as_bytes())?;

    let mut prepared_entries: Option<PathBuf> = None;
    if let Some(ref p) = opts.entries_path {
        if p.is_file() {
            prepared_entries = Some(prepare_server_entries(p, &opts.work_dir)?);
        }
    }

    let mut cmd = Command::new(&bin);
    cmd.arg("-config")
        .arg(&cfg_path)
        .arg("-dataRootDirectory")
        .arg(&state_dir);
    if let Some(ref entries_file) = prepared_entries {
        cmd.arg("-serverList").arg(entries_file);
    }
    cmd.current_dir(&opts.work_dir)
        .stdin(Stdio::null())
        .stdout(if pipe_notices {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .stderr(if pipe_notices {
            Stdio::piped()
        } else {
            Stdio::inherit()
        })
        .kill_on_drop(true);

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::unix::process::CommandExt;
        let parent_pid = std::process::id() as i32;
        unsafe {
            cmd.as_std_mut().pre_exec(move || {
                prctl(PR_SET_PDEATHSIG, SIGKILL as usize, 0, 0, 0);
                if getppid() != parent_pid {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "parent exited before psiphon exec",
                    ));
                }
                Ok(())
            });
        }
    }

    if let Some((env_k, env_v)) = detect_ca_store_env() {
        cmd.env(env_k, env_v);
    }

    let reg_label = normalize_region(opts.region.as_deref()).unwrap_or_else(|| "AUTO".into());
    eprintln!(
        "[alfredcore/psiphon] launching {} (port={}, region={}, mode={:?}, upstream={}, replay={})",
        bin,
        opts.socks_port,
        reg_label,
        opts.mode,
        opts.upstream_socks.as_deref().unwrap_or("direct"),
        if force_disable_replay { "fresh" } else { "cached" }
    );

    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn Psiphon binary: {bin}"))?;
    if let Some(pid) = child.id() {
        let _ = write_file_atomic(
            &opts.work_dir.join(PSIPHON_PID_FILE),
            pid.to_string().as_bytes(),
        );
    }
    Ok(child)
}

/// Backward-compatible helper retained for tests/callers.
pub fn spawn_psiphon(
    work_dir: &Path,
    socks_port: u16,
    upstream_socks: Option<&str>,
    region: Option<&str>,
    entries_path: Option<&Path>,
    custom_dns: Option<&str>,
) -> Result<Child> {
    let opts = PsiphonOptions {
        work_dir: work_dir.to_path_buf(),
        socks_port,
        upstream_socks: upstream_socks.map(str::to_string),
        region: region.map(str::to_string),
        mode: PsiphonShape::Auto,
        entries_path: entries_path.map(Path::to_path_buf),
        custom_config: None,
        cdn_ips: None,
        cdn_sni: None,
        cdn_sets: None,
        custom_dns: custom_dns.map(str::to_string),
    };
    spawn_psiphon_with_opts(&opts, false, false)
}

/// Forever-alive Psiphon supervisor with:
/// - Region-change replay invalidation (switches countries cleanly without stale BoltDB affinity)
/// - Dynamic ephemeral loopback port discovery (`ListeningSocksProxyPort` -> `backend_tx`)
/// - Real-time `AvailableEgressRegions` / `ConnectedServer` / `Tunnels` monitoring
/// - Automatic exit-IP verification log once established
/// - 3-strike BoltDB self-heal without losing `psiphon-servers.txt`
#[allow(clippy::too_many_arguments)]
pub fn spawn_supervisor(
    opts: PsiphonOptions,
    mut stop_rx: watch::Receiver<bool>,
    upstream_ready: Option<oneshot::Receiver<()>>,
    mut tunnel_ready_rx: Option<watch::Receiver<bool>>,
    backend_tx: watch::Sender<Option<SocketAddr>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        if let Some(rx) = upstream_ready {
            tokio::select! {
                _ = stop_rx.changed() => return,
                _ = tokio::time::timeout(Duration::from_secs(5), rx) => {}
            }
        }
        // Wait briefly for the outer tunnel to validate so Psiphon's first dial hits a live link.
        if let Some(ref mut tr) = tunnel_ready_rx {
            if !*tr.borrow() {
                eprintln!("[alfredcore/psiphon] waiting for outer tunnel validation (max 5s)...");
                let _ = tokio::time::timeout(Duration::from_secs(5), async {
                    while !*tr.borrow() {
                        if tr.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
            }
        }

        // Detect region change vs last saved state so switching countries ALWAYS starts fresh.
        let requested_region = normalize_region(opts.region.as_deref());
        let mut st = CoreState::load(&opts.work_dir);
        let region_changed = st.last_psiphon_region != requested_region;
        if region_changed {
            eprintln!(
                "[alfredcore/psiphon] region changed ({:?} -> {:?}); forcing fresh server selection",
                st.last_psiphon_region.as_deref().unwrap_or("AUTO"),
                requested_region.as_deref().unwrap_or("AUTO")
            );
            st.last_psiphon_region = requested_region.clone();
            st.save(&opts.work_dir);
        }

        let is_chained = opts.upstream_socks.is_some();
        let mut backoff_ms: u64 = 500;
        let mut stuck_attempts: u32 = 0;
        let mut force_disable_replay = region_changed;

        loop {
            if *stop_rx.borrow() {
                let _ = backend_tx.send(None);
                break;
            }
            let started = Instant::now();
            match spawn_psiphon_with_opts(&opts, force_disable_replay, true) {
                Ok(mut child) => {
                    let child_pid = child.id();
                    let (notice_tx, mut notice_rx) =
                        tokio::sync::mpsc::channel::<PsiphonNotice>(128);

                    if let Some(stdout) = child.stdout.take() {
                        let tx = notice_tx.clone();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stdout).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if let Some(n) = parse_notice_line(&line) {
                                    let _ = tx.try_send(n);
                                }
                            }
                        });
                    }
                    if let Some(stderr) = child.stderr.take() {
                        let tx = notice_tx.clone();
                        tokio::spawn(async move {
                            let mut lines = BufReader::new(stderr).lines();
                            while let Ok(Some(line)) = lines.next_line().await {
                                if let Some(n) = parse_notice_line(&line) {
                                    let _ = tx.try_send(n);
                                }
                            }
                        });
                    }
                    drop(notice_tx);

                    let mut listened_port: Option<u16> = if opts.socks_port > 0 {
                        Some(opts.socks_port)
                    } else {
                        None
                    };
                    let mut tunnel_up = false;
                    let mut zero_since = Some(Instant::now());
                    let mut region_missing_seen = false;
                    let mut watchdog = tokio::time::interval(Duration::from_secs(1));
                    watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                    let mut restart_reason: Option<&'static str> = None;

                    loop {
                        tokio::select! {
                            _ = stop_rx.changed() => {
                                let _ = backend_tx.send(None);
                                graceful_stop_child(&mut child, &opts.work_dir).await;
                                return;
                            }
                            Some(ev) = notice_rx.recv() => {
                                match ev {
                                    PsiphonNotice::ListeningSocksPort(p) => {
                                        listened_port = Some(p);
                                        if tunnel_up {
                                            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
                                            let _ = backend_tx.send(Some(addr));
                                        }
                                    }
                                    PsiphonNotice::AvailableRegions(regions) => {
                                        if !regions.is_empty() {
                                            eprintln!(
                                                "[alfredcore/psiphon] available regions ({}): {}",
                                                regions.len(),
                                                regions.join(" ")
                                            );
                                            if let Some(ref want) = requested_region {
                                                if !regions.contains(want) {
                                                    region_missing_seen = true;
                                                    eprintln!(
                                                        "[alfredcore/psiphon] note: requested region {want} not in cached server list yet; waiting for remote server list download..."
                                                    );
                                                } else {
                                                    region_missing_seen = false;
                                                }
                                            }
                                        }
                                    }
                                    PsiphonNotice::ConnectedServer { ip, region, protocol } => {
                                        eprintln!(
                                            "[alfredcore/psiphon] connected server={ip} region={region} proto={protocol}"
                                        );
                                    }
                                    PsiphonNotice::Tunnels(cnt) if cnt > 0 => {
                                        let was_down = !tunnel_up;
                                        tunnel_up = true;
                                        zero_since = None;
                                        stuck_attempts = 0;
                                        force_disable_replay = false;
                                        backoff_ms = 400;
                                        if let Some(p) = listened_port {
                                            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p);
                                            let _ = backend_tx.send(Some(addr));
                                            if was_down {
                                                eprintln!(
                                                    "[alfredcore/psiphon] tunnel ESTABLISHED (count={cnt}, backend={addr})"
                                                );
                                                tokio::spawn(async move {
                                                    if let Ok(info) = exitloc::probe_exit_via_socks(addr).await {
                                                        eprintln!("[alfredcore/exit] psiphon: {}", info.summary());
                                                    }
                                                });
                                            }
                                        } else if was_down {
                                            eprintln!("[alfredcore/psiphon] tunnel ESTABLISHED (count={cnt})");
                                        }
                                    }
                                    PsiphonNotice::Tunnels(_) => {
                                        if tunnel_up {
                                            eprintln!("[alfredcore/psiphon] tunnel dropped (count=0); monitoring recovery");
                                        }
                                        tunnel_up = false;
                                        if zero_since.is_none() {
                                            zero_since = Some(Instant::now());
                                        }
                                    }
                                    PsiphonNotice::NoViableServers => {
                                        if !tunnel_up && zero_since.is_some_and(|t| t.elapsed() >= Duration::from_secs(12)) {
                                            restart_reason = Some("no viable server entries for requested region/mode");
                                            break;
                                        }
                                    }
                                    PsiphonNotice::Error(msg) => {
                                        eprintln!("[alfredcore/psiphon] notice: {msg}");
                                    }
                                }
                            }
                            status = child.wait() => {
                                let _ = backend_tx.send(None);
                                clear_psiphon_pid(&opts.work_dir, child_pid);
                                if started.elapsed() >= Duration::from_secs(30) && tunnel_up {
                                    backoff_ms = 400;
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
                                let outer_ok = tunnel_ready_rx.as_ref().map(|r| *r.borrow()).unwrap_or(true);
                                if !tunnel_up && outer_ok {
                                    // Give extra time if waiting for remote server list fetch for a new region
                                    let limit = if region_missing_seen {
                                        Duration::from_secs(90)
                                    } else if is_chained {
                                        Duration::from_secs(60)
                                    } else {
                                        Duration::from_secs(75)
                                    };
                                    if zero_since.is_some_and(|t| t.elapsed() >= limit) {
                                        restart_reason = Some("tunnel stuck at count=0");
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if let Some(reason) = restart_reason {
                        let _ = backend_tx.send(None);
                        stuck_attempts = stuck_attempts.saturating_add(1);
                        force_disable_replay = true;
                        eprintln!(
                            "[alfredcore/psiphon] watchdog restart ({reason}, attempt={stuck_attempts}); switching to fresh dial"
                        );
                        graceful_stop_child(&mut child, &opts.work_dir).await;
                        if stuck_attempts >= 3 {
                            reset_psiphon_datastore(&opts.work_dir);
                            stuck_attempts = 0;
                        }
                    }
                }
                Err(err) => {
                    let _ = backend_tx.send(None);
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
                0..=500 => 1000,
                501..=1500 => 2000,
                _ => 4000,
            };
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;

    #[test]
    fn prepare_entries_unpacks_and_is_idempotent_in_place() {
        let dir = std::env::temp_dir().join(format!("alfredcore_psiphon_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("in.dat");
        let payload = json!({ "data": "aaaa\r\nbbbb" }).to_string();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload.as_bytes()).unwrap();
        std::fs::write(&src, enc.finish().unwrap()).unwrap();

        let out = prepare_server_entries(&src, &dir).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        assert_eq!(content, "aaaa\nbbbb\n");
        let out2 = prepare_server_entries(&out, &dir).unwrap();
        assert_eq!(std::fs::read_to_string(&out2).unwrap(), "aaaa\nbbbb\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_config_includes_remote_server_list_and_tcp_only_when_chained() {
        let dir = std::env::temp_dir();
        let opts = PsiphonOptions {
            work_dir: dir.clone(),
            socks_port: 0,
            upstream_socks: Some("socks5://127.0.0.1:10809".into()),
            region: Some("de".into()),
            mode: PsiphonShape::Auto,
            entries_path: None,
            custom_config: None,
            cdn_ips: None,
            cdn_sni: None,
            cdn_sets: None,
            custom_dns: None,
        };
        let cfg = build_psiphon_config(&opts, &dir, true).unwrap();
        assert_eq!(cfg["EgressRegion"], "DE");
        assert_eq!(cfg["DisableTactics"], true);
        assert_eq!(cfg["DisableReplay"], true);
        assert_eq!(cfg["InproxyTunnelProtocolSelectionProbability"], 0.0);
        assert!(cfg["RemoteServerListURLs"][0]["URL"].as_str().unwrap().len() > 20);
        assert!(cfg["RemoteServerListSignaturePublicKey"].as_str().unwrap().len() > 100);
        let protos = cfg["LimitTunnelProtocols"].as_array().unwrap();
        assert!(protos.iter().all(|p| {
            let s = p.as_str().unwrap();
            !s.contains("QUIC") && !s.starts_with("INPROXY")
        }));
    }

    #[test]
    fn notice_parser_extracts_port_tunnels_and_regions() {
        assert!(matches!(
            parse_notice_line(r#"{"noticeType":"ListeningSocksProxyPort","data":{"port":41234}}"#),
            Some(PsiphonNotice::ListeningSocksPort(41234))
        ));
        assert_eq!(
            parse_tunnel_count_notice(r#"{"noticeType":"Tunnels","data":{"count":1}}"#),
            Some(1)
        );
        match parse_notice_line(r#"{"noticeType":"AvailableEgressRegions","data":{"regions":["DE","NL","US"]}}"#) {
            Some(PsiphonNotice::AvailableRegions(r)) => assert_eq!(r, vec!["DE", "NL", "US"]),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn json5_comments_strip_safely_around_urls() {
        let raw = r#"
        // comment
        {
          /* block */
          "RemoteServerListURLs": "https://example.com/list",
          "SponsorId": "TEST"
        }
        "#;
        let v = strip_json_comments(raw).unwrap();
        assert_eq!(v["RemoteServerListURLs"], "https://example.com/list");
        assert_eq!(v["SponsorId"], "TEST");
    }
}
