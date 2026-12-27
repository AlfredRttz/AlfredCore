use anyhow::{anyhow, Context, Result};
use flate2::read::ZlibDecoder;
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::process::{Child, Command};

const PSIPHON_PID_FILE: &str = "psiphon.pid";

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

fn write_file_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, content)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Terminate any orphaned process previously recorded in `work_dir/<pid_file>`
/// (verifying `/proc/<pid>/cmdline` on Linux/Android contains `needle` so unrelated PIDs are never touched).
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

/// Terminate any orphaned Psiphon child previously recorded in `work_dir/psiphon.pid`.
pub fn cleanup_stale_psiphon(work_dir: &Path) {
    cleanup_stale_pid_file(work_dir, PSIPHON_PID_FILE, "psiphon");
}

/// Remove `work_dir/psiphon.pid` if it still points to `expected_pid`.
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
    // Also wipe any nested BoltDB files created by older Psiphon versions.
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
    eprintln!("[alfredcore/psiphon] reset stale datastore in {} for clean reconnect", state_dir.display());
}

/// Parse a Psiphon JSON diagnostic notice line and return the active tunnel count when present.
pub fn parse_tunnel_count_notice(line: &str) -> Option<u64> {
    if !line.contains("\"Tunnels\"") {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(line.trim()).ok()?;
    if v.get("noticeType").and_then(|x| x.as_str()) != Some("Tunnels") {
        return None;
    }
    v.get("data")?.get("count")?.as_u64()
}

/// Detect Psiphon notices indicating no matching servers exist for the restricted protocol list,
/// so chain mode can immediately fall back to all protocols without waiting for a timeout.
pub fn is_no_matching_server_notice(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("no viable")
        || lower.contains("no matching server")
        || lower.contains("available server entries: 0")
        || lower.contains("candidate servers: 0")
}

/// Gracefully stop a running Psiphon child (`SIGTERM` -> wait up to `1200ms` so it frees its
/// listening port and unlocks its BoltDB datastore -> `SIGKILL` fallback).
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

/// Unpack a zlib-compressed Psiphon server list (.dat) into plain server entries (.txt).
/// Normalizes line endings to LF with a trailing newline atomically, and skips rewriting
/// when `src` already points to an identical normalized `out` file.
pub fn prepare_server_entries(src: &Path, work_dir: &Path) -> Result<PathBuf> {
    let raw = std::fs::read(src).with_context(|| format!("read {}", src.display()))?;
    let out = work_dir.join("psiphon-servers.txt");

    let mut decoder = ZlibDecoder::new(raw.as_slice());
    let mut unpacked = String::new();
    let entries = if decoder.read_to_string(&mut unpacked).is_ok() {
        let v: serde_json::Value = serde_json::from_str(&unpacked)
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
    eprintln!("[alfredcore/psiphon] prepared {line_count} server entries -> {}", out.display());
    Ok(out)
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

fn find_psiphon_bin() -> Result<String> {
    if let Ok(bin) = std::env::var("ALFRED_PSIPHON_BIN").or_else(|_| std::env::var("AETHER_PSIPHON_BIN")) {
        if !bin.trim().is_empty() {
            return Ok(bin);
        }
    }
    let candidates: &[&str] = if cfg!(target_os = "windows") {
        &["psiphon-tunnel-core.exe", "psiphon-tunnel-core"]
    } else {
        &["psiphon-tunnel-core", "libpsiphon-tunnel-core.so"]
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in candidates {
                let p = dir.join(name);
                if p.is_file() {
                    return Ok(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in candidates {
                let p = dir.join(name);
                if p.is_file() {
                    return Ok(p.to_string_lossy().into_owned());
                }
            }
        }
    }
    Err(anyhow!(
        "psiphon-tunnel-core not found; set ALFRED_PSIPHON_BIN (or place psiphon-tunnel-core beside alfredcore or on PATH)"
    ))
}

/// Spawn `psiphon-tunnel-core` with default replay behavior (backward-compatible helper).
pub fn spawn_psiphon(
    work_dir: &Path,
    socks_port: u16,
    upstream_socks: Option<&str>,
    region: Option<&str>,
    entries_path: Option<&Path>,
    custom_dns: Option<&str>,
) -> Result<Child> {
    spawn_psiphon_tuned(work_dir, socks_port, upstream_socks, region, entries_path, custom_dns, false, false, false)
}

/// Spawn `psiphon-tunnel-core` tuned for fast region selection, strict mobile DPI resistance
/// (`UseIndistinguishableTLS: true`), `PR_SET_PDEATHSIG` orphan prevention, optional fast
/// protocol prioritization (`TLS-OSSH`/`OSSH`/`SSH` in `chain` mode, skipping slow `MEEK`),
/// and optional piped stdout/stderr for real-time `Tunnels` notice monitoring.
#[allow(clippy::too_many_arguments)]
pub fn spawn_psiphon_tuned(
    work_dir: &Path,
    socks_port: u16,
    upstream_socks: Option<&str>,
    region: Option<&str>,
    entries_path: Option<&Path>,
    custom_dns: Option<&str>,
    force_disable_replay: bool,
    pipe_notices: bool,
    prefer_fast_protocols: bool,
) -> Result<Child> {
    let bin = find_psiphon_bin()?;
    cleanup_stale_psiphon(work_dir);

    let state_dir = work_dir.join("psiphon");
    std::fs::create_dir_all(&state_dir)?;

    let mut dns_servers = vec!["1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4"];
    let custom_owned = custom_dns
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut dns_list: Vec<&str> = Vec::with_capacity(5);
    if let Some(ref d) = custom_owned {
        dns_list.push(d.as_str());
    }
    for s in dns_servers.drain(..) {
        if custom_owned.as_deref() != Some(s) {
            dns_list.push(s);
        }
    }

    let is_chained = upstream_socks.is_some();
    let mut cfg = json!({
        "DataRootDirectory": state_dir.to_string_lossy(),
        "LocalSocksProxyPort": socks_port,
        "DNSResolverAlternateServers": dns_list,
        "DisableLocalHTTPProxy": true,
        "PropagationChannelId": "FFFFFFFFFFFFFFFF",
        "SponsorId": "FFFFFFFFFFFFFFFF",
        "ClientPlatform": client_platform(),
        "ClientVersion": "1",
        "EmitDiagnosticNotices": true,
        // Fast parallel dialing + short retry pauses shave 5-10s off region connections.
        "ConnectionWorkerPoolSize": if is_chained { 24 } else { 16 },
        "TunnelPoolSize": 1,
        "TunnelConnectTimeoutSeconds": if is_chained { 8 } else { 12 },
        "EstablishTunnelPausePeriodSeconds": 1,
        // Indistinguishable TLS fingerprints defeat strict mobile DPI.
        "UseIndistinguishableTLS": true,
        "DisableReplay": force_disable_replay,
    });

    if let Some(up) = upstream_socks {
        cfg["UpstreamProxyURL"] = json!(up);
    }
    if is_chained && prefer_fast_protocols {
        // Inside WireGuard/AlfredProto, direct obfuscated SSH protocols connect much faster
        // and deliver higher speed than MEEK/CDN polling; caller falls back to all protocols if needed.
        cfg["LimitTunnelProtocols"] = json!(["TLS-OSSH", "OSSH", "SSH"]);
    }
    if let Some(r) = region
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("AUTO"))
    {
        cfg["EgressRegion"] = json!(r.to_uppercase());
    }
    let mut prepared_entries: Option<PathBuf> = None;
    if let Some(p) = entries_path {
        prepared_entries = Some(prepare_server_entries(p, work_dir)?);
    }

    let cfg_path = work_dir.join("psiphon-config.json");
    write_file_atomic(&cfg_path, serde_json::to_string_pretty(&cfg)?.as_bytes())?;

    let mut cmd = Command::new(&bin);
    cmd.arg("-config")
        .arg(&cfg_path)
        .arg("-dataRootDirectory")
        .arg(&state_dir);
    if let Some(ref entries_file) = prepared_entries {
        cmd.arg("-serverList").arg(entries_file);
    }
    cmd.current_dir(work_dir)
        .stdin(Stdio::null())
        .stdout(if pipe_notices { Stdio::piped() } else { Stdio::inherit() })
        .stderr(if pipe_notices { Stdio::piped() } else { Stdio::inherit() })
        .kill_on_drop(true);

    // Guarantee kernel kills Psiphon immediately if AlfredCore dies abruptly (SIGKILL / OOM / crash).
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

    // Ensure Go/Psiphon finds Android Conscrypt root certificates on Android 14+.
    let cert_dirs = ["/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"]
        .into_iter()
        .filter(|d| Path::new(d).is_dir())
        .collect::<Vec<_>>()
        .join(":");
    if !cert_dirs.is_empty() {
        cmd.env("SSL_CERT_DIR", cert_dirs);
    }

    eprintln!(
        "[alfredcore/psiphon] launching on 127.0.0.1:{socks_port} (upstream={}, replay={}, protos={})",
        upstream_socks.unwrap_or("direct"),
        if force_disable_replay { "fresh" } else { "cached" },
        if is_chained && prefer_fast_protocols { "fast(TLS-OSSH/OSSH/SSH)" } else { "all" }
    );
    let child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn Psiphon binary: {bin}"))?;
    if let Some(pid) = child.id() {
        let _ = write_file_atomic(&work_dir.join(PSIPHON_PID_FILE), pid.to_string().as_bytes());
    }
    Ok(child)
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
        let payload = serde_json::json!({ "data": "aaaa\r\nbbbb" }).to_string();
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(payload.as_bytes()).unwrap();
        std::fs::write(&src, enc.finish().unwrap()).unwrap();

        let out = prepare_server_entries(&src, &dir).unwrap();
        let content = std::fs::read_to_string(&out).unwrap();
        assert_eq!(content, "aaaa\nbbbb\n");

        // Re-running with `src == out` must preserve exact content atomically without truncation.
        let out2 = prepare_server_entries(&out, &dir).unwrap();
        assert_eq!(std::fs::read_to_string(&out2).unwrap(), "aaaa\nbbbb\n");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_tunnel_count_notice_extracts_count() {
        assert_eq!(
            parse_tunnel_count_notice(r#"{"noticeType":"Tunnels","data":{"count":1},"timestamp":"2026-12-27T00:00:00Z"}"#),
            Some(1)
        );
        assert_eq!(
            parse_tunnel_count_notice(r#"{"noticeType":"Tunnels","data":{"count":0}}"#),
            Some(0)
        );
        assert_eq!(
            parse_tunnel_count_notice(r#"{"noticeType":"Alert","data":{"message":"ok"}}"#),
            None
        );
        assert_eq!(parse_tunnel_count_notice("plain log line"), None);
    }

    #[test]
    fn no_matching_server_notice_detected() {
        assert!(is_no_matching_server_notice(r#"{"noticeType":"Info","data":{"message":"no viable server entries"}}"#));
        assert!(is_no_matching_server_notice("available server entries: 0"));
        assert!(!is_no_matching_server_notice(r#"{"noticeType":"Tunnels","data":{"count":1}}"#));
    }
}
