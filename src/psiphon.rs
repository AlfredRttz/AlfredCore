use anyhow::{anyhow, Context, Result};
use flate2::read::ZlibDecoder;
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::process::{Child, Command};

/// Unpack a zlib-compressed Psiphon server list (.dat) into plain server entries (.txt).
/// Normalizes line endings to LF with a trailing newline so Go scanners always parse every entry.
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
    std::fs::write(&out, final_text)?;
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

/// Spawn `psiphon-tunnel-core` (discovered from `ALFRED_PSIPHON_BIN`, `AETHER_PSIPHON_BIN`, sibling dir, or `PATH`).
pub fn spawn_psiphon(
    work_dir: &Path,
    socks_port: u16,
    upstream_socks: Option<&str>,
    region: Option<&str>,
    entries_path: Option<&Path>,
    custom_dns: Option<&str>,
) -> Result<Child> {
    let bin = find_psiphon_bin()?;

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
    });

    if let Some(up) = upstream_socks {
        cfg["UpstreamProxyURL"] = json!(up);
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
    std::fs::write(&cfg_path, serde_json::to_string_pretty(&cfg)?)?;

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
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true);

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
        "[alfredcore/psiphon] launching on 127.0.0.1:{socks_port} (upstream={})",
        upstream_socks.unwrap_or("direct")
    );
    cmd.spawn()
        .with_context(|| format!("failed to spawn Psiphon binary: {bin}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;

    #[test]
    fn prepare_entries_unpacks_and_appends_newline() {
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
        let _ = std::fs::remove_dir_all(&dir);
    }
}
