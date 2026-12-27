use clap::Parser;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug, Clone)]
#[command(name = "alfredcore", version, about = "Ultra-lightweight cross-platform Rust tunnel core (Android, Linux, Windows, macOS)")]
pub struct Cli {
    /// Local mixed SOCKS5+HTTP proxy bind address (e.g. 127.0.0.1:10808 or [::1]:10808)
    #[arg(long, default_value = "127.0.0.1:10808")]
    pub bind: String,

    /// Tunnel protocol: wg, alfred (encrypted TCP anti-DPI), masque, or auto
    #[arg(long, default_value = "auto")]
    pub protocol: String,

    /// Base64 X25519 server public key (required for --protocol alfred)
    #[arg(long)]
    pub server_pubkey: Option<String>,

    /// Endpoint scan mode: turbo or balanced
    #[arg(long, default_value = "turbo")]
    pub scan: String,

    /// IP version preference: v4, v6, or both
    #[arg(long, default_value = "v4")]
    pub ip: String,

    /// Optional pinned peer endpoint (IP:port)
    #[arg(long)]
    pub peer: Option<String>,

    /// Enable Psiphon chaining on top of the local tunnel
    #[arg(long)]
    pub psiphon: bool,

    /// Enable WARP-in-WARP (double WireGuard / gool mode): faster than Psiphon, full UDP, often exits outside Iran
    #[arg(long, alias = "warp-in-warp", alias = "gool")]
    pub wow: bool,

    /// Run Psiphon only (no outer tunnel)
    #[arg(long)]
    pub psiphon_only: bool,

    /// Local SOCKS5 bind address for Psiphon when chaining (e.g. 127.0.0.1:10808)
    #[arg(long)]
    pub psiphon_bind: Option<String>,

    /// Psiphon mode: auto, cdn, or direct
    #[arg(long, default_value = "auto")]
    pub psiphon_mode: String,

    /// Optional Psiphon exit region (ISO 3166-1 alpha-2, e.g. JP, DE, NL)
    #[arg(long)]
    pub psiphon_region: Option<String>,

    /// Path to plain psiphon-servers.txt or zlib-compressed psiphon_servers.dat
    #[arg(long)]
    pub psiphon_server_entries: Option<PathBuf>,

    /// Working directory for state/config/cache files
    #[arg(long, default_value = ".")]
    pub work_dir: PathBuf,

    /// Log level: error, warn, info, debug
    #[arg(long, default_value = "info")]
    pub log_level: String,

    /// Scan endpoints, print the fastest IP:port, and exit
    #[arg(long)]
    pub scan_only: bool,

    /// Print the stored or newly registered WARP identity keys and exit
    #[arg(long)]
    pub show_keys: bool,

    /// Export a standard WireGuard .conf file (for WireGuard Desktop/AmneziaWG/mobile) and exit
    #[arg(long)]
    pub export_wg: bool,

    /// Export a ready-to-import sing-box / Throne / Hiddify JSON outbound snippet and exit
    #[arg(long)]
    pub export_singbox: bool,

    /// Anti-DPI obfuscation mode: auto, off, junk, pad, stun, mimic-quic, or full
    #[arg(long, default_value = "auto")]
    pub obfs: String,

    /// Tunnel MTU tuned for mobile carriers (default 1280 avoids fragmentation)
    #[arg(long, default_value_t = 1280)]
    pub mtu: usize,

    /// Optional custom DNS server for Psiphon/bootstrap (e.g. 1.1.1.1 or 178.22.122.100 for Shecan)
    #[arg(long)]
    pub dns: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreState {
    pub last_endpoint: Option<String>,
    pub last_latency_ms: Option<u64>,
    pub protocol: Option<String>,
}

impl CoreState {
    pub fn load(work_dir: &Path) -> Self {
        let path = work_dir.join("alfredcore_state.json");
        std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, work_dir: &Path) {
        let _ = std::fs::create_dir_all(work_dir);
        let path = work_dir.join("alfredcore_state.json");
        let tmp = work_dir.join("alfredcore_state.json.tmp");
        if let Ok(json) = serde_json::to_string_pretty(self) {
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_cli_parses() {
        let cli = Cli::parse_from(["alfredcore"]);
        assert_eq!(cli.bind, "127.0.0.1:10808");
        assert_eq!(cli.protocol, "auto");
        assert_eq!(cli.scan, "turbo");
        assert_eq!(cli.ip, "v4");
    }
}
