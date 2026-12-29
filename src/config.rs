use clap::Parser;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Parser, Debug, Clone)]
#[command(
    name = "alfredcore",
    version,
    about = "High-speed cross-platform Rust censorship-circumvention tunnel core (MASQUE H3/H2, WireGuard, Gool/WoW+NAT64, MASQUE-in-MASQUE, AlfredProto v2, Psiphon)"
)]
pub struct Cli {
    /// Local mixed SOCKS5+HTTP proxy bind address (e.g. 127.0.0.1:10808 or [::1]:10808)
    #[arg(long, default_value = "127.0.0.1:10808")]
    pub bind: String,

    /// Optional dedicated secondary HTTP/CONNECT proxy bind address (in addition to mixed --bind)
    #[arg(long)]
    pub http_proxy: Option<String>,

    /// Tunnel protocol: auto, wg, masque, masque-h3, masque-h2, mim (masque-in-masque), gool, alfred
    #[arg(long, default_value = "auto")]
    pub protocol: String,

    /// Shorthand for --protocol masque (HTTP/3 QUIC with automatic HTTP/2 fallback)
    #[arg(long)]
    pub masque: bool,

    /// Shorthand for --protocol masque-h2 (MASQUE over HTTP/2 TCP TLS 1.3)
    #[arg(long, alias = "http2")]
    pub h2: bool,

    /// Shorthand for --protocol masque-h3 (MASQUE over HTTP/3 QUIC BBR)
    #[arg(long, alias = "quic")]
    pub h3: bool,

    /// Shorthand for --protocol wg (Cloudflare WARP WireGuard UDP)
    #[arg(long, alias = "wireguard", alias = "warp")]
    pub wg: bool,

    /// Shorthand for --protocol mim (MASQUE-in-MASQUE double hop)
    #[arg(long, alias = "masque-in-masque")]
    pub mim: bool,

    /// Base64 X25519 server public key (required for --protocol alfred)
    #[arg(long)]
    pub server_pubkey: Option<String>,

    /// Endpoint scan mode: turbo, balanced, thorough, verified, or ironclad
    #[arg(long, default_value = "turbo")]
    pub scan: String,

    /// Shorthand for --scan turbo
    #[arg(long)]
    pub turbo: bool,

    /// Shorthand for --scan balanced
    #[arg(long)]
    pub balanced: bool,

    /// Shorthand for --scan thorough
    #[arg(long)]
    pub thorough: bool,

    /// Shorthand for --scan verified
    #[arg(long)]
    pub verified: bool,

    /// Shorthand for --scan ironclad (verifies real HTTP/204 traffic through candidate tunnel)
    #[arg(long)]
    pub ironclad: bool,

    /// IP version preference: v4, v6, or both
    #[arg(long, default_value = "v4")]
    pub ip: String,

    /// Shorthand for --ip v4
    #[arg(short = '4')]
    pub ipv4_only: bool,

    /// Shorthand for --ip v6
    #[arg(short = '6')]
    pub ipv6_only: bool,

    /// Shorthand for --ip both
    #[arg(long)]
    pub dual: bool,

    /// Optional pinned peer endpoint (IP:port or host:port)
    #[arg(long)]
    pub peer: Option<String>,

    /// Optional inner peer endpoint for --wow / --gool / --mim
    #[arg(long, alias = "gool-peer")]
    pub inner_peer: Option<String>,

    /// Enable Psiphon chaining on top of the local tunnel (WARP/MASQUE -> Psiphon -> Internet)
    #[arg(long)]
    pub psiphon: bool,

    /// Reverse Psiphon mode: dial MASQUE HTTP/2 through Psiphon (Psiphon -> MASQUE H2 -> Internet)
    #[arg(long)]
    pub psiphon_reverse: bool,

    /// Enable WARP-in-WARP / Gool double hop (fast, full UDP, NAT64 non-Iran exit shifting)
    #[arg(long, alias = "warp-in-warp", alias = "gool")]
    pub wow: bool,

    /// Force classic WireGuard-in-WireGuard even when using --gool/--wow
    #[arg(long)]
    pub gool_classic: bool,

    /// NAT64 exit-country shifting for --wow/--gool: auto, off, countries (NL,GB,FI,US), or IPv6 /96 prefix
    #[arg(long, default_value = "auto")]
    pub nat64: String,

    /// Run Psiphon only (no outer tunnel)
    #[arg(long)]
    pub psiphon_only: bool,

    /// Local mixed SOCKS5+HTTP bind address for Psiphon when chaining (e.g. 127.0.0.1:10808)
    #[arg(long)]
    pub psiphon_bind: Option<String>,

    /// Psiphon transport mode: auto, cdn (domain-fronted MEEK), or direct (no fronting)
    #[arg(long, default_value = "auto")]
    pub psiphon_mode: String,

    /// Optional Psiphon exit region (ISO 3166-1 alpha-2, e.g. DE, NL, GB, US, JP, SG, CA, FR)
    #[arg(long)]
    pub psiphon_region: Option<String>,

    /// Path to plain psiphon-servers.txt or zlib-compressed psiphon_servers.dat
    #[arg(long)]
    pub psiphon_server_entries: Option<PathBuf>,

    /// Optional custom Psiphon JSON/JSON5 overlay config file
    #[arg(long)]
    pub psiphon_config: Option<PathBuf>,

    /// Optional comma/space-separated CDN edge IP candidates for Psiphon CDN fronting
    #[arg(long)]
    pub psiphon_cdn_ips: Option<String>,

    /// Optional comma/space-separated CDN SNI server names for Psiphon CDN fronting
    #[arg(long)]
    pub psiphon_cdn_sni: Option<String>,

    /// Optional comma/space-separated built-in CDN scan sets for Psiphon
    #[arg(long)]
    pub psiphon_cdn_sets: Option<String>,

    /// Enforce exit country policy via Cloudflare trace (e.g. !IR,AZ,RU or DE,NL,GB)
    #[arg(long)]
    pub exit_loc: Option<String>,

    /// Exit location periodic verification interval in seconds (default 60)
    #[arg(long, default_value_t = 60)]
    pub exit_loc_secs: u64,

    /// Optional TLS SNI (or comma-separated list, or 'auto') for MASQUE handshakes
    #[arg(long, default_value = "auto")]
    pub masque_sni: String,

    /// Enable TLS ClientHello SNI fragmentation on MASQUE H2 & WARP API (auto-retried if blocked)
    #[arg(long)]
    pub fragment: bool,

    /// TLS ClientHello fragment chunk size in bytes (single number or min-max, default 8-16)
    #[arg(long, default_value = "8-16")]
    pub fragment_size: String,

    /// Delay between ClientHello fragments in ms (single number or min-max, default 2-10)
    #[arg(long, default_value = "2-10")]
    pub fragment_delay: String,

    /// UDP pre-handshake opener: auto (STUN + QUIC-v2 bait), stun, quic-v2, or off
    #[arg(long, default_value = "auto")]
    pub opener: String,

    /// Upstream SOCKS5 proxy URL (e.g. socks5://127.0.0.1:1080) for dialing MASQUE H2 / API / Psiphon
    #[arg(long)]
    pub upstream: Option<String>,

    /// Linux/Android SO_MARK firewall mark for outbound sockets (decimal or 0x hex)
    #[arg(long)]
    pub mark: Option<String>,

    /// Performance buffer tier override: auto, low, medium, or high
    #[arg(long)]
    pub perf_profile: Option<String>,

    /// Skip end-to-end DNS data-plane verification during tunnel establishment
    #[arg(long)]
    pub no_data_check: bool,

    /// Skip TLS server certificate SPKI pinning checks (not recommended except debugging)
    #[arg(long)]
    pub insecure: bool,

    /// Periodically log live TX/RX throughput and active connection counts
    #[arg(long)]
    pub stats: bool,

    /// Stats logging interval in seconds (default 60)
    #[arg(long, default_value_t = 60)]
    pub stats_secs: u64,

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

    /// Anti-DPI obfuscation mode/profile: auto, off, light, balanced, firewall, gfw, aggressive, junk, pad, stun, mimic-quic, or full
    #[arg(long, default_value = "auto")]
    pub obfs: String,

    /// Tunnel MTU tuned for mobile carriers (default 1280 avoids fragmentation; H2 uses up to 1500)
    #[arg(long, default_value_t = 1280)]
    pub mtu: usize,

    /// Optional custom DNS server for tunnel/Psiphon (e.g. 1.1.1.1 or 178.22.122.100)
    #[arg(long)]
    pub dns: Option<String>,
}

impl Cli {
    /// Resolve shorthand flags (`--masque`, `--h2`, `--h3`, `--wg`, `--mim`, `--gool-classic`)
    /// into a canonical protocol string.
    pub fn effective_protocol(&self) -> String {
        if self.mim {
            return "mim".to_string();
        }
        if self.h2 {
            return "masque-h2".to_string();
        }
        if self.h3 {
            return "masque-h3".to_string();
        }
        if self.masque {
            return "masque".to_string();
        }
        if self.wg {
            return "wg".to_string();
        }
        match self.protocol.trim().to_ascii_lowercase().as_str() {
            "wireguard" | "warp" => "wg".to_string(),
            "masque-in-masque" => "mim".to_string(),
            "h2" | "http2" => "masque-h2".to_string(),
            "h3" | "quic" => "masque-h3".to_string(),
            other => other.to_string(),
        }
    }

    /// Resolve shorthand IP flags (`-4`, `-6`, `--dual`) into `v4`, `v6`, or `both`.
    pub fn effective_ip(&self) -> String {
        if self.dual {
            "both".to_string()
        } else if self.ipv6_only {
            "v6".to_string()
        } else if self.ipv4_only {
            "v4".to_string()
        } else {
            self.ip.trim().to_ascii_lowercase()
        }
    }

    /// Resolve shorthand scan flags into canonical scan mode.
    pub fn effective_scan(&self) -> String {
        if self.ironclad {
            "ironclad".to_string()
        } else if self.verified {
            "verified".to_string()
        } else if self.thorough {
            "thorough".to_string()
        } else if self.balanced {
            "balanced".to_string()
        } else if self.turbo {
            "turbo".to_string()
        } else {
            self.scan.trim().to_ascii_lowercase()
        }
    }

    /// Resolve a writable working directory (falls back to `$HOME/.alfredcore` if `.` is read-only).
    pub fn resolved_work_dir(&self) -> PathBuf {
        if self.work_dir == Path::new(".") {
            let probe = self.work_dir.join(".alfredcore_write_probe");
            if std::fs::write(&probe, b"").is_ok() {
                let _ = std::fs::remove_file(&probe);
                return self.work_dir.clone();
            }
            if let Ok(home) = std::env::var("HOME") {
                if !home.trim().is_empty() {
                    let fallback = PathBuf::from(home).join(".alfredcore");
                    let _ = std::fs::create_dir_all(&fallback);
                    return fallback;
                }
            }
        }
        self.work_dir.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreState {
    pub last_endpoint: Option<String>,
    pub last_latency_ms: Option<u64>,
    pub protocol: Option<String>,
    #[serde(default)]
    pub last_masque_endpoint: Option<String>,
    #[serde(default)]
    pub last_masque_sni: Option<String>,
    #[serde(default)]
    pub last_psiphon_region: Option<String>,
    #[serde(default)]
    pub last_exit_country: Option<String>,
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
        assert_eq!(cli.effective_protocol(), "auto");
        assert_eq!(cli.effective_scan(), "turbo");
        assert_eq!(cli.effective_ip(), "v4");
        assert_eq!(cli.nat64, "auto");
    }

    #[test]
    fn shorthand_flags_override_defaults() {
        let cli = Cli::parse_from(["alfredcore", "--h2", "--thorough", "-6", "--exit-loc", "!IR"]);
        assert_eq!(cli.effective_protocol(), "masque-h2");
        assert_eq!(cli.effective_scan(), "thorough");
        assert_eq!(cli.effective_ip(), "v6");
        assert_eq!(cli.exit_loc.as_deref(), Some("!IR"));
    }
}
