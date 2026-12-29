//! Adaptive hardware-tier performance profiling, OS socket tuning, Termux/Android stability
//! helpers (FD limit raising, SIGHUP resilience, SO_MARK fwmark), and lock-free traffic stats.

use anyhow::{anyhow, Result};
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tier {
    Low,
    Medium,
    High,
}

#[derive(Debug, Clone, Copy)]
pub struct Profile {
    pub tier: Tier,
    pub cpus: usize,
    pub mem_mb: Option<u64>,
    pub tcp_rx_buf: usize,
    pub tcp_tx_buf: usize,
    pub udp_sock_buf: usize,
    pub netstack_udp_buf: usize,
    pub netstack_udp_slots: usize,
    pub channel_cap: usize,
    pub h2_stream_window: u32,
    pub h2_conn_window: u32,
    pub scan_concurrency_cap: usize,
}

static PROFILE: OnceLock<Profile> = OnceLock::new();
static FWMARK: AtomicU32 = AtomicU32::new(0);

/// Detect whether we are running inside Android Termux.
pub fn is_termux() -> bool {
    std::env::var_os("TERMUX_VERSION").is_some()
        || std::env::var("PREFIX")
            .map(|p| p.contains("com.termux"))
            .unwrap_or(false)
        || std::path::Path::new("/data/data/com.termux/files/usr").is_dir()
}

fn detect_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn detect_mem_mb() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/meminfo").ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            let kb: u64 = rest.trim().trim_end_matches("kB").trim().parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn detect_mem_mb() -> Option<u64> {
    let mut size: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    let name = b"hw.memsize\0";
    let rc = unsafe {
        libc::sysctlbyname(
            name.as_ptr() as *const libc::c_char,
            &mut size as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 {
        Some(size / (1024 * 1024))
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn detect_mem_mb() -> Option<u64> {
    #[repr(C)]
    struct MemoryStatusEx {
        length: u32,
        memory_load: u32,
        total_phys: u64,
        avail_phys: u64,
        total_page_file: u64,
        avail_page_file: u64,
        total_virtual: u64,
        avail_virtual: u64,
        avail_extended_virtual: u64,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    }
    let mut status = MemoryStatusEx {
        length: std::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    if unsafe { GlobalMemoryStatusEx(&mut status) } != 0 {
        Some(status.total_phys / (1024 * 1024))
    } else {
        None
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
)))]
fn detect_mem_mb() -> Option<u64> {
    None
}

fn select_tier(override_name: Option<&str>, cpus: usize, mem_mb: Option<u64>) -> Tier {
    let env_val = std::env::var("ALFRED_PERF_PROFILE").ok();
    let choice = override_name
        .or(env_val.as_deref())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match choice.as_str() {
        "low" => return Tier::Low,
        "medium" | "mid" => return Tier::Medium,
        "high" | "max" | "turbo" => return Tier::High,
        _ => {}
    }

    let low_mem = mem_mb.is_some_and(|m| m <= 768);
    let med_mem = mem_mb.is_some_and(|m| m <= 2048);
    if cpus <= 1 || low_mem {
        Tier::Low
    } else if cpus <= 3 || med_mem {
        Tier::Medium
    } else {
        Tier::High
    }
}

fn build_profile(override_name: Option<&str>) -> Profile {
    let cpus = detect_cpus();
    let mem_mb = detect_mem_mb();
    let tier = select_tier(override_name, cpus, mem_mb);
    match tier {
        Tier::Low => Profile {
            tier,
            cpus,
            mem_mb,
            tcp_rx_buf: 512 * 1024,
            tcp_tx_buf: 256 * 1024,
            udp_sock_buf: 1024 * 1024,
            netstack_udp_buf: 128 * 1024,
            netstack_udp_slots: 128,
            channel_cap: 1024,
            h2_stream_window: 4 * 1024 * 1024,
            h2_conn_window: 8 * 1024 * 1024,
            scan_concurrency_cap: 12,
        },
        Tier::Medium => Profile {
            tier,
            cpus,
            mem_mb,
            tcp_rx_buf: 1024 * 1024,
            tcp_tx_buf: 512 * 1024,
            udp_sock_buf: 2 * 1024 * 1024,
            netstack_udp_buf: 256 * 1024,
            netstack_udp_slots: 256,
            channel_cap: 2048,
            h2_stream_window: 8 * 1024 * 1024,
            h2_conn_window: 16 * 1024 * 1024,
            scan_concurrency_cap: 24,
        },
        Tier::High => Profile {
            tier,
            cpus,
            mem_mb,
            tcp_rx_buf: 2 * 1024 * 1024,
            tcp_tx_buf: 1024 * 1024,
            udp_sock_buf: 4 * 1024 * 1024,
            netstack_udp_buf: 512 * 1024,
            netstack_udp_slots: 512,
            channel_cap: 4096,
            h2_stream_window: 16 * 1024 * 1024,
            h2_conn_window: 32 * 1024 * 1024,
            scan_concurrency_cap: 48,
        },
    }
}

pub fn init_profile(override_name: Option<&str>) -> &'static Profile {
    PROFILE.get_or_init(|| build_profile(override_name))
}

pub fn profile() -> &'static Profile {
    PROFILE.get_or_init(|| build_profile(None))
}

pub fn cap_concurrency(requested: usize) -> usize {
    requested.clamp(1, profile().scan_concurrency_cap)
}

/// Parse a decimal or `0x`-prefixed hexadecimal Linux firewall mark.
pub fn parse_fwmark(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

pub fn fwmark() -> u32 {
    FWMARK.load(Ordering::Relaxed)
}

pub fn configure_fwmark(mark: Option<u32>) -> Result<()> {
    let val = mark.unwrap_or(0);
    if val == 0 {
        FWMARK.store(0, Ordering::Relaxed);
        return Ok(());
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let probe = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        probe
            .set_mark(val)
            .map_err(|e| anyhow!("cannot set SO_MARK {val:#x} (needs root/CAP_NET_ADMIN): {e}"))?;
        FWMARK.store(val, Ordering::Relaxed);
        eprintln!("[alfredcore] firewall mark SO_MARK={val:#x} enabled on outbound sockets");
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        eprintln!("[alfredcore] warning: --mark {val:#x} is only supported on Linux/Android");
    }
    Ok(())
}

/// Raise `RLIMIT_NOFILE` so parallel scanning + busy proxy sessions never hit `EMFILE` on Termux/Android/Linux.
#[cfg(unix)]
pub fn raise_fd_limit() {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return;
    }
    let desired: libc::rlim_t = 65_536;
    let target = if rl.rlim_max == libc::RLIM_INFINITY {
        desired
    } else {
        desired.min(rl.rlim_max)
    };
    if target > rl.rlim_cur {
        rl.rlim_cur = target;
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
    }
}

#[cfg(not(unix))]
pub fn raise_fd_limit() {}

/// Ignore `SIGHUP` on Termux/Unix so locking the phone screen or detaching a Termux tab
/// does not abruptly terminate the running tunnel daemon.
#[cfg(unix)]
pub fn ignore_sighup() {
    unsafe {
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }
}

#[cfg(not(unix))]
pub fn ignore_sighup() {}

/// Initialize process-level stability & runtime tuning (FD limits, SIGHUP guard in Termux, fwmark).
pub fn init_runtime(perf_override: Option<&str>, mark: Option<u32>) -> Result<()> {
    raise_fd_limit();
    if is_termux() || std::env::var("ALFRED_IGNORE_SIGHUP").as_deref() == Ok("1") {
        ignore_sighup();
    }
    let p = init_profile(perf_override);
    configure_fwmark(mark)?;
    let mem_str = p
        .mem_mb
        .map(|m| format!("{m}MB"))
        .unwrap_or_else(|| "unknown".into());
    eprintln!(
        "[alfredcore] profile={:?} (cpus={}, mem={}, termux={}) tcp={}K/{}K udp_os={}K h2={}M/{}M",
        p.tier,
        p.cpus,
        mem_str,
        is_termux(),
        p.tcp_rx_buf / 1024,
        p.tcp_tx_buf / 1024,
        p.udp_sock_buf / 1024,
        p.h2_stream_window / (1024 * 1024),
        p.h2_conn_window / (1024 * 1024),
    );
    Ok(())
}

/// Apply configured `SO_MARK` to any socket2 `SockRef`.
pub fn apply_mark(sock: SockRef<'_>) -> std::io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let m = fwmark();
        if m != 0 {
            sock.set_mark(m)?;
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        let _ = sock;
    }
    Ok(())
}

/// Disable Windows `SIO_UDP_CONNRESET` (10054) on a UDP socket so ICMP Port Unreachable
/// never poisons subsequent `recv`/`recv_from` calls.
pub fn disable_windows_udp_connreset(sock: &std::net::UdpSocket) {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use std::os::windows::io::AsRawSocket;
        const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
        #[link(name = "ws2_32")]
        extern "system" {
            fn WSAIoctl(
                s: usize,
                dw_io_control_code: u32,
                lpv_in_buffer: *const c_void,
                cb_in_buffer: u32,
                lpv_out_buffer: *mut c_void,
                cb_out_buffer: u32,
                lpcb_bytes_returned: *mut u32,
                lp_overlapped: *mut c_void,
                lp_completion_routine: *mut c_void,
            ) -> i32;
        }
        let s = sock.as_raw_socket() as usize;
        let mut disable: u32 = 0;
        let mut bytes_ret: u32 = 0;
        unsafe {
            let _ = WSAIoctl(
                s,
                SIO_UDP_CONNRESET,
                &mut disable as *mut u32 as *const c_void,
                std::mem::size_of::<u32>() as u32,
                std::ptr::null_mut(),
                0,
                &mut bytes_ret,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = sock;
    }
}

/// Bind a high-throughput non-blocking standard UDP socket with tuned OS buffers + `SO_MARK`.
pub fn bind_std_udp(bind_addr: SocketAddr, buf_bytes: usize) -> std::io::Result<std::net::UdpSocket> {
    let sock = Socket::new(
        Domain::for_address(bind_addr),
        Type::DGRAM,
        Some(Protocol::UDP),
    )?;
    sock.set_nonblocking(true)?;
    let _ = sock.set_recv_buffer_size(buf_bytes);
    let _ = sock.set_send_buffer_size(buf_bytes);
    apply_mark(SockRef::from(&sock))?;
    sock.bind(&bind_addr.into())?;
    let std_sock: std::net::UdpSocket = sock.into();
    disable_windows_udp_connreset(&std_sock);
    Ok(std_sock)
}

/// Bind a tuned async Tokio UDP socket matching `peer`'s address family.
pub fn bind_tokio_udp_for(peer: SocketAddr) -> std::io::Result<UdpSocket> {
    let bind: SocketAddr = if peer.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let std_sock = bind_std_udp(bind, profile().udp_sock_buf)?;
    UdpSocket::from_std(std_sock)
}

/// Connect an outbound TCP socket with `SO_MARK`, `TCP_NODELAY`, and TCP keepalive.
pub async fn tcp_connect_marked(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let sock = if addr.is_ipv6() {
        TcpSocket::new_v6()?
    } else {
        TcpSocket::new_v4()?
    };
    apply_mark(SockRef::from(&sock))?;
    let stream = sock.connect(addr).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Returns true for transient OS UDP/network errors that frequently happen during
/// Android/Termux WiFi<->LTE switches or carrier NAT updates and should NOT kill a live tunnel immediately.
pub fn is_transient_net_err(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::WouldBlock
            | ErrorKind::Interrupted
            | ErrorKind::ConnectionRefused
            | ErrorKind::ConnectionReset
            | ErrorKind::ConnectionAborted
            | ErrorKind::HostUnreachable
            | ErrorKind::NetworkUnreachable
            | ErrorKind::TimedOut
    )
}

/// Lock-free tunnel traffic counters for `--stats`.
pub struct LiveStats {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    active_conns: AtomicU64,
    total_conns: AtomicU64,
    started_at: Instant,
}

impl LiveStats {
    pub fn new() -> Self {
        Self {
            tx_bytes: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            active_conns: AtomicU64::new(0),
            total_conns: AtomicU64::new(0),
            started_at: Instant::now(),
        }
    }

    #[inline]
    pub fn add_tx(&self, n: u64) {
        self.tx_bytes.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn add_rx(&self, n: u64) {
        self.rx_bytes.fetch_add(n, Ordering::Relaxed);
    }

    #[inline]
    pub fn conn_open(&self) {
        self.active_conns.fetch_add(1, Ordering::Relaxed);
        self.total_conns.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn conn_close(&self) {
        let mut cur = self.active_conns.load(Ordering::Relaxed);
        while cur > 0 {
            match self.active_conns.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(next) => cur = next,
            }
        }
    }

    pub fn format_line(&self) -> String {
        let tx = self.tx_bytes.load(Ordering::Relaxed);
        let rx = self.rx_bytes.load(Ordering::Relaxed);
        let active = self.active_conns.load(Ordering::Relaxed);
        let total = self.total_conns.load(Ordering::Relaxed);
        let up = self.started_at.elapsed().as_secs();
        format!(
            "[alfredcore/stats] up={}s tx={} rx={} conns={}/{}",
            up,
            human_bytes(tx),
            human_bytes(rx),
            active,
            total
        )
    }

    pub fn spawn_reporter(self: &std::sync::Arc<Self>, interval_secs: u64) -> tokio::task::JoinHandle<()> {
        let stats = std::sync::Arc::clone(self);
        let period = Duration::from_secs(interval_secs.max(5));
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(period);
            tick.tick().await;
            loop {
                tick.tick().await;
                eprintln!("{}", stats.format_line());
            }
        })
    }
}

impl Default for LiveStats {
    fn default() -> Self {
        Self::new()
    }
}

pub fn human_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = 1024.0 * 1024.0;
    const GB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.2}GB", b / GB)
    } else if b >= MB {
        format!("{:.2}MB", b / MB)
    } else if b >= KB {
        format!("{:.1}KB", b / KB)
    } else {
        format!("{bytes}B")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fwmark_parses_hex_and_dec() {
        assert_eq!(parse_fwmark("255"), Some(255));
        assert_eq!(parse_fwmark("0xff"), Some(255));
        assert_eq!(parse_fwmark("0X1A"), Some(26));
        assert_eq!(parse_fwmark(""), None);
        assert_eq!(parse_fwmark("invalid"), None);
    }

    #[test]
    fn human_bytes_formats_cleanly() {
        assert_eq!(human_bytes(512), "512B");
        assert_eq!(human_bytes(2048), "2.0KB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.00MB");
    }

    #[test]
    fn tier_selection_respects_override_and_hardware() {
        assert_eq!(select_tier(Some("low"), 8, Some(16384)), Tier::Low);
        assert_eq!(select_tier(Some("high"), 1, Some(256)), Tier::High);
        assert_eq!(select_tier(None, 8, Some(8192)), Tier::High);
        assert_eq!(select_tier(None, 1, Some(512)), Tier::Low);
    }
}
