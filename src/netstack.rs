use anyhow::{anyhow, Result};
use rand_core::{OsRng, RngCore};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::socket::udp::{
    PacketBuffer as UdpPacketBuffer, PacketMetadata, SendError as UdpSendError, Socket as UdpSocket,
};
use smoltcp::time::{Duration as SmolDuration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant as StdInstant};
use tokio::sync::{mpsc, oneshot, Notify};

const TCP_RX_BUF_SIZE: usize = 524_288; // 512 KB (enables window scaling for high-BDP download throughput)
const TCP_TX_BUF_SIZE: usize = 524_288; // 512 KB (symmetrical upload throughput)
const TCP_CHAN_CAP: usize = 64; // 64 x 64 KB = 4 MB max queued per stream (prevents OOM bursts)
const UDP_BUF_BYTES: usize = 262_144; // 256 KB per direction (4x larger to absorb call/game bursts)
const UDP_BUF_SLOTS: usize = 256;
const UDP_CHAN_CAP: usize = 512;
const WOW_UDP_BUF_BYTES: usize = 1_048_576; // 1 MB per direction for WARP-in-WARP outer mux socket
const WOW_UDP_BUF_SLOTS: usize = 1024;
const WOW_UDP_CHAN_CAP: usize = 2048;
const RECV_CHUNK: usize = 65_536;
const DNS_TIMEOUT: Duration = Duration::from_secs(6);
const DNS_RETRY_1_AFTER: Duration = Duration::from_millis(1000);
const DNS_RETRY_2_AFTER: Duration = Duration::from_millis(1400);
const DNS_CACHE_MAX: usize = 512;
const DNS_TTL_MIN_SECS: u32 = 30;
const DNS_TTL_MAX_SECS: u32 = 300;
const MAX_POLL_SLEEP: Duration = Duration::from_millis(250);
const BACKPRESSURE_POLL_SLEEP: Duration = Duration::from_millis(2);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_FRAG_ENTRIES: usize = 16;
const MAX_REASSEMBLED_BYTES: usize = 16_384;
const FRAG_TIMEOUT: Duration = Duration::from_secs(2);
const WARN_INTERVAL: Duration = Duration::from_secs(5);

/// Bidirectional byte stream backed by a `smoltcp` TCP socket inside the WireGuard tunnel.
pub struct TunnelStream {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
    pub wake: Arc<Notify>,
}

/// Bidirectional datagram socket backed by a `smoltcp` UDP socket inside the WireGuard tunnel (IPv4 + IPv6).
pub struct TunnelUdpSocket {
    pub tx: mpsc::Sender<(IpAddr, u16, Vec<u8>)>,
    pub rx: mpsc::Receiver<(IpAddr, u16, Vec<u8>)>,
    pub wake: Arc<Notify>,
}

/// Request from the SOCKS5 listener asking `netstack` to open TCP, open UDP, or resolve DNS through WireGuard.
pub enum TunnelRequest {
    DialTcp {
        target: IpAddr,
        port: u16,
        reply: oneshot::Sender<Result<TunnelStream>>,
    },
    OpenUdp {
        reply: oneshot::Sender<Result<TunnelUdpSocket>>,
    },
    OpenUdpLarge {
        reply: oneshot::Sender<Result<TunnelUdpSocket>>,
    },
    ResolveA {
        domain: String,
        dns_server: Ipv4Addr,
        reply: oneshot::Sender<Result<Ipv4Addr>>,
    },
}

struct BridgeEntry {
    handle: SocketHandle,
    reply: Option<oneshot::Sender<Result<TunnelStream>>>,
    from_client: Option<mpsc::Receiver<Vec<u8>>>,
    to_client: Option<mpsc::Sender<Vec<u8>>>,
    tx_buf: Vec<u8>,
    tx_off: usize,
    pending_rx: Option<Vec<u8>>,
    client_closed: bool,
}

impl BridgeEntry {
    #[inline]
    fn tx_rem(&self) -> usize {
        self.tx_buf.len().saturating_sub(self.tx_off)
    }

    #[inline]
    fn tx_push(&mut self, chunk: &[u8]) {
        if self.tx_off == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_off = 0;
        }
        self.tx_buf.extend_from_slice(chunk);
    }

    #[inline]
    fn tx_consume(&mut self, sent: usize) {
        self.tx_off += sent;
        if self.tx_off == self.tx_buf.len() {
            self.tx_buf.clear();
            self.tx_off = 0;
        } else if self.tx_off >= 32_768 && self.tx_off * 2 >= self.tx_buf.len() {
            self.tx_buf.drain(..self.tx_off);
            self.tx_off = 0;
        }
    }
}

struct UdpRelayEntry {
    handle: SocketHandle,
    from_client: mpsc::Receiver<(IpAddr, u16, Vec<u8>)>,
    to_client: mpsc::Sender<(IpAddr, u16, Vec<u8>)>,
    pending_tx: VecDeque<(IpAddr, u16, Vec<u8>)>,
    pending_rx: Option<(IpAddr, u16, Vec<u8>)>,
    max_slots: usize,
    last_active: StdInstant,
    dropped_rx: u64,
    dropped_tx: u64,
    last_warn: Option<StdInstant>,
}

struct DnsEntry {
    handle: SocketHandle,
    domain: String,
    tx_id: u16,
    query: Vec<u8>,
    dns_server: Ipv4Addr,
    retries: u8,
    sent_at: StdInstant,
    last_sent_at: StdInstant,
    replies: Vec<oneshot::Sender<Result<Ipv4Addr>>>,
}

struct DnsCache {
    entries: HashMap<String, (Ipv4Addr, StdInstant)>,
}

impl DnsCache {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn normalize_key(domain: &str) -> String {
        domain.trim().trim_end_matches('.').to_ascii_lowercase()
    }

    fn get(&mut self, key: &str) -> Option<Ipv4Addr> {
        if let Some(&(ip, exp)) = self.entries.get(key) {
            if StdInstant::now() < exp {
                return Some(ip);
            }
            self.entries.remove(key);
        }
        None
    }

    fn insert(&mut self, key: String, ip: Ipv4Addr, ttl_secs: u32) {
        let now = StdInstant::now();
        if self.entries.len() >= DNS_CACHE_MAX && !self.entries.contains_key(&key) {
            self.entries.retain(|_, (_, exp)| *exp > now);
            if self.entries.len() >= DNS_CACHE_MAX {
                let mut by_exp: Vec<(String, StdInstant)> = self
                    .entries
                    .iter()
                    .map(|(k, (_, exp))| (k.clone(), *exp))
                    .collect();
                by_exp.sort_by_key(|(_, exp)| *exp);
                for (old_k, _) in by_exp.into_iter().take(DNS_CACHE_MAX / 4) {
                    self.entries.remove(&old_k);
                }
            }
        }
        let clamped = ttl_secs.clamp(DNS_TTL_MIN_SECS, DNS_TTL_MAX_SECS);
        self.entries.insert(key, (ip, now + Duration::from_secs(clamped as u64)));
    }
}

enum FeedOutcome {
    NotFragmented,
    Consumed,
    Reassembled {
        src_ip: IpAddr,
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
    },
}

#[derive(Hash, Eq, PartialEq, Clone)]
enum FragKey {
    V4(Ipv4Addr, Ipv4Addr, u16),
    V6(Ipv6Addr, Ipv6Addr, u32),
}

struct FragEntry {
    key: FragKey,
    created_at: StdInstant,
    buf: Vec<u8>,
    ranges: Vec<(usize, usize)>,
    total_len: Option<usize>,
}

impl FragEntry {
    fn insert(&mut self, offset: usize, data: &[u8], more: bool) -> bool {
        let end = match offset.checked_add(data.len()) {
            Some(e) if e <= MAX_REASSEMBLED_BYTES => e,
            _ => return false,
        };
        if end > self.buf.len() {
            self.buf.resize(end, 0);
        }
        self.buf[offset..end].copy_from_slice(data);
        if !more {
            self.total_len = Some(end);
        }
        self.ranges.push((offset, end));
        self.ranges.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.ranges.len());
        for (s, e) in self.ranges.drain(..) {
            if let Some(last) = merged.last_mut() {
                if s <= last.1 {
                    last.1 = last.1.max(e);
                    continue;
                }
            }
            merged.push((s, e));
        }
        self.ranges = merged;
        true
    }

    fn is_complete(&self) -> bool {
        if let Some(total) = self.total_len {
            self.ranges.len() == 1 && self.ranges[0].0 == 0 && self.ranges[0].1 >= total
        } else {
            false
        }
    }
}

struct UdpReassembler {
    entries: Vec<FragEntry>,
}

impl UdpReassembler {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn gc(&mut self) {
        self.entries.retain(|e| e.created_at.elapsed() < FRAG_TIMEOUT);
    }

    fn feed(&mut self, pkt: &[u8]) -> FeedOutcome {
        if pkt.is_empty() {
            return FeedOutcome::NotFragmented;
        }
        let version = pkt[0] >> 4;
        if version == 4 {
            self.feed_v4(pkt)
        } else if version == 6 {
            self.feed_v6(pkt)
        } else {
            FeedOutcome::NotFragmented
        }
    }

    fn feed_v4(&mut self, pkt: &[u8]) -> FeedOutcome {
        if pkt.len() < 20 {
            return FeedOutcome::NotFragmented;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return FeedOutcome::NotFragmented;
        }
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total_len < ihl || total_len > pkt.len() {
            return FeedOutcome::NotFragmented;
        }
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        let more = (flags_frag & 0x2000) != 0;
        let offset = ((flags_frag & 0x1FFF) as usize) * 8;
        if !more && offset == 0 {
            return FeedOutcome::NotFragmented;
        }
        if pkt[9] != 17 {
            return FeedOutcome::Consumed;
        }
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
        let key = FragKey::V4(src_ip, dst_ip, ip_id);
        self.push_fragment(key, IpAddr::V4(src_ip), offset, &pkt[ihl..total_len], more)
    }

    fn feed_v6(&mut self, pkt: &[u8]) -> FeedOutcome {
        if pkt.len() < 48 || pkt[6] != 44 {
            return FeedOutcome::NotFragmented;
        }
        let next_hdr = pkt[40];
        if next_hdr != 17 {
            return FeedOutcome::Consumed;
        }
        let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if payload_len < 8 || 40 + payload_len > pkt.len() {
            return FeedOutcome::Consumed;
        }
        let frag_field = u16::from_be_bytes([pkt[42], pkt[43]]);
        let offset = ((frag_field >> 3) as usize) * 8;
        let more = (frag_field & 0x0001) != 0;
        if !more && offset == 0 {
            return FeedOutcome::NotFragmented;
        }
        let mut src_o = [0u8; 16];
        let mut dst_o = [0u8; 16];
        src_o.copy_from_slice(&pkt[8..24]);
        dst_o.copy_from_slice(&pkt[24..40]);
        let src_ip = Ipv6Addr::from(src_o);
        let dst_ip = Ipv6Addr::from(dst_o);
        let frag_id = u32::from_be_bytes([pkt[44], pkt[45], pkt[46], pkt[47]]);
        let key = FragKey::V6(src_ip, dst_ip, frag_id);
        self.push_fragment(key, IpAddr::V6(src_ip), offset, &pkt[48..40 + payload_len], more)
    }

    fn push_fragment(
        &mut self,
        key: FragKey,
        src_ip: IpAddr,
        offset: usize,
        data: &[u8],
        more: bool,
    ) -> FeedOutcome {
        self.gc();
        let pos = if let Some(idx) = self.entries.iter().position(|e| e.key == key) {
            idx
        } else {
            if self.entries.len() >= MAX_FRAG_ENTRIES {
                self.entries.remove(0);
            }
            self.entries.push(FragEntry {
                key,
                created_at: StdInstant::now(),
                buf: Vec::with_capacity(data.len().max(2048).min(MAX_REASSEMBLED_BYTES)),
                ranges: Vec::with_capacity(4),
                total_len: None,
            });
            self.entries.len() - 1
        };

        if !self.entries[pos].insert(offset, data, more) {
            self.entries.remove(pos);
            return FeedOutcome::Consumed;
        }
        if !self.entries[pos].is_complete() {
            return FeedOutcome::Consumed;
        }
        let entry = self.entries.remove(pos);
        let total = entry.total_len.unwrap_or(0);
        if total < 8 || entry.buf.len() < 8 {
            return FeedOutcome::Consumed;
        }
        let src_port = u16::from_be_bytes([entry.buf[0], entry.buf[1]]);
        let dst_port = u16::from_be_bytes([entry.buf[2], entry.buf[3]]);
        let udp_len = u16::from_be_bytes([entry.buf[4], entry.buf[5]]) as usize;
        if udp_len < 8 || udp_len > total || udp_len > entry.buf.len() {
            return FeedOutcome::Consumed;
        }
        FeedOutcome::Reassembled {
            src_ip,
            src_port,
            dst_port,
            payload: entry.buf[8..udp_len].to_vec(),
        }
    }
}

fn sum_words(mut acc: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i + 1 < data.len() {
        acc += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        acc += (data[i] as u32) << 8;
    }
    acc
}

fn finalize_checksum(mut acc: u32) -> u16 {
    while (acc >> 16) != 0 {
        acc = (acc & 0xFFFF) + (acc >> 16);
    }
    !(acc as u16)
}

fn build_udp_segment_v4(src: Ipv4Addr, dst: Ipv4Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let mut seg = Vec::with_capacity(udp_len as usize);
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&udp_len.to_be_bytes());
    seg.extend_from_slice(&[0u8, 0u8]);
    seg.extend_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src.octets());
    pseudo[4..8].copy_from_slice(&dst.octets());
    pseudo[9] = 17;
    pseudo[10..12].copy_from_slice(&udp_len.to_be_bytes());
    let mut csum = finalize_checksum(sum_words(sum_words(0, &pseudo), &seg));
    if csum == 0 {
        csum = 0xFFFF;
    }
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn build_udp_segment_v6(src: Ipv6Addr, dst: Ipv6Addr, src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u32;
    let mut seg = Vec::with_capacity(udp_len as usize);
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&(udp_len as u16).to_be_bytes());
    seg.extend_from_slice(&[0u8, 0u8]);
    seg.extend_from_slice(payload);

    let mut pseudo = [0u8; 40];
    pseudo[0..16].copy_from_slice(&src.octets());
    pseudo[16..32].copy_from_slice(&dst.octets());
    pseudo[32..36].copy_from_slice(&udp_len.to_be_bytes());
    pseudo[39] = 17;
    let mut csum = finalize_checksum(sum_words(sum_words(0, &pseudo), &seg));
    if csum == 0 {
        csum = 0xFFFF;
    }
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    seg
}

/// Build RFC 791 IPv4 fragments for a UDP datagram larger than `mtu - 28`.
fn fragment_udp_v4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    mtu: usize,
    ip_id: u16,
) -> Vec<Vec<u8>> {
    if payload.len() > 65_507 {
        return Vec::new();
    }
    let max_frag_data = ((mtu.saturating_sub(20)) / 8) * 8;
    if max_frag_data < 8 {
        return Vec::new();
    }
    let seg = build_udp_segment_v4(src, dst, src_port, dst_port, payload);
    let mut out = Vec::with_capacity((seg.len() + max_frag_data - 1) / max_frag_data);
    let mut offset = 0;
    while offset < seg.len() {
        let end = (offset + max_frag_data).min(seg.len());
        let chunk = &seg[offset..end];
        let more = end < seg.len();
        let flags_frag = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
        let total_len = (20 + chunk.len()) as u16;
        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.push(0x45);
        pkt.push(0x00);
        pkt.extend_from_slice(&total_len.to_be_bytes());
        pkt.extend_from_slice(&ip_id.to_be_bytes());
        pkt.extend_from_slice(&flags_frag.to_be_bytes());
        pkt.push(64);
        pkt.push(17);
        pkt.extend_from_slice(&[0u8, 0u8]);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        let hdr_csum = finalize_checksum(sum_words(0, &pkt[..20]));
        pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());
        pkt.extend_from_slice(chunk);
        out.push(pkt);
        offset = end;
    }
    out
}

/// Build RFC 8200 IPv6 fragments (Fragment Header next_header=44) for a UDP datagram larger than `mtu - 48`.
fn fragment_udp_v6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    mtu: usize,
    frag_id: u32,
) -> Vec<Vec<u8>> {
    if payload.len() > 65_507 {
        return Vec::new();
    }
    let max_frag_data = ((mtu.saturating_sub(48)) / 8) * 8;
    if max_frag_data < 8 {
        return Vec::new();
    }
    let seg = build_udp_segment_v6(src, dst, src_port, dst_port, payload);
    let mut out = Vec::with_capacity((seg.len() + max_frag_data - 1) / max_frag_data);
    let mut offset = 0;
    while offset < seg.len() {
        let end = (offset + max_frag_data).min(seg.len());
        let chunk = &seg[offset..end];
        let more = end < seg.len();
        let frag_field = (((offset / 8) as u16) << 3) | if more { 0x0001 } else { 0 };
        let payload_len = (8 + chunk.len()) as u16;
        let mut pkt = Vec::with_capacity(48 + chunk.len());
        pkt.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]);
        pkt.extend_from_slice(&payload_len.to_be_bytes());
        pkt.push(44); // Fragment Header
        pkt.push(64); // Hop Limit
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.push(17); // UDP
        pkt.push(0);
        pkt.extend_from_slice(&frag_field.to_be_bytes());
        pkt.extend_from_slice(&frag_id.to_be_bytes());
        pkt.extend_from_slice(chunk);
        out.push(pkt);
        offset = end;
    }
    out
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from_bytes(&v4.octets())),
        IpAddr::V6(v6) => IpAddress::Ipv6(Ipv6Address::from_bytes(&v6.octets())),
    }
}

fn from_smol_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => {
            let b = v4.as_bytes();
            IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
        }
        IpAddress::Ipv6(v6) => {
            let mut o = [0u8; 16];
            o.copy_from_slice(v6.as_bytes());
            IpAddr::V6(Ipv6Addr::from(o))
        }
    }
}

/// In-memory L3 (IP) virtual network device bridging `smoltcp` to `boringtun` WireGuard channels.
pub struct TunnelDevice {
    mtu: usize,
    pub rx_queue: VecDeque<Vec<u8>>,
    pub tx_queue: VecDeque<Vec<u8>>,
}

impl TunnelDevice {
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.clamp(576, 1420),
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }

    pub fn push_rx(&mut self, packet: Vec<u8>) {
        self.rx_queue.push_back(packet);
    }

    pub fn pop_tx(&mut self) -> Option<Vec<u8>> {
        self.tx_queue.pop_front()
    }
}

pub struct TunnelRxToken(Vec<u8>);

impl RxToken for TunnelRxToken {
    fn consume<R, F>(mut self, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        f(&mut self.0)
    }
}

pub struct TunnelTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for TunnelTxToken<'a> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for TunnelDevice {
    type RxToken<'a> = TunnelRxToken;
    type TxToken<'a> = TunnelTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((TunnelRxToken(pkt), TunnelTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunnelTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Build a dual-stack (IPv4 + optional IPv6) `smoltcp` interface bound to Cloudflare WARP addresses.
pub fn create_interface(
    device: &mut TunnelDevice,
    ipv4_str: &str,
    ipv6_opt: Option<&str>,
) -> Result<(Interface, bool)> {
    let clean_v4 = ipv4_str.split('/').next().unwrap_or(ipv4_str).trim();
    let ip4 = Ipv4Address::from_str(clean_v4)
        .map_err(|_| anyhow!("invalid WARP IPv4 address: {ipv4_str}"))?;

    let ip6 = ipv6_opt
        .map(|s| s.split('/').next().unwrap_or(s).trim())
        .filter(|s| !s.is_empty())
        .and_then(|s| Ipv6Address::from_str(s).ok());

    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = OsRng.next_u64();
    let mut iface = Interface::new(cfg, device, Instant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip4), 32));
        if let Some(v6) = ip6 {
            let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 128));
        }
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(ip4)
        .map_err(|_| anyhow!("failed to install default IPv4 route"))?;
    let has_v6 = if let Some(v6) = ip6 {
        iface.routes_mut().add_default_ipv6_route(v6).is_ok()
    } else {
        false
    };
    Ok((iface, has_v6))
}

async fn flush_tx(device: &mut TunnelDevice, tx_to_wg: &mpsc::Sender<Vec<u8>>) -> bool {
    while let Some(out) = device.pop_tx() {
        match tx_to_wg.try_send(out) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(pkt)) => {
                if tx_to_wg.send(pkt).await.is_err() {
                    return false;
                }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    }
    true
}

/// Build a minimal RFC 1035 DNS A-record query packet.
pub fn build_dns_query_a(tx_id: u16, domain: &str) -> Result<Vec<u8>> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(anyhow!("invalid DNS label in '{domain}'"));
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01]); // QTYPE=A
    pkt.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    Ok(pkt)
}

fn skip_dns_name(buf: &[u8], mut offset: usize) -> Option<usize> {
    let mut jumps = 0;
    loop {
        if offset >= buf.len() || jumps > 64 {
            return None;
        }
        let len = buf[offset];
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= buf.len() {
                return None;
            }
            return Some(offset + 2);
        }
        if len == 0 {
            return Some(offset + 1);
        }
        offset += 1 + (len as usize);
        jumps += 1;
    }
}

enum DnsParseOutcome {
    Answer(Ipv4Addr, u32),
    DefinitiveError(&'static str),
    RetryFallback,
    Ignore,
}

fn parse_dns_response_classified(buf: &[u8], expected_tx_id: u16) -> DnsParseOutcome {
    if buf.len() < 12 {
        return DnsParseOutcome::Ignore;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expected_tx_id {
        return DnsParseOutcome::Ignore;
    }
    let qr = (buf[2] & 0x80) != 0;
    if !qr {
        return DnsParseOutcome::Ignore;
    }
    let tc = (buf[2] & 0x02) != 0;
    let rcode = buf[3] & 0x0F;
    if rcode == 3 {
        return DnsParseOutcome::DefinitiveError("NXDOMAIN");
    }
    if rcode == 2 || rcode == 4 || rcode == 5 {
        return DnsParseOutcome::RetryFallback;
    }
    if rcode != 0 {
        return DnsParseOutcome::DefinitiveError("DNS error response");
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        let Some(next) = skip_dns_name(buf, off) else {
            return DnsParseOutcome::Ignore;
        };
        off = next;
        if off + 4 > buf.len() {
            return DnsParseOutcome::Ignore;
        }
        off += 4;
    }
    for _ in 0..ancount {
        let Some(next) = skip_dns_name(buf, off) else {
            return DnsParseOutcome::Ignore;
        };
        off = next;
        if off + 10 > buf.len() {
            return DnsParseOutcome::Ignore;
        }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let ttl = u32::from_be_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            return DnsParseOutcome::Ignore;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return DnsParseOutcome::Answer(
                Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3]),
                ttl,
            );
        }
        off += rdlen;
    }
    if !tc {
        DnsParseOutcome::DefinitiveError("no IPv4 A record")
    } else {
        DnsParseOutcome::RetryFallback
    }
}

/// Parse the first IPv4 A record and its TTL (seconds) matching `expected_tx_id`.
pub fn parse_dns_response_a_with_ttl(buf: &[u8], expected_tx_id: u16) -> Option<(Ipv4Addr, u32)> {
    match parse_dns_response_classified(buf, expected_tx_id) {
        DnsParseOutcome::Answer(ip, ttl) => Some((ip, ttl)),
        _ => None,
    }
}

/// Parse the first IPv4 A record matching `expected_tx_id` from a DNS response.
pub fn parse_dns_response_a(buf: &[u8], expected_tx_id: u16) -> Option<Ipv4Addr> {
    parse_dns_response_a_with_ttl(buf, expected_tx_id).map(|(ip, _)| ip)
}

fn fallback_dns_server(primary: Ipv4Addr) -> Ipv4Addr {
    let cf_alt = Ipv4Addr::new(1, 0, 0, 1);
    if primary == cf_alt {
        Ipv4Addr::new(8, 8, 8, 8)
    } else {
        cf_alt
    }
}

fn pump_dns(sockets: &mut SocketSet<'_>, dns_entries: &mut Vec<DnsEntry>, dns_cache: &mut DnsCache) {
    dns_entries.retain_mut(|d| {
        d.replies.retain(|r| !r.is_closed());
        if d.replies.is_empty() {
            sockets.remove(d.handle);
            return false;
        }
        if d.sent_at.elapsed() >= DNS_TIMEOUT {
            for reply in d.replies.drain(..) {
                let _ = reply.send(Err(anyhow!("tunnel DNS timeout")));
            }
            sockets.remove(d.handle);
            return false;
        }
        let sock = sockets.get_mut::<UdpSocket>(d.handle);
        let mut need_fallback_now = false;
        while sock.can_recv() {
            let Ok((data, _meta)) = sock.recv() else {
                break;
            };
            match parse_dns_response_classified(data, d.tx_id) {
                DnsParseOutcome::Answer(ip, ttl) => {
                    dns_cache.insert(d.domain.clone(), ip, ttl);
                    for reply in d.replies.drain(..) {
                        let _ = reply.send(Ok(ip));
                    }
                    sockets.remove(d.handle);
                    return false;
                }
                DnsParseOutcome::DefinitiveError(msg) => {
                    for reply in d.replies.drain(..) {
                        let _ = reply.send(Err(anyhow!("tunnel DNS {msg}")));
                    }
                    sockets.remove(d.handle);
                    return false;
                }
                DnsParseOutcome::RetryFallback => {
                    need_fallback_now = true;
                }
                DnsParseOutcome::Ignore => {}
            }
        }
        if need_fallback_now {
            if d.retries < 2 {
                let alt = fallback_dns_server(d.dns_server);
                let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bytes(&alt.octets())), 53);
                if sock.send_slice(&d.query, dst).is_ok() {
                    d.retries = 2;
                    d.last_sent_at = StdInstant::now();
                }
            } else {
                for reply in d.replies.drain(..) {
                    let _ = reply.send(Err(anyhow!("tunnel DNS server failed")));
                }
                sockets.remove(d.handle);
                return false;
            }
        } else if d.retries == 0 && d.last_sent_at.elapsed() >= DNS_RETRY_1_AFTER {
            let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bytes(&d.dns_server.octets())), 53);
            if sock.send_slice(&d.query, dst).is_ok() {
                d.retries = 1;
                d.last_sent_at = StdInstant::now();
            }
        } else if d.retries == 1 && d.last_sent_at.elapsed() >= DNS_RETRY_2_AFTER {
            let alt = fallback_dns_server(d.dns_server);
            let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bytes(&alt.octets())), 53);
            if sock.send_slice(&d.query, dst).is_ok() {
                d.retries = 2;
                d.last_sent_at = StdInstant::now();
            }
        }
        true
    });
}

fn deliver_reassembled_udp(
    sockets: &SocketSet<'_>,
    relays: &mut [UdpRelayEntry],
    src_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: Vec<u8>,
) {
    for u in relays.iter_mut() {
        if sockets.get::<UdpSocket>(u.handle).endpoint().port == dst_port {
            u.last_active = StdInstant::now();
            match u.to_client.try_send((src_ip, src_port, payload)) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    u.dropped_rx += 1;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
            return;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn pump_udp_relays(
    sockets: &mut SocketSet<'_>,
    relays: &mut Vec<UdpRelayEntry>,
    tx_raw_fragments: &mut VecDeque<Vec<u8>>,
    local_v4: Ipv4Addr,
    local_v6: Option<Ipv6Addr>,
    mtu: usize,
    next_ip_id: &mut u16,
    next_v6_frag_id: &mut u32,
) {
    let max_udp_v4 = mtu.saturating_sub(28);
    let max_udp_v6 = mtu.saturating_sub(48);
    relays.retain_mut(|u| {
        if u.to_client.is_closed() || u.last_active.elapsed() >= UDP_IDLE_TIMEOUT {
            sockets.remove(u.handle);
            return false;
        }

        let mut client_disconnected = false;
        while u.pending_tx.len() < u.max_slots {
            match u.from_client.try_recv() {
                Ok((dst_ip, dst_port, payload)) => {
                    if dst_ip.is_unspecified() || dst_port == 0 {
                        u.dropped_tx += 1;
                        continue;
                    }
                    if dst_ip.is_ipv6() && local_v6.is_none() {
                        continue;
                    }
                    u.pending_tx.push_back((dst_ip, dst_port, payload));
                    u.last_active = StdInstant::now();
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    client_disconnected = true;
                    break;
                }
            }
        }

        let sock = sockets.get_mut::<UdpSocket>(u.handle);
        let src_port = sock.endpoint().port;
        while let Some((dst_ip, dst_port, payload)) = u.pending_tx.pop_front() {
            let needs_frag = match dst_ip {
                IpAddr::V4(_) => payload.len() > max_udp_v4,
                IpAddr::V6(_) => payload.len() > max_udp_v6,
            };
            if needs_frag {
                // Android TUN MTU is 9000, so apps routinely emit 1200-1500B UDP datagrams.
                // Fragment cleanly to tunnel MTU instead of silently dropping them.
                let frags = match dst_ip {
                    IpAddr::V4(v4) => {
                        let id = *next_ip_id;
                        *next_ip_id = next_ip_id.wrapping_add(1);
                        fragment_udp_v4(local_v4, v4, src_port, dst_port, &payload, mtu, id)
                    }
                    IpAddr::V6(v6) => {
                        if let Some(src_v6) = local_v6 {
                            let id = *next_v6_frag_id;
                            *next_v6_frag_id = next_v6_frag_id.wrapping_add(1);
                            fragment_udp_v6(src_v6, v6, src_port, dst_port, &payload, mtu, id)
                        } else {
                            Vec::new()
                        }
                    }
                };
                if frags.is_empty() {
                    u.dropped_tx += 1;
                } else {
                    for pkt in frags {
                        tx_raw_fragments.push_back(pkt);
                    }
                }
                continue;
            }
            if !sock.can_send() {
                u.pending_tx.push_front((dst_ip, dst_port, payload));
                break;
            }
            let ep = IpEndpoint::new(to_smol_ip(dst_ip), dst_port);
            match sock.send_slice(&payload, ep) {
                Ok(()) => {}
                Err(UdpSendError::BufferFull) => {
                    u.pending_tx.push_front((dst_ip, dst_port, payload));
                    break;
                }
                Err(UdpSendError::Unaddressable) => {
                    // Drop only the bad datagram instead of head-of-line wedging the whole socket.
                    u.dropped_tx += 1;
                }
            }
        }

        let mut rx_closed = false;
        if let Some(pending) = u.pending_rx.take() {
            match u.to_client.try_send(pending) {
                Ok(()) => u.last_active = StdInstant::now(),
                Err(mpsc::error::TrySendError::Full(unsent)) => {
                    u.pending_rx = Some(unsent);
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    rx_closed = true;
                }
            }
        }

        while !rx_closed && u.pending_rx.is_none() && sock.can_recv() {
            match sock.recv() {
                Ok((data, meta)) => {
                    let src_ip = from_smol_ip(meta.endpoint.addr);
                    let item = (src_ip, meta.endpoint.port, data.to_vec());
                    u.last_active = StdInstant::now();
                    match u.to_client.try_send(item) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(unsent)) => {
                            u.pending_rx = Some(unsent);
                            break;
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            rx_closed = true;
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }

        if (u.dropped_rx > 0 || u.dropped_tx > 0)
            && u.last_warn.is_none_or(|t| t.elapsed() >= WARN_INTERVAL)
        {
            eprintln!(
                "[alfredcore/netstack] UDP relay port={} drops: tx={} rx={}",
                src_port, u.dropped_tx, u.dropped_rx
            );
            u.dropped_tx = 0;
            u.dropped_rx = 0;
            u.last_warn = Some(StdInstant::now());
        }

        if rx_closed || (client_disconnected && u.pending_tx.is_empty()) {
            sockets.remove(u.handle);
            return false;
        }
        true
    });
}

fn pump_bridges(
    sockets: &mut SocketSet<'_>,
    bridges: &mut Vec<BridgeEntry>,
    wake: &Arc<Notify>,
    recv_buf: &mut [u8],
) -> bool {
    let mut did_work = false;
    bridges.retain_mut(|b| {
        let sock = sockets.get_mut::<TcpSocket>(b.handle);
        let state = sock.state();

        if b.reply.as_ref().is_some_and(|r| r.is_closed()) {
            sock.abort();
            sockets.remove(b.handle);
            return false;
        }

        if b.reply.is_some() && matches!(state, TcpState::Established | TcpState::CloseWait) {
            let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(TCP_CHAN_CAP);
            b.from_client = Some(rx_in);
            b.to_client = Some(tx_out);
            did_work = true;
            if let Some(reply) = b.reply.take() {
                if reply
                    .send(Ok(TunnelStream {
                        tx: tx_in,
                        rx: rx_out,
                        wake: Arc::clone(wake),
                    }))
                    .is_err()
                {
                    sock.abort();
                    sockets.remove(b.handle);
                    return false;
                }
            }
        }

        if b.reply.is_some() && matches!(state, TcpState::Closed) {
            if let Some(reply) = b.reply.take() {
                let _ = reply.send(Err(anyhow!("tunnel TCP connection closed before establish")));
            }
            sockets.remove(b.handle);
            return false;
        }

        if let Some(mut rx_in) = b.from_client.take() {
            while b.tx_rem() < TCP_TX_BUF_SIZE {
                match rx_in.try_recv() {
                    Ok(chunk) => {
                        did_work = true;
                        b.tx_push(&chunk);
                    }
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        b.client_closed = true;
                        break;
                    }
                }
            }
            if !b.client_closed {
                b.from_client = Some(rx_in);
            }
        }
        if b.tx_rem() > 0 && sock.can_send() {
            if let Ok(sent) = sock.send_slice(&b.tx_buf[b.tx_off..]) {
                if sent > 0 {
                    did_work = true;
                    b.tx_consume(sent);
                }
            }
        }
        if b.client_closed && b.tx_rem() == 0 && sock.is_open() {
            sock.close();
        }

        if b.to_client.as_ref().is_some_and(|tx| tx.is_closed()) {
            b.to_client = None;
            b.pending_rx = None;
            sock.abort();
            sockets.remove(b.handle);
            return false;
        }

        let mut client_rx_closed = false;
        if let Some(ref tx_out) = b.to_client {
            if let Some(pending) = b.pending_rx.take() {
                match tx_out.try_send(pending) {
                    Ok(()) => {
                        did_work = true;
                    }
                    Err(mpsc::error::TrySendError::Full(unsent)) => {
                        b.pending_rx = Some(unsent);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        client_rx_closed = true;
                    }
                }
            }

            while !client_rx_closed && b.pending_rx.is_none() && sock.can_recv() {
                match sock.recv_slice(recv_buf) {
                    Ok(n) if n > 0 => {
                        did_work = true;
                        let chunk = recv_buf[..n].to_vec();
                        match tx_out.try_send(chunk) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(unsent)) => {
                                b.pending_rx = Some(unsent);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => {
                                client_rx_closed = true;
                                break;
                            }
                        }
                    }
                    _ => break,
                }
            }
        }
        if client_rx_closed {
            b.to_client = None;
            b.pending_rx = None;
            sock.abort();
            sockets.remove(b.handle);
            return false;
        }

        // Signal EOF to client read side once remote FIN has been fully drained;
        // preserve half-close uploads until `b.client_closed` triggers `sock.close()`.
        if state == TcpState::CloseWait && !sock.can_recv() && b.pending_rx.is_none() {
            b.to_client = None;
            if b.client_closed && b.tx_rem() == 0 {
                sock.close();
            }
        }

        if matches!(state, TcpState::Closed) && b.reply.is_none() && b.pending_rx.is_none() {
            sockets.remove(b.handle);
            return false;
        }
        true
    });
    did_work
}

fn pick_ephemeral(
    next_ephemeral: &mut u16,
    sockets: &SocketSet<'_>,
    bridges: &[BridgeEntry],
    udp_relays: &[UdpRelayEntry],
    dns_entries: &[DnsEntry],
) -> u16 {
    for _ in 0..2000 {
        let port = *next_ephemeral;
        *next_ephemeral = if *next_ephemeral >= 60000 { 40000 } else { *next_ephemeral + 1 };
        let used_tcp = bridges
            .iter()
            .any(|b| sockets.get::<TcpSocket>(b.handle).local_endpoint().is_some_and(|ep| ep.port == port));
        if used_tcp {
            continue;
        }
        let used_udp = udp_relays
            .iter()
            .any(|u| sockets.get::<UdpSocket>(u.handle).endpoint().port == port)
            || dns_entries
                .iter()
                .any(|d| sockets.get::<UdpSocket>(d.handle).endpoint().port == port);
        if !used_udp {
            return port;
        }
    }
    let port = *next_ephemeral;
    *next_ephemeral = if *next_ephemeral >= 60000 { 40000 } else { *next_ephemeral + 1 };
    port
}

fn open_udp_entry(
    sockets: &mut SocketSet<'_>,
    bridges: &[BridgeEntry],
    udp_relays: &mut Vec<UdpRelayEntry>,
    dns_entries: &[DnsEntry],
    next_ephemeral: &mut u16,
    wake: &Arc<Notify>,
    slots: usize,
    bytes: usize,
    chan_cap: usize,
    reply: oneshot::Sender<Result<TunnelUdpSocket>>,
) {
    let rx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; slots], vec![0u8; bytes]);
    let tx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; slots], vec![0u8; bytes]);
    let mut sock = UdpSocket::new(rx_buf, tx_buf);
    let local_port = pick_ephemeral(next_ephemeral, sockets, bridges, udp_relays, dns_entries);
    if let Err(err) = sock.bind(local_port) {
        let _ = reply.send(Err(anyhow!("smoltcp UDP relay bind failed: {err:?}")));
        return;
    }
    let (tx_in, rx_in) = mpsc::channel::<(IpAddr, u16, Vec<u8>)>(chan_cap);
    let (tx_out, rx_out) = mpsc::channel::<(IpAddr, u16, Vec<u8>)>(chan_cap);
    let handle = sockets.add(sock);
    if reply
        .send(Ok(TunnelUdpSocket {
            tx: tx_in,
            rx: rx_out,
            wake: Arc::clone(wake),
        }))
        .is_err()
    {
        sockets.remove(handle);
        return;
    }
    udp_relays.push(UdpRelayEntry {
        handle,
        from_client: rx_in,
        to_client: tx_out,
        pending_tx: VecDeque::new(),
        pending_rx: None,
        max_slots: slots,
        last_active: StdInstant::now(),
        dropped_rx: 0,
        dropped_tx: 0,
        last_warn: None,
    });
}

/// Run the background dual-stack `smoltcp` poll loop bridging `SOCKS5` TCP, UDP, and DNS to `boringtun`.
pub async fn run_stack_loop(
    ipv4: String,
    ipv6: Option<String>,
    mtu: usize,
    mut rx_from_wg: mpsc::Receiver<Vec<u8>>,
    tx_to_wg: mpsc::Sender<Vec<u8>>,
    mut req_rx: mpsc::Receiver<TunnelRequest>,
) -> Result<()> {
    let clamped_mtu = mtu.clamp(576, 1420);
    let mut device = TunnelDevice::new(clamped_mtu);
    let (mut iface, has_v6) = create_interface(&mut device, &ipv4, ipv6.as_deref())?;
    let local_v4 = iface
        .ipv4_addr()
        .map(|a| {
            let b = a.as_bytes();
            Ipv4Addr::new(b[0], b[1], b[2], b[3])
        })
        .ok_or_else(|| anyhow!("missing local IPv4 address on interface"))?;
    let local_v6 = if has_v6 {
        ipv6.as_deref()
            .map(|s| s.split('/').next().unwrap_or(s).trim())
            .and_then(|s| Ipv6Addr::from_str(s).ok())
    } else {
        None
    };

    let mut sockets = SocketSet::new(vec![]);
    let mut bridges: Vec<BridgeEntry> = Vec::new();
    let mut udp_relays: Vec<UdpRelayEntry> = Vec::new();
    let mut dns_entries: Vec<DnsEntry> = Vec::new();
    let mut dns_cache = DnsCache::new();
    let mut reassembler = UdpReassembler::new();
    let mut tcp_recv_buf = vec![0u8; RECV_CHUNK];
    let wake = Arc::new(Notify::new());
    let mut next_ephemeral: u16 = 40000 + (OsRng.next_u64() % 18000) as u16;
    let mut next_ip_id: u16 = (OsRng.next_u64() as u16).max(1);
    let mut next_v6_frag_id: u32 = (OsRng.next_u64() as u32).max(1);

    eprintln!(
        "[alfredcore/netstack] smoltcp dual-stack bridge ready (ipv4={ipv4}/32, ipv6={}, mtu={clamped_mtu}, tcp_buf={TCP_RX_BUF_SIZE}/{TCP_TX_BUF_SIZE}B, udp_buf={UDP_BUF_SLOTS}/{UDP_BUF_BYTES}B, dns_cache={DNS_CACHE_MAX})",
        if has_v6 { ipv6.as_deref().unwrap_or("on") } else { "off" }
    );

    loop {
        let has_active = !bridges.is_empty() || !dns_entries.is_empty() || !udp_relays.is_empty();
        let next_wait = if !has_active {
            None
        } else if bridges.iter().any(|b| b.pending_rx.is_some())
            || udp_relays.iter().any(|u| u.pending_rx.is_some())
        {
            Some(BACKPRESSURE_POLL_SLEEP)
        } else {
            let mut wait = iface
                .poll_delay(Instant::now(), &sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or(MAX_POLL_SLEEP);
            if !dns_entries.is_empty() {
                let dns_wait = dns_entries
                    .iter()
                    .map(|d| match d.retries {
                        0 => DNS_RETRY_1_AFTER.saturating_sub(d.last_sent_at.elapsed()),
                        1 => DNS_RETRY_2_AFTER.saturating_sub(d.last_sent_at.elapsed()),
                        _ => DNS_TIMEOUT.saturating_sub(d.sent_at.elapsed()),
                    })
                    .min()
                    .unwrap_or(MAX_POLL_SLEEP);
                wait = wait.min(dns_wait);
            }
            Some(wait.clamp(Duration::from_millis(1), MAX_POLL_SLEEP))
        };

        tokio::select! {
            Some(req) = req_rx.recv() => {
                match req {
                    TunnelRequest::DialTcp { target, port, reply } => {
                        if target.is_ipv6() && !has_v6 {
                            let _ = reply.send(Err(anyhow!("IPv6 not configured on WARP interface")));
                            continue;
                        }
                        let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_RX_BUF_SIZE]);
                        let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_TX_BUF_SIZE]);
                        let mut sock = TcpSocket::new(rx_buf, tx_buf);
                        sock.set_nagle_enabled(false);
                        sock.set_ack_delay(Some(SmolDuration::from_millis(2)));
                        sock.set_timeout(Some(SmolDuration::from_secs(60)));
                        sock.set_keep_alive(Some(SmolDuration::from_secs(30)));
                        let local_port = pick_ephemeral(&mut next_ephemeral, &sockets, &bridges, &udp_relays, &dns_entries);
                        let remote = (to_smol_ip(target), port);
                        match sock.connect(iface.context(), remote, local_port) {
                            Ok(()) => {
                                let handle = sockets.add(sock);
                                bridges.push(BridgeEntry {
                                    handle,
                                    reply: Some(reply),
                                    from_client: None,
                                    to_client: None,
                                    tx_buf: Vec::new(),
                                    tx_off: 0,
                                    pending_rx: None,
                                    client_closed: false,
                                });
                                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                                if !flush_tx(&mut device, &tx_to_wg).await {
                                    return Ok(());
                                }
                            }
                            Err(err) => {
                                let _ = reply.send(Err(anyhow!("smoltcp connect error: {err:?}")));
                            }
                        }
                    }
                    TunnelRequest::OpenUdp { reply } => {
                        open_udp_entry(
                            &mut sockets,
                            &bridges,
                            &mut udp_relays,
                            &dns_entries,
                            &mut next_ephemeral,
                            &wake,
                            UDP_BUF_SLOTS,
                            UDP_BUF_BYTES,
                            UDP_CHAN_CAP,
                            reply,
                        );
                    }
                    TunnelRequest::OpenUdpLarge { reply } => {
                        open_udp_entry(
                            &mut sockets,
                            &bridges,
                            &mut udp_relays,
                            &dns_entries,
                            &mut next_ephemeral,
                            &wake,
                            WOW_UDP_BUF_SLOTS,
                            WOW_UDP_BUF_BYTES,
                            WOW_UDP_CHAN_CAP,
                            reply,
                        );
                    }
                    TunnelRequest::ResolveA { domain, dns_server, reply } => {
                        let key = DnsCache::normalize_key(&domain);
                        if let Some(cached_ip) = dns_cache.get(&key) {
                            let _ = reply.send(Ok(cached_ip));
                            continue;
                        }
                        if let Some(inflight) = dns_entries
                            .iter_mut()
                            .find(|d| d.domain == key && d.dns_server == dns_server)
                        {
                            inflight.replies.push(reply);
                            continue;
                        }
                        let tx_id = (OsRng.next_u64() as u16).max(1);
                        let query = match build_dns_query_a(tx_id, &domain) {
                            Ok(q) => q,
                            Err(err) => {
                                let _ = reply.send(Err(err));
                                continue;
                            }
                        };
                        let rx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 8], vec![0u8; 2048]);
                        let tx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0u8; 512]);
                        let mut sock = UdpSocket::new(rx_buf, tx_buf);
                        let local_port = pick_ephemeral(&mut next_ephemeral, &sockets, &bridges, &udp_relays, &dns_entries);
                        if sock.bind(local_port).is_err() {
                            let _ = reply.send(Err(anyhow!("smoltcp UDP bind failed")));
                            continue;
                        }
                        let dst = IpEndpoint::new(IpAddress::Ipv4(Ipv4Address::from_bytes(&dns_server.octets())), 53);
                        if sock.send_slice(&query, dst).is_err() {
                            let _ = reply.send(Err(anyhow!("smoltcp DNS send failed")));
                            continue;
                        }
                        let handle = sockets.add(sock);
                        let now = StdInstant::now();
                        dns_entries.push(DnsEntry {
                            handle,
                            domain: key,
                            tx_id,
                            query,
                            dns_server,
                            retries: 0,
                            sent_at: now,
                            last_sent_at: now,
                            replies: vec![reply],
                        });
                        let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                        if !flush_tx(&mut device, &tx_to_wg).await {
                            return Ok(());
                        }
                    }
                }
            }
            Some(first_pkt) = rx_from_wg.recv() => {
                // Drain bursts in chunks of 32 (capped at 128 per turn so req_rx/wake stay snappy).
                let mut pending = Some(first_pkt);
                let mut total_processed = 0usize;
                while total_processed < 128 {
                    let mut chunk_count = 0usize;
                    while chunk_count < 32 {
                        let pkt = match pending.take() {
                            Some(p) => p,
                            None => match rx_from_wg.try_recv() {
                                Ok(p) => p,
                                Err(_) => break,
                            },
                        };
                        chunk_count += 1;
                        total_processed += 1;
                        match reassembler.feed(&pkt) {
                            FeedOutcome::NotFragmented => device.push_rx(pkt),
                            FeedOutcome::Consumed => {}
                            FeedOutcome::Reassembled { src_ip, src_port, dst_port, payload } => {
                                deliver_reassembled_udp(&sockets, &mut udp_relays, src_ip, src_port, dst_port, payload);
                            }
                        }
                    }
                    if chunk_count == 0 {
                        break;
                    }
                    let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                    pump_dns(&mut sockets, &mut dns_entries, &mut dns_cache);
                    pump_udp_relays(
                        &mut sockets,
                        &mut udp_relays,
                        &mut device.tx_queue,
                        local_v4,
                        local_v6,
                        clamped_mtu,
                        &mut next_ip_id,
                        &mut next_v6_frag_id,
                    );
                    let _ = pump_bridges(&mut sockets, &mut bridges, &wake, &mut tcp_recv_buf);
                    let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                    if !flush_tx(&mut device, &tx_to_wg).await {
                        return Ok(());
                    }
                    if chunk_count < 32 {
                        break;
                    }
                }
            }
            _ = wake.notified() => {
                // Immediate outbound wakeup for both TCP streams and UDP sockets (zero tick jitter).
                pump_udp_relays(
                    &mut sockets,
                    &mut udp_relays,
                    &mut device.tx_queue,
                    local_v4,
                    local_v6,
                    clamped_mtu,
                    &mut next_ip_id,
                    &mut next_v6_frag_id,
                );
                let _ = pump_bridges(&mut sockets, &mut bridges, &wake, &mut tcp_recv_buf);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                if !flush_tx(&mut device, &tx_to_wg).await {
                    return Ok(());
                }
            }
            _ = async {
                match next_wait {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                pump_dns(&mut sockets, &mut dns_entries, &mut dns_cache);
                pump_udp_relays(
                    &mut sockets,
                    &mut udp_relays,
                    &mut device.tx_queue,
                    local_v4,
                    local_v6,
                    clamped_mtu,
                    &mut next_ip_id,
                    &mut next_v6_frag_id,
                );
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                pump_dns(&mut sockets, &mut dns_entries, &mut dns_cache);
                pump_udp_relays(
                    &mut sockets,
                    &mut udp_relays,
                    &mut device.tx_queue,
                    local_v4,
                    local_v6,
                    clamped_mtu,
                    &mut next_ip_id,
                    &mut next_v6_frag_id,
                );
                let _ = pump_bridges(&mut sockets, &mut bridges, &wake, &mut tcp_recv_buf);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                if !flush_tx(&mut device, &tx_to_wg).await {
                    return Ok(());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dual_stack_interface_init() {
        let mut dev = TunnelDevice::new(1280);
        let (mut iface, has_v6) =
            create_interface(&mut dev, "172.16.0.2/32", Some("2606:4700:110:8a36::2/128")).unwrap();
        assert_eq!(iface.ipv4_addr(), Some(Ipv4Address::new(172, 16, 0, 2)));
        assert!(has_v6);
        dev.push_rx(vec![0x45, 0x00, 0x00, 0x14]);
        let mut sockets = SocketSet::new(vec![]);
        let _ = iface.poll(Instant::now(), &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty());
    }

    #[test]
    fn dns_query_and_compressed_response_roundtrip() {
        let q = build_dns_query_a(0x1234, "example.com").unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34]);
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01;
        resp.extend_from_slice(&[
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x3C,
            0x00, 0x04,
            1, 2, 3, 4,
        ]);
        assert_eq!(parse_dns_response_a(&resp, 0x1234), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(parse_dns_response_a(&resp, 0x9999), None);
    }

    #[test]
    fn ipv4_udp_fragment_and_out_of_order_reassemble_roundtrip() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(149, 154, 167, 50);
        let payload: Vec<u8> = (0..3123).map(|i| (i % 251) as u8).collect();
        let frags = fragment_udp_v4(src, dst, 40001, 599, &payload, 1280, 0x4242);
        assert!(frags.len() >= 3);
        assert!(frags.iter().all(|f| f.len() <= 1280));
        // Verify IPv4 header checksums
        for f in &frags {
            assert_eq!(finalize_checksum(sum_words(0, &f[..20])), 0);
        }
        let mut reasm = UdpReassembler::new();
        // Feed in reverse order to test out-of-order reassembly.
        let mut out = None;
        for f in frags.into_iter().rev() {
            match reasm.feed(&f) {
                FeedOutcome::Consumed => {}
                FeedOutcome::Reassembled { src_ip, src_port, dst_port, payload: got } => {
                    out = Some((src_ip, src_port, dst_port, got));
                }
                FeedOutcome::NotFragmented => panic!("expected fragmented IPv4 packet"),
            }
        }
        let (got_ip, got_sp, got_dp, got_payload) = out.expect("expected reassembled datagram");
        assert_eq!(got_ip, IpAddr::V4(src));
        assert_eq!(got_sp, 40001);
        assert_eq!(got_dp, 599);
        assert_eq!(got_payload, payload);
    }

    #[test]
    fn ipv6_udp_fragment_and_reassemble_roundtrip() {
        let src: Ipv6Addr = "2606:4700:110:8a36::2".parse().unwrap();
        let dst: Ipv6Addr = "2001:b28:f23d:f001::a".parse().unwrap();
        let payload: Vec<u8> = (0..2601).map(|i| ((i * 7) % 256) as u8).collect();
        let frags = fragment_udp_v6(src, dst, 40002, 1400, &payload, 1280, 0xCAFE_BABE);
        assert!(frags.len() >= 3);
        assert!(frags.iter().all(|f| f.len() <= 1280 && f[6] == 44));
        let mut reasm = UdpReassembler::new();
        let mut out = None;
        for f in frags {
            match reasm.feed(&f) {
                FeedOutcome::Consumed => {}
                FeedOutcome::Reassembled { src_ip, src_port, dst_port, payload: got } => {
                    out = Some((src_ip, src_port, dst_port, got));
                }
                FeedOutcome::NotFragmented => panic!("expected fragmented IPv6 packet"),
            }
        }
        let (got_ip, got_sp, got_dp, got_payload) = out.expect("expected reassembled IPv6 datagram");
        assert_eq!(got_ip, IpAddr::V6(src));
        assert_eq!(got_sp, 40002);
        assert_eq!(got_dp, 1400);
        assert_eq!(got_payload, payload);
    }

    #[test]
    fn unaddressable_udp_packet_does_not_wedge_relay() {
        let mut dev = TunnelDevice::new(1280);
        let (mut iface, _) = create_interface(&mut dev, "172.16.0.2/32", None).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let (tx_in, rx_in) = mpsc::channel(16);
        let (tx_out, _rx_out) = mpsc::channel(16);
        let rx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 8], vec![0u8; 4096]);
        let tx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 8], vec![0u8; 4096]);
        let mut sock = UdpSocket::new(rx_buf, tx_buf);
        sock.bind(40010).unwrap();
        let handle = sockets.add(sock);
        let mut relays = vec![UdpRelayEntry {
            handle,
            from_client: rx_in,
            to_client: tx_out,
            pending_tx: VecDeque::new(),
            pending_rx: None,
            max_slots: 8,
            last_active: StdInstant::now(),
            dropped_rx: 0,
            dropped_tx: 0,
            last_warn: None,
        }];
        tx_in.try_send((IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1234, b"bad".to_vec())).unwrap();
        tx_in.try_send((IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53, b"ok".to_vec())).unwrap();
        let mut raw_frags = VecDeque::new();
        let mut ip_id = 1u16;
        let mut v6_id = 1u32;
        pump_udp_relays(
            &mut sockets,
            &mut relays,
            &mut raw_frags,
            Ipv4Addr::new(172, 16, 0, 2),
            None,
            1280,
            &mut ip_id,
            &mut v6_id,
        );
        assert!(relays[0].pending_tx.is_empty());
        assert!(relays[0].last_warn.is_some());
        let _ = iface.poll(Instant::now(), &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.len(), 1);
    }

    #[test]
    fn dns_retry_and_fallback_server_transmit() {
        let mut dev = TunnelDevice::new(1280);
        let (mut iface, _) = create_interface(&mut dev, "172.16.0.2/32", None).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let query = build_dns_query_a(0x5678, "api.ip2location.io").unwrap();
        let rx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0u8; 2048]);
        let tx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0u8; 512]);
        let mut sock = UdpSocket::new(rx_buf, tx_buf);
        sock.bind(40020).unwrap();
        let handle = sockets.add(sock);
        let (reply_tx, _reply_rx) = oneshot::channel();
        let old = StdInstant::now() - Duration::from_millis(1700);
        let mut cache = DnsCache::new();
        let mut entries = vec![DnsEntry {
            handle,
            domain: "api.ip2location.io".into(),
            tx_id: 0x5678,
            query,
            dns_server: Ipv4Addr::new(1, 1, 1, 1),
            retries: 0,
            sent_at: old,
            last_sent_at: old,
            replies: vec![reply_tx],
        }];
        pump_dns(&mut sockets, &mut entries, &mut cache);
        assert_eq!(entries[0].retries, 1);
        entries[0].last_sent_at = StdInstant::now() - Duration::from_millis(1700);
        pump_dns(&mut sockets, &mut entries, &mut cache);
        assert_eq!(entries[0].retries, 2);
        let _ = iface.poll(Instant::now(), &mut dev, &mut sockets);
        assert_eq!(dev.tx_queue.len(), 2);
        assert_eq!(&dev.tx_queue[0][16..20], &[1, 1, 1, 1]);
        assert_eq!(&dev.tx_queue[1][16..20], &[1, 0, 0, 1]);
    }

    #[test]
    fn dns_cache_ttl_clamping_and_eviction() {
        let mut cache = DnsCache::new();
        let key = DnsCache::normalize_key("API.Telegram.ORG.");
        assert_eq!(key, "api.telegram.org");
        cache.insert(key.clone(), Ipv4Addr::new(149, 154, 167, 220), 5);
        assert_eq!(cache.get(&key), Some(Ipv4Addr::new(149, 154, 167, 220)));

        // Verify parse_dns_response_a_with_ttl parses exact TTL (60s).
        let q = build_dns_query_a(0x2222, "example.com").unwrap();
        let mut resp = q.clone();
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[6] = 0x00;
        resp[7] = 0x01;
        resp.extend_from_slice(&[
            0xC0, 0x0C,
            0x00, 0x01,
            0x00, 0x01,
            0x00, 0x00, 0x00, 0x78, // TTL = 120s
            0x00, 0x04,
            93, 184, 216, 34,
        ]);
        assert_eq!(
            parse_dns_response_a_with_ttl(&resp, 0x2222),
            Some((Ipv4Addr::new(93, 184, 216, 34), 120))
        );

        // Verify bounded capacity never grows beyond DNS_CACHE_MAX.
        for i in 0..(DNS_CACHE_MAX + 32) {
            cache.insert(format!("host-{i}.example"), Ipv4Addr::new(10, 0, (i / 256) as u8, (i % 256) as u8), 120);
        }
        assert!(cache.entries.len() <= DNS_CACHE_MAX);
    }

    #[test]
    fn dns_nxdomain_and_servfail_classified_promptly() {
        let q = build_dns_query_a(0x3333, "missing.invalid").unwrap();
        let mut nx = q.clone();
        nx[2] = 0x81;
        nx[3] = 0x83; // NXDOMAIN
        assert!(matches!(
            parse_dns_response_classified(&nx, 0x3333),
            DnsParseOutcome::DefinitiveError("NXDOMAIN")
        ));

        let mut sf = q;
        sf[2] = 0x81;
        sf[3] = 0x82; // SERVFAIL
        assert!(matches!(
            parse_dns_response_classified(&sf, 0x3333),
            DnsParseOutcome::RetryFallback
        ));
    }
}
