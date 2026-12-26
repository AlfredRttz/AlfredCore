use anyhow::{anyhow, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::socket::udp::{PacketBuffer as UdpPacketBuffer, PacketMetadata, Socket as UdpSocket};
use smoltcp::time::{Duration as SmolDuration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::time::{Duration, Instant as StdInstant};
use tokio::sync::{mpsc, oneshot};

const TCP_RX_BUF_SIZE: usize = 524_288; // 512 KB (enables window scaling for high-BDP WARP+Psiphon throughput)
const TCP_TX_BUF_SIZE: usize = 262_144; // 256 KB
const UDP_BUF_BYTES: usize = 65_536;
const UDP_BUF_SLOTS: usize = 64;
const RECV_CHUNK: usize = 65_536;
const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Bidirectional byte stream backed by a `smoltcp` TCP socket inside the WireGuard tunnel.
pub struct TunnelStream {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

/// Bidirectional datagram socket backed by a `smoltcp` UDP socket inside the WireGuard tunnel (IPv4 + IPv6).
pub struct TunnelUdpSocket {
    pub tx: mpsc::Sender<(IpAddr, u16, Vec<u8>)>,
    pub rx: mpsc::Receiver<(IpAddr, u16, Vec<u8>)>,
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
    pending_tx: VecDeque<u8>,
    pending_rx: Option<Vec<u8>>,
    client_closed: bool,
}

struct UdpRelayEntry {
    handle: SocketHandle,
    from_client: mpsc::Receiver<(IpAddr, u16, Vec<u8>)>,
    to_client: mpsc::Sender<(IpAddr, u16, Vec<u8>)>,
    pending_tx: VecDeque<(IpAddr, u16, Vec<u8>)>,
    pending_rx: Option<(IpAddr, u16, Vec<u8>)>,
    last_active: StdInstant,
}

struct DnsEntry {
    handle: SocketHandle,
    tx_id: u16,
    sent_at: StdInstant,
    reply: Option<oneshot::Sender<Result<Ipv4Addr>>>,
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
    cfg.random_seed = 0xA1F2_ED09_0001_0001;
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
        if tx_to_wg.send(out).await.is_err() {
            return false;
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

/// Parse the first IPv4 A record matching `expected_tx_id` from a DNS response.
pub fn parse_dns_response_a(buf: &[u8], expected_tx_id: u16) -> Option<Ipv4Addr> {
    if buf.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    if id != expected_tx_id {
        return None;
    }
    let rcode = buf[3] & 0x0F;
    if rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let mut off = 12;
    for _ in 0..qdcount {
        off = skip_dns_name(buf, off)?;
        if off + 4 > buf.len() {
            return None;
        }
        off += 4;
    }
    for _ in 0..ancount {
        off = skip_dns_name(buf, off)?;
        if off + 10 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let rclass = u16::from_be_bytes([buf[off + 2], buf[off + 3]]);
        let rdlen = u16::from_be_bytes([buf[off + 8], buf[off + 9]]) as usize;
        off += 10;
        if off + rdlen > buf.len() {
            return None;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            return Some(Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3]));
        }
        off += rdlen;
    }
    None
}

fn pump_dns(sockets: &mut SocketSet<'_>, dns_entries: &mut Vec<DnsEntry>) {
    dns_entries.retain_mut(|d| {
        if d.reply.as_ref().is_some_and(|r| r.is_closed()) {
            sockets.remove(d.handle);
            return false;
        }
        if d.sent_at.elapsed() >= DNS_TIMEOUT {
            if let Some(reply) = d.reply.take() {
                let _ = reply.send(Err(anyhow!("tunnel DNS timeout")));
            }
            sockets.remove(d.handle);
            return false;
        }
        let sock = sockets.get_mut::<UdpSocket>(d.handle);
        if sock.can_recv() {
            if let Ok((data, _meta)) = sock.recv() {
                if let Some(ip) = parse_dns_response_a(data, d.tx_id) {
                    if let Some(reply) = d.reply.take() {
                        let _ = reply.send(Ok(ip));
                    }
                    sockets.remove(d.handle);
                    return false;
                }
            }
        }
        true
    });
}

fn pump_udp_relays(
    sockets: &mut SocketSet<'_>,
    relays: &mut Vec<UdpRelayEntry>,
    max_udp_v4: usize,
    has_v6: bool,
) {
    let max_udp_v6 = max_udp_v4.saturating_sub(20); // IPv6 header is 40B vs 20B IPv4
    relays.retain_mut(|u| {
        if u.to_client.is_closed() || u.last_active.elapsed() >= UDP_IDLE_TIMEOUT {
            sockets.remove(u.handle);
            return false;
        }

        let mut client_disconnected = false;
        while u.pending_tx.len() < UDP_BUF_SLOTS {
            match u.from_client.try_recv() {
                Ok((dst_ip, dst_port, payload)) => {
                    let limit = if dst_ip.is_ipv6() { max_udp_v6 } else { max_udp_v4 };
                    if dst_ip.is_ipv6() && !has_v6 {
                        continue;
                    }
                    if payload.len() <= limit {
                        u.pending_tx.push_back((dst_ip, dst_port, payload));
                        u.last_active = StdInstant::now();
                    }
                }
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    client_disconnected = true;
                    break;
                }
            }
        }

        let sock = sockets.get_mut::<UdpSocket>(u.handle);
        while sock.can_send() {
            let Some((dst_ip, dst_port, payload)) = u.pending_tx.pop_front() else {
                break;
            };
            let ep = IpEndpoint::new(to_smol_ip(dst_ip), dst_port);
            if sock.send_slice(&payload, ep).is_err() {
                u.pending_tx.push_front((dst_ip, dst_port, payload));
                break;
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

        if rx_closed || (client_disconnected && u.pending_tx.is_empty()) {
            sockets.remove(u.handle);
            return false;
        }
        true
    });
}

fn pump_bridges(sockets: &mut SocketSet<'_>, bridges: &mut Vec<BridgeEntry>) {
    let mut recv_buf = vec![0u8; RECV_CHUNK];
    bridges.retain_mut(|b| {
        let sock = sockets.get_mut::<TcpSocket>(b.handle);
        let state = sock.state();

        if b.reply.as_ref().is_some_and(|r| r.is_closed()) {
            sock.abort();
            sockets.remove(b.handle);
            return false;
        }

        if b.reply.is_some() && matches!(state, TcpState::Established | TcpState::CloseWait) {
            let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(256);
            let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(256);
            b.from_client = Some(rx_in);
            b.to_client = Some(tx_out);
            if let Some(reply) = b.reply.take() {
                if reply.send(Ok(TunnelStream { tx: tx_in, rx: rx_out })).is_err() {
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

        if let Some(ref mut rx_in) = b.from_client {
            while b.pending_tx.len() < TCP_TX_BUF_SIZE {
                match rx_in.try_recv() {
                    Ok(chunk) => b.pending_tx.extend(chunk),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        b.client_closed = true;
                        break;
                    }
                }
            }
        }
        if !b.pending_tx.is_empty() && sock.can_send() {
            let contiguous = b.pending_tx.make_contiguous();
            if let Ok(sent) = sock.send_slice(contiguous) {
                b.pending_tx.drain(..sent);
            }
        }
        if b.client_closed && b.pending_tx.is_empty() && sock.is_open() {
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
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(unsent)) => {
                        b.pending_rx = Some(unsent);
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        client_rx_closed = true;
                    }
                }
            }

            while !client_rx_closed && b.pending_rx.is_none() && sock.can_recv() {
                match sock.recv_slice(&mut recv_buf) {
                    Ok(n) if n > 0 => {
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

        if state == TcpState::CloseWait
            && !sock.can_recv()
            && b.pending_rx.is_none()
            && b.pending_tx.is_empty()
        {
            b.to_client = None;
            sock.close();
        }

        if matches!(state, TcpState::Closed) && b.reply.is_none() && b.pending_rx.is_none() {
            sockets.remove(b.handle);
            return false;
        }
        true
    });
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
    let max_udp_v4 = clamped_mtu.saturating_sub(28);
    let mut device = TunnelDevice::new(clamped_mtu);
    let (mut iface, has_v6) = create_interface(&mut device, &ipv4, ipv6.as_deref())?;
    let mut sockets = SocketSet::new(vec![]);
    let mut bridges: Vec<BridgeEntry> = Vec::new();
    let mut udp_relays: Vec<UdpRelayEntry> = Vec::new();
    let mut dns_entries: Vec<DnsEntry> = Vec::new();
    let mut next_ephemeral: u16 = 40000;
    let mut next_tx_id: u16 = 1;
    let mut tick = tokio::time::interval(Duration::from_millis(4));

    eprintln!(
        "[alfredcore/netstack] smoltcp dual-stack bridge ready (ipv4={ipv4}/32, ipv6={}, mtu={clamped_mtu})",
        if has_v6 { ipv6.as_deref().unwrap_or("on") } else { "off" }
    );

    loop {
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
                                    pending_tx: VecDeque::new(),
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
                        let rx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; UDP_BUF_SLOTS], vec![0u8; UDP_BUF_BYTES]);
                        let tx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; UDP_BUF_SLOTS], vec![0u8; UDP_BUF_BYTES]);
                        let mut sock = UdpSocket::new(rx_buf, tx_buf);
                        let local_port = pick_ephemeral(&mut next_ephemeral, &sockets, &bridges, &udp_relays, &dns_entries);
                        if let Err(err) = sock.bind(local_port) {
                            let _ = reply.send(Err(anyhow!("smoltcp UDP relay bind failed: {err:?}")));
                            continue;
                        }
                        let (tx_in, rx_in) = mpsc::channel::<(IpAddr, u16, Vec<u8>)>(256);
                        let (tx_out, rx_out) = mpsc::channel::<(IpAddr, u16, Vec<u8>)>(256);
                        let handle = sockets.add(sock);
                        if reply.send(Ok(TunnelUdpSocket { tx: tx_in, rx: rx_out })).is_err() {
                            sockets.remove(handle);
                            continue;
                        }
                        udp_relays.push(UdpRelayEntry {
                            handle,
                            from_client: rx_in,
                            to_client: tx_out,
                            pending_tx: VecDeque::new(),
                            pending_rx: None,
                            last_active: StdInstant::now(),
                        });
                    }
                    TunnelRequest::ResolveA { domain, dns_server, reply } => {
                        let tx_id = next_tx_id;
                        next_tx_id = next_tx_id.wrapping_add(1).max(1);
                        let query = match build_dns_query_a(tx_id, &domain) {
                            Ok(q) => q,
                            Err(err) => {
                                let _ = reply.send(Err(err));
                                continue;
                            }
                        };
                        let rx_buf = UdpPacketBuffer::new(vec![PacketMetadata::EMPTY; 4], vec![0u8; 2048]);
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
                        dns_entries.push(DnsEntry {
                            handle,
                            tx_id,
                            sent_at: StdInstant::now(),
                            reply: Some(reply),
                        });
                        let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                        if !flush_tx(&mut device, &tx_to_wg).await {
                            return Ok(());
                        }
                    }
                }
            }
            Some(pkt) = rx_from_wg.recv() => {
                device.push_rx(pkt);
                for _ in 0..128 {
                    match rx_from_wg.try_recv() {
                        Ok(more) => device.push_rx(more),
                        Err(_) => break,
                    }
                }
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                pump_dns(&mut sockets, &mut dns_entries);
                pump_udp_relays(&mut sockets, &mut udp_relays, max_udp_v4, has_v6);
                pump_bridges(&mut sockets, &mut bridges);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                if !flush_tx(&mut device, &tx_to_wg).await {
                    return Ok(());
                }
            }
            _ = tick.tick(), if !bridges.is_empty() || !dns_entries.is_empty() || !udp_relays.is_empty() => {
                pump_udp_relays(&mut sockets, &mut udp_relays, max_udp_v4, has_v6);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                pump_dns(&mut sockets, &mut dns_entries);
                pump_udp_relays(&mut sockets, &mut udp_relays, max_udp_v4, has_v6);
                pump_bridges(&mut sockets, &mut bridges);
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
}
