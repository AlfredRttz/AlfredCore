use anyhow::{anyhow, Result};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

const TCP_BUF_SIZE: usize = 65535;
const RECV_CHUNK: usize = 16384;

/// Bidirectional byte stream backed by a `smoltcp` TCP socket inside the WireGuard tunnel.
pub struct TunnelStream {
    pub tx: mpsc::Sender<Vec<u8>>,
    pub rx: mpsc::Receiver<Vec<u8>>,
}

/// Request from the SOCKS5 listener asking `netstack` to open a TCP connection through WireGuard.
pub struct TunnelDialRequest {
    pub target: Ipv4Addr,
    pub port: u16,
    pub reply: oneshot::Sender<Result<TunnelStream>>,
}

struct BridgeEntry {
    handle: SocketHandle,
    reply: Option<oneshot::Sender<Result<TunnelStream>>>,
    from_client: Option<mpsc::Receiver<Vec<u8>>>,
    to_client: Option<mpsc::Sender<Vec<u8>>>,
    pending_tx: VecDeque<u8>,
    client_closed: bool,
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

/// Build a `smoltcp` IPv4 interface bound to the Cloudflare WARP client IP (default `172.16.0.2/32`).
pub fn create_interface(device: &mut TunnelDevice, ipv4_str: &str) -> Result<Interface> {
    let ip = Ipv4Address::from_str(ipv4_str.trim())
        .map_err(|_| anyhow!("invalid WARP IPv4 address: {ipv4_str}"))?;
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 0xA1F2_ED06_0001_0001;
    let mut iface = Interface::new(cfg, device, Instant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip), 32));
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(ip)
        .map_err(|_| anyhow!("failed to install default IPv4 route"))?;
    Ok(iface)
}

async fn flush_tx(device: &mut TunnelDevice, tx_to_wg: &mpsc::Sender<Vec<u8>>) -> bool {
    while let Some(out) = device.pop_tx() {
        if tx_to_wg.send(out).await.is_err() {
            return false;
        }
    }
    true
}

fn pump_bridges(sockets: &mut SocketSet<'_>, bridges: &mut Vec<BridgeEntry>) {
    let mut recv_buf = [0u8; RECV_CHUNK];
    bridges.retain_mut(|b| {
        let sock = sockets.get_mut::<TcpSocket>(b.handle);
        let state = sock.state();

        // Notify SOCKS5 caller once the TCP handshake completes.
        if b.reply.is_some() && sock.may_send() && state == TcpState::Established {
            let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(128);
            let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(128);
            b.from_client = Some(rx_in);
            b.to_client = Some(tx_out);
            if let Some(reply) = b.reply.take() {
                let _ = reply.send(Ok(TunnelStream { tx: tx_in, rx: rx_out }));
            }
        }

        // Fail caller if socket died before establishing.
        if b.reply.is_some() && matches!(state, TcpState::Closed) {
            if let Some(reply) = b.reply.take() {
                let _ = reply.send(Err(anyhow!("tunnel TCP connection closed before establish")));
            }
            sockets.remove(b.handle);
            return false;
        }

        // Drain client -> smoltcp
        if let Some(ref mut rx_in) = b.from_client {
            while b.pending_tx.len() < TCP_BUF_SIZE {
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

        // Drain smoltcp -> client
        if sock.can_recv() {
            if let Some(ref tx_out) = b.to_client {
                while sock.can_recv() {
                    match sock.recv_slice(&mut recv_buf) {
                        Ok(n) if n > 0 => {
                            if tx_out.try_send(recv_buf[..n].to_vec()).is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
        // Close our half promptly when remote has sent FIN and we finished draining.
        if state == TcpState::CloseWait && !sock.can_recv() && b.pending_tx.is_empty() {
            b.to_client = None;
            sock.close();
        }

        // Reap finished sockets
        if matches!(state, TcpState::Closed) && b.reply.is_none() {
            sockets.remove(b.handle);
            return false;
        }
        true
    });
}

/// Run the background `smoltcp` poll loop bridging `SOCKS5` dial requests to `boringtun` UDP channels.
pub async fn run_stack_loop(
    ipv4: String,
    mtu: usize,
    mut rx_from_wg: mpsc::Receiver<Vec<u8>>,
    tx_to_wg: mpsc::Sender<Vec<u8>>,
    mut dial_rx: mpsc::Receiver<TunnelDialRequest>,
) -> Result<()> {
    let mut device = TunnelDevice::new(mtu);
    let mut iface = create_interface(&mut device, &ipv4)?;
    let mut sockets = SocketSet::new(vec![]);
    let mut bridges: Vec<BridgeEntry> = Vec::new();
    let mut next_ephemeral: u16 = 40000;
    let mut tick = tokio::time::interval(Duration::from_millis(10));

    eprintln!("[alfredcore/netstack] smoltcp TCP bridge ready (ip={ipv4}/32, mtu={mtu})");

    loop {
        tokio::select! {
            Some(req) = dial_rx.recv() => {
                let rx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let tx_buf = TcpSocketBuffer::new(vec![0u8; TCP_BUF_SIZE]);
                let mut sock = TcpSocket::new(rx_buf, tx_buf);
                let local_port = next_ephemeral;
                next_ephemeral = if next_ephemeral >= 60000 { 40000 } else { next_ephemeral + 1 };
                let remote = (IpAddress::Ipv4(Ipv4Address::from_bytes(&req.target.octets())), req.port);
                match sock.connect(iface.context(), remote, local_port) {
                    Ok(()) => {
                        let handle = sockets.add(sock);
                        bridges.push(BridgeEntry {
                            handle,
                            reply: Some(req.reply),
                            from_client: None,
                            to_client: None,
                            pending_tx: VecDeque::new(),
                            client_closed: false,
                        });
                        let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                        if !flush_tx(&mut device, &tx_to_wg).await {
                            return Ok(());
                        }
                    }
                    Err(err) => {
                        let _ = req.reply.send(Err(anyhow!("smoltcp connect error: {err:?}")));
                    }
                }
            }
            Some(pkt) = rx_from_wg.recv() => {
                device.push_rx(pkt);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                pump_bridges(&mut sockets, &mut bridges);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                if !flush_tx(&mut device, &tx_to_wg).await {
                    return Ok(());
                }
            }
            _ = tick.tick() => {
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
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
    fn tunnel_device_queues_and_interface_init() {
        let mut dev = TunnelDevice::new(1280);
        let mut iface = create_interface(&mut dev, "172.16.0.2").unwrap();
        assert_eq!(iface.ipv4_addr(), Some(Ipv4Address::new(172, 16, 0, 2)));
        dev.push_rx(vec![0x45, 0x00, 0x00, 0x14]);
        let mut sockets = SocketSet::new(vec![]);
        let _ = iface.poll(Instant::now(), &mut dev, &mut sockets);
        assert!(dev.rx_queue.is_empty());
    }
}
