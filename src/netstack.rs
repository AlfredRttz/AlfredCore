use anyhow::{Context, Result};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use std::collections::VecDeque;
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::mpsc;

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
        .with_context(|| format!("invalid WARP IPv4 address: {ipv4_str}"))?;
    let mut cfg = Config::new(HardwareAddress::Ip);
    cfg.random_seed = 0xA1F2_ED05_0001_0001;
    let mut iface = Interface::new(cfg, device, Instant::now());
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(ip), 32));
    });
    iface
        .routes_mut()
        .add_default_ipv4_route(ip)
        .map_err(|_| anyhow::anyhow!("failed to install default IPv4 route"))?;
    Ok(iface)
}

/// Run the background `smoltcp` poll loop connected to the WireGuard UDP channels.
pub async fn run_stack_loop(
    ipv4: String,
    mtu: usize,
    mut rx_from_wg: mpsc::Receiver<Vec<u8>>,
    tx_to_wg: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let mut device = TunnelDevice::new(mtu);
    let mut iface = create_interface(&mut device, &ipv4)?;
    let mut sockets = SocketSet::new(vec![]);
    let mut tick = tokio::time::interval(Duration::from_millis(20));

    eprintln!("[alfredcore/netstack] smoltcp IP stack ready (ip={ipv4}/32, mtu={mtu})");

    loop {
        tokio::select! {
            Some(pkt) = rx_from_wg.recv() => {
                device.push_rx(pkt);
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                while let Some(out) = device.pop_tx() {
                    if tx_to_wg.send(out).await.is_err() {
                        return Ok(());
                    }
                }
            }
            _ = tick.tick() => {
                let _ = iface.poll(Instant::now(), &mut device, &mut sockets);
                while let Some(out) = device.pop_tx() {
                    if tx_to_wg.send(out).await.is_err() {
                        return Ok(());
                    }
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
