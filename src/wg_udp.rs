use crate::obfuscate::{build_junk_burst, ObfsMode};
use crate::warp::WarpIdentity;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const MAX_PACKET: usize = 2048;

/// Inject Cloudflare WARP's 3-byte `reserved` client_id into WireGuard message header bytes [1..4].
pub fn apply_reserved(packet: &mut [u8], reserved: [u8; 3]) {
    if packet.len() >= 4 {
        packet[1] = reserved[0];
        packet[2] = reserved[1];
        packet[3] = reserved[2];
    }
}

/// Clear WireGuard reserved bytes [1..4] back to zero before passing to boringtun.
pub fn strip_reserved(packet: &mut [u8]) {
    if packet.len() >= 4 {
        packet[1] = 0;
        packet[2] = 0;
        packet[3] = 0;
    }
}

/// Decode a WireGuard base64 key into 32 raw bytes.
fn decode_key(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(b64.trim())
        .with_context(|| format!("invalid base64 in {label}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

/// Build a `boringtun::noise::Tunn` from a registered Cloudflare WARP identity.
pub fn build_tunnel(identity: &WarpIdentity, keepalive_secs: u16) -> Result<Tunn> {
    let priv_bytes = decode_key(&identity.private_key, "private_key")?;
    let peer_bytes = decode_key(&identity.peer_public_key, "peer_public_key")?;
    let secret = StaticSecret::from(priv_bytes);
    let peer = PublicKey::from(peer_bytes);
    Tunn::new(
        secret,
        peer,
        None,
        Some(keepalive_secs),
        0,
        None,
    )
    .map_err(|e| anyhow!("boringtun init failed: {e}"))
}

/// Run the real WireGuard (Noise_IKpsk2) UDP transport against Cloudflare WARP:
/// - Sends optional AmneziaWG-style junk burst before handshake (`--obfs`)
/// - Injects Cloudflare `reserved` header bytes on every outgoing packet
/// - Completes Noise handshake & maintains persistent keepalive
/// - Re-initiates cleanly on timeout or mobile network change
pub async fn run_udp_session(
    identity: Arc<WarpIdentity>,
    endpoint: SocketAddr,
    obfs: ObfsMode,
    keepalive_secs: u16,
    mut tx_from_stack: mpsc::Receiver<Vec<u8>>,
    rx_to_stack: mpsc::Sender<Vec<u8>>,
) -> Result<()> {
    let mut tunn = build_tunnel(&identity, keepalive_secs)?;
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("failed to bind local UDP socket")?;
    socket
        .connect(endpoint)
        .await
        .with_context(|| format!("failed to connect UDP socket to {endpoint}"))?;

    // Anti-DPI junk packet burst before handshake initiation.
    if obfs.uses_junk() {
        let burst = build_junk_burst(4, 32, 96);
        for junk in burst {
            let _ = socket.send(&junk).await;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        eprintln!("[alfredcore/wg] sent pre-handshake junk burst (obfs={obfs:?})");
    }

    let mut dst = vec![0u8; MAX_PACKET];
    let mut recv_buf = vec![0u8; MAX_PACKET];
    let mut established = false;

    // Initial handshake initiation
    if let TunnResult::WriteToNetwork(pkt) = tunn.format_handshake_initiation(&mut dst, false) {
        let mut out = pkt.to_vec();
        apply_reserved(&mut out, identity.reserved);
        let _ = socket.send(&out).await;
        eprintln!("[alfredcore/wg] handshake initiation sent -> {endpoint}");
    }

    let mut timer = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            Some(ip_pkt) = tx_from_stack.recv() => {
                match tunn.encapsulate(&ip_pkt, &mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let mut out = pkt.to_vec();
                        apply_reserved(&mut out, identity.reserved);
                        if let Err(err) = socket.send(&out).await {
                            eprintln!("[alfredcore/wg] encap send error: {err}");
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[alfredcore/wg] encap error: {err:?}");
                    }
                    _ => {}
                }
            }
            _ = timer.tick() => {
                match tunn.update_timers(&mut dst) {
                    TunnResult::WriteToNetwork(pkt) => {
                        let mut out = pkt.to_vec();
                        apply_reserved(&mut out, identity.reserved);
                        if let Err(err) = socket.send(&out).await {
                            eprintln!("[alfredcore/wg] timer send error: {err}");
                        }
                    }
                    TunnResult::Err(err) => {
                        eprintln!("[alfredcore/wg] timer error: {err:?}");
                    }
                    _ => {}
                }
            }
            res = socket.recv(&mut recv_buf) => {
                match res {
                    Ok(n) if n > 0 => {
                        let pkt = &mut recv_buf[..n];
                        strip_reserved(pkt);
                        match tunn.decapsulate(None, pkt, &mut dst) {
                            TunnResult::WriteToNetwork(reply) => {
                                let mut out = reply.to_vec();
                                apply_reserved(&mut out, identity.reserved);
                                let _ = socket.send(&out).await;
                                if !established {
                                    established = true;
                                    eprintln!("[alfredcore/wg] handshake established with {endpoint} (tunnel IP: {})", identity.ipv4);
                                }
                                // Drain any follow-up packets queued by boringtun after handshake completion.
                                while let TunnResult::WriteToNetwork(queued) = tunn.decapsulate(None, &[], &mut dst) {
                                    let mut qout = queued.to_vec();
                                    apply_reserved(&mut qout, identity.reserved);
                                    let _ = socket.send(&qout).await;
                                }
                            }
                            TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                if !established {
                                    established = true;
                                    eprintln!("[alfredcore/wg] tunnel active (IPv4 pkt {} bytes)", ip_pkt.len());
                                }
                                let _ = rx_to_stack.try_send(ip_pkt.to_vec());
                            }
                            TunnResult::WriteToTunnelV6(ip_pkt, _) => {
                                if !established {
                                    established = true;
                                    eprintln!("[alfredcore/wg] tunnel active (IPv6 pkt {} bytes)", ip_pkt.len());
                                }
                            }
                            TunnResult::Err(err) => {
                                eprintln!("[alfredcore/wg] decap error: {err:?}");
                            }
                            TunnResult::Done => {}
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        eprintln!("[alfredcore/wg] UDP recv error: {err}");
                        tokio::time::sleep(Duration::from_millis(500)).await;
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
    fn reserved_header_apply_and_strip() {
        let mut pkt = [0x01u8, 0x00, 0x00, 0x00, 0xDE, 0xAD];
        apply_reserved(&mut pkt, [11, 22, 33]);
        assert_eq!(&pkt[1..4], &[11, 22, 33]);
        strip_reserved(&mut pkt);
        assert_eq!(&pkt[1..4], &[0, 0, 0]);
    }
}
