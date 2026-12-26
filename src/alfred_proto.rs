use crate::crypto::{generate_keypair, SessionCipher};
use crate::obfuscate::{mask_header, pad_frame, random_jitter_ms, unpad_frame};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::x25519::{PublicKey, StaticSecret};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_FRAME_LEN: usize = 16384;
const C2S_INFO: &[u8] = b"AlfredProto-v1-C2S";
const S2C_INFO: &[u8] = b"AlfredProto-v1-S2C";
const MASK_INFO: &[u8] = b"AlfredProto-v1-MASK";

pub struct AlfredSessionKeys {
    pub tx: SessionCipher,
    pub rx: SessionCipher,
    pub rx_expected_ctr: u64,
    pub mask: [u8; 4],
    pub reserved: [u8; 3],
}

fn expand_keys(shared: &[u8; 32], salt: &[u8; 16], is_client: bool) -> Result<AlfredSessionKeys> {
    let hk = Hkdf::<Sha256>::new(Some(salt), shared);
    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    let mut mask = [0u8; 4];
    hk.expand(C2S_INFO, &mut c2s).map_err(|_| anyhow!("HKDF C2S failed"))?;
    hk.expand(S2C_INFO, &mut s2c).map_err(|_| anyhow!("HKDF S2C failed"))?;
    hk.expand(MASK_INFO, &mut mask).map_err(|_| anyhow!("HKDF MASK failed"))?;
    let reserved = [mask[0] ^ mask[2], mask[1] ^ mask[3], mask[0] ^ mask[1]];
    let (tx_key, rx_key) = if is_client { (c2s, s2c) } else { (s2c, c2s) };
    Ok(AlfredSessionKeys {
        tx: SessionCipher::new(&tx_key),
        rx: SessionCipher::new(&rx_key),
        rx_expected_ctr: 1,
        mask,
        reserved,
    })
}

fn decode_key32(b64: &str, label: &str) -> Result<[u8; 32]> {
    let raw = B64
        .decode(b64.trim())
        .with_context(|| format!("invalid base64 for {label}"))?;
    raw.try_into()
        .map_err(|_| anyhow!("{label} must be 32 bytes"))
}

/// Perform client-side X25519 + salt handshake with random tail padding (zero static magic bytes).
pub async fn client_handshake(stream: &mut TcpStream, server_pub_b64: &str) -> Result<AlfredSessionKeys> {
    let server_pub_bytes = decode_key32(server_pub_b64, "server_pubkey")?;
    let eph = generate_keypair();
    let eph_priv = StaticSecret::from(decode_key32(&eph.private_b64, "eph_priv")?);
    let server_pub = PublicKey::from(server_pub_bytes);
    let shared = eph_priv.diffie_hellman(&server_pub);

    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let eph_pub_bytes = decode_key32(&eph.public_b64, "eph_pub")?;

    let pad_len = random_jitter_ms(8, 48) as usize;
    let mut pad = vec![0u8; pad_len];
    OsRng.fill_bytes(&mut pad);

    let mut hello = Vec::with_capacity(32 + 16 + 2 + pad_len);
    hello.extend_from_slice(&eph_pub_bytes);
    hello.extend_from_slice(&salt);
    hello.extend_from_slice(&(pad_len as u16).to_be_bytes());
    hello.extend_from_slice(&pad);
    stream.write_all(&hello).await?;

    let keys = expand_keys(shared.as_bytes(), &salt, true)?;
    Ok(keys)
}

/// Perform server-side handshake using the server's static X25519 private key.
pub async fn server_handshake(stream: &mut TcpStream, server_priv_b64: &str) -> Result<AlfredSessionKeys> {
    let server_priv = StaticSecret::from(decode_key32(server_priv_b64, "server_priv")?);
    let mut fixed = [0u8; 50];
    stream.read_exact(&mut fixed).await?;
    let client_pub_bytes: [u8; 32] = fixed[0..32].try_into()?;
    let salt: [u8; 16] = fixed[32..48].try_into()?;
    let pad_len = u16::from_be_bytes([fixed[48], fixed[49]]) as usize;
    if pad_len > 256 {
        return Err(anyhow!("invalid handshake padding length: {pad_len}"));
    }
    if pad_len > 0 {
        let mut discard = vec![0u8; pad_len];
        stream.read_exact(&mut discard).await?;
    }
    let client_pub = PublicKey::from(client_pub_bytes);
    let shared = server_priv.diffie_hellman(&client_pub);
    expand_keys(shared.as_bytes(), &salt, false)
}

/// Send one padded, ChaCha20-Poly1305 encrypted, header-masked frame with masked 2-byte length.
pub async fn write_frame<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    cipher: &SessionCipher,
    mask: &[u8; 4],
    reserved: [u8; 3],
    payload: &[u8],
) -> Result<()> {
    let padded = pad_frame(payload, 8, 48, 1400);
    let mut sealed = cipher.seal(&padded, &[])?;
    mask_header(&mut sealed, mask, reserved);
    if sealed.len() > MAX_FRAME_LEN {
        return Err(anyhow!("frame too large: {}", sealed.len()));
    }
    let len_mask = u16::from_be_bytes([mask[0], mask[1]]);
    let masked_len = (sealed.len() as u16) ^ len_mask;
    writer.write_all(&masked_len.to_be_bytes()).await?;
    writer.write_all(&sealed).await?;
    Ok(())
}

/// Receive and authenticate one masked, padded AlfredProto v1 frame with strict monotonic counter verification.
pub async fn read_frame<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    cipher: &SessionCipher,
    expected_ctr: &mut u64,
    mask: &[u8; 4],
    reserved: [u8; 3],
) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err.into()),
    }
    let len_mask = u16::from_be_bytes([mask[0], mask[1]]);
    let frame_len = (u16::from_be_bytes(len_buf) ^ len_mask) as usize;
    if frame_len < 24 || frame_len > MAX_FRAME_LEN {
        return Err(anyhow!("invalid AlfredProto frame length: {frame_len}"));
    }
    let mut buf = vec![0u8; frame_len];
    reader.read_exact(&mut buf).await?;
    mask_header(&mut buf, mask, reserved);
    let (ctr, padded) = cipher.open(&buf, &[])?;
    if ctr != *expected_ctr {
        return Err(anyhow!("AlfredProto replay/reorder detected (got {ctr}, expected {})", *expected_ctr));
    }
    *expected_ctr += 1;
    let payload = unpad_frame(&padded)
        .ok_or_else(|| anyhow!("invalid padded payload inside AlfredProto frame"))?;
    Ok(Some(payload.to_vec()))
}

/// Encode a TCP dial target (`host:port` or IP) as `[ATYP][ADDR][PORT]`.
pub fn encode_target(target: &str) -> Result<Vec<u8>> {
    if let Ok(sa) = target.parse::<std::net::SocketAddr>() {
        let mut out = Vec::with_capacity(20);
        match sa.ip() {
            std::net::IpAddr::V4(v4) => {
                out.push(0x01);
                out.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                out.push(0x04);
                out.extend_from_slice(&v6.octets());
            }
        }
        out.extend_from_slice(&sa.port().to_be_bytes());
        return Ok(out);
    }
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("invalid target '{target}'"))?;
    let host = host.trim_matches(|c| c == '[' || c == ']');
    let port: u16 = port_str.parse()?;
    if host.len() > 255 {
        return Err(anyhow!("domain too long"));
    }
    let mut out = Vec::with_capacity(4 + host.len());
    out.push(0x03);
    out.push(host.len() as u8);
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// Decode a TCP dial target encoded by `encode_target`.
pub fn decode_target(buf: &[u8]) -> Result<String> {
    if buf.is_empty() {
        return Err(anyhow!("empty target"));
    }
    match buf[0] {
        0x01 if buf.len() == 7 => {
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(format!("{ip}:{port}"))
        }
        0x03 if buf.len() >= 4 => {
            let len = buf[1] as usize;
            if buf.len() != 2 + len + 2 {
                return Err(anyhow!("bad domain target length"));
            }
            let host = std::str::from_utf8(&buf[2..2 + len])?;
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok(format!("{host}:{port}"))
        }
        0x04 if buf.len() == 19 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            let ip = Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(format!("[{ip}]:{port}"))
        }
        other => Err(anyhow!("unsupported AlfredProto ATYP: {other}")),
    }
}

/// Dial an upstream TCP target via an `alfredcore-server` running AlfredProto v1 over TCP.
pub async fn client_connect_and_relay(
    mut client: TcpStream,
    server_addr: std::net::SocketAddr,
    server_pub_b64: &str,
    target: &str,
) -> Result<()> {
    let mut remote = TcpStream::connect(server_addr)
        .await
        .with_context(|| format!("failed to connect to alfredcore-server {server_addr}"))?;
    let _ = remote.set_nodelay(true);

    let keys = client_handshake(&mut remote, server_pub_b64).await?;
    let encoded_target = encode_target(target)?;
    write_frame(&mut remote, &keys.tx, &keys.mask, keys.reserved, &encoded_target).await?;

    let mut rx_ctr = keys.rx_expected_ctr;
    let status = read_frame(&mut remote, &keys.rx, &mut rx_ctr, &keys.mask, keys.reserved)
        .await?
        .ok_or_else(|| anyhow!("server closed before connect reply"))?;
    if status.first().copied() != Some(0x00) {
        let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return Err(anyhow!("alfredcore-server failed to dial {target}"));
    }

    client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

    let (mut cr, mut cw) = client.into_split();
    let (mut rr, mut rw) = remote.into_split();
    let tx_cipher = std::sync::Arc::new(keys.tx);
    let rx_cipher = std::sync::Arc::new(keys.rx);
    let mask = keys.mask;
    let reserved = keys.reserved;

    let c2s = tokio::spawn(async move {
        let mut buf = [0u8; 1200];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if write_frame(&mut rw, &tx_cipher, &mask, reserved, &buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = rw.shutdown().await;
    });
    let s2c = tokio::spawn(async move {
        let mut ctr = rx_ctr;
        loop {
            match read_frame(&mut rr, &rx_cipher, &mut ctr, &mask, reserved).await {
                Ok(Some(chunk)) => {
                    if cw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                _ => break,
            }
        }
        let _ = cw.shutdown().await;
    });
    let _ = tokio::join!(c2s, s2c);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_encode_decode_v4_domain_v6() {
        for raw in ["1.2.3.4:443", "example.com:8443", "[2606:4700:4700::1111]:53"] {
            let enc = encode_target(raw).unwrap();
            assert_eq!(decode_target(&enc).unwrap(), raw);
        }
    }

    #[tokio::test]
    async fn frame_roundtrip_and_replay_rejection() {
        let kp = generate_keypair();
        let eph = generate_keypair();
        let shared = StaticSecret::from(decode_key32(&eph.private_b64, "p").unwrap())
            .diffie_hellman(&PublicKey::from(decode_key32(&kp.public_b64, "s").unwrap()));
        let salt = [7u8; 16];
        let ck = expand_keys(shared.as_bytes(), &salt, true).unwrap();
        let mut sk = expand_keys(shared.as_bytes(), &salt, false).unwrap();

        let mut wire = Vec::new();
        write_frame(&mut wire, &ck.tx, &ck.mask, ck.reserved, b"secret-alfred-data").await.unwrap();
        let got = read_frame(&mut wire.as_slice(), &sk.rx, &mut sk.rx_expected_ctr, &sk.mask, sk.reserved)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"secret-alfred-data");

        // Replaying the same frame must fail counter check
        let replay = read_frame(&mut wire.as_slice(), &sk.rx, &mut sk.rx_expected_ctr, &sk.mask, sk.reserved).await;
        assert!(replay.is_err());
    }
}
