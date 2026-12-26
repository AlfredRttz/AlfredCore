//! Experimental unprivileged TLS ClientHello SNI-evasion helper inspired by the
//! Linux zero-copy `sendfile()` + `mmap` page-swap retransmission technique.
//!
//! Works strictly on TCP/TLS `ClientHello` handshakes (record type `0x16`). It does
//! NOT apply to UDP protocols like WireGuard, and cannot change Cloudflare WARP's
//! exit country; it only attempts to bypass SNI-based DPI on TCP/TLS flows.

use anyhow::Result;
use std::path::Path;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

#[cfg(unix)]
use std::ffi::{c_int, c_long, c_void};
#[cfg(unix)]
use std::os::unix::io::AsRawFd;

#[cfg(unix)]
const PROT_READ: c_int = 1;
#[cfg(unix)]
const PROT_WRITE: c_int = 2;
#[cfg(unix)]
const MAP_SHARED: c_int = 1;
#[cfg(unix)]
const IPPROTO_IP: c_int = 0;
#[cfg(unix)]
const IP_TTL: c_int = 2;

#[cfg(unix)]
extern "C" {
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: c_long,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> c_int;
    fn sendfile(out_fd: c_int, in_fd: c_int, offset: *mut c_long, count: usize) -> isize;
    fn setsockopt(
        socket: c_int,
        level: c_int,
        option_name: c_int,
        option_value: *const c_void,
        option_len: u32,
    ) -> c_int;
}

/// Returns `true` if `buf` looks like a TLS Handshake ClientHello record.
pub fn is_tls_client_hello(buf: &[u8]) -> bool {
    buf.len() >= 6 && buf[0] == 0x16 && buf[1] == 0x03 && buf[5] == 0x01
}

/// Construct a minimal TLS 1.2 ClientHello advertising `fake_sni`, padded with trailing
/// zero bytes (or truncated safely at handshake record level) to match `target_len`.
pub fn build_decoy_client_hello(fake_sni: &str, target_len: usize) -> Vec<u8> {
    let host = fake_sni.trim().as_bytes();
    let host_len = host.len().min(250);
    let host = &host[..host_len];

    // SNI extension body: server_name_list_len(2) + type(1)=0 + name_len(2) + host
    let sni_list_len = 1 + 2 + host.len();
    let sni_ext_len = 2 + sni_list_len;
    let mut ext = Vec::with_capacity(4 + sni_ext_len);
    ext.extend_from_slice(&[0x00, 0x00]); // server_name extension
    ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(sni_list_len as u16).to_be_bytes());
    ext.push(0x00); // host_name
    ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    ext.extend_from_slice(host);

    // Pad with a TLS padding extension (0x0015) so total TLS record matches target_len exactly.
    let base_body = 2 + 32 + 1 + 4 + 2 + 2 + ext.len(); // ver+random+sidlen+ciphers+comp+extlen+sni
    let min_total = 5 + 4 + base_body;
    let pad_ext_data = if target_len > min_total + 4 {
        target_len - (min_total + 4)
    } else {
        0
    };
    if target_len > min_total {
        let pd = pad_ext_data.min(u16::MAX as usize);
        ext.extend_from_slice(&[0x00, 0x15]); // padding extension
        ext.extend_from_slice(&(pd as u16).to_be_bytes());
        ext.resize(ext.len() + pd, 0x00);
    }

    let mut ch = Vec::with_capacity(target_len.max(min_total));
    ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
    ch.extend_from_slice(&[0x42u8; 32]); // deterministic decoy random
    ch.push(0x00); // session_id len
    ch.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suite len=2, TLS_AES_128_GCM_SHA256
    ch.extend_from_slice(&[0x01, 0x00]); // compression methods: null
    ch.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&ext);

    let hs_len = ch.len();
    let mut rec = Vec::with_capacity(5 + 4 + hs_len);
    rec.push(0x16); // Handshake
    rec.extend_from_slice(&[0x03, 0x01]); // record legacy version TLS 1.0
    rec.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    rec.push(0x01); // ClientHello
    rec.push(((hs_len >> 16) & 0xFF) as u8);
    rec.push(((hs_len >> 8) & 0xFF) as u8);
    rec.push((hs_len & 0xFF) as u8);
    rec.extend_from_slice(&ch);
    rec.truncate(target_len.max(rec.len()));
    rec
}

#[cfg(unix)]
fn set_ip_ttl(fd: c_int, ttl: c_int) -> bool {
    unsafe {
        setsockopt(
            fd,
            IPPROTO_IP,
            IP_TTL,
            (&ttl as *const c_int) as *const c_void,
            std::mem::size_of::<c_int>() as u32,
        ) == 0
    }
}

/// Send `real_hello` using the zero-copy `sendfile()` + `mmap` TTL-drop decoy trick on Unix.
/// Falls back cleanly to a normal `stream.write_all(real_hello)` if not a TLS ClientHello
/// or if any OS syscall fails on the current kernel.
pub async fn send_client_hello(
    stream: &mut TcpStream,
    real_hello: &[u8],
    fake_sni: &str,
    decoy_ttl: u8,
    work_dir: &Path,
) -> Result<()> {
    if !is_tls_client_hello(real_hello) || fake_sni.trim().is_empty() {
        stream.write_all(real_hello).await?;
        return Ok(());
    }

    #[cfg(unix)]
    {
        let ttl = (decoy_ttl as c_int).clamp(1, 32);
        let decoy = build_decoy_client_hello(fake_sni, real_hello.len());
        if decoy.len() == real_hello.len() {
            let tmp_path = work_dir.join(format!(
                ".snimirage-{}-{}.bin",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.subsec_nanos())
                    .unwrap_or(0)
            ));
            if let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&tmp_path)
            {
                use std::io::Write;
                let mut f = file;
                if f.write_all(&decoy).is_ok() && f.flush().is_ok() {
                    let len = real_hello.len();
                    let file_fd = f.as_raw_fd();
                    let sock_fd = stream.as_raw_fd();
                    let mapped = unsafe {
                        mmap(
                            std::ptr::null_mut(),
                            len,
                            PROT_READ | PROT_WRITE,
                            MAP_SHARED,
                            file_fd,
                            0,
                        )
                    };
                    if mapped != ((-1isize) as *mut c_void) {
                        // Store address as usize so the async future remains Send across `.await`.
                        let mapped_addr = mapped as usize;
                        let lowered = set_ip_ttl(sock_fd, ttl);
                        let mut offset: c_long = 0;
                        let sent = if lowered {
                            unsafe { sendfile(sock_fd, file_fd, &mut offset, len) }
                        } else {
                            -1
                        };
                        if sent == len as isize {
                            // Wait briefly for the low-TTL decoy segment to leave the NIC before swapping pages.
                            tokio::time::sleep(Duration::from_millis(12)).await;
                            set_ip_ttl(sock_fd, 64);
                            unsafe {
                                std::ptr::copy_nonoverlapping(
                                    real_hello.as_ptr(),
                                    mapped_addr as *mut u8,
                                    len,
                                );
                                munmap(mapped_addr as *mut c_void, len);
                            }
                            let _ = std::fs::remove_file(&tmp_path);
                            return Ok(());
                        }
                        if lowered {
                            set_ip_ttl(sock_fd, 64);
                        }
                        unsafe {
                            munmap(mapped_addr as *mut c_void, len);
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&tmp_path);
        }
    }

    // Safe fallback if zero-copy sendfile/mmap is unavailable or fails.
    let _ = (decoy_ttl, work_dir);
    stream.write_all(real_hello).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decoy_client_hello_matches_target_length_and_contains_fake_sni() {
        let decoy = build_decoy_client_hello("www.example.com", 517);
        assert_eq!(decoy.len(), 517);
        assert!(is_tls_client_hello(&decoy));
        assert!(decoy.windows(15).any(|w| w == b"www.example.com"));
    }

    #[test]
    fn detects_non_tls_payload() {
        assert!(!is_tls_client_hello(b"GET / HTTP/1.1\r\n"));
        assert!(!is_tls_client_hello(&[]));
    }
}
