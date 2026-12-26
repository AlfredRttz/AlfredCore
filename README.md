# AlfredCore

Ultra-lightweight **Rust** tunnel core built for **Android (`arm64-v8a`, `armeabi-v7a`, `x86_64`)** and **Linux (`x86_64`)**, powering the native `Alfred` outbound inside **ThroneForAndroid**.

## Highlights (`v0.9.8`)
- **Tiny native footprint:** compiled with `opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"`, and trimmed `tokio` features (~1.6–2.8 MB stripped Android `.so`, zero Go runtime/GC overhead).
- **Real WireGuard (`boringtun`) + Happy Eyeballs racing:** concurrent 4-way UDP endpoint racing with verified Noise handshakes, cached lowest-latency endpoint persistence, 2 MB OS `SO_RCVBUF`/`SO_SNDBUF` tuning, `ENOBUFS` resilience, and 2-way in-place liveness probing.
- **Anti-DPI obfuscation (`--obfs`):** 6-profile rotating decoy bursts (`junk`, RFC 5389 `stun`/WebRTC Binding Request, RFC 9000 `quic-v1-initial` 1200B long-header, `clean`, `quic-decoy`, `dtls-decoy`), Cloudflare WARP 3-byte `reserved` headers, rekey cover packets, and jittered keepalives.
- **WARP-in-WARP (`--wow`):** double WireGuard tunnel with outer-ready watch gating and large 1 MB outer UDP mux buffers for full-speed native TCP+UDP without Psiphon SSH overhead.
- **High-BDP Dual-Stack `smoltcp` Bridge:** IPv4+IPv6 TCP (`512 KB`/`256 KB`) + UDP (`256 KB`/`1 MB`) + RFC 791/8200 UDP fragmentation & out-of-order reassembly, reusable zero-alloc TCP RX buffer, immediate `Notify` wakeup on both TCP & UDP outbound writes, adaptive idle polling for low mobile battery usage, and shared TTL DNS cache with in-flight query coalescing & fallback retry (`1.0.0.1` / `8.8.8.8`).
- **Full RFC 1928 SOCKS5 (`CONNECT` + `UDP ASSOCIATE`)** with async non-blocking UDP domain resolution.
- **AlfredProto v2 (`--protocol alfred` + `alfredcore-server`):** unblockable **TLS 1.3-camouflaged** encrypted TCP tunnel (`16 03 01` ClientHello -> `16 03 03` ServerHello + CCS -> `17 03 03` AppData with TLS header AAD), **Double-DH X25519 Perfect Forward Secrecy (PFS)**, implicit zero-plaintext-counter nonces, **automatic every-1024-frame HKDF key ratcheting** + volatile key zeroization, variable traffic-shaping padding + cover frames, `±120s` timestamp skew check, server-side anti-replay cache, and jittered silent active-probe trap.
- **Psiphon Chaining Supervisor:** automatic zlib unpacking of `psiphon_servers.dat`, auto-respawn watchdog, Android 14+ Conscrypt `SSL_CERT_DIR` handling, and ISO exit region selection (`JP`, `DE`, `NL`, ..., or `AUTO`).

## Usage
```bash
# Scan fastest verified WARP UDP endpoint
alfredcore --scan turbo --scan-only

# Run local SOCKS5 (TCP + UDP) over WARP with rotating anti-DPI decoys
alfredcore --bind 127.0.0.1:10808 --protocol auto --scan turbo --obfs auto

# Run with STUN/WebRTC decoy mode
alfredcore --bind 127.0.0.1:10808 --obfs stun

# Run WARP-in-WARP (double WireGuard)
alfredcore --bind 127.0.0.1:10808 --wow

# Chain Psiphon (Germany) over AlfredCore
ALFRED_PSIPHON_BIN=./libpsiphon-tunnel-core.so \
  alfredcore --bind 127.0.0.1:10809 --psiphon --psiphon-bind 127.0.0.1:10808 \
  --psiphon-region DE --psiphon-server-entries ./psiphon_servers.dat
```

## License
MIT
