# AlfredCore v1.0.0

High-speed, pure-Rust censorship-circumvention tunnel core built for **Android / Termux (`arm64-v8a`, `armeabi-v7a`, `x86_64`)**, **Linux (`x86_64` static musl, `aarch64`)**, **Windows (`x86_64` static CRT)**, and **macOS (`arm64`)**.

## What's New in v1.0.0
- **Native Pure-Rust MASQUE (HTTP/3 QUIC + BBR & HTTP/2 TCP TLS 1.3):**
  - **MASQUE H3 (`--masque` / `--h3`):** `quinn` QUIC v1 with **BBR congestion control**, RFC 9221 Datagrams, RFC 9484 `cf-connect-ip`, 4 MB UDP socket buffers, GSO/GRO batching, and pre-handshake **ICE STUN + QUIC-v2 bait** opener on the exact same 5-tuple. Automatically falls back to MASQUE H2 if UDP/QUIC is blocked!
  - **MASQUE H2 (`--h2`):** `tokio-rustls` TLS 1.3 mTLS (ECDSA P-256 + SPKI pinning) with automatic **ClientHello SNI Fragmentation** (`--fragment`), 1500 B tunnel MTU, 16–32 MB HTTP/2 flow-control windows, 64 KiB max frame size, and 32 KiB outbound capsule coalescing.
  - **MASQUE-in-MASQUE (`--mim`):** Double-hop MASQUE across distinct Cloudflare edge subnets with separate device identities.
- **Supercharged Speed Engine (`opt-level = 3`, `lto = "fat"`, `smoltcp 0.12`, `boringtun 0.7`):**
  - Adaptive hardware-tier buffer sizing (`--perf-profile auto|low|medium|high`): up to **2 MB RX / 1 MB TX** `smoltcp` TCP windows per stream, `Checksum::Tx` (skipping redundant RX checksums on AEAD-authenticated packets), 512-packet batch ingestion, and 1024-entry shared TTL DNS cache.
- **Gool / WARP-in-WARP + IPv6 NAT64 Exit Shifting (`--gool` / `--wow`, `--nat64`):**
  - Routes inner WireGuard through European/US public IPv6 NAT64 gateways (`NL`, `GB`, `FI`, `US`, or custom `/96`) over the outer MASQUE/WARP tunnel for a non-Iran exit at **full native speed + full UDP**.
- **Exit Location Verification & Enforcement (`--exit-loc`):**
  - Checks real exit IP/country/colo via Cloudflare trace and rotates automatically if exit drifts (`--exit-loc !IR` or `--exit-loc DE,NL,GB`).
- **Rock-Solid Psiphon Regions & Termux Stability:**
  - Built-in official `RemoteServerListURLs` + RSA signature key so ANY `--psiphon-region` (`DE`, `NL`, `GB`, `US`, `JP`, `SG`, `CA`, `FR`, `SE`, etc.) fetches fresh regional servers automatically.
  - Native `InitialLimitTunnelProtocols` fast-protocol priority (`TLS-OSSH`/`OSSH`/`SSH`/`SHADOWSOCKS-OSSH` -> automatic MEEK widening), TCP-only chained protocols (`DisableTactics: true`), zero `Inproxy` hangs, and automatic replay reset when switching regions.
  - **Held mixed SOCKS5+HTTP listener** on `--psiphon-bind` (forwarding to Psiphon's ephemeral loopback port -> zero `EADDRINUSE` races across restarts).
  - **Termux-hardened:** raises `RLIMIT_NOFILE`, ignores `SIGHUP`, bundled `webpki-roots` + direct UDP DNS fallback (works without `/etc/resolv.conf`!), Termux `$PREFIX/etc/tls/cert.pem` CA detection for Psiphon, and resilient multi-route WARP API (`api.devices.cloudflare.com` -> `api.cloudflareclient.com` -> direct Cloudflare edges with SNI fragmentation).

## Termux Quick Install
```bash
# If repo is private, export GITHUB_TOKEN=ghp_... first
bash install-termux.sh install
```

## Usage Examples
```bash
# 1. Default: MASQUE H3 (QUIC BBR) with automatic MASQUE H2 fallback
alfredcore --bind 127.0.0.1:10808 --stats

# 2. MASQUE over HTTP/2 TCP TLS 1.3 + ClientHello SNI fragmentation (for UDP-blocked networks)
alfredcore --h2 --fragment --bind 127.0.0.1:10808

# 3. Gool (WG-in-MASQUE) + European/US IPv6 NAT64 exit (fast + full UDP + non-Iran exit!)
alfredcore --gool --nat64 NL,GB --exit-loc !IR --bind 127.0.0.1:10808

# 4. MASQUE-in-MASQUE double hop
alfredcore --mim --exit-loc !IR --bind 127.0.0.1:10808

# 5. WireGuard Turbo + Psiphon in a specific country (DE / NL / GB / US / JP / SG)
alfredcore --wg --bind 127.0.0.1:10809 --psiphon --psiphon-bind 127.0.0.1:10808 --psiphon-region DE

# 6. MASQUE + Psiphon Germany (when WireGuard UDP is blocked)
alfredcore --h2 --fragment --bind 127.0.0.1:10809 --psiphon --psiphon-bind 127.0.0.1:10808 --psiphon-region DE

# 7. Reverse Psiphon -> MASQUE H2 (when Cloudflare itself is blocked directly)
alfredcore --psiphon-reverse --psiphon-region DE --bind 127.0.0.1:10808

# 8. Scan fastest verified gateway (MASQUE or WireGuard)
alfredcore --masque --scan-only
alfredcore --wg --scan-only

# 9. Export standard WireGuard .conf or sing-box/Throne JSON
alfredcore --export-wg > warp.conf
alfredcore --export-singbox
```

## License
GPL-3.0 (bundled `psiphon-tunnel-core` console transport in release archives is built unmodified from official `Psiphon-Labs/psiphon-tunnel-core` under GPL-3.0).
