# AlfredCore

Ultra-lightweight **Rust** tunnel core built for **Android (`arm64-v8a`)** and **ThroneForAndroid**.

## Goals
- **Tiny footprint:** `opt-level = "z"`, `lto = true`, `strip = true`, `panic = "abort"` (single compact binary, no Go runtime/GC).
- **Mobile-first stability:** clean keepalive/session handling, fast endpoint selection, no duplicate background loops.
- **Psiphon Chaining:** built-in zlib decompression for `psiphon_servers.dat`, `UpstreamProxyURL` chaining, Android 14+ Conscrypt `SSL_CERT_DIR` handling, and ISO exit region selection (`JP`, `DE`, `NL`, ... or `AUTO`).

## Current Status (`v0.1.0`)
- [x] CLI compatible with `ThroneForAndroid` / `PattNG` flags (`--bind`, `--protocol`, `--scan`, `--ip`, `--peer`, `--psiphon`, `--psiphon-bind`, `--psiphon-only`, `--psiphon-region`, `--psiphon-server-entries`, `--scan-only`)
- [x] Concurrent Cloudflare WARP/Anycast endpoint scanner (`turbo` & `balanced`)
- [x] Minimal async SOCKS5 server (`NO_AUTH`, `CONNECT`)
- [x] Psiphon launcher + zlib server-list unpacker
- [x] GitHub Actions CI: unit tests + Android `arm64-v8a` cross-compile (`libalfredcore.so`)
- [ ] Next: native WireGuard / Noise / MASQUE outer transport + seamless Wi-Fi↔4G roaming

## Usage
```bash
# Scan fastest endpoint
alfredcore --scan turbo --scan-only

# Run local SOCKS5 proxy
alfredcore --bind 127.0.0.1:10808 --protocol auto --scan turbo

# Chain Psiphon (Japan) over AlfredCore
ALFRED_PSIPHON_BIN=./libpsiphon-tunnel-core.so \
  alfredcore --bind 127.0.0.1:10809 --psiphon --psiphon-bind 127.0.0.1:10808 \
  --psiphon-region JP --psiphon-server-entries ./psiphon_servers.dat
```
