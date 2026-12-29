//! Shared RFC 9000 / RFC 9297 / RFC 9484 MASQUE wire codecs, HTTP/3 QPACK minimal codec,
//! end-to-end DNS data-plane probe packets, and Cloudflare MASQUE gateway candidate pools.

use crate::netstack::build_dns_query_a;
use anyhow::{anyhow, Result};
use rand_core::{OsRng, RngCore};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

pub const CF_CONNECT_PROTOCOL: &str = "cf-connect-ip";
pub const CF_CONNECT_AUTHORITY: &str = "cloudflareaccess.com";
pub const CONNECT_IP_CONTEXT_ID: u64 = 0;

pub const CAPSULE_DATAGRAM: u64 = 0x00;
pub const CAPSULE_ADDRESS_ASSIGN: u64 = 0x01;
pub const CAPSULE_ADDRESS_REQUEST: u64 = 0x02;
pub const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 0x03;

/// Cloudflare MASQUE gateway prefixes (consumer WARP, WARP+, Zero Trust, and shared edges).
pub const MASQUE_PREFIXES_V4: &[[u8; 3]] = &[
    [162, 159, 198],
    [162, 159, 199],
    [162, 159, 197],
    [162, 159, 196],
    [162, 159, 195],
    [162, 159, 192],
    [162, 159, 193],
    [188, 114, 96],
    [188, 114, 97],
    [188, 114, 98],
    [188, 114, 99],
];

/// Primary verified Cloudflare MASQUE IPv4 gateway seeds.
pub const MASQUE_SEEDS_V4: &[&str] = &[
    "162.159.198.2",
    "162.159.198.1",
    "162.159.199.2",
    "162.159.197.2",
    "162.159.197.1",
    "162.159.198.183",
    "162.159.198.206",
    "162.159.198.226",
    "162.159.198.125",
    "162.159.199.87",
    "162.159.199.117",
    "162.159.193.1",
    "162.159.192.1",
    "162.159.195.1",
    "188.114.96.1",
    "188.114.97.1",
];

/// Primary Cloudflare MASQUE IPv6 gateway seeds.
pub const MASQUE_SEEDS_V6: &[&str] = &[
    "2606:4700:d0::a29f:c602",
    "2606:4700:d0::a29f:c601",
    "2606:4700:d1::a29f:c602",
    "2606:4700:d0::a29f:c501",
];

/// Ports that answer Cloudflare MASQUE HTTP/3 UDP.
pub const MASQUE_H3_PORTS: &[u16] = &[443, 500, 1701, 2408, 4500, 8854, 894, 908];

/// Ports that answer Cloudflare MASQUE HTTP/2 TCP.
pub const MASQUE_H2_PORTS: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096];

/// Build an ordered, deduplicated list of MASQUE gateway candidates for H3 or H2.
pub fn build_masque_candidates(
    scan_mode: &str,
    ip_pref: &str,
    is_h2: bool,
    preferred: Option<SocketAddr>,
    exclude_prefix_of: Option<IpAddr>,
) -> Vec<SocketAddr> {
    let v6_only = ip_pref.eq_ignore_ascii_case("v6");
    let include_v6 = v6_only || ip_pref.eq_ignore_ascii_case("both");
    let ports = if is_h2 {
        &MASQUE_H2_PORTS[..1] // 443 is universal for Cloudflare MASQUE H2; alt ports added in thorough
    } else {
        &MASQUE_H3_PORTS[..4]
    };
    let mut out = Vec::new();
    let push_uniq = |out: &mut Vec<SocketAddr>, addr: SocketAddr| {
        if let Some(ex) = exclude_prefix_of {
            if same_slash24(ex, addr.ip()) {
                return;
            }
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
    };

    if let Some(p) = preferred {
        push_uniq(&mut out, p);
    }

    if include_v6 {
        for s in MASQUE_SEEDS_V6 {
            if let Ok(ip) = s.parse::<IpAddr>() {
                push_uniq(&mut out, SocketAddr::new(ip, 443));
            }
        }
    }

    if !v6_only {
        for s in MASQUE_SEEDS_V4 {
            if let Ok(ip) = s.parse::<IpAddr>() {
                push_uniq(&mut out, SocketAddr::new(ip, 443));
            }
        }
        let extra_per_prefix = match scan_mode {
            "thorough" => 12,
            "balanced" => 6,
            _ => 3,
        };
        let extra_ports = if scan_mode == "thorough" {
            if is_h2 { MASQUE_H2_PORTS } else { MASQUE_H3_PORTS }
        } else {
            ports
        };
        for (pi, pfx) in MASQUE_PREFIXES_V4.iter().enumerate() {
            for hi in 0..extra_per_prefix {
                let host = ((pi * 29 + hi * 37 + 13) % 250 + 1) as u8;
                let ip = IpAddr::V4(Ipv4Addr::new(pfx[0], pfx[1], pfx[2], host));
                let port = extra_ports[(pi + hi) % extra_ports.len()];
                push_uniq(&mut out, SocketAddr::new(ip, port));
            }
        }
    }

    // Fallback: if exclusion filtered everything, include seeds except exact IP
    if out.is_empty() {
        for s in MASQUE_SEEDS_V4 {
            if let Ok(ip) = s.parse::<IpAddr>() {
                if exclude_prefix_of != Some(ip) {
                    out.push(SocketAddr::new(ip, 443));
                }
            }
        }
    }
    out
}

pub fn same_slash24(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x.octets()[..3] == y.octets()[..3],
        (IpAddr::V6(x), IpAddr::V6(y)) => x.segments()[..4] == y.segments()[..4],
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// RFC 9000 Variable-Length Integer Codec
// ---------------------------------------------------------------------------

pub fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < (1 << 6) {
        out.push(v as u8);
    } else if v < (1 << 14) {
        let x = (v as u16) | 0x4000;
        out.extend_from_slice(&x.to_be_bytes());
    } else if v < (1 << 30) {
        let x = (v as u32) | 0x8000_0000;
        out.extend_from_slice(&x.to_be_bytes());
    } else {
        let x = v | 0xC000_0000_0000_0000;
        out.extend_from_slice(&x.to_be_bytes());
    }
}

/// Decode one RFC 9000 varint from `input`, returning `(value, bytes_consumed)`.
pub fn decode_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let tag = first >> 6;
    let len = 1usize << tag;
    if input.len() < len {
        return None;
    }
    let mut val = u64::from(first & 0x3F);
    for &b in &input[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

// ---------------------------------------------------------------------------
// RFC 9297 / RFC 9484 Capsules & HTTP/3 IP Datagrams
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct AssignedAddr {
    pub ip: IpAddr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone)]
pub enum Capsule {
    Datagram(Vec<u8>),
    AddressAssign(Vec<AssignedAddr>),
    Other(u64),
}

/// Append a DATAGRAM capsule (`type=0x00, len=varint, value=ip_packet`) directly to `out`.
pub fn append_datagram_capsule(out: &mut Vec<u8>, ip_packet: &[u8]) {
    encode_varint(CAPSULE_DATAGRAM, out);
    encode_varint(ip_packet.len() as u64, out);
    out.extend_from_slice(ip_packet);
}

pub fn encode_datagram_capsule(ip_packet: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + varint_len(ip_packet.len() as u64) + ip_packet.len());
    append_datagram_capsule(&mut out, ip_packet);
    out
}

/// Encode an HTTP/3 RFC 9297/9484 CONNECT-IP QUIC DATAGRAM: `[quarter_stream_id || ctx_id(0) || ip_pkt]`.
pub fn encode_h3_ip_datagram(stream_id: u64, ip_packet: &[u8]) -> Vec<u8> {
    let qsid = stream_id / 4;
    let mut out = Vec::with_capacity(varint_len(qsid) + 1 + ip_packet.len());
    encode_varint(qsid, &mut out);
    encode_varint(CONNECT_IP_CONTEXT_ID, &mut out);
    out.extend_from_slice(ip_packet);
    out
}

/// Decode an HTTP/3 CONNECT-IP QUIC DATAGRAM for `expected_stream_id`.
pub fn decode_h3_ip_datagram(dgram: &[u8], expected_stream_id: u64) -> Option<Vec<u8>> {
    let (qsid, n1) = decode_varint(dgram)?;
    if qsid != expected_stream_id / 4 {
        return None;
    }
    let (ctx, n2) = decode_varint(&dgram[n1..])?;
    if ctx != CONNECT_IP_CONTEXT_ID {
        return None;
    }
    let inner = &dgram[n1 + n2..];
    if looks_like_ip_packet(inner) {
        Some(inner.to_vec())
    } else {
        None
    }
}

/// Strip optional leading `0x00` context-id varint from a Capsule::Datagram payload.
pub fn extract_ip_from_capsule_datagram(payload: &[u8]) -> Option<Vec<u8>> {
    if payload.is_empty() {
        return None;
    }
    if let Some((ctx, used)) = decode_varint(payload) {
        if ctx == CONNECT_IP_CONTEXT_ID {
            let rest = &payload[used..];
            if looks_like_ip_packet(rest) {
                return Some(rest.to_vec());
            }
        }
    }
    if looks_like_ip_packet(payload) {
        Some(payload.to_vec())
    } else {
        None
    }
}

#[inline]
pub fn looks_like_ip_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 20 && matches!(pkt[0] >> 4, 4 | 6)
}

/// Streaming RFC 9297 capsule parser with bounded buffer.
pub struct CapsuleStream {
    buf: Vec<u8>,
    off: usize,
}

const MAX_CAPSULE_BUFFER: usize = 256 * 1024;

impl CapsuleStream {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(8192),
            off: 0,
        }
    }

    pub fn push(&mut self, data: &[u8]) {
        if self.off > 0 && self.off == self.buf.len() {
            self.buf.clear();
            self.off = 0;
        } else if self.off >= 32 * 1024 && self.off * 2 >= self.buf.len() {
            self.buf.drain(..self.off);
            self.off = 0;
        }
        if self.buf.len().saturating_sub(self.off).saturating_add(data.len()) > MAX_CAPSULE_BUFFER {
            self.buf.clear();
            self.off = 0;
            return;
        }
        self.buf.extend_from_slice(data);
    }

    pub fn next_capsule(&mut self) -> Option<Capsule> {
        let slice = &self.buf[self.off..];
        let (kind, n1) = decode_varint(slice)?;
        let (len, n2) = decode_varint(&slice[n1..])?;
        let len = len as usize;
        let start = n1 + n2;
        if slice.len() < start + len {
            return None;
        }
        let payload = &slice[start..start + len];
        let capsule = match kind {
            CAPSULE_DATAGRAM => Capsule::Datagram(payload.to_vec()),
            CAPSULE_ADDRESS_ASSIGN => Capsule::AddressAssign(parse_address_assign(payload)),
            other => Capsule::Other(other),
        };
        self.off += start + len;
        if self.off == self.buf.len() {
            self.buf.clear();
            self.off = 0;
        }
        Some(capsule)
    }
}

impl Default for CapsuleStream {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_address_assign(mut data: &[u8]) -> Vec<AssignedAddr> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some((_req_id, n)) = decode_varint(data) else {
            break;
        };
        data = &data[n..];
        if data.is_empty() {
            break;
        }
        let ver = data[0];
        data = &data[1..];
        let addr_len = match ver {
            4 => 4,
            6 => 16,
            _ => break,
        };
        if data.len() < addr_len + 1 {
            break;
        }
        let ip = if ver == 4 {
            IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))
        } else {
            let mut b = [0u8; 16];
            b.copy_from_slice(&data[..16]);
            IpAddr::V6(Ipv6Addr::from(b))
        };
        let prefix_len = data[addr_len];
        data = &data[addr_len + 1..];
        out.push(AssignedAddr { ip, prefix_len });
    }
    out
}

// ---------------------------------------------------------------------------
// Minimal RFC 9114 HTTP/3 + RFC 9204 QPACK Codec (for pure-Rust Quinn MASQUE H3)
// ---------------------------------------------------------------------------

/// Build the client's HTTP/3 Control Stream opening bytes (`type=0x00` + `SETTINGS` frame
/// enabling Extended CONNECT + RFC 9297 H3_DATAGRAM + draft 0x276 H3_DATAGRAM).
pub fn build_h3_control_stream_bytes() -> Vec<u8> {
    let mut settings_payload = Vec::with_capacity(24);
    // QPACK_MAX_TABLE_CAPACITY (0x01) = 0
    encode_varint(0x01, &mut settings_payload);
    encode_varint(0, &mut settings_payload);
    // QPACK_BLOCKED_STREAMS (0x07) = 0
    encode_varint(0x07, &mut settings_payload);
    encode_varint(0, &mut settings_payload);
    // SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) = 1
    encode_varint(0x08, &mut settings_payload);
    encode_varint(1, &mut settings_payload);
    // SETTINGS_H3_DATAGRAM RFC 9297 (0x33) = 1
    encode_varint(0x33, &mut settings_payload);
    encode_varint(1, &mut settings_payload);
    // SETTINGS_H3_DATAGRAM_00 draft (0x276) = 1 (required by Cloudflare MASQUE edge)
    encode_varint(0x276, &mut settings_payload);
    encode_varint(1, &mut settings_payload);

    let mut out = Vec::with_capacity(2 + settings_payload.len());
    encode_varint(0x00, &mut out); // Unidirectional Control Stream type
    encode_varint(0x04, &mut out); // SETTINGS frame type
    encode_varint(settings_payload.len() as u64, &mut out);
    out.extend_from_slice(&settings_payload);
    out
}

fn qpack_write_prefixed_int(out: &mut Vec<u8>, prefix_bits: u8, high_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(high_bits | (val as u8));
    } else {
        out.push(high_bits | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7F) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn qpack_write_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    // RFC 9204 §4.5.6: 001 N(0) H(0) NameLen(3+) || Name || H(0) ValLen(7+) || Value
    qpack_write_prefixed_int(out, 3, 0x20, name.len());
    out.extend_from_slice(name);
    qpack_write_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

fn qpack_write_static_name_literal_val(out: &mut Vec<u8>, static_idx: usize, value: &[u8]) {
    // RFC 9204 §4.5.4: 01 N(0) T(1) NameIdx(4+) || H(0) ValLen(7+) || Value
    qpack_write_prefixed_int(out, 4, 0x50, static_idx);
    qpack_write_prefixed_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value);
}

/// Build an HTTP/3 `HEADERS` frame carrying Extended CONNECT for `cf-connect-ip`.
pub fn build_h3_connect_ip_frame(authority: &str, path: &str) -> Vec<u8> {
    let mut block = Vec::with_capacity(128);
    block.push(0x00); // Required Insert Count = 0
    block.push(0x00); // Delta Base = 0
    block.push(0xC0 | 15); // Static 15: :method = CONNECT
    block.push(0xC0 | 23); // Static 23: :scheme = https
    if path == "/" {
        block.push(0xC0 | 1); // Static 1: :path = /
    } else {
        qpack_write_static_name_literal_val(&mut block, 1, path.as_bytes());
    }
    qpack_write_static_name_literal_val(&mut block, 0, authority.as_bytes()); // Static 0: :authority
    qpack_write_literal(&mut block, b":protocol", CF_CONNECT_PROTOCOL.as_bytes());
    qpack_write_literal(&mut block, b"capsule-protocol", b"?1");
    qpack_write_literal(&mut block, b"user-agent", b"");

    let mut frame = Vec::with_capacity(4 + block.len());
    encode_varint(0x01, &mut frame); // HEADERS frame type
    encode_varint(block.len() as u64, &mut frame);
    frame.extend_from_slice(&block);
    frame
}

/// Parse the HTTP status code from a QPACK-encoded HTTP/3 `HEADERS` frame payload (static-table mode).
pub fn parse_h3_response_status(qpack_block: &[u8]) -> Result<u16> {
    if qpack_block.len() < 3 {
        return Err(anyhow!("QPACK header block too short"));
    }
    // Skip 2-byte prefix (RIC + DeltaBase) assuming RIC=0 (which we negotiated via SETTINGS)
    let mut i = 2usize;
    while i < qpack_block.len() {
        let b = qpack_block[i];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T(1=static) Index(6+)
            let is_static = (b & 0x40) != 0;
            let (idx, used) = qpack_read_prefixed_int(&qpack_block[i..], 6)?;
            i += used;
            if is_static {
                if let Some(code) = qpack_static_status(idx) {
                    return Ok(code);
                }
            }
        } else if (b & 0xC0) == 0x40 {
            // Literal Field Line With Name Reference: 01 N T NameIdx(4+)
            let is_static = (b & 0x10) != 0;
            let (idx, used) = qpack_read_prefixed_int(&qpack_block[i..], 4)?;
            i += used;
            let (val, v_used) = qpack_read_string(&qpack_block[i..])?;
            i += v_used;
            if is_static && matches!(idx, 24..=28 | 63..=71) {
                if let Ok(s) = std::str::from_utf8(&val) {
                    if let Ok(code) = s.trim().parse::<u16>() {
                        return Ok(code);
                    }
                }
            }
        } else if (b & 0xE0) == 0x20 {
            // Literal Field Line With Literal Name
            let (name, n_used) = qpack_read_prefixed_string(&qpack_block[i..], 3)?;
            i += n_used;
            let (val, v_used) = qpack_read_string(&qpack_block[i..])?;
            i += v_used;
            if name == b":status" {
                if let Ok(s) = std::str::from_utf8(&val) {
                    if let Ok(code) = s.trim().parse::<u16>() {
                        return Ok(code);
                    }
                }
            }
        } else {
            break;
        }
    }
    Err(anyhow!("no :status header found in HTTP/3 response"))
}

fn qpack_read_prefixed_int(data: &[u8], prefix_bits: u8) -> Result<(usize, usize)> {
    let first = *data.first().ok_or_else(|| anyhow!("truncated qpack int"))?;
    let max_prefix = (1usize << prefix_bits) - 1;
    let val = (first as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut acc = val;
    let mut shift = 0u32;
    let mut idx = 1usize;
    loop {
        let byte = *data.get(idx).ok_or_else(|| anyhow!("truncated qpack int cont"))?;
        idx += 1;
        acc = acc
            .checked_add(((byte & 0x7F) as usize) << shift)
            .ok_or_else(|| anyhow!("qpack int overflow"))?;
        if (byte & 0x80) == 0 {
            return Ok((acc, idx));
        }
        shift += 7;
        if shift > 28 {
            return Err(anyhow!("qpack int too large"));
        }
    }
}

fn qpack_read_string(data: &[u8]) -> Result<(Vec<u8>, usize)> {
    qpack_read_prefixed_string(data, 7)
}

fn qpack_read_prefixed_string(data: &[u8], prefix_bits: u8) -> Result<(Vec<u8>, usize)> {
    let first = *data.first().ok_or_else(|| anyhow!("truncated qpack str"))?;
    let huffman = (first & (1u8 << prefix_bits)) != 0;
    let (len, hdr) = qpack_read_prefixed_int(data, prefix_bits)?;
    if data.len() < hdr + len {
        return Err(anyhow!("truncated qpack str body"));
    }
    let raw = &data[hdr..hdr + len];
    if huffman {
        // Minimal safe skip for non-status Huffman headers (Cloudflare always sends :status via static index 25)
        Ok((Vec::new(), hdr + len))
    } else {
        Ok((raw.to_vec(), hdr + len))
    }
}

fn qpack_static_status(idx: usize) -> Option<u16> {
    match idx {
        24 => Some(103),
        25 => Some(200),
        26 => Some(304),
        27 => Some(404),
        28 => Some(503),
        63 => Some(100),
        64 => Some(204),
        65 => Some(206),
        66 => Some(302),
        67 => Some(400),
        68 => Some(403),
        69 => Some(421),
        70 => Some(425),
        71 => Some(500),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// End-to-End Tunnel Data-Plane Probe (IPv4 UDP DNS query to 1.1.1.1:53)
// ---------------------------------------------------------------------------

/// Build a raw IPv4/UDP DNS A-record query packet targeting `1.1.1.1:53` (or `1.0.0.1:53`),
/// used to verify that a MASQUE or WireGuard gateway actually passes real IP packets end-to-end.
pub fn build_dataplane_dns_probe(local_ipv4: Ipv4Addr, dns_dst: Ipv4Addr) -> Vec<u8> {
    let tx_id = (OsRng.next_u64() as u16).max(1);
    let dns = build_dns_query_a(tx_id, "cloudflare.com").unwrap_or_else(|_| vec![0; 12]);
    let udp_len = (8 + dns.len()) as u16;
    let total_len = (20 + udp_len) as u16;

    let mut pkt = Vec::with_capacity(total_len as usize);
    let ip_id = (OsRng.next_u64() as u16).max(1);
    pkt.push(0x45);
    pkt.push(0x00);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&ip_id.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.push(64); // TTL
    pkt.push(17); // UDP
    pkt.extend_from_slice(&[0x00, 0x00]); // header checksum placeholder
    pkt.extend_from_slice(&local_ipv4.octets());
    pkt.extend_from_slice(&dns_dst.octets());
    let hdr_csum = ipv4_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hdr_csum.to_be_bytes());

    let src_port = 25000 + ((OsRng.next_u64() % 30000) as u16);
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&53u16.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]); // UDP checksum optional in IPv4
    pkt.extend_from_slice(&dns);
    pkt
}

fn ipv4_checksum(hdr: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < hdr.len() {
        sum += u32::from(u16::from_be_bytes([hdr[i], hdr[i + 1]]));
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip_all_widths() {
        for v in [0u64, 1, 63, 64, 16383, 16384, 1_073_741_823, 1_073_741_824, 9_999_999_999] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            assert_eq!(buf.len(), varint_len(v));
            assert_eq!(decode_varint(&buf), Some((v, buf.len())));
        }
    }

    #[test]
    fn capsule_stream_decodes_multiple_batched_datagrams() {
        let mut raw = Vec::new();
        let pkt1 = build_dataplane_dns_probe(Ipv4Addr::new(172, 16, 0, 2), Ipv4Addr::new(1, 1, 1, 1));
        let pkt2 = build_dataplane_dns_probe(Ipv4Addr::new(172, 16, 0, 2), Ipv4Addr::new(1, 0, 0, 1));
        append_datagram_capsule(&mut raw, &pkt1);
        append_datagram_capsule(&mut raw, &pkt2);

        let mut cs = CapsuleStream::new();
        cs.push(&raw[..10]);
        assert!(cs.next_capsule().is_none());
        cs.push(&raw[10..]);
        let Some(Capsule::Datagram(d1)) = cs.next_capsule() else {
            panic!("expected first datagram");
        };
        let Some(Capsule::Datagram(d2)) = cs.next_capsule() else {
            panic!("expected second datagram");
        };
        assert_eq!(extract_ip_from_capsule_datagram(&d1).unwrap(), pkt1);
        assert_eq!(extract_ip_from_capsule_datagram(&d2).unwrap(), pkt2);
        assert!(cs.next_capsule().is_none());
    }

    #[test]
    fn h3_datagram_and_qpack_status_roundtrip() {
        let pkt = build_dataplane_dns_probe(Ipv4Addr::new(172, 16, 0, 2), Ipv4Addr::new(1, 1, 1, 1));
        let dgram = encode_h3_ip_datagram(0, &pkt);
        assert_eq!(decode_h3_ip_datagram(&dgram, 0).unwrap(), pkt);
        assert!(decode_h3_ip_datagram(&dgram, 4).is_none());

        // Static :status 200 (index 25 => 0xD9)
        assert_eq!(parse_h3_response_status(&[0x00, 0x00, 0xD9]).unwrap(), 200);
        // Static :status 403 (index 68 => 0xFF, 5)
        assert_eq!(parse_h3_response_status(&[0x00, 0x00, 0xFF, 5]).unwrap(), 403);
    }
}
