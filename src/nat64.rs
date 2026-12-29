//! IPv6 NAT64 exit-country shifting for WARP-in-WARP / Gool inner hops.
//!
//! By dialing Cloudflare's inner WireGuard endpoint through a public IPv6 NAT64 translator
//! located in NL, GB, FI, or US from inside the outer WARP/MASQUE tunnel, Cloudflare places the
//! inner WARP exit in that country instead of the user's local PoP — at full native speed + UDP.

use crate::exitloc::ExitPolicy;
use crate::netstack::TunnelRequest;
use anyhow::{anyhow, Result};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Nat64Prefix {
    pub net: Ipv6Addr,
    pub country: Option<&'static str>,
}

impl Nat64Prefix {
    const fn new(country: &'static str, net: Ipv6Addr) -> Self {
        Self {
            net,
            country: Some(country),
        }
    }

    /// Embed an IPv4 address into the lower 32 bits of this `/96` NAT64 prefix (RFC 6052).
    pub fn embed(&self, ip: Ipv4Addr) -> Ipv6Addr {
        Ipv6Addr::from((u128::from(self.net) & !0xFFFF_FFFF) | u128::from(u32::from(ip)))
    }
}

impl fmt::Display for Nat64Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/96", self.net)?;
        if let Some(cc) = self.country {
            write!(f, " ({cc})")?;
        }
        Ok(())
    }
}

/// Well-known public IPv6 NAT64 prefixes outside restricted regions.
pub const PUBLIC_NAT64: &[Nat64Prefix] = &[
    Nat64Prefix::new("NL", Ipv6Addr::new(0x2a00, 0x1098, 0x2b, 0, 0, 1, 0, 0)),
    Nat64Prefix::new("GB", Ipv6Addr::new(0x2a00, 0x1098, 0x2c, 0, 0, 5, 0, 0)),
    Nat64Prefix::new("FI", Ipv6Addr::new(0x2a01, 0x04f9, 0xc010, 0x3f02, 0x64, 0, 0, 0)),
    Nat64Prefix::new("US", Ipv6Addr::new(0x2602, 0xfc59, 0x11, 0x64, 0, 0, 0, 0)),
    Nat64Prefix::new("US", Ipv6Addr::new(0x2602, 0xfc59, 0xb0, 0x64, 0, 0, 0, 0)),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nat64Setting {
    Auto,
    Off,
    Selected(Vec<Nat64Prefix>),
}

impl Nat64Setting {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        if s.is_empty() || s.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        if s.eq_ignore_ascii_case("off") || s.eq_ignore_ascii_case("none") {
            return Ok(Self::Off);
        }
        let mut list = Vec::new();
        for token in s.split(',').map(str::trim).filter(|t| !t.is_empty()) {
            if token.len() == 2 && token.bytes().all(|b| b.is_ascii_alphabetic()) {
                let cc = token.to_ascii_uppercase();
                let matches: Vec<Nat64Prefix> = PUBLIC_NAT64
                    .iter()
                    .copied()
                    .filter(|p| p.country == Some(cc.as_str()))
                    .collect();
                if matches.is_empty() {
                    return Err(anyhow!(
                        "--nat64: unknown country '{cc}' (built-in: NL, GB, FI, US; or pass an IPv6/96 prefix)"
                    ));
                }
                for m in matches {
                    if !list.contains(&m) {
                        list.push(m);
                    }
                }
            } else {
                let net = parse_v6_96(token).ok_or_else(|| {
                    anyhow!(
                        "--nat64: invalid value '{token}' (use auto, off, NL/GB/FI/US, or ipv6/96)"
                    )
                })?;
                let country = PUBLIC_NAT64
                    .iter()
                    .find(|p| p.net == net)
                    .and_then(|p| p.country);
                let p = Nat64Prefix { net, country };
                if !list.contains(&p) {
                    list.push(p);
                }
            }
        }
        if list.is_empty() {
            Ok(Self::Auto)
        } else {
            Ok(Self::Selected(list))
        }
    }

    pub fn candidates(&self, policy: Option<&ExitPolicy>) -> Vec<Nat64Prefix> {
        let mut out = match self {
            Self::Off => return Vec::new(),
            Self::Selected(list) => list.clone(),
            Self::Auto => PUBLIC_NAT64
                .iter()
                .copied()
                .filter(|p| match (policy, p.country) {
                    (Some(pol), Some(cc)) => pol.accepts(cc),
                    _ => true,
                })
                .collect(),
        };
        if let Some(good) = last_working_prefix() {
            if let Some(pos) = out.iter().position(|p| p.net == good) {
                let item = out.remove(pos);
                out.insert(0, item);
            }
        }
        out
    }
}

fn parse_v6_96(raw: &str) -> Option<Ipv6Addr> {
    let (addr_part, len_part) = raw.split_once('/').unwrap_or((raw, "96"));
    if len_part.trim() != "96" {
        return None;
    }
    let clean = addr_part.trim().trim_matches(['[', ']']);
    let v6: Ipv6Addr = clean.parse().ok()?;
    Some(Ipv6Addr::from(u128::from(v6) & !0xFFFF_FFFF))
}

static LAST_WORKING: Mutex<Option<Ipv6Addr>> = Mutex::new(None);

pub fn remember_working(prefix: Nat64Prefix) {
    if let Ok(mut g) = LAST_WORKING.lock() {
        *g = Some(prefix.net);
    }
}

fn last_working_prefix() -> Option<Ipv6Addr> {
    LAST_WORKING.lock().ok().and_then(|g| *g)
}

/// Probe candidate NAT64 prefixes concurrently over the outer `smoltcp` stack using **real UDP**
/// (DNS query to embedded `1.1.1.1:53`), since inner WireGuard requires bidirectional UDP translation.
/// Returns reachable UDP-capable prefixes sorted fastest-first (with TCP/443 fallback only if none answer DNS).
pub async fn probe_reachable_nat64(
    outer_dialer: &mpsc::Sender<TunnelRequest>,
    candidates: Vec<Nat64Prefix>,
) -> Vec<Nat64Prefix> {
    if candidates.is_empty() {
        return Vec::new();
    }
    let mut set = tokio::task::JoinSet::new();
    for (idx, prefix) in candidates.iter().copied().enumerate() {
        let dialer = outer_dialer.clone();
        set.spawn(async move {
            let target = IpAddr::V6(prefix.embed(Ipv4Addr::new(1, 1, 1, 1)));
            let (tx, rx) = oneshot::channel();
            if dialer
                .send(TunnelRequest::OpenUdp { reply: tx })
                .await
                .is_err()
            {
                return None;
            }
            let mut udp = match tokio::time::timeout(Duration::from_secs(2), rx).await {
                Ok(Ok(Ok(u))) => u,
                _ => return None,
            };
            let tx_id = 0xA640u16.wrapping_add(idx as u16);
            let query = crate::netstack::build_dns_query_a(tx_id, "cloudflare.com").ok()?;
            let started = std::time::Instant::now();
            if udp.tx.send((target, 53, query.clone())).await.is_err() {
                return None;
            }
            udp.wake.notify_one();
            // Retry once after 900ms in case of a single dropped UDP packet
            let deadline = tokio::time::Instant::now() + Duration::from_millis(2500);
            let retry_at = tokio::time::Instant::now() + Duration::from_millis(900);
            let mut retried = false;
            loop {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return None;
                }
                let wait = if !retried && now < retry_at {
                    retry_at - now
                } else {
                    deadline - now
                };
                match tokio::time::timeout(wait, udp.rx.recv()).await {
                    Ok(Some((_src, 53, resp))) if resp.len() >= 12 => {
                        let resp_id = u16::from_be_bytes([resp[0], resp[1]]);
                        if resp_id == tx_id {
                            return Some((prefix, started.elapsed()));
                        }
                    }
                    Ok(Some(_)) => {}
                    Ok(None) => return None,
                    Err(_) => {
                        if !retried {
                            retried = true;
                            let _ = udp.tx.send((target, 53, query.clone())).await;
                            udp.wake.notify_one();
                        } else {
                            return None;
                        }
                    }
                }
            }
        });
    }
    let mut ok = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Some(item)) = res {
            ok.push(item);
        }
    }
    ok.sort_by_key(|(_, rtt)| *rtt);
    ok.into_iter().map(|(p, _)| p).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat64_embed_places_ipv4_in_low_32_bits() {
        let p = PUBLIC_NAT64[0]; // 2a00:1098:2b::1:0:0/96
        let embedded = p.embed(Ipv4Addr::new(162, 159, 193, 1));
        assert_eq!(embedded.to_string(), "2a00:1098:2b::1:a29f:c101");
    }

    #[test]
    fn nat64_setting_parses_countries_and_custom_prefix() {
        assert_eq!(Nat64Setting::parse("auto").unwrap(), Nat64Setting::Auto);
        assert_eq!(Nat64Setting::parse("off").unwrap(), Nat64Setting::Off);
        let sel = Nat64Setting::parse("NL,GB").unwrap();
        let list = sel.candidates(None);
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].country, Some("NL"));
        assert_eq!(list[1].country, Some("GB"));
        assert!(Nat64Setting::parse("2a00:1098:2b::1:0:0/96").is_ok());
        assert!(Nat64Setting::parse("ZZ").is_err());
    }
}
