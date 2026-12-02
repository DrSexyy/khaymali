//! UDP port hopping helpers (idea from Hysteria2 / sing-box).
//!
//! Both ends know a shared secret and a port list. The active port is derived
//! from `HMAC-SHA256(secret, time_slot)`, so no signalling is needed and a
//! censor that blocks one `ip:port` only blocks one slot. The Exit must accept
//! the previous, current and next slot to tolerate clock skew (`accepted_ports`).
//!
//! Status: pure logic with unit tests. It is NOT yet wired into `udp_transport`
//! (that needs listeners on every port, or an nftables redirect on the Exit).

use anyhow::{bail, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;

pub const MAX_PORTS: usize = 1024;

/// Parses `"443,8443,20000-20100"` into a sorted, de-duplicated port list.
pub fn parse_port_spec(spec: &str) -> Result<Vec<u16>> {
    let mut out: Vec<u16> = Vec::new();
    for part in spec.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (lo, hi) = match part.split_once('-') {
            Some((a, b)) => (a.trim().parse::<u16>(), b.trim().parse::<u16>()),
            None => {
                let p = part.parse::<u16>();
                (p.clone(), p)
            }
        };
        let (Ok(lo), Ok(hi)) = (lo, hi) else { bail!("bad port entry: {part}") };
        if lo == 0 || hi < lo {
            bail!("bad port range: {part}");
        }
        for p in lo..=hi {
            out.push(p);
            if out.len() > MAX_PORTS * 4 {
                bail!("too many ports (max {MAX_PORTS})");
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    if out.is_empty() {
        bail!("empty port list");
    }
    if out.len() > MAX_PORTS {
        bail!("too many ports (max {MAX_PORTS})");
    }
    Ok(out)
}

fn slot_index(len: usize, secret: &[u8], slot: u64) -> usize {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(b"khaymali-porthop-v1");
    mac.update(&slot.to_be_bytes());
    let out = mac.finalize().into_bytes();
    let mut n = [0u8; 8];
    n.copy_from_slice(&out[..8]);
    (u64::from_be_bytes(n) % len as u64) as usize
}

/// Port for the time slot containing `now_unix`. `interval_secs` is clamped to >= 1.
pub fn slot_port(ports: &[u16], secret: &[u8], now_unix: u64, interval_secs: u64) -> Option<u16> {
    if ports.is_empty() {
        return None;
    }
    let slot = now_unix / interval_secs.max(1);
    Some(ports[slot_index(ports.len(), secret, slot)])
}

/// Ports the Exit should accept now: previous, current and next slot.
pub fn accepted_ports(ports: &[u16], secret: &[u8], now_unix: u64, interval_secs: u64) -> Vec<u16> {
    if ports.is_empty() {
        return Vec::new();
    }
    let cur = now_unix / interval_secs.max(1);
    let mut v: Vec<u16> = [cur.saturating_sub(1), cur, cur + 1]
        .iter()
        .map(|s| ports[slot_index(ports.len(), secret, *s)])
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lists_and_ranges() {
        assert_eq!(parse_port_spec("443, 8443,20000-20002").unwrap(), vec![443, 8443, 20000, 20001, 20002]);
        assert_eq!(parse_port_spec("443,443").unwrap(), vec![443]);
    }

    #[test]
    fn rejects_bad_specs() {
        assert!(parse_port_spec("").is_err());
        assert!(parse_port_spec("0").is_err());
        assert!(parse_port_spec("70000").is_err());
        assert!(parse_port_spec("200-100").is_err());
        assert!(parse_port_spec("1-5000").is_err());
        assert!(parse_port_spec("abc").is_err());
    }

    #[test]
    fn both_ends_agree_and_slot_is_stable() {
        let ports = parse_port_spec("20000-20099").unwrap();
        let a = slot_port(&ports, b"secret", 1_000_000, 30).unwrap();
        let b = slot_port(&ports, b"secret", 1_000_000 + 29 - (1_000_000 % 30), 30).unwrap();
        assert_eq!(a, b);
        assert!(ports.contains(&a));
    }

    #[test]
    fn different_secret_or_slot_changes_port_eventually() {
        let ports = parse_port_spec("20000-20999").unwrap();
        let distinct: std::collections::HashSet<u16> =
            (0..50u64).map(|i| slot_port(&ports, b"k1", i * 30, 30).unwrap()).collect();
        assert!(distinct.len() > 20);
        assert_ne!(
            (0..20u64).map(|i| slot_port(&ports, b"k1", i * 30, 30).unwrap()).collect::<Vec<_>>(),
            (0..20u64).map(|i| slot_port(&ports, b"k2", i * 30, 30).unwrap()).collect::<Vec<_>>()
        );
    }

    #[test]
    fn accepted_contains_current_and_neighbours() {
        let ports = parse_port_spec("20000-20999").unwrap();
        let now = 5_000_000u64;
        let acc = accepted_ports(&ports, b"s", now, 30);
        assert!(acc.contains(&slot_port(&ports, b"s", now, 30).unwrap()));
        assert!(acc.contains(&slot_port(&ports, b"s", now + 30, 30).unwrap()));
        assert!(acc.contains(&slot_port(&ports, b"s", now - 30, 30).unwrap()));
        assert_eq!(slot_port(&[], b"s", now, 30), None);
    }
}
