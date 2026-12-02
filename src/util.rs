//! Shared helpers: randomness, hex, constant-time compare, 12-char & SHA-256 root fingerprints,
//! IP prefix bucketing (/24 & /64), safe manifest state dir reservation, and anti-SSRF /
//! anti-DNS-rebinding destination policy (SPEC §1.2, §2.3, §4.1).

use anyhow::{bail, Result};
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::lookup_host;
use tokio::time::{timeout, Duration};

/// Reserved path for Phase 3 Signed Exit Manifest anti-rollback state (SPEC §2.3).
pub const MANIFEST_STATE_PATH: &str = "/var/lib/khaymali/manifest.state";

/// Safely creates and secures the parent directory for `MANIFEST_STATE_PATH`.
/// Refuses to `chmod` system/arbitrary directories: the parent directory's leaf name MUST
/// literally be `"khaymali"` (prevents accidental `chmod 0700` on `/var/lib` or `/tmp`).
pub fn ensure_manifest_state_dir(path: &str) -> Result<()> {
    let p = std::path::Path::new(path);
    let Some(parent) = p.parent() else {
        bail!("manifest state path has no parent directory");
    };
    if parent.file_name() != Some(OsStr::new("khaymali")) {
        bail!(
            "refusing to manage manifest directory '{}': leaf directory must be named 'khaymali'",
            parent.display()
        );
    }
    let existed = parent.exists();
    std::fs::create_dir_all(parent)?;
    if !existed {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?;
        }
    }
    Ok(())
}

pub trait Rw: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Rw for T {}
pub type BoxRw = Box<dyn Rw>;

/// Prefix bucket key: IPv4 `/24` or IPv6 `/64` (prevents IPv6 rotation bypass, SPEC §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PrefixKey {
    V4([u8; 3]),
    V6([u16; 4]),
}

pub fn ip_prefix_key(ip: IpAddr) -> PrefixKey {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            PrefixKey::V4([o[0], o[1], o[2]])
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            PrefixKey::V6([s[0], s[1], s[2], s[3]])
        }
    }
}

pub fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::getrandom(&mut b).expect("OS randomness unavailable");
    b
}

pub fn fill_random(b: &mut [u8]) {
    getrandom::getrandom(b).expect("OS randomness unavailable");
}

pub fn rand_range(lo: usize, hi: usize) -> usize {
    if hi <= lo {
        return lo;
    }
    let r = u32::from_be_bytes(rand_bytes::<4>()) as usize;
    lo + r % (hi - lo + 1)
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 6-char UI quick label (`XXX-XXX`, ~30 bits) — visual UI tag ONLY, never security proof.
pub fn check_code_short(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7);
    for i in 0..6 {
        if i == 3 {
            out.push('-');
        }
        out.push(ALPHABET[(digest[i] as usize) % ALPHABET.len()] as char);
    }
    out
}

/// 12-char out-of-band verification code (`XXXX-XXXX-XXXX`, ~60 bits, SPEC §2.3).
pub fn root_check_code(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(14);
    for i in 0..12 {
        if i == 4 || i == 8 {
            out.push('-');
        }
        out.push(ALPHABET[(digest[i] as usize) % ALPHABET.len()] as char);
    }
    out
}

/// Full 64-hex SHA-256 fingerprint for high-assurance out-of-band root verification (SPEC §2.3).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    hex(&d)
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.is_ascii() {
        bail!("bad hex string");
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(Into::into))
        .collect()
}

pub fn addr_len(b: &[u8]) -> Option<usize> {
    let n = match *b.first()? {
        1 => 7,
        4 => 19,
        3 => 2 + *b.get(1)? as usize + 2,
        _ => return None,
    };
    (b.len() >= n).then_some(n)
}

pub fn parse_addr(b: &[u8]) -> Result<(String, u16, usize)> {
    let Some(n) = addr_len(b) else { bail!("bad address") };
    let host = match b[0] {
        1 => IpAddr::from([b[1], b[2], b[3], b[4]]).to_string(),
        4 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&b[1..17]);
            IpAddr::from(a).to_string()
        }
        _ => String::from_utf8(b[2..n - 2].to_vec())?,
    };
    Ok((host, u16::from_be_bytes([b[n - 2], b[n - 1]]), n))
}

pub fn encode_sockaddr(sa: SocketAddr) -> Vec<u8> {
    let mut v = Vec::with_capacity(19);
    match sa.ip() {
        IpAddr::V4(a) => {
            v.push(1);
            v.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            v.push(4);
            v.extend_from_slice(&a.octets());
        }
    }
    v.extend_from_slice(&sa.port().to_be_bytes());
    v
}

fn is_prohibited_v4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    // 0.0.0.0/8 ("This network", RFC 1122) — also blocks IPv4-compatible ::2 -> 0.0.0.2
    o[0] == 0
        || a.is_loopback()
        || a.is_private()
        || a.is_link_local()
        || a.is_unspecified()
        || a.is_broadcast()
        || a.is_multicast()
        || a.is_documentation()
        || (o[0] == 100 && (o[1] & 0xc0) == 64)       // CGNAT 100.64.0.0/10
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)    // IETF 192.0.0.0/24
        || (o[0] == 198 && (o[1] & 0xfe) == 18)       // Benchmarking 198.18.0.0/15
        || o[0] >= 240                                // Reserved 240.0.0.0/4
}

/// Comprehensive destination policy (SPEC §1.2, §4.1). Compatible with rustc 1.75.
pub fn is_prohibited_destination(ip: IpAddr, extra_nat64_96: &[[u16; 6]]) -> bool {
    match ip {
        IpAddr::V4(a) => is_prohibited_v4(a),
        IpAddr::V6(a) => {
            let s = a.segments();
            if a.is_loopback() || a.is_unspecified() || a.is_multicast() {
                return true;
            }
            let embedded_v4 = || {
                Ipv4Addr::new(
                    (s[6] >> 8) as u8,
                    s[6] as u8,
                    (s[7] >> 8) as u8,
                    s[7] as u8,
                )
            };
            if s[0..5] == [0, 0, 0, 0, 0] && (s[5] == 0xffff || s[5] == 0) {
                return is_prohibited_v4(embedded_v4());
            }
            let is_wk_nat64 = s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0];
            let is_extra_nat64 = extra_nat64_96.iter().any(|p| s[0..6] == p[..]);
            if is_wk_nat64 || is_extra_nat64 {
                return is_prohibited_v4(embedded_v4());
            }
            // 6to4 2002::/16 (RFC 3056) and Teredo 2001:0000::/32 (RFC 4380)
            if s[0] == 0x2002 || (s[0] == 0x2001 && s[1] == 0x0000) {
                return true;
            }
            (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x2001 && s[1] == 0x0db8)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        }
    }
}

pub fn is_private(ip: IpAddr) -> bool {
    is_prohibited_destination(ip, &[])
}

/// Validates a resolved address set atomically against DNS rebinding:
/// if `!allow_private` and ANY resolved IP is prohibited, the entire set is rejected (SPEC §1.1).
pub fn validate_resolved_addrs(addrs: Vec<SocketAddr>, allow_private: bool) -> Result<Vec<SocketAddr>> {
    if addrs.is_empty() {
        bail!("no addresses resolved");
    }
    if !allow_private {
        for sa in &addrs {
            if is_prohibited_destination(sa.ip(), &[]) {
                bail!("prohibited destination address {}", sa.ip());
            }
        }
    }
    Ok(addrs)
}

/// Resolve once with bounded timeout and return validated SocketAddrs (never re-resolve by hostname).
/// Uncached primitive; most callers want [`resolve_validated`], which adds a short TTL cache.
pub async fn resolve_validated_uncached(
    host: &str,
    port: u16,
    allow_private: bool,
    dns_timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return validate_resolved_addrs(vec![SocketAddr::new(ip, port)], allow_private);
    }
    let resolved: Vec<SocketAddr> = timeout(dns_timeout, lookup_host((host, port)))
        .await
        .map_err(|_| anyhow::anyhow!("DNS lookup timeout"))??
        .collect();
    validate_resolved_addrs(resolved, allow_private)
}

type DnsKey = (String, u16, bool);
type DnsCache = std::sync::Mutex<std::collections::HashMap<DnsKey, (std::time::Instant, Vec<SocketAddr>)>>;

const DNS_CACHE_DEFAULT_TTL_SECS: u64 = 30;
const DNS_CACHE_MAX_ENTRIES: usize = 1024;

static DNS_CACHE: std::sync::OnceLock<DnsCache> = std::sync::OnceLock::new();

/// Positive-result DNS cache TTL. `KHAYMALI_DNS_CACHE_SECS=0` disables the cache.
fn dns_cache_ttl() -> Duration {
    static TTL: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    Duration::from_secs(*TTL.get_or_init(|| {
        std::env::var("KHAYMALI_DNS_CACHE_SECS")
            .ok()
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(|v| v.min(3600))
            .unwrap_or(DNS_CACHE_DEFAULT_TTL_SECS)
    }))
}

/// Resolve + validate with a small bounded TTL cache.
///
/// The exit used to do a full DNS round trip for every proxied stream; browsers open dozens of
/// streams to the same few hosts, so that was pure added latency. Only *validated* answers are
/// cached (the key includes `allow_private`, so a permissive caller can never feed a strict one),
/// failures are never cached, IP literals bypass the cache, and the lock is never held across an
/// `.await`.
pub async fn resolve_validated(
    host: &str,
    port: u16,
    allow_private: bool,
    dns_timeout: Duration,
) -> Result<Vec<SocketAddr>> {
    let ttl = dns_cache_ttl();
    if ttl.is_zero() || host.parse::<IpAddr>().is_ok() {
        return resolve_validated_uncached(host, port, allow_private, dns_timeout).await;
    }
    let key: DnsKey = (host.to_ascii_lowercase(), port, allow_private);
    let cache = DNS_CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    {
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, addrs)) = g.get(&key) {
            if at.elapsed() < ttl {
                return Ok(addrs.clone());
            }
        }
    }
    let addrs = resolve_validated_uncached(host, port, allow_private, dns_timeout).await?;
    let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= DNS_CACHE_MAX_ENTRIES {
        g.retain(|_, (at, _)| at.elapsed() < ttl);
        if g.len() >= DNS_CACHE_MAX_ENTRIES {
            g.clear();
        }
    }
    g.insert(key, (std::time::Instant::now(), addrs.clone()));
    Ok(addrs)
}

/// Orders resolved addresses for racing: alternate address families starting with the family the
/// resolver preferred (RFC 8305 "Happy Eyeballs" interleaving), dropping duplicates.
pub fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = std::collections::HashSet::new();
    let addrs: Vec<SocketAddr> = addrs.into_iter().filter(|a| seen.insert(*a)).collect();
    let first_v6 = addrs.first().map(|a| a.is_ipv6()).unwrap_or(false);
    let (same, other): (Vec<SocketAddr>, Vec<SocketAddr>) =
        addrs.into_iter().partition(|a| a.is_ipv6() == first_v6);
    let (mut a, mut b) = (same.into_iter(), other.into_iter());
    let mut out = Vec::new();
    loop {
        let (x, y) = (a.next(), b.next());
        if x.is_none() && y.is_none() {
            break;
        }
        out.extend(x);
        out.extend(y);
    }
    out
}

/// TCP connect that does not let one dead address eat the whole connect timeout.
///
/// Under filtering it is common that one of an exit's addresses is black-holed (SYN dropped) while
/// another works - typically the IPv4 address is blocked and the IPv6 one is not, or one of
/// several A records is. `TcpStream::connect(&str)` tries addresses strictly one after another, so
/// the first dead one burns the full timeout. Here the next address is started after `stagger`
/// (or at once when an attempt fails fast); the first success wins and the rest are aborted.
/// A single address behaves exactly like `TcpStream::connect`.
pub async fn connect_race(addr: &str, stagger: Duration) -> std::io::Result<tokio::net::TcpStream> {
    use tokio::net::TcpStream;
    let resolved: Vec<SocketAddr> = lookup_host(addr).await?.collect();
    let mut addrs = interleave_families(resolved);
    addrs.truncate(8);
    match addrs.len() {
        0 => return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "no addresses resolved")),
        1 => return TcpStream::connect(addrs[0]).await,
        _ => {}
    }
    let mut set = tokio::task::JoinSet::new();
    let mut last_err: Option<std::io::Error> = None;
    for a in addrs {
        set.spawn(TcpStream::connect(a));
        match timeout(stagger, set.join_next()).await {
            Ok(Some(Ok(Ok(s)))) => return Ok(s),
            Ok(Some(Ok(Err(e)))) => last_err = Some(e),
            _ => {}
        }
    }
    while let Some(r) = set.join_next().await {
        match r {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {}
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "all addresses failed")))
}

/// Pause policy for `accept()` errors.
///
/// A failed `accept` is almost never fatal: `ECONNABORTED` means one client vanished, and
/// `EMFILE`/`ENFILE`/`ENOBUFS` mean the process is briefly out of descriptors or buffers. Treating
/// those as fatal (`res?`) takes the whole listener down; ignoring them (`continue`) spins a core at
/// 100% while the condition lasts. Per-connection errors just yield; resource errors back off 100 ms
/// (log-rate-limited) so in-flight streams can finish and release descriptors.
pub async fn accept_error_pause(e: &std::io::Error) {
    use std::io::ErrorKind::{ConnectionAborted, ConnectionReset, Interrupted, TimedOut, WouldBlock};
    if matches!(e.kind(), ConnectionAborted | ConnectionReset | Interrupted | TimedOut | WouldBlock) {
        tokio::task::yield_now().await;
    } else {
        crate::stats::log_err_rl(&format!("[accept] {e} (resource pressure? backing off 100 ms)"));
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Durable atomic file replace: write a unique temp file (created with `mode` from the first byte),
/// `fsync` it, `rename` over `path`, then `fsync` the parent directory. After a power cut or
/// kernel panic readers see either the old or the new content, never a zero-length file.
pub fn write_atomic(path: &str, data: &[u8], mode: u32) -> std::io::Result<()> {
    use std::io::Write;
    let target = std::path::Path::new(path);
    let tmp = format!("{path}.tmp.{}", std::process::id());
    let result = (|| -> std::io::Result<()> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = mode;
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, target)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
        return result;
    }
    #[cfg(unix)]
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
    Ok(())
}

/// Sub-millisecond pacing accumulator with a hard burst bound.
///
/// tokio's timer wheel has 1 ms resolution, so `sleep(500us)` really sleeps 1-2 ms. Calling it once
/// per chunk silently caps throughput at roughly one chunk per millisecond no matter what pacing the
/// adaptive core asked for. `Pacer` accumulates the requested delay as debt and sleeps only once at
/// least 1 ms is owed. Any oversleep is credited back so the long-run rate matches the request, but
/// the credit is capped at `MAX_CREDIT_US` so pacing can never turn into a large burst after a long
/// sleep (at most about two extra chunks go out back-to-back).
#[derive(Debug, Default)]
pub struct Pacer {
    owed_us: i64,
}

impl Pacer {
    const MIN_SLEEP_US: i64 = 1_000;
    const MAX_DEBT_US: i64 = 10_000;
    const MAX_CREDIT_US: i64 = 2_000;

    pub fn new() -> Self {
        Self { owed_us: 0 }
    }

    /// Adds `p_us` of requested pacing. Returns how many microseconds to sleep now, if any.
    fn account(&mut self, p_us: u64) -> Option<u64> {
        if p_us == 0 {
            // pacing switched off: forget old debt, keep no credit either
            self.owed_us = 0;
            return None;
        }
        let add = p_us.min(Self::MAX_DEBT_US as u64) as i64;
        self.owed_us = (self.owed_us + add).min(Self::MAX_DEBT_US);
        if self.owed_us >= Self::MIN_SLEEP_US {
            Some(self.owed_us as u64)
        } else {
            None
        }
    }

    /// Records how long the sleep really took (oversleep becomes bounded credit).
    fn settle(&mut self, slept_us: u64) {
        let slept = slept_us.min(Self::MAX_DEBT_US as u64 * 2) as i64;
        self.owed_us = (self.owed_us - slept).max(-Self::MAX_CREDIT_US);
    }

    /// Accounts for `p_us` microseconds of pacing and sleeps only when it is worth it.
    pub async fn pace(&mut self, p_us: u64) {
        if let Some(us) = self.account(p_us) {
            let start = std::time::Instant::now();
            tokio::time::sleep(Duration::from_micros(us)).await;
            self.settle(start.elapsed().as_micros().min(u64::MAX as u128) as u64);
        }
    }
}

#[cfg(test)]
mod pacer_tests {
    use super::Pacer;

    #[test]
    fn zero_pacing_never_sleeps() {
        let mut p = Pacer::new();
        for _ in 0..100 {
            assert_eq!(p.account(0), None);
        }
    }

    #[test]
    fn sub_millisecond_delays_are_batched() {
        let mut p = Pacer::new();
        assert_eq!(p.account(500), None);
        assert_eq!(p.account(500), Some(1_000));
    }

    #[test]
    fn oversleep_credit_cannot_create_a_large_burst() {
        let mut p = Pacer::new();
        assert_eq!(p.account(500), None);
        assert_eq!(p.account(500), Some(1_000));
        // a pathological 100 ms oversleep
        p.settle(100_000);
        let mut free_chunks = 0;
        while p.account(500).is_none() {
            free_chunks += 1;
            assert!(free_chunks <= 8, "burst of {free_chunks} chunks without pacing");
        }
    }

    #[test]
    fn long_run_average_matches_request_despite_oversleep() {
        let mut p = Pacer::new();
        let calls = 1_000u64;
        let requested = 500 * calls;
        let mut actual = 0u64;
        for _ in 0..calls {
            if let Some(us) = p.account(500) {
                let real = us + 1_000; // timer rounds up
                actual += real;
                p.settle(real);
            }
        }
        let ratio = actual as f64 / requested as f64;
        assert!((0.85..=1.15).contains(&ratio), "ratio {ratio}");
    }

    #[test]
    fn disabling_pacing_clears_state() {
        let mut p = Pacer::new();
        let _ = p.account(900);
        assert_eq!(p.account(0), None);
        assert_eq!(p.account(300), None);
    }
}

/// Parses a UTC offset such as `+0330`, `-0800` or `+05:30` into minutes east of UTC.
pub fn parse_utc_offset_min(s: &str) -> Option<i64> {
    let s = s.trim();
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1i64, &s[1..]),
        b'-' => (-1i64, &s[1..]),
        _ => return None,
    };
    let digits: String = rest.chars().filter(|c| *c != ':').collect();
    if digits.len() != 4 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hh: i64 = digits[0..2].parse().ok()?;
    let mm: i64 = digits[2..4].parse().ok()?;
    if hh > 14 || mm > 59 {
        return None;
    }
    Some(sign * (hh * 60 + mm))
}

/// Local UTC offset in minutes for quiet hours. Order: `KHAYMALI_TZ_OFFSET_MIN`,
/// then the server clock (`date +%z`), then 210 (the historical default) so
/// existing deployments behave the same when detection is impossible.
pub fn detect_tz_offset_min() -> i64 {
    if let Some(v) = std::env::var("KHAYMALI_TZ_OFFSET_MIN").ok().and_then(|v| v.trim().parse::<i64>().ok()) {
        return v.clamp(-14 * 60, 14 * 60);
    }
    std::process::Command::new("date")
        .arg("+%z")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| parse_utc_offset_min(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or(210)
}

#[cfg(test)]
mod tz_tests {
    use super::parse_utc_offset_min;

    #[test]
    fn parses_offsets_worldwide() {
        assert_eq!(parse_utc_offset_min("+0330\n"), Some(210));
        assert_eq!(parse_utc_offset_min("-0800"), Some(-480));
        assert_eq!(parse_utc_offset_min("+05:30"), Some(330));
        assert_eq!(parse_utc_offset_min("+0000"), Some(0));
        assert_eq!(parse_utc_offset_min("+1400"), Some(840));
    }

    #[test]
    fn rejects_garbage() {
        assert_eq!(parse_utc_offset_min(""), None);
        assert_eq!(parse_utc_offset_min("0330"), None);
        assert_eq!(parse_utc_offset_min("+9900"), None);
        assert_eq!(parse_utc_offset_min("+03x0"), None);
    }
}

#[cfg(test)]
mod durability_and_dns_tests {
    use super::*;

    #[test]
    fn write_atomic_replaces_content_and_leaves_no_temp_file() {
        let dir = std::env::temp_dir().join(format!("khaymali-wa-{}-{}", std::process::id(), now_unix()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state").to_string_lossy().to_string();
        write_atomic(&path, b"one", 0o600).unwrap();
        write_atomic(&path, b"two-longer", 0o600).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"two-longer");
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp files left behind: {leftovers:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cached_resolver_still_rejects_private_targets() {
        for _ in 0..3 {
            let r = resolve_validated("localhost", 80, false, Duration::from_secs(2)).await;
            assert!(r.is_err(), "private destination must stay rejected on cache hits too");
        }
    }

    #[test]
    fn interleave_alternates_families_and_dedups() {
        let v4a: SocketAddr = "1.1.1.1:443".parse().unwrap();
        let v4b: SocketAddr = "2.2.2.2:443".parse().unwrap();
        let v6a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        // resolver preferred v6 first
        let out = interleave_families(vec![v6a, v6b, v4a, v4b, v4a]);
        assert_eq!(out, vec![v6a, v4a, v6b, v4b]);
        // resolver preferred v4 first
        let out = interleave_families(vec![v4a, v4b, v6a]);
        assert_eq!(out, vec![v4a, v6a, v4b]);
        assert!(interleave_families(vec![]).is_empty());
    }

    #[tokio::test]
    async fn connect_race_reaches_a_live_listener() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let acc = tokio::spawn(async move { l.accept().await.map(|_| ()) });
        let s = connect_race(&addr, Duration::from_millis(50)).await;
        assert!(s.is_ok(), "{s:?}");
        let _ = acc.await;
    }

    #[tokio::test]
    async fn accept_pause_returns_quickly_for_peer_errors() {
        let e = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let t = std::time::Instant::now();
        accept_error_pause(&e).await;
        assert!(t.elapsed() < Duration::from_millis(50));
    }
}
