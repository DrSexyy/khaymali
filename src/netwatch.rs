//! Fast-resume watcher for short, unstable internet windows.
//!
//! Under rolling shutdowns or whitelist modes the connection may exist for only a few minutes. The
//! dialers back off exponentially (up to 30 s), so a link that comes back right after a failed dial
//! could sit unused for most of that window. While the tunnel is down this task probes the exits'
//! TCP ports every ~1 s (SYN only, no payload); the moment one answers it wakes every sleeping
//! dialer, spread over 0-350 ms so the reconnect is not a perfectly synchronized burst.
//!
//! While the tunnel is healthy it costs nothing (no probes). `KHAYMALI_NETWATCH=off` disables it;
//! `KHAYMALI_NETWATCH_TARGETS=host:port,...` adds probe targets (useful for UDP-only exits, which
//! cannot be SYN-probed).

use crate::stats;
use crate::util::{connect_race, rand_range};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::OnceLock;
use tokio::sync::Notify;
use tokio::time::{sleep, timeout, Duration, Instant};

const PROBE_TIMEOUT: Duration = Duration::from_millis(1500);
const REWAKE_AFTER: Duration = Duration::from_secs(5);
const MAX_TARGETS: usize = 8;

fn notifier() -> &'static Notify {
    static N: OnceLock<Notify> = OnceLock::new();
    N.get_or_init(Notify::new)
}

/// Sleeps for `wait`, or less if the watcher saw an exit come back. Drop-in for `sleep(wait)` in
/// reconnect loops.
pub async fn sleep_or_wake(wait: Duration) {
    tokio::select! {
        _ = sleep(wait) => {}
        _ = notifier().notified() => {
            sleep(Duration::from_millis(rand_range(0, 350) as u64)).await;
        }
    }
}

/// Reduces an exit spec address to a TCP `host:port` we can SYN-probe, or `None` for carriers
/// that are not TCP (udp://, ktunnel://, spoof://).
pub fn tcp_probe_target(addr: &str) -> Option<String> {
    let a = addr.trim();
    let rest = if let Some((scheme, rest)) = a.split_once("://") {
        match scheme {
            "tcp" | "ws" | "wss" | "ssh" => rest,
            _ => return None,
        }
    } else {
        a
    };
    let hostport = rest.split(['/', '?', ';']).next().unwrap_or("");
    if hostport.is_empty() || !hostport.contains(':') {
        return None;
    }
    Some(hostport.to_string())
}

pub fn tunnel_healthy() -> bool {
    stats::LINKS_READY.load(Relaxed) > 0
        || stats::MUX_CARRIERS_ACTIVE.load(Relaxed) > 0
        || stats::STREAMS_ACTIVE.load(Relaxed) > 0
}

async fn probe_any(targets: &[String]) -> bool {
    let mut set = tokio::task::JoinSet::new();
    for t in targets.iter().take(MAX_TARGETS) {
        let t = t.clone();
        set.spawn(async move {
            matches!(
                timeout(PROBE_TIMEOUT, connect_race(&t, Duration::from_millis(250))).await,
                Ok(Ok(_))
            )
        });
    }
    while let Some(r) = set.join_next().await {
        if let Ok(true) = r {
            return true;
        }
    }
    false
}

/// Starts the watcher. `exit_addrs` are the configured exit addresses (any carrier scheme).
pub fn spawn(exit_addrs: Vec<String>) {
    let off = matches!(
        std::env::var("KHAYMALI_NETWATCH").unwrap_or_default().trim().to_ascii_lowercase().as_str(),
        "0" | "off" | "false" | "no"
    );
    if off {
        return;
    }
    let mut targets: Vec<String> = exit_addrs.iter().filter_map(|a| tcp_probe_target(a)).collect();
    if let Ok(extra) = std::env::var("KHAYMALI_NETWATCH_TARGETS") {
        targets.extend(extra.split(',').map(|s| s.trim().to_string()).filter(|s| s.contains(':')));
    }
    targets.sort();
    targets.dedup();
    if targets.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let mut down_since: Option<Instant> = None;
        let mut woke_at: Option<Instant> = None;
        loop {
            if tunnel_healthy() {
                if let Some(t0) = down_since.take() {
                    let secs = t0.elapsed().as_secs();
                    stats::LAST_OUTAGE_SECS.store(secs, Relaxed);
                    if let Some(w) = woke_at.take() {
                        let ms = w.elapsed().as_millis().min(u64::MAX as u128) as u64;
                        stats::LAST_RESUME_MS.store(ms, Relaxed);
                        eprintln!("[netwatch] tunnel back after {secs}s outage; resumed {ms} ms after the exit answered");
                    } else {
                        eprintln!("[netwatch] tunnel back after {secs}s outage");
                    }
                }
                stats::TUNNEL_UP.store(1, Relaxed);
                sleep(Duration::from_millis(rand_range(3000, 5000) as u64)).await;
                continue;
            }
            stats::TUNNEL_UP.store(0, Relaxed);
            if down_since.is_none() {
                down_since = Some(Instant::now());
                stats::NETWATCH_OUTAGES.fetch_add(1, Relaxed);
            }
            if probe_any(&targets).await {
                let due = woke_at.map_or(true, |w| w.elapsed() >= REWAKE_AFTER);
                if due {
                    notifier().notify_waiters();
                    woke_at = Some(Instant::now());
                    stats::NETWATCH_WAKES.fetch_add(1, Relaxed);
                }
            }
            sleep(Duration::from_millis(rand_range(700, 1300) as u64)).await;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_targets_follow_carrier_scheme() {
        assert_eq!(tcp_probe_target("1.2.3.4:443").as_deref(), Some("1.2.3.4:443"));
        assert_eq!(tcp_probe_target("tcp://exit.example:4440").as_deref(), Some("exit.example:4440"));
        assert_eq!(tcp_probe_target("wss://cdn.example:443/path").as_deref(), Some("cdn.example:443"));
        assert_eq!(tcp_probe_target("1.2.3.4:443;w=2").as_deref(), Some("1.2.3.4:443"));
        assert_eq!(tcp_probe_target("udp://1.2.3.4:443"), None);
        assert_eq!(tcp_probe_target("ktunnel://1.2.3.4:443"), None);
        assert_eq!(tcp_probe_target("nohostport"), None);
    }

    #[tokio::test]
    async fn sleep_or_wake_returns_early_on_wake() {
        let t = Instant::now();
        let h = tokio::spawn(sleep_or_wake(Duration::from_secs(30)));
        sleep(Duration::from_millis(50)).await;
        notifier().notify_waiters();
        let _ = timeout(Duration::from_secs(2), h).await.expect("wake not honoured");
        assert!(t.elapsed() < Duration::from_secs(3));
    }
}
