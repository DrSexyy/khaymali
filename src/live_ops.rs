//! Live Ops Brief + Soft Optimizer + Foreign-path Guardian (`src/live_ops.rs`).
//!
//! Goals after setup inside harsh networks (Iran / similar):
//!   * Show what is happening (brief)
//!   * Always prefer the best exit for *new* dials without cutting live streams
//!   * Detect "local looks fine but foreign path is dead" and recover
//!   * Report to Telegram every ~2 hours what intelligence + soft-opt decided
//!
//! Soft prefer never kills sessions. Hard switch remains Autopilot's job when fully down.

use crate::alerts::Alerts;
use crate::autopilot;
use crate::health::{Exits, Snap};
use crate::recovery::AdaptiveRuntime;
use crate::stats;
use crate::util::now_unix;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::sleep;

/// Telegram / full re-opt report interval (2 hours).
pub const SOFT_OPT_INTERVAL: Duration = Duration::from_secs(2 * 3600);
/// Internal health tick (path quality + foreign-path guardian).
pub const SOFT_TICK: Duration = Duration::from_secs(90);
/// Minimum intelligence gain before changing preferred exit.
pub const SOFT_OPT_MIN_GAIN: f64 = 6.0;
/// If active streams exist but zero foreign byte progress for this long → treat as foreign blackhole.
pub const FOREIGN_STALL_SECS: u64 = 90;

/// Human-readable live brief (Persian + English labels, scannable).
pub fn render_brief(
    role: &str,
    exits: Option<&Exits>,
    adaptive: Option<&AdaptiveRuntime>,
    autopilot_state_path: Option<&str>,
) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("=== Khaymali Live Brief / وضعیت زنده تانل ===\n");
    out.push_str(&format!(
        "نقش/Role: {} | نسخه/Version: {}\n",
        role,
        env!("CARGO_PKG_VERSION"),
    ));
    out.push_str(&format!(
        "لینک آماده/Links: {} | استریم فعال/Streams: {} | آپ/دان: {}/{} بایت\n",
        stats::LINKS_READY.load(Relaxed),
        stats::STREAMS_ACTIVE.load(Relaxed),
        stats::BYTES_UP.load(Relaxed),
        stats::BYTES_DOWN.load(Relaxed)
    ));

    out.push_str("\n--- مسیرها / Paths ---\n");
    if let Some(ex) = exits {
        let snaps = ex.snapshot();
        if snaps.is_empty() {
            out.push_str("(هیچ exit تنظیم نشده — چند حامل بگذارید: camo/wss/ktunnel/udp)\n");
        } else {
            out.push_str(&format!(
                "ترجیح نرم/Preferred: {} | اجبار اتوپایلت/Forced: {}\n",
                ex.preferred().unwrap_or_else(|| "-".into()),
                ex.forced().unwrap_or_else(|| "-".into())
            ));
            for s in &snaps {
                out.push_str(&format_snap(s));
            }
        }
    } else {
        out.push_str("(health غیرفعال)\n");
    }

    out.push_str("\n--- هوش تانل / Intelligence ---\n");
    if let Some(ad) = adaptive {
        let s = ad.snapshot();
        let (loss_pm, rtt, pressure) = ad.network_context();
        out.push_str(&format!(
            "حالت/Mode: {} | شدت: {} | پیش‌بینی: {} | احتمال افت: {}\n",
            s.intelligence_mode.map(|m| m.as_str()).unwrap_or("?"),
            s.predicted_severity,
            s.projected_severity,
            s.degradation_probability
                .map(|p| format!("{:.0}%", p * 100.0))
                .unwrap_or_else(|| "n/a".into())
        ));
        out.push_str(&format!(
            "امتیاز مسیر: {:.1} | Goodput: {:.0} kbps | Jitter: {:.1} ms\n",
            s.intelligence_path_score, s.measured_goodput_kbps, s.measured_jitter_ms
        ));
        out.push_str(&format!(
            "بازیابی: {} → {} (اعتماد {})\n",
            s.pattern.as_str(),
            s.action.as_str(),
            s.confidence
        ));
        out.push_str(&format!(
            "NLP: {} / {} | chunk={} | loss={:.1}%\n",
            s.nlp_intent.as_str(),
            s.nlp_action.as_str(),
            s.chunk_bytes,
            (s.loss_per_mille as f64) / 10.0
        ));
        out.push_str(&format!(
            "Context: loss={}‰ rtt≈{:.0}ms pressure={:.2}\n",
            loss_pm, rtt, pressure
        ));
        let ranked = ad.ranked_paths();
        if !ranked.is_empty() {
            out.push_str("رتبه مسیرها:\n");
            for (i, r) in ranked.iter().take(5).enumerate() {
                out.push_str(&format!(
                    "  {}. {} score={:.1} obs={}\n",
                    i + 1, r.path_id, r.score, r.observations
                ));
            }
        }
    } else {
        out.push_str("(intelligence غیرفعال)\n");
    }

    out.push_str("\n--- اتوپایلت / Autopilot ---\n");
    match autopilot_state_path {
        Some(p) if p != "off" => out.push_str(&autopilot::status_text(p)),
        _ => out.push_str("(state اتوپایلت off یا بدون مسیر)\n"),
    }

    out.push_str("\n--- سیاست ---\n");
    out.push_str("نرم: هر ۹۰ثانیه امتیاز؛ هر ۲ساعت گزارش تلگرام + preferred جدید بدون قطع استریم.\n");
    out.push_str("سخت: فقط وقتی تانل down است اتوپایلت سوییچ می‌کند.\n");
    out.push_str("نگهبان: اگر استریم هست ولی بایت به خارج پیش نرود → تعویض preferred و پاک‌سازی force.\n");
    out
}

fn format_snap(s: &Snap) -> String {
    let intel = s
        .intel_score
        .map(|v| format!("{v:.0}"))
        .unwrap_or_else(|| "-".into());
    format!(
        "  {} | up={} sel={} rtt={:.0}ms fails={} rst={} intel={} score={:.0}\n",
        s.addr, s.up, s.selectable, s.ewma_ms, s.fails, s.reset_fails, intel, s.composite_score
    )
}

/// Soft optimizer + foreign-path guardian + optional Telegram digest.
pub async fn run_soft_optimizer(
    exits: Arc<Exits>,
    adaptive: Arc<AdaptiveRuntime>,
    interval: Duration,
) {
    run_soft_optimizer_with_alerts(exits, adaptive, interval, None).await;
}

pub async fn run_soft_optimizer_with_alerts(
    exits: Arc<Exits>,
    adaptive: Arc<AdaptiveRuntime>,
    report_interval: Duration,
    alerts: Option<Arc<Alerts>>,
) {
    let report_interval = report_interval.max(Duration::from_secs(600));
    eprintln!(
        "[live_ops] guardian+optimizer on: tick={}s report={}s (no live session cut)",
        SOFT_TICK.as_secs(),
        report_interval.as_secs()
    );

    let mut last_report = Instant::now() - report_interval; // report soon after start once
    let mut last_up = stats::BYTES_UP.load(Relaxed);
    let mut last_down = stats::BYTES_DOWN.load(Relaxed);
    let mut stall_since: Option<Instant> = None;
    let mut last_actions: Vec<String> = Vec::new();

    // First soft prefer immediately so we start on best path after setup.
    if let Some(d) = soft_optimize_once(&exits, &adaptive) {
        eprintln!("[live_ops] bootstrap: {d}");
        last_actions.push(d);
    }

    loop {
        sleep(SOFT_TICK).await;

        // --- Foreign-path guardian ---
        // Problem class: local SOCKS still accepts / Iran node is "accessed" but
        // the path to foreign exit is dead (common with mis-aimed reverse tunnels).
        let up = stats::BYTES_UP.load(Relaxed);
        let down = stats::BYTES_DOWN.load(Relaxed);
        let streams = stats::STREAMS_ACTIVE.load(Relaxed);
        let links = stats::LINKS_READY.load(Relaxed);
        let progressed = up > last_up || down > last_down;
        last_up = up;
        last_down = down;

        let snaps = exits.snapshot();
        let any_exit_up = snaps.iter().any(|s| s.up && s.selectable);
        let all_exits_down = !snaps.is_empty() && snaps.iter().all(|s| !s.up);

        if streams > 0 && !progressed {
            let since = *stall_since.get_or_insert_with(Instant::now);
            if since.elapsed().as_secs() >= FOREIGN_STALL_SECS {
                // Clear hard force so dialers can escape a dead forced exit.
                if exits.forced().is_some() {
                    exits.force(None);
                    let msg = "guardian: cleared forced exit (foreign stall with active streams)".to_string();
                    eprintln!("[live_ops] {msg}");
                    last_actions.push(msg.clone());
                    if let Some(a) = &alerts {
                        a.send(&format!("[khaymali] {msg}"));
                    }
                }
                // Rotate preferred to next-best selectable exit.
                if let Some(d) = soft_optimize_once(&exits, &adaptive) {
                    let msg = format!("guardian recovery: {d}");
                    eprintln!("[live_ops] {msg}");
                    last_actions.push(msg.clone());
                    if let Some(a) = &alerts {
                        a.send(&format!("[khaymali] {msg}"));
                    }
                }
                stall_since = None;
            }
        } else {
            stall_since = None;
        }

        if all_exits_down && streams > 0 {
            let msg = "guardian: all exits down while streams active — waiting for autopilot hard switch".to_string();
            eprintln!("[live_ops] {msg}");
            last_actions.push(msg);
        }

        // Periodic soft prefer toward higher intelligence score (speed + stability).
        if let Some(d) = soft_optimize_once(&exits, &adaptive) {
            if d.starts_with("preferred") {
                eprintln!("[live_ops] {d}");
                last_actions.push(d);
            }
        }

        // --- Telegram digest every report_interval ---
        if last_report.elapsed() >= report_interval {
            last_report = Instant::now();
            let brief = render_brief(
                "entry",
                Some(&exits),
                Some(&adaptive),
                None,
            );
            // Keep telegram readable: last actions + short summary
            let mut dig = String::from("[khaymali] گزارش ۲ساعته / 2h digest\n");
            dig.push_str(&format!(
                "links={links} streams={streams} bytes_up={up} bytes_down={down} exit_up={any_exit_up}\n"
            ));
            if let Some(ad) = Some(adaptive.as_ref()) {
                let (loss, rtt, pressure) = ad.network_context();
                let s = ad.snapshot();
                dig.push_str(&format!(
                    "intel severity={} proj={} path_score={:.0} loss={}‰ rtt≈{:.0} pressure={:.2}\n",
                    s.predicted_severity,
                    s.projected_severity,
                    s.intelligence_path_score,
                    loss,
                    rtt,
                    pressure
                ));
                dig.push_str(&format!(
                    "preferred={} forced={}\n",
                    exits.preferred().unwrap_or_else(|| "-".into()),
                    exits.forced().unwrap_or_else(|| "-".into())
                ));
            }
            if !last_actions.is_empty() {
                dig.push_str("اقدامات اخیر:\n");
                for a in last_actions.iter().rev().take(6) {
                    dig.push_str(&format!("• {a}\n"));
                }
            }
            dig.push_str("---\n");
            // Truncate brief for telegram limits
            let short: String = brief.chars().take(2800).collect();
            dig.push_str(&short);

            if let Some(a) = &alerts {
                a.send(&dig);
            } else {
                eprintln!("[live_ops] digest (no telegram configured):\n{dig}");
            }
            last_actions.clear();
        }
    }
}

/// One soft-optimize step. Returns a human description if evaluated.
pub fn soft_optimize_once(exits: &Exits, adaptive: &AdaptiveRuntime) -> Option<String> {
    // Feed live intelligence into the process-wide carrier optimization core.
    let (loss_pm, rtt, pressure) = adaptive.network_context();
    crate::transport_engine::TransportRegistry::global().ingest_intelligence_context(
        loss_pm, rtt, pressure,
    );
    let snaps = exits.snapshot();
    let ranked = adaptive.ranked_paths();
    if snaps.is_empty() {
        return None;
    }

    let mut best: Option<(String, f64)> = None;
    for r in &ranked {
        if let Some(s) = snaps
            .iter()
            .find(|s| s.addr == r.path_id || s.addr.contains(&r.path_id))
        {
            if s.selectable || s.up {
                best = Some((s.addr.clone(), r.score));
                break;
            }
        }
    }
    if best.is_none() {
        let mut cand: Option<(String, f64)> = None;
        for s in &snaps {
            if !s.selectable {
                continue;
            }
            // Favor low latency + high intel for speed
            let q = s.intel_score.unwrap_or(50.0) + (200.0 - s.ewma_ms.min(200.0)) * 0.15
                - s.composite_score * 0.01;
            if cand.as_ref().map_or(true, |(_, b)| q > *b) {
                cand = Some((s.addr.clone(), q));
            }
        }
        best = cand;
    }

    let (addr, score) = best?;
    let current = exits.preferred();
    if current.as_deref() == Some(addr.as_str()) {
        return Some(format!("keep preferred={addr} score={score:.1}"));
    }
    if let Some(cur) = &current {
        if let Some(cs) = snaps.iter().find(|s| &s.addr == cur) {
            let cur_score = cs.intel_score.unwrap_or(50.0);
            if score + 0.5 < cur_score + SOFT_OPT_MIN_GAIN {
                return Some(format!(
                    "skip switch {}→{} (gain {:.1} < {:.1})",
                    cur,
                    addr,
                    score - cur_score,
                    SOFT_OPT_MIN_GAIN
                ));
            }
        }
    }

    exits.set_preferred(Some(addr.clone()));
    let (loss, rtt, pressure) = adaptive.network_context();
    Some(format!(
        "preferred → {addr} score={score:.1} ctx(loss={loss}‰ rtt={rtt:.0} pressure={pressure:.2}) ts={}",
        now_unix()
    ))
}
