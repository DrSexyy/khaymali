//! Lightweight HTTP resource / monitoring panel (`--panel ADDR`, e.g. `127.0.0.1:9090`).
//!
//! Zero new dependencies: samples CPU/memory/FDs from `/proc` (Linux), tunnel counters from
//! `stats`, and live control-plane status from `ControlState::request("status")`. Read-only
//! by construction — it never mutates anything, matching the control-plane SPEC §4 policy.
//!
//! Endpoints:
//! - `GET /`            → dashboard (single HTML page, auto-refresh 2 s)
//! - `GET /api/resources` → CPU %, memory, FDs, threads, load, throughput, tunnel counters
//! - `GET /api/status`    → same JSON as the control socket `status` method (if available)
//! - `GET /healthz`     → `ok`

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::hjson::Json;
use crate::stats;

/// Interval the dashboard JS polls the API (also used server-side for rate deltas).
const SAMPLE_MIN_INTERVAL: Duration = Duration::from_millis(250);
/// Traffic-delta window: recompute bytes/s at most once per second (steady UI numbers).
const TRAFFIC_WINDOW: Duration = Duration::from_secs(1);

// ---------------------------------------------------------------------------------------------
// /proc sampling (Linux; everything degrades gracefully to 0 on other platforms)
// ---------------------------------------------------------------------------------------------

fn read_proc_stat_cpu() -> Option<(u64, u64)> {
    let s = std::fs::read_to_string("/proc/stat").ok()?;
    let line = s.lines().next()?.strip_prefix("cpu ")?;
    // user nice system idle iowait irq softirq steal guest guest_nice
    let cols: Vec<u64> = line.split_whitespace().filter_map(|c| c.parse().ok()).collect();
    if cols.len() < 4 {
        return None;
    }
    let total: u64 = cols.iter().sum();
    let idle = cols[3] + cols.get(4).copied().unwrap_or(0); // idle + iowait
    Some((idle, total))
}

/// CPU busy-% since the previous call (returns the stored value if called too soon).
fn cpu_percent() -> f64 {
    static SAMPLE: OnceLock<Mutex<(u64, u64, Option<Instant>, f64)>> = OnceLock::new();
    let m = SAMPLE.get_or_init(|| Mutex::new((0, 0, None, 0.0)));
    let mut g = m.lock().unwrap();
    let Some((idle, total)) = read_proc_stat_cpu() else {
        return g.3;
    };
    let now = Instant::now();
    if let Some(t) = g.2 {
        if now.duration_since(t) < SAMPLE_MIN_INTERVAL {
            return g.3; // too soon; reuse last reading (no busy sleeping)
        }
    }
    let (pidle, ptot) = (g.0, g.1);
    *g = (idle, total, Some(now), g.3);
    if ptot == 0 || total <= ptot {
        return g.3;
    }
    let didle = idle.saturating_sub(pidle);
    let dtot = total.saturating_sub(ptot);
    if dtot == 0 {
        return g.3;
    }
    let pct = ((dtot - didle) as f64 / dtot as f64 * 100.0).clamp(0.0, 100.0);
    g.3 = pct;
    pct
}

fn mem_info_kb() -> (u64, u64, u64) {
    // (total, available, rss)
    let (mut total, mut avail) = (0u64, 0u64);
    if let Ok(s) = std::fs::read_to_string("/proc/meminfo") {
        for l in s.lines() {
            let mut it = l.split_whitespace();
            match it.next() {
                Some("MemTotal:") => total = it.next().and_then(|v| v.parse().ok()).unwrap_or(0),
                Some("MemAvailable:") => avail = it.next().and_then(|v| v.parse().ok()).unwrap_or(0),
                _ => {}
            }
        }
    }
    let mut rss = 0u64;
    if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
        for l in st.lines() {
            if let Some(rest) = l.strip_prefix("VmRSS:") {
                rss = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
            }
        }
    }
    (total, avail, rss)
}

fn fd_count() -> u64 {
    std::fs::read_dir("/proc/self/fd").map(|d| d.count() as u64).unwrap_or(0)
}

fn thread_count() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("Threads:")?.trim().parse::<u64>().ok()
            })
        })
        .unwrap_or(0)
}

fn load_avg() -> (f64, f64, f64) {
    match std::fs::read_to_string("/proc/loadavg") {
        Ok(s) => {
            let mut it = s.split_whitespace();
            let l1 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            let l5 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            let l15 = it.next().and_then(|v| v.parse().ok()).unwrap_or(0.0);
            (l1, l5, l15)
        }
        Err(_) => (0.0, 0.0, 0.0),
    }
}

/// Throughput since the previous sample (>= 1 s apart); steady values between samples.
fn traffic_bps() -> (u64, u64, u64, u64) {
    static SAMPLE: OnceLock<Mutex<(u64, u64, Option<Instant>, u64, u64)>> = OnceLock::new();
    let up = stats::BYTES_UP.load(Relaxed) as u64;
    let down = stats::BYTES_DOWN.load(Relaxed) as u64;
    let m = SAMPLE.get_or_init(|| Mutex::new((0, 0, None, 0, 0)));
    let mut g = m.lock().unwrap();
    let now = Instant::now();
    if let Some(t) = g.2 {
        if now.duration_since(t) < TRAFFIC_WINDOW {
            return (g.3, g.4, g.0, g.1); // keep last bps
        }
    }
    let (pup, pdown, pt) = (g.0, g.1, g.2);
    *g = (up, down, Some(now), g.3, g.4);
    let Some(t) = pt else { return (0, 0, up, down) };
    let el = now.duration_since(t).as_secs_f64();
    if el <= 0.05 {
        return (g.3, g.4, up, down);
    }
    g.3 = ((up.saturating_sub(pup) as f64) / el) as u64;
    g.4 = ((down.saturating_sub(pdown) as f64) / el) as u64;
    (g.3, g.4, up, down)
}

fn uptime_secs(started: Instant) -> u64 {
    started.elapsed().as_secs()
}

// ---------------------------------------------------------------------------------------------
// JSON builders
// ---------------------------------------------------------------------------------------------

/// Aggregate resource + tunnel-health JSON. Also served by the control plane as
/// `resources.status` so scripts can poll it without the panel listener.
pub fn resources_json(role: &str, started: Instant) -> String {
    let cpu = cpu_percent();
    let (load1, load5, load15) = load_avg();
    let (mem_total_kb, mem_avail_kb, rss_kb) = mem_info_kb();
    let (up_bps, down_bps, up_total, down_total) = traffic_bps();

    let fmt = |b: u64| -> String {
        if b >= 1 << 20 {
            format!("{:.1} MiB/s", b as f64 / (1 << 20) as f64)
        } else if b >= 1 << 10 {
            format!("{:.1} KiB/s", b as f64 / (1 << 10) as f64)
        } else {
            format!("{b} B/s")
        }
    };

    Json::obj()
        .set("ok", true)
        .set("role", role)
        .set("uptime_secs", uptime_secs(started))
        .set("cpu_pct", (cpu * 100.0).round() / 100.0)
        .set("load1", load1)
        .set("load5", load5)
        .set("load15", load15)
        .set("mem_total_kb", mem_total_kb)
        .set("mem_avail_kb", mem_avail_kb)
        .set("rss_kb", rss_kb)
        .set("fd_count", fd_count())
        .set("threads", thread_count())
        .set("up_bps_str", fmt(up_bps))
        .set("down_bps_str", fmt(down_bps))
        .set("up_bps", up_bps)
        .set("down_bps", down_bps)
        .set("bytes_up", up_total)
        .set("bytes_down", down_total)
        // Tunnel health counters: the "disconnect storm" fingerprints.
        .set("streams_active", stats::STREAMS_ACTIVE.load(Relaxed))
        .set("streams_total", stats::STREAMS_TOTAL.load(Relaxed))
        .set("links_ready", stats::LINKS_READY.load(Relaxed))
        .set("link_fail", stats::LINK_FAIL.load(Relaxed))
        .set("udp_sessions", stats::UDP_TRANSPORT_SESSIONS.load(Relaxed))
        .set("reverse_exits", stats::REVERSE_EXITS_CONNECTED.load(Relaxed))
        .set("bound_mac_failures", stats::BOUND_MAC_FAILURES.load(Relaxed))
        .set("bound_idle_timeouts", stats::BOUND_IDLE_TIMEOUTS.load(Relaxed))
        .set("bridge_hs_rejected", stats::BRIDGE_HS_REJECTED.load(Relaxed))
        .set("bridge_replay_dropped", stats::BRIDGE_REPLAY_DROPPED.load(Relaxed))
        .set("socks_addr", crate::entry::socks_actual().unwrap_or_default())
        .to_string_compact()
}

// ---------------------------------------------------------------------------------------------
// HTTP server
// ---------------------------------------------------------------------------------------------

async fn read_request_line(c: &mut tokio::net::TcpStream) -> Option<String> {
    use tokio::io::AsyncReadExt;
    let mut buf = vec![0u8; 1024];
    let mut total = 0usize;
    loop {
        let n = tokio::time::timeout(Duration::from_secs(2), c.read(&mut buf[total..]))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        total += n;
        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") || total >= buf.len() {
            let head = String::from_utf8_lossy(&buf[..total]);
            return head.lines().next().map(|l| l.to_string());
        }
    }
}

async fn write_response(
    c: &mut tokio::net::TcpStream,
    status: &str,
    ctype: &str,
    body: &[u8],
) {
    use tokio::io::AsyncWriteExt;
    let hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = c.write_all(hdr.as_bytes()).await;
        let _ = c.write_all(body).await;
        let _ = c.flush().await;
    })
    .await;
}

/// Serve the resource panel on `addr` until the process exits. Accept errors back off
/// instead of spinning (same policy as every other accept loop in this crate).
pub async fn serve(
    addr: String,
    role: &'static str,
    ctl: Option<std::sync::Arc<crate::control::ControlState>>,
) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    let l = match tokio::net::TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("[panel] bind {addr} failed: {e} (panel disabled)");
            return Ok(());
        }
    };
    eprintln!("[panel] resource panel on http://{addr} (role={role})");
    loop {
        let (mut c, _) = match l.accept().await {
            Ok(v) => v,
            Err(e) => {
                crate::util::accept_error_pause(&e).await;
                continue;
            }
        };
        let ctl = ctl.clone();
        tokio::spawn(async move {
            let Some(req) = tokio::time::timeout(Duration::from_secs(2), read_request_line(&mut c)).await.ok().flatten() else {
                return;
            };
            let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
            match path.as_str() {
                "/" | "/panel" | "/index.html" => {
                    write_response(&mut c, "200 OK", "text/html; charset=utf-8", DASHBOARD_HTML.as_bytes()).await;
                }
                "/api/resources" => {
                    let (r, started) = match &ctl {
                        Some(st) => (st.role, st.started),
                        None => (role, Instant::now()),
                    };
                    let body = resources_json(r, started);
                    write_response(&mut c, "200 OK", "application/json", body.as_bytes()).await;
                }
                "/api/status" => {
                    let body = match &ctl {
                        Some(st) => st.request("{\"method\":\"status\"}").await,
                        None => "{\"ok\":false,\"error\":\"no_control\"}\n".to_string(),
                    };
                    write_response(&mut c, "200 OK", "application/json", body.as_bytes()).await;
                }
                "/healthz" => {
                    write_response(&mut c, "200 OK", "text/plain", b"ok").await;
                }
                _ => {
                    write_response(&mut c, "404 Not Found", "text/plain", b"not found").await;
                }
            }
            let _ = c.shutdown().await;
        });
    }
}

// ---------------------------------------------------------------------------------------------
// Dashboard (single embedded HTML page, RTL Persian)
// ---------------------------------------------------------------------------------------------

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>خیمه‌لی — پنل منابع</title>
<style>
:root{--bg:#0b1220;--card:#121a2e;--fg:#e6edf7;--dim:#8ea0bf;--ok:#3fd68f;--warn:#f5b342;--bad:#f2606c;--acc:#5aa2ff}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--fg);font:14px/1.6 Vazirmatn,Tahoma,system-ui,sans-serif;padding:20px}
h1{font-size:20px;margin-bottom:4px}h2{font-size:15px;color:var(--dim);margin:18px 0 8px}
.sub{color:var(--dim);font-size:12px;margin-bottom:16px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}
.card{background:var(--card);border-radius:12px;padding:14px}
.card .lbl{color:var(--dim);font-size:12px}.card .val{font-size:22px;font-weight:700;margin-top:2px}
.card .val small{font-size:12px;color:var(--dim)}
.bar{height:8px;border-radius:4px;background:#1d2740;margin-top:8px;overflow:hidden}
.bar>div{height:100%;border-radius:4px;background:var(--ok);transition:width .4s}
.warn{color:var(--warn)}.bad{color:var(--bad)}.ok{color:var(--ok)}
table{width:100%;border-collapse:collapse;background:var(--card);border-radius:12px;overflow:hidden}
td,th{padding:7px 12px;text-align:right;border-bottom:1px solid #1d2740;font-size:13px}
th{color:var(--dim);font-weight:600}
.btns{display:flex;gap:8px;margin-top:16px}
button{background:#1d2740;color:var(--fg);border:0;border-radius:8px;padding:8px 14px;cursor:pointer;font-family:inherit}
button:hover{background:#2a3654}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-left:6px;background:var(--ok)}
</style></head><body>
<h1>🖥️ پنل منابع خیمه‌لی <span class="dot" id="live"></span></h1>
<div class="sub" id="hdr">—</div>
<h2>منابع سیستم</h2>
<div class="grid">
  <div class="card"><div class="lbl">CPU</div><div class="val" id="cpu">—</div>
    <div class="bar"><div id="cpuBar" style="width:0%"></div></div></div>
  <div class="card"><div class="lbl">حافظه پردازش (RSS)</div><div class="val" id="rss">—</div>
    <div class="bar"><div id="rssBar" style="width:0%;background:var(--acc)"></div></div></div>
  <div class="card"><div class="lbl">فایل‌دسکریپتورها</div><div class="val" id="fd">—</div></div>
  <div class="card"><div class="lbl">ترد (Threads)</div><div class="val" id="thr">—</div></div>
  <div class="card"><div class="lbl">Load (1/5/15)</div><div class="val" id="load">—</div></div>
</div>
<h2>ترافیک زنده</h2>
<div class="grid">
  <div class="card"><div class="lbl">↑ ارسال</div><div class="val ok" id="up">—</div></div>
  <div class="card"><div class="lbl">↓ دریافت</div><div class="val" id="down">—</div></div>
  <div class="card"><div class="lbl">جمع کل ↑</div><div class="val" id="upT"><small>—</small></div></div>
  <div class="card"><div class="lbl">جمع کل ↓</div><div class="val" id="downT"><small>—</small></div></div>
</div>
<h2>سلامت تانل</h2>
<table id="tunnel"><tbody></tbody></table>
<div class="btns">
  <button id="pause">⏸ توقف</button>
  <button id="dl">⬇ دانلود JSON</button>
  <span id="err" class="bad" style="align-self:center"></span>
</div>
<script>
let paused=false,last=null;
const $=id=>document.getElementById(id);
const fB=b=>b>=1073741824?(b/1073741824).toFixed(2)+' GiB':b>=1048576?(b/1048576).toFixed(1)+' MiB':b>=1024?(b/1024).toFixed(1)+' KiB':b+' B';
function color(v,good=60,warn=85){return v>=warn?'bad':v>=good?'warn':'ok'}
async function tick(){
  if(paused)return;
  try{
    const r=await fetch('/api/resources');const d=await r.json();last=d;
    $('err').textContent='';
    $('live').style.background=getComputedStyle(document.documentElement).getPropertyValue('--ok');
    $('hdr').textContent=`نقش: ${d.role} — SOCKS: ${d.socks_addr||'—'} — CPU ${d.cpu_pct}% — Load ${d.load1}/${d.load5}/${d.load15}`;
    $('cpu').innerHTML=d.cpu_pct+'<small>%</small>';
    $('cpuBar').style.width=Math.min(d.cpu_pct,100)+'%';
    $('cpuBar').style.background=d.cpu_pct>85?'var(--bad)':d.cpu_pct>60?'var(--warn)':'var(--ok)';
    $('cpu').className='val '+color(d.cpu_pct);
    const rssGiB=d.rss_kb/1048576, memPct=d.mem_total_kb?100*d.rss_kb/d.mem_total_kb:0;
    $('rss').innerHTML=fB(d.rss_kb*1024)+`<small> (${memPct.toFixed(1)}% رم کل)</small>`;
    $('rssBar').style.width=Math.min(memPct,100)+'%';
    $('fd').textContent=d.fd_count;$('fd').className='val '+color(d.fd_count,4000,8000);
    $('thr').textContent=d.threads;
    $('load').innerHTML=`${d.load1}<small>/${d.load5}/${d.load15}</small>`;
    $('up').textContent=d.up_bps_str;$('down').textContent=d.down_bps_str;
    $('upT').innerHTML=`<small>${fB(d.bytes_up)}</small>`;
    $('downT').innerHTML=`<small>${fB(d.bytes_down)}</small>`;
    const rows=[
      ['استریم‌های فعال',d.streams_active,''],
      ['لینک‌های آماده (pool)',d.links_ready,''],
      ['شکست dial (کل)',d.link_fail,color(d.link_fail,200,1000)],
      ['زمان‌بندی انتظار (idle timeout)',d.bound_idle_timeouts,color(d.bound_idle_timeouts,10,50)],
      ['خطای MAC کانال (injection)',d.bound_mac_failures,color(d.bound_mac_failures,1,10)],
      ['دست‌زده ردشده (handshake)',d.bridge_hs_rejected,color(d.bridge_hs_rejected,50,500)],
      ['replay ردشده',d.bridge_replay_dropped,color(d.bridge_replay_dropped,10,100)],
      ['UDP sessions',d.udp_sessions,''],
      ['reverse exits',d.reverse_exits,''],
      ['جمع استریم‌ها',d.streams_total,''],
    ];
    $('tunnel').querySelector('tbody').innerHTML=rows.map(r=>`<tr><td>${r[0]}</td><td class="${r[2]||''}">${r[1]}</td></tr>`).join('');
  }catch(e){
    $('err').textContent='خطای اتصال به پنل: '+e;
    $('live').style.background=getComputedStyle(document.documentElement).getPropertyValue('--bad');
  }
}
setInterval(tick,2000);tick();
$('pause').onclick=()=>{paused=!paused;$('pause').textContent=paused?'▶ ادامه':'⏸ توقف';if(!paused)tick();};
$('dl').onclick=()=>{if(!last)return;const b=new Blob([JSON.stringify(last,null,2)],{type:'application/json'});
  const a=document.createElement('a');a.href=URL.createObjectURL(b);a.download='khaymali-resources.json';a.click();};
</script></body></html>"#;
