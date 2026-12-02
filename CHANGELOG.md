## v0.24.0 (CPU/resource hardening, resource panel, dynamic SOCKS port)

Unverified: edited without a Rust toolchain. Run `cargo test --locked --lib` before use.

### CPU/resource hardening, resource panel, dynamic SOCKS port (post-v0.23.0 merge)
1. **E0308 compile fix**: `pool.drain|pool.undrain` passed the owned `String` to `deny_mutate(&str)`; now `deny_mutate(&method)`. All 13 call sites audited.
2. **Dial-storm gate** (`entry::DIAL_GATE`, 16 permits, burst path only): with the Exit unreachable, every SOCKS client that found an empty pool opened its own hedged (×2) TCP+Camo+Noise handshake — hundreds of parallel handshakes burned CPU and FDs. Burst dials now queue on a 16-slot gate; the caller's own acquire deadline still applies. Pool dialers keep their own count+backoff bounds.
3. **burst_sem 256 → 64**: fewer parked dialers while down.
4. **Dialer backoff base fix**: the jittered wait was fed back as the next base, compounding ±20% drift every round; the base now doubles deterministically and only the sleep uses the adaptive jittered value (also integrates with `netwatch::sleep_or_wake`).
5. **Bound-stream idle timeout** (`transport::BOUND_IDLE_TIMEOUT`, 180 s per read): a stalled/blackholed peer (or an attacker holding a forged header open) no longer pins a Bridge worker + Exit connection forever; healthy mux carriers ping every 15 s so they are unaffected. New counters `bound_mac_failures_total` (injection/corruption) and `bound_idle_timeouts_total`.
6. **Accept-loop unification**: loops not covered by v0.23.0 (entry bridge-listen, forwards TCP accept, exit ktunnel/udp, rescue egress, panel) now use `util::accept_error_pause` instead of dying (`break`/`res?`) or spinning (`else { continue }`).
7. **Dynamic SOCKS port** (`entry::bind_socks_fallback`): `--socks auto` / `:0` binds an OS-assigned port; a busy requested port falls back to the next free port (+1..+64). The real address is logged, exposed via `entry::socks_actual()`, the panel and `resources.status`.
8. **Resource panel** (`panel.rs`, `--panel ADDR` on entry/exit/bridge, or `KHAYMALI_PANEL`): zero-dependency read-only HTTP dashboard — CPU%, RSS, FDs, threads, load, live up/down throughput, tunnel-health counters; `GET /` (RTL Persian dashboard, 2 s refresh), `/api/resources`, `/api/status` (control-plane passthrough), `/healthz`. New control RPC `resources.status` returns the same JSON for scripts/bots.
9. **TCP buffer sizing** (`link::tune`): 1 MiB send/recv buffers on tunnel links raise the bandwidth-delay-product ceiling for fast transfers (kernel clamps to net.ipv4.tcp_{r,w}mem max, memory allocated lazily).

Docs: `docs/CPU-PANEL-FA.md` (Persian).

## Unreleased (after v0.22.15)

Unverified: edited without a Rust toolchain. Run `cargo test --locked --lib` (new `tz_tests` and `porthop::tests`) before use.

### Hostile-network upgrades (Iran / China / Russia / Korea style filtering, short internet windows)
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run `cargo test --locked --lib`; new tests: `evasion::tests`, `netwatch::tests`, `util::durability_and_dns_tests`.
1. **ClientHello fragmentation** (`evasion.rs`, used by `camo::client`): the camo TLS hello is sent as 2-10 TCP segments (first piece 5-40 bytes, before the SNI) with 1-8 ms gaps. Filters that match the SNI in the first segment and do not reassemble TCP no longer see it. Servers need no change (they already read with `read_exact`). `KHAYMALI_FRAGMENT=off` disables it.
2. **Staggered address racing** (`util::connect_race`, used by tcp, tcp+camo, auto and wss dials): when an exit name resolves to several addresses (typically blocked IPv4 + working IPv6, or several A records) the next address starts after 250 ms or immediately on a fast failure; the first success wins. One black-holed address no longer burns the whole connect timeout.
3. **Fast-resume watcher** (`netwatch.rs`): while the tunnel is down, the exits' TCP ports are SYN-probed about once a second; the moment one answers, every dialer sleeping in backoff (up to 30 s) is woken, spread over 0-350 ms. Zero cost while healthy. `KHAYMALI_NETWATCH=off` disables it; `KHAYMALI_NETWATCH_TARGETS=host:port,...` adds targets (needed for UDP-only exits, which cannot be SYN-probed).
4. **SNI pool**: `--camo-sni a.example,b.example,c.example` - each hello picks one at random, so blocking one name breaks only a fraction of connections. The server never inspects the client SNI, so servers need no change (server certificate sizing and the WS Host header use the first entry).
5. **Timing de-fingerprinting**: the idle-link keepalive sweeper ran on a fixed 8 s period (a beacon pattern); it is now 5.5-10.5 s random. Reconnects after a wake are spread over 0-350 ms instead of firing in lockstep.
6. **Window telemetry** (`/metrics`): `khaymali_tunnel_up`, `khaymali_netwatch_outages_total`, `khaymali_netwatch_wakes_total`, `khaymali_last_outage_seconds`, `khaymali_last_resume_ms`, plus a log line "tunnel back after Ns outage; resumed X ms after the exit answered". Lets you measure how much of each short window is actually usable.
Limits: nothing here is a guarantee against a censor; fragmentation does not help against filters that reassemble TCP, and the SYN probe is visible as a short connect/close to the exit while the tunnel is down.

### Backend: 6 reliability / performance / observability upgrades
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run `cargo test --locked --lib` first; new tests are in `util.rs` (`durability_and_dns_tests`) and `stats.rs` (`metrics_format_tests`).
1. **Graceful shutdown on SIGTERM/SIGINT** (`control::spawn_signal_handler`, wired into entry, exit and bridge). `systemctl stop|restart` used to kill the process and cut every live stream although the drain logic already existed. The first signal now drains (stops accepting, lets active streams finish, up to 15 s); a second signal or an 18 s deadline forces the exit, inside the units' `TimeoutStopSec=20`.
2. **accept() loops no longer die or spin.** The main exit TCP listener and the entry SOCKS listener used `accept().await?`, so one `EMFILE`/`ECONNABORTED` ended the whole role; other loops used `continue`, burning a core while descriptors were exhausted. All listeners (exit, entry, bridge listener, rescue, control socket, metrics, cluster LB/mesh) now use `util::accept_error_pause`: per-connection errors just yield, resource errors back off 100 ms with a rate-limited log line.
3. **Dead-peer detection** (`link::tune`): keepalive now also sets the probe count (3) and `TCP_USER_TIMEOUT` = idle + interval x probes = 60 s on Linux. A peer that vanishes with unacknowledged data is dropped in ~60 s instead of the kernel's ~15 minutes of retransmissions, so the pool refills faster.
4. **Metrics + health endpoints** (`stats`): every scalar metric gets a `# TYPE` line (`*_total` = counter, rest gauge), plus `khaymali_uptime_seconds` and `khaymali_build_info{version=...}`. `/healthz` (alive) and `/readyz` (an entry needs >= 1 live exit, else 503) are new; every other path still returns metrics, and all scripts that grep metrics keep working.
5. **DNS cache for destination lookups** (`util::resolve_validated`): the exit did a full resolver round trip for every proxied stream. Validated answers are now cached 30 s (`KHAYMALI_DNS_CACHE_SECS`, `0` disables; max 1024 entries). The key includes `allow_private`, failures and IP literals are never cached, so the anti-SSRF / anti-rebinding policy is unchanged. The uncached primitive is `resolve_validated_uncached`.
6. **Crash-safe state files** (`util::write_atomic`): temp file created with its final mode, `fsync`, `rename`, then `fsync` of the directory. Now used for the adaptive state, autopilot state, encrypted backups (still 0600) and the L3 MTU state file. Before, only some writers synced; a power cut could leave an empty state file or a truncated backup.

### Changed
- **Timezone for autopilot quiet hours**: `KHAYMALI_TZ_OFFSET_MIN` is still honoured (now clamped to +-14 h). When it is unset the offset is read from the server clock (`date +%z`), so the quiet window is right in any city. If detection fails the old default (210, Iran) is used, so existing deployments do not change behaviour.

### Tunnel Suite and `ltm` (kmlight + classic tunnels) audit
Unverified: edited without a Rust toolchain (brackets checked, nothing compiled). Run the tests listed in the release notes.
- **kmlight, CPU/latency:** both forwarding threads slept 50 us in a loop on EAGAIN, about 20,000 wake-ups per second per thread even when idle. They now block in `poll(2)` (500 ms cap) and wake the moment data arrives. Write-side backpressure keeps the short park.
- **kmlight, SECURITY:** `/etc/khaymali-light/config.json` (holds the shared key) was written world-readable; it is now written atomically with mode 0600. `hjson::write_atomic` itself now creates the temp file 0600 from the first byte (it chmod-ed after writing, leaving a readable window).
- **kmlight, SECURITY:** `gen_secret()` was derived from the nanosecond clock only (guessable from install time); now 128 bits from the OS RNG. Setup refuses keys shorter than 8 characters, and `light` warns at start if an old short key is in use.
- **kmlight config:** save/load now round-trips secrets containing quotes, backslashes, or digits-only values (before, `"00123"` was written bare and `a"b` was truncated on load). Old files still load. Key order is stable.
- **kmlight robustness:** `validate()` checks role, interface name, inner IPs, prefix, `remote`/`listen` as ip:port at setup and at start (a typo used to become a 2-second systemd crash loop). If the TUN reader thread dies the process now exits so systemd restarts it (before it kept running half-dead). A configured MTU below 1280 no longer truncates every packet read. Repeated `tun write`/`udp send` errors are rate-limited. Socket-buffer sysctls are only raised, never lowered.
- **classic tunnels (`ltm` drivers):** `setup` starts with `ip link del dev <dev>`, so a typo in an address destroyed the working tunnel and then failed to build the new one. Addresses, inner IPs (must differ) and MTU (576-9000) are validated first.
- **persistence:** `tunnels.json` is written atomically (a power cut used to truncate it and lose every saved tunnel); the boot restore unit uses the running binary's path instead of a hardcoded `/usr/local/bin/khaymali`; restore retries each tunnel 5 times, 3 s apart (the public address can appear after `network-online`), and exits non-zero if any tunnel never came up.
- **QoS (`tc`):** interface name and rate are validated before being passed to `tc`.
- **BBR tuning:** `ops tune` set `tcp_congestion_control=bbr` without loading `tcp_bbr` (the sysctl failed silently and BBR never became active, also after reboot). It now runs `modprobe tcp_bbr` and writes `/etc/modules-load.d/khaymali-bbr.conf`.
- **`mesh hub-fwd`:** the printed commands put DNAT rules in chain `KHAYMALI-HUBFWD` but never jumped to it from PREROUTING, so pasting them forwarded nothing. Now it enables `ip_forward`, hooks the chain, and is re-runnable (flush own chain, delete-then-add for hook and MASQUERADE). The peer must be a valid IPv4. nft LB rules reject IPv6 backends (`dnat ip to` is IPv4-only).
- **khaymali-manager (Tunnel Suite menu):** items 3, 4 and 11 validate IPv4 input before calling the binary.
- Known limit, not changed: kmlight authenticates only with a static 6-byte token (a hash of the key) and does not encrypt. Anyone who captures one packet can inject traffic or take over the server's return path by sending a packet from their own address. Use it only inside an encrypted layer (WireGuard/IPsec) or prefer the Noise-based Khaymali tunnels for sensitive traffic. Fixing it needs a new wire format (per-packet MAC), which breaks interoperability with deployed peers.
- Not reviewed line by line: `spoof_carrier.rs`, `xray_engine.rs`, `carrier_swap.rs`, `l3_wraps.rs`, `engines.rs`, `setup_bundle.rs`.

### khaymali-manager: Telegram bot menu (Manage -> 11) fixed
- **Symptom:** pressing 11 only showed "Press Enter..." and went back to the menu, with no prompt for token or chat id.
- **Cause:** `roles()` ended with a failing `has_role bridge` on servers that have only `entry` or only `exit`, so it returned 1; `role_pick` passed that on, and `role=$(role_pick) || return` left `menu_tgbot` silently. On top of that, `warn` printed to stdout, so its message was swallowed by `$(...)`. Same hidden failure affected "Follow logs" (Manage -> 4).
- **Fix:** `roles()` returns 0, `role_pick` warns on stderr (visible), `menu_tgbot` falls back to a control socket when no role `.conf` exists, validates token (`123456:ABC...`), admin ids (numbers) and role name, omits `BindsTo=` when no role, and checks that the service really started.
- Tested in a sandbox with fake `systemctl` for entry-only, exit-only, bridge-only, two roles and no role. Not tested against a real systemd or a real bot.

### Tunnel audit (ws, camo, udp, ssh, sshfwd)
- **SECURITY ssh carrier: option injection fixed.** `ssh://-oProxyCommand=...@host/443` made the whole `user@host` argument start with `-`, so `ssh` treated it as an option, i.e. command execution from a crafted link or bundle. User and host are now validated (letters, digits, `. _ -`, host also `:`, never starting with `-`, length-limited) and both ssh argument builders put `--` before the destination.
- **SECURITY sshfwd: systemd unit injection fixed.** `remote_host`, `ssh_user` and `key_path` were pasted unquoted into `ExecStart=`; a space added ssh options and a newline added whole systemd directives (run as root). `validate()` now rejects unsafe characters.
- **wss/ws throughput:** `write_ws_frame` builds header and payload in one buffer and does one write. Before, every frame was two writes, which over wss produced a tiny TLS record (header only) before each data record. New test covers masked/unmasked frames at every length class (0, 1, 125, 126, 300, 65535).
- **camo replay cache cap 4096 -> 65536.** Only nonces that already passed HMAC auth are stored, so an attacker cannot fill it. At 4096, more than about 17 handshakes/s sustained (240 s window) made the Exit send real clients to the decoy, e.g. a mass reconnect after an outage.
- **UDP carrier window is tunable:** `KHAYMALI_UDP_WINDOW` (16..512, default 64, unchanged). Throughput is capped near `window * 1180 B / RTT`, about 3 Mbit/s at 200 ms with 64. Set it on both ends and only with measurements: the carrier has no congestion control.
- Every remaining `Mutex::lock().unwrap()` in `src/` is now poison-tolerant (70 sites in total across both passes).

### Reviewed, no change needed
- `ktunnel.rs`, `link.rs`: every wire-supplied length is bounded before allocation. `exit.rs`: pre-auth semaphore plus per-peer quota. `udp.rs`: anti-SSRF resolve, per-association idle timeout. `udp_transport.rs`: u32 sequence wraparound handled with signed diffs. `l3.rs`, `l3_wraps.rs`: external commands use argv arrays (no shell), IPs are typed.
- Known limits, not changed: UDP carrier headers are plaintext HMAC-authenticated (fixed layout, easy to fingerprint; a Salamander-style layer would fix it); `ws://` auth tag has no timestamp (replayable, but Noise runs on top); `ping`/`ip route get` targets in `revpath.rs`/`rescue.rs` come from operator config.

### Security / robustness (audit of tgbot and core)
- **tgbot authorization uses the sender id** (`from.id`), not the chat id. Before, listing a group id in `--admin` let every member of that group run `/drain` and `/failback`. Private chats behave as before. **If you listed a group id, list your own user id instead.**
- **tgbot no longer dies on a failed poll** (curl missing, transient spawn error, worker panic): it logs, backs off 3-6-12-24-48-60 s and retries. A normal 25 s long-poll with no updates no longer waits an extra 3 s.
- `/drain` and `/undrain` accept only host/IP[:port] characters (max 255); anything else is treated as an unknown command.
- Send failures are logged instead of ignored.
- Core files (`mux`, `session_resume`, `entry`, `exit`, `health`, `recovery`, `transport_engine`, `udp_transport`, `link`, `adapt`): `Mutex::lock().unwrap()` became poison-tolerant (`unwrap_or_else(|e| e.into_inner())`), so one panicking task no longer cascades into every carrier. The other 24 `lock().unwrap()` sites (cluster, fleet, forward, etc.) are unchanged.
- New tests: `sender_id_is_used_for_groups`, `addr_validation_and_backoff`.

### Added
- `src/porthop.rs`: UDP port-hopping logic (port-spec parser, HMAC-derived time-slot port, accepted neighbour slots) with unit tests. Idea from Hysteria2. Not wired into any carrier yet.
- `docs/COMPETITIVE_REVIEW_FA.md`: feature comparison with Hysteria2, sing-box/Xray and rathole, and what is deliberately not claimed.

### Known open (not changed)
- `throttle_256k` instability: the likely cause is the 2 s head-of-line wait in the `mux.rs` demux (a slow stream blocks the whole carrier, then is reset). A real fix is credit-based flow control, a protocol change needing version negotiation (`docs/FLOW_CONTROL_DESIGN.md`). Not attempted without a compiler and a benchmark.

## v0.22.15 (2026-11-29)

Unverified build: written without a Rust toolchain. Run `cargo test --locked --lib`, `cargo test --locked --test neg_security` and the harsh-network A/B (`tests/stress_harsh.sh` + `scripts/ab_compare.py`) before any release. No performance claim is made without a before/after benchmark.

### Changed
- **Pacing** (`util::Pacer`, used by `link.rs`, `mux.rs`, `forward.rs`): sub-millisecond per-chunk delays are accumulated instead of each calling `sleep` (tokio's timer is 1 ms, so `sleep(500us)` was really 1-2 ms and capped throughput). Oversleep credit is capped (about two chunks) so pacing cannot become a burst generator. Unit tests cover batching, burst bound and long-run average.
- **Link read path**: `LinkReader` uses one long-lived `BufReader` (32 KiB) per link so a frame header and body usually arrive with one `read` syscall instead of two.
- **Network context**: 70 % best path / 30 % worst path instead of worst-case only; a stale path (no valid sample for 120 s) is not taken as the best path while fresh paths exist; censor-pressure floor for a dead path is 0.60 (not 0.80) when a path scores >= 75.
- **Goodput EWMA**: fast attack (alpha >= 0.45) only for a measured but collapsed goodput; a zero (idle / not measured) sample no longer demotes a path.
- `Cargo.toml`: release uses fat LTO; `release-thin` and `release-nolto` profiles added so the three can be benchmarked (roadmap section 27).

### Fixed
- `Cargo.lock` recorded the package as 0.22.7 while `Cargo.toml` said 0.22.14 (`cargo build --locked` would fail). Versions are in sync again.

### Added
- `scripts/compare_builds.sh`: ABBA A/B run of two binaries through `tests/stress_harsh.sh` plus A/A noise-floor comparison via `scripts/ab_compare.py`.
- `scripts/build_lto_profiles.sh`: builds fat/thin/no-LTO and records build time and binary size.
- `docs/FLOW_CONTROL_DESIGN.md` (design only), `docs/TESTING_GUIDE_FA.md`, `docs/ROADMAP_STATUS_FA.md`.

### Not changed (deliberately)
- `KHAYMALI_NLP_MODE` stays `shadow` and online learning stays off.
- The 2 s head-of-line wait in the `mux.rs` demux is unchanged: a real fix is credit-based flow control, which is a protocol change and needs version negotiation. See `docs/ROADMAP_STATUS_FA.md`.

## v0.22.8 (2026-11-29)

### Fixed
- **Resume attach race on any path with real latency** (the cause of the netem failures `loss5`, `lat150_jit50`, `lossy_mobile` and of curl rc=97 "connection refused" through bridges). The reattach supervisor (every 120 ms) treated a session whose first `AttachReq` was still in flight as "detached" and sent epoch 2 meanwhile; the Exit then rejected epoch 1 as stale ("stale resume epoch 1 <= 2") and the client got a SOCKS refusal. Sessions now carry an `attaching` flag the supervisor skips, and `AttachAck` only completes the request of the same epoch (a late ack of an older attempt is ignored). Userspace emulation, uploaded 0.22.7 vs 0.22.8: direct mode 13/20 and 15/20 vs 20/20, bridge 11/15 vs 15/15.
- `tests/chaos.sh` left an Exit process on port 4470 after every run, which made the next `server_verify.sh` fail its port preflight (and, with `FORCE=1`, fail 7 of 14 chaos checks against the stale Exit).
- `tests/integration.sh`: the bridge section waited a fixed 2 s; it now waits until the bridge is really connected.

### Changed
- Mux carrier growth under load (more carriers when every carrier holds 8+ streams, up to 32) now happens in the background (`warm`, every 250 ms). A request no longer waits for a new carrier's handshake when a working one exists. Throttle profile (256 KiB/s per connection), 9 steps of 200/250/300 clients: no collapse to 0% any more (0.22.7 and the first 0.22.8 build each had steps at 0%).

### Added
- `tests/protocol_matrix.sh`: one uniform check per userspace carrier (tcp, tcp --no-mux, tcp --no-session-resume, tcp+camo, udp+arq, ktunnel, ws, wss): comes up, 20 sequential requests (p50/p95), 8 MB download speed, 60 concurrent requests; `IMPAIR="--delay .."` runs it through the harsh proxy. Registered as `protocol-matrix` in `scripts/server_verify.sh`.
- `tests/latency_e2e.sh` (no root, no tc): direct mode under 150 ms +-50 and under delay + 8% loss stalls, and bridge + camouflage over impaired hops; also fails if the Exit logs any rejected resume attach. Registered as `latency-e2e` in `scripts/server_verify.sh`.
- Entry logs why a SOCKS CONNECT failed (refused by the exit / no usable link, with the wait time); Exit logs why a resume attach was rejected (authorization, replay ledger, target connect).

## v0.22.7 (2026-11-28)

### Security
- **Resume AttachReq is now cryptographically enforced**: Exit verifies `HMAC(token, exit_static_pub || session_id || epoch)` *before* touching the replay ledger; forged proofs no longer burn the victim's epoch.
- **Resume token is carried in AttachReq and stored on Exit** (no more all-zero token); reattach requires constant-time token + Noise peer match.
- **Empty `peer_noise_pub` bypass removed**; cross-peer session hijack via known `session_id` is rejected.
- **`SessionRegistry::insert` refuses overwrite** of an existing `session_id`.
- **ReplayLedger no longer `clear()`s** under capacity pressure; it evicts oldest proofs FIFO.

### Reliability
- **Fallback mirror propagates RST** (`SO_LINGER=0`) when the decoy resets, closing the plain-HTTP probe gap (FIN vs RST distinguishability).
- **Camo fallback reads a complete short HTTP request** (up to 200ms / CRLF-CRLF) before forwarding to the decoy.

## v0.22.6 (2026-11-28)

### Highlights
- **RFC 6675 SACK Recovery Episode (`src/session_resume.rs`)**: Added `recovery_point` lifecycle (`in_recovery()`, `recovery_point()`, `has_unacked()`) on top of `SeqSack` (`0x15`), Jacobson/Karels RTO, and `IsLost` multi-hole recovery.
- **Zero-Reordering Inbound Data-Plane (`src/session_resume.rs`, `src/mux.rs`)**: Replaced per-frame `tokio::spawn(deliver_from_carrier)` with synchronous wire-order `enqueue_from_carrier()` + single per-session FIFO drainer, eliminating multi-core LIFO reordering and `ooo_recv` overflow under bursty TCP loss recovery (`loss5` bulk download).
- **Immediate Unblock on Close & Clean Exit Drain (`src/session_resume.rs`, `src/mux.rs`)**: Made `SessionOwner::to_socket_tx` droppable in `close()` with `wait_closed()` / `wait_drained()`, added 60s Exit carrier idle timeout + writer abort, bounded live/replay sends (5s / 15s), and fixed `MuxCarrier` stall monitor idle-to-busy false kills (`busy_since_ms`).
- **Session Peer-Key Binding (`src/mux.rs`)**: Bound Exit `SessionOwner` instances to the authenticated Noise static key (`peer_pub`) so another peer cannot hijack an existing `session_id` on reattach.
- **Bridge + Camo Loss Resilience (`src/camo.rs`, `src/bridge.rs`, `src/entry.rs`, `src/exit.rs`)**: Added adaptive timeout floors (15s connect / 12s handshake / 20s Camo & Exit respond / 25s bridge `link::initiate`), reserved half of pure-bridge workers in `LinkPool` for instant failover, and made Resume Supervisor reattach sessions concurrently in bounded batches (closing after 3 explicit rejects).
- **Verification & CI/Release Hardening (`scripts/netns_veth_check.sh`, `scripts/server_verify.sh`, `.github/workflows/*`, `install.sh`)**: Added standalone diagnostic `netns_veth_check.sh` (exit `77` -> `SKIP` when `sch_netem` is absent), fail-closed CI integration and stress completeness gates, job-scoped release permissions with staging audit & manifest, and full helper+binary rollback with explicit trust-state summary in `install.sh`.

# Changelog

All notable changes to Khaymali Tunnel are documented here. Historical version changelogs and audits (`v0.5.0` through `v0.14.0`) are preserved in [`docs/archive/`](docs/archive/).

## [Unreleased on top of 0.22.1] - Release tooling and installer hardening (no Rust changes)

### Added
- `scripts/server_verify.sh`: one command that runs everything a sandbox could not (build with the pinned toolchain, all e2e, netns/tc, GRE, FOU, nft, WireGuard, raw-socket spoof, systemd unit verification, real Telegram Bot API check, chaos, netem, clean+netem stress, harsh shadow vs active, A/B gate, NLP replay, netns A/B). PASS/FAIL/SKIP per step with the reason; a failure never stops the run.
- `scripts/real_path_check.sh`: real Iran <-> abroad path check (origin on the Exit's loopback, load through the tunnel, ping RTT/loss, JSON result).
- `tests/scripts_selftest.sh` + `tests/tools/mini_socks5.py`: tests the stress tooling itself (load generator, impairment proxy, A/B and baseline gates) with no binary and no root; added to CI.
- `docs/PROJECT_MEMORY.md`: current project state, verified/unverified matrix, decisions, open items.
- Release workflow: archive now includes `khaymali-manager`, `install.sh`, `server_verify.sh`, `real_path_check.sh`; amd64 binary is smoke-tested (static, `version`, `keygen`, `transports`).

### Fixed
- systemd units (entry/exit/bridge): added sandboxing (kernel modules/logs/cgroups/clock, namespaces, realtime, SUID, W^X memory, native syscalls, UMask 0077, stop timeout). `PrivateDevices` and capability limits are deliberately NOT set: TUN/raw/GRE modes need them. Verified with `systemd-analyze verify` only; confirm the services start on your server.
- `install.sh` fetched `khaymali-manager`/`khaymali-tui` from the `main` branch and installed them as root on top of a pinned, checksum-verified install. Helpers now come from the verified archive; if missing they are fetched from the same ref as the binary (`KHAYMALI_HELPERS_REF` overrides) and syntax-checked.
- `install.sh` silently ignored unknown or mistyped options (a typo of `--revert-tune` would install instead); options that need a value now fail clearly, unknown options are rejected, `--help` added.
- `stress_harsh_300_ab.sh`: veth names (`kh-ve-en-<pid>`) exceeded the 15-character interface limit for 7-digit PIDs; names are now short and bounded. Waits until the tunnel really carries traffic instead of fixed sleeps, removes stale control sockets, kills/waits for children on cleanup.
- `tests/stress.sh` ran the whole load twice per profile (text table, then JSON); now one run, rendered from the JSON.
- `tests/netem.sh` depended on the current directory and ignored a failing `tc`; paths are now script-relative and a `tc` failure is reported.
- `docs/RELEASE_GUIDE.md` was stale (Rust 1.75, rc tag, placeholder owner); README toolchain badge/text now say 1.85.0.

## [0.22.1] - Verified build: stream EOF, frozen-carrier detection, balanced carriers, backups, Telegram bot

### Fixed (found by running the stress suite, not by reading code)
- **Stream EOF never crossed the tunnel** with the default `mux + session-resume`: the `SeqFin` frame was only ever received, never sent, so a `Connection: close` response (or a client half-close) hung until a timeout. EOF now travels in-band as an empty chunk in the same sequence as the data (cannot overtake it, replayed after a carrier switch); once one direction has finished the other gets `HALF_CLOSE_GRACE` (60 s). Regression test: `tests/eof_e2e.sh`.
- **Carrier load was always 0 for resumable streams** (the default). Every new stream picked the same "least loaded" carrier, so one TCP connection carried everything (one throttled connection = the whole tunnel). `MuxCarrier::load()` now counts live resumable sessions.
- **A silently frozen carrier stayed "alive" forever.** A stall monitor pings a quiet carrier that has work in flight (4 s) and replaces it after 15 s of total silence (75 s when idle); resumable sessions move to another carrier.
- Two unit tests used tokens containing `_`, which the `_`-separated setup bundles cannot carry (real tokens are alphanumeric).

### Added
- Carrier growth under load: when every carrier holds 8+ streams, the pool opens more (up to 32); carriers are kept warm at the configured count even when idle.
- `src/backup.rs`: `khaymali backup run|list|verify|restore` — AES-256-GCM, PBKDF2-HMAC-SHA256 (200k rounds), path-checked restore, rotation.
- `src/tgbot.rs`: `khaymali tgbot --token T --admin CHAT_ID` — admin-only Telegram control (`/status /pool /health /autopilot /backups /drain /undrain /failback`).

### Test tooling
- `tests/harsh_proxy.py`: delay is now pipelined like netem (latency moves arrival time, it no longer caps throughput) with bounded in-flight data under `--rate`; old behaviour with `--serial-delay`. The old model capped every connection at ~50 KB/s under 300 ms delay and made multiplexed carriers look broken.
- `tests/stress_harsh.sh`: waits for the proxy and exit before starting the entry; `START_WAIT`, `UP_TRIES`, `ENTRY_EXTRA`.

## [0.22.0] - Pure Tunneling Edition (Web Panel Stripped & Live Micro-NLP Integration)

- **Pure Tunneling Only**: Removed the bundled `panel/` directory (~37 MB Go web panel binaries & source), `src/customers.rs` (reseller billing/quota module), and all panel-only HTTP/UI hooks from `ops_suite.rs`, `node_cluster.rs`, `main.rs`, and `scripts/khaymali-manager`.
- **Live Harsh-Network Micro-NLP Wiring**: Connected `harsh_nlp::HarshNlpController` directly into `AdaptiveRuntime` (`src/recovery.rs`) and Unix-socket RPC (`src/control.rs`: `harsh_nlp.status`, `harsh_nlp.mode`), controllable live via `khaymali harsh-nlp status` and `khaymali harsh-nlp mode shadow|active`.
- **Manager & CLI Completion**: Updated `khaymali --help` (`usage()`) to document the complete tunneling command set and added an interactive `Tunneling Suite` (`ts`) menu in `scripts/khaymali-manager` (100% ASCII, passing `tests/manager.sh`).

## [0.20.0] - Complete Khaymali Tunneling Suite Port (Phases 1-6) & Harsh-Network Micro-NLP

### Phase 3: Cluster Load Balancer, Multi-Hub Sync, DNS Rotation & Node Fleet
- **Cluster LB, Sync & DNS (`src/cluster_lb.rs`)**: 5 LB scheduling modes (`failover`, `balance`, `sticky`, `latency` with streak=10 hysteresis, `least`), live async Tokio TCP LB forwarder, deterministic `127.10.x.y` private bind allocator, `frps`/`backhaul` bind rewriters, nftables LB rule generator, AES-256-GCM sealed multi-hub tunnel delivery, and weighted multi-hub DNS rotation.
- **Node Link, Relay, Migration & Fleet (`src/node_cluster.rs`)**: Bounded JSON `NodeFrame` framing over Tokio, HMAC-SHA256 challenge auth, strict API allowlist HTTP relay, signed `NodeMigrateOffer` zero-downtime migration, and `NodeFleet` registry with live TCP latency probing.

### Phase 4: SSH Forward, Xray-Core Engine, Sentinel, Full Doctor, Kernel Perf & Hardening
- **SSH Forward & Bagher Key Lock (`src/sshfwd.rs`)**: `SshFwdConfig` persistence, locked `authorized_keys` (`command="/bin/false",restrict,port-forwarding` + `permitopen`), legacy key lock upgrader, systemd unit generator, and companion `frps` config.
- **Xray-Core Engine (`src/xray_engine.rs`)**: UUID v4 & REALITY X25519 keygen, 5 censorship-resistant presets (`reality-vision`, `reality-grpc`, `reality-xhttp`, `ws-tls`, `kcp-noise`), `XrayFragment`/`XrayNoise`, full Foreign server & Iran `dokodemo-door` bridge JSON renderer, and `vless://` client URI builder.
- **Ops Suite (`src/ops_suite.rs`)**: Sentinel health/port/eligibility, full kernel `DoctorReport` (`ip_forward`, `rp_filter`, BBR, `fq`, PMTU), `PerfConfig` sysctl BBR+FQ+buffer optimizer, and lock-free `InflightLimiter` hardening.

### Phase 5: Customer Quotas, Rate Limits & Traffic Accounting
- **Customers, Limits & Usage (`src/customers.rs`)**: Multi-engine customer registry (`customers.json`, `hsell-{cid}-{lid}`), expiry & quota enforcement, `LimitRule` (`daily`/`weekly`/`monthly` resets), idempotent `nftables` counter/drop tables, `tc` HTB bandwidth policing, and wrap-safe `UsageStore` (`traffic_peers.json`).

### Phase 6: Compact Harsh-Network Micro-NLP & 200/300 Concurrent-User Netem A/B Suite
- **Micro-NLP Controller (`src/harsh_nlp.rs`)**: Zero-dependency fixed-weight classifier fusing telemetry (`rtt`, `jitter`, `loss`, `retransmit`, `disconnects`, `big_pkt_drop`) + log cues into 6 harsh regimes (`Clean`, `Congested`, `LossyBurst`, `MtuBlackhole`, `DpiReset`, `SevereThrottling`), emitting concrete tuning (`carrier`, `chunk_bytes`, `pacing_kbps`, `fec_parity_pct`, `mtu`), with **Shadow mode default**, **automatic rollback** on regression, and **180s cooldown lockout**.
- **200/300 Stress & Netem A/B Harness (`scripts/stress_harsh_300_ab.sh`)**: Network-namespace + `tc netem` test rig (`good`/`bad`/`harsh` profiles at 200 & 300 concurrent clients) comparing Shadow vs Active Micro-NLP with tabular & JSON metrics (goodput, p50/p95/p99, success rate).

## [0.19.0-phase1-phase2] - Khaymali Port Phases 1 & 2

### Phase 1: Real Spoof Carrier, Live Cluster Mesh & Live Carrier Swap
- **Spoof Carrier (`src/spoof_carrier.rs`)**: Full port of Khaymali `spoof.go` & `spoof_tester.go`, including `spoof.json` persistence, reserved port protection, idempotent `forward.nft` with bidirectional MSS clamping, UFW hooks, WireGuard handshake freshness check, Khaymali `spf1_` bundles (plus backward-compatible `SPOOF1:`), pure-Rust constant-time X25519 pubkey derivation (RFC 7748 verified), and native `RawSpoofEngine` over `socket2` (`IP_HDRINCL`, RFC 1071 checksums) for UDP/TCP/ICMP spoofing.
- **Cluster Mesh (`src/cluster_mesh.rs`)**: Real Tokio HTTP/1.1 mesh server & client on `/_hc/hello`, `/_hc/beat`, `/_hc/adopt` with Khaymali `X-Khaymali-Ts`/`Nonce`/`Sig` HMAC-SHA256 headers, stealth `404` on invalid/replayed requests, pure-Rust AES-256-GCM `sync_seal`/`sync_open` (verified against OpenSSL), `hc1_` join codes, transitive `mesh_meet`, graceful `bye`, EWMA link bps tracker, and 3s heartbeat loop feeding DNS writer election.
- **Live Carrier Swap (`src/carrier_swap.rs`)**: `CarrierChoice` parser, atomic file+unit `UnitSwitchTx` with full rollback, 4-phase Iran<->Foreign `execute_live_swap` coordinator (`foreign -> local -> verify -> automatic revert`), `ForeignSwapAgent` HTTP endpoints (`/api/peer/swap-carrier`, `/api/peer/swap-status`), state persistence (`carrier_swap.json`, `tunnel_links.json`), and manual bundle fallback.

### Phase 2: FRP & Backhaul Engine Managers, Setup Bundles & Auto Pool
- **Setup Bundles (`src/setup_bundle.rs`)**: Full `hsh1_`, `bh1_`, and `gh1_` encode/parse/apply (`+udp<port>` companion, `fou<p1>-<p2>`, `tr-<transport>`), port range & mapping parser (`443, 8080-8090, 2083=8443`), `rewrite_frpc_toml_ports` carrying over per-proxy options, and UFW `ufw.opened` tracking.
- **Engine Managers & Setup (`src/engines.rs`)**: FRP (`frps`/`frpc` TOML for `tcp`/`kcp`/`quic`/`websocket` + PROXY protocol v1/v2, bandwidth cap, TCP health checks), Backhaul (`backhaul-server`/`backhaul-client` TOML for all 7 transports, flat+sectioned TOML parser, live `connection_pool` 1..64 tuning, `backhaul-udp-*` companion), transactional Iran/Foreign setup planner, and `auto_pool_for_clash` / `undo_auto_pools`.

## [0.18.0] - Complete Khaymali Tunneling Suite Port

### Added
- `src/ws_transport.rs`: Pure-Rust RFC 6455 WebSocket (`ws://`) & WSS-over-Camo TLS (`wss://`) carriers with HMAC-SHA256 `X-Khaymali-Auth`, Ping/Pong keepalive, Decoy fallback on WSS, and Exit listeners (`--ws-listen`, `--wss-listen`).
- `src/ssh_carrier.rs`: Bagher SSH tunnel carrier (`ssh://[user@]host[:ssh_port][/remote_port]`) solving OpenSSH `ssh -N` Nagle latency via session-exec `TCP_NODELAY` nudge, IPv6 bracketed `known_hosts`, and multi-link port conflict detection.
- `src/spoof_carrier.rs`: Spoof IP-spoofing pipe + WireGuard overlay carrier (`spoof://10.20.0.2:443`), `spoof-core` JSON, `wg-spoof.conf` (MTU 1280), nftables forwarding rules, and `SPOOF1:` setup bundles (`khaymali spoof gen|parse`).
- `src/l3_wraps.rs`: All 4 Khaymali GRE wraps (`direct` proto 47, `wss`, `6to4` SIT proto 41 + `ip6gre`, `4in6` public IPv6 `ip6gre`), persistent `PathMtuKeeper` (`1380 -> 1360 -> 1340 -> 1300 -> 1280` + TCP MSS clamp), collision-free `/30` `GrePairAllocator`, and `CarrierAdvisor` (`khaymali carrier wrap|mtu|pair|swap`).
- `src/dial_route.rs`: Smart Dial Route (`auto | gre | public`) with automatic GRE->Public fallback, 5 consecutive healthy GRE checks to return, and 30-minute failback lock (`khaymali dial status|set`).
- `src/pathtest.rs`: End-to-end multi-carrier PathTest & Benchmark (`khaymali pathtest serve|run <pt1_CODE>`) testing TCP, UDP, Camo, WS, WSS, UDP+FEC, Ktunnel, TCP over IPv6, and SSH with RTT, Jitter, Loss, Mbps, and 0-100 Khaymali quality scoring.
- `src/revpath.rs`: 6-layer Reverse-Path Doctor & safe Auto-Fix (`khaymali revpath check|fix`) classifying all 11 Khaymali verdicts (`HEALTHY`, `RP_FILTER`, `SRC_SELECT`, `NO_RETURN_ROUTE`, `FW_INPUT`, `MTU_BLACKHOLE`, `CONNTRACK_INVALID`, `ISP_ICMP_ONE_WAY`, `ISP_GRE_BLOCK`, `CLOUD_SG`, `UNKNOWN`).
- `src/cluster_mesh.rs`: Iran-to-Iran Hub Mesh HMAC-SHA256 signed heartbeats with anti-replay nonce cache, emergency DNAT+MASQUERADE hub-forward rules (`khaymali mesh hub-fwd`), deterministic single DNS Writer election, `A`/`AAAA` failover & balance records, and Cloudflare `curl -K -` config generation.
- `src/rescue.rs`: Passive one-way block detector (`khaymali rescue check`) and loopback Tunnel Egress SOCKS5 Bridge (`--egress-bridge` / `khaymali rescue egress`) restricted to `api.telegram.org:443` and `api.cloudflare.com:443` with `--alert-proxy` integration.
- `src/watchdog.rs`: Upgraded with 3-Layer Tunnel Health (`service + session + data probe` -> `PASS | FAIL | UNREACHABLE`, `khaymali health`) and Per-Exit exponential backoff watchdog (`3m -> 6m -> 12m -> 30m`).
- Extended `src/transport.rs`, `src/transport_engine.rs`, `src/autopilot.rs`, `src/control.rs`, `src/entry.rs`, `src/exit.rs`, `src/bridge.rs`, `src/stats.rs`, `src/main.rs` with full scheme routing and zero extra crate dependencies.

## [0.17.0] - Multi-Exit pool, Autopilot, alerts

### Added
- `src/pool.rs`: multi-Exit pool policy. `--pool-mode failover|balance|sticky|latency|least`, `--failback auto|manual`, per-exit options `;w=N;p=N;max=N;standby;drain`. Live control: `khaymali pool status|drain|undrain|failback`. Without these flags behaviour is unchanged.
- `src/autopilot.rs`: `--autopilot` (`--ap-down`, `--ap-cooldown`, `--ap-per-day`, `--ap-no-path-test`, `--ap-quiet FROM-TO`, `--ap-carriers`, `--ap-state`). A tunnel down for N minutes is path-tested over every allowed carrier, moved to the fastest one, verified for 45 s and rolled back on failure; failed carriers go last for 6 h; max 3 carriers per run. History: `khaymali autopilot`.
- `src/alerts.rs`: `--alert-webhook URL`, `--alert-telegram BOT_TOKEN:CHAT_ID` (down / recovered / switched). Alone, they run Autopilot in monitor-only mode.
- `Exits::force`, live-link counting per Exit (`Link::with_guard`), control RPCs `pool.status|drain|undrain|failback`.
- Tests: 17 unit tests, `tests/pool_e2e.sh`, `tests/autopilot_e2e.sh`.

### Notes
- Autopilot needs one `--exit` per carrier (tcp, `udp://`, `ktunnel://`) and an Exit listening on each.
- `sticky` has no client identity at link-dial level yet.
- Quiet hours use `KHAYMALI_TZ_OFFSET_MIN` (e.g. 210 for Iran).

## [0.16.0] - One-command setup, clock guard, live dashboard

### Fixed (found in the first real Entry <- Bridge -> Exit test)
- Manager `role: unbound variable` in `apply_role` (line 83); `install.sh` now always installs the latest manager/TUI.
- Clock skew silently killed every Bridge link (`timestamp skew 1093s`): `status`/`doctor` show the skew, `fix-clock` command, automatic `ktime` cron on servers without NTP, clearer error text in the binary.
- Duplicate keys in `ALLOW`/`ALLOW_BRIDGE` (deduplicated on every edit; adding an existing key is refused).
- `Bridge`/`BRIDGE` input accepted (case-insensitive menu choices and modes).
- Garbled `...`/`/1000` characters: the manager is pure ASCII, the TUI falls back to ASCII on non-UTF-8 terminals (`--ascii`).
- TUI sidebar actions now call the manager (Setup Iran/Kharej, Update, Optimize were using an outdated wizard).

### Added
- `install.sh --join CODE` / `--join-bridge CODE`: Exit prints one command; Iran pastes it; keys are pre-exchanged.
- `khaymali-manager push user@ip`: install on Iran over SSH when GitHub is blocked.
- Automatic DIRECT/BRIDGE choice from a path test; multi-Bridge failover codes (menu 8 -> n).
- `khaymali ui` / `khaymali menu` sub-commands.
- TUI keys: space start/stop, R restart, l link, c clock.

### Changed
- Default link pool 8 -> 16 (faster ramp-up; Bridge test started at ~4.7 MB/s), `--pool-max 128`.
- Stronger sysctl tuning profile (32 MB buffers, notsent_lowat, wider port range).

## [0.15.1] — Runtime safety envelope, model accuracy, honest A/B

> Not compiled in the preparation environment (no Rust toolchain). Run `bash scripts/verify_build_and_tests.sh` before tagging.

### Fixed
- **fsync under the runtime lock (`src/kani_nlp.rs`, `src/recovery.rs`):** hourly decay and candidate saves no longer write files inside `gate()` / `record_outcome()`. They serialize to bytes (`PendingWrite`); `AdaptiveRuntime` drops its lock first and writes via `spawn_blocking` (inline outside Tokio). Failures are counted in `khaymali_nlp_persist_failures_total`. Rare operator RPCs (promote/rollback/reset) still write synchronously.
- **Promotion judged on its own training data:** the candidate records its learning stream (`<candidate>.learned.txt`, bounded 4096 lines); `promote-nlp-candidate` refuses with `HoldoutOverlapsTraining` if > 5 % of the holdout overlaps it, and prints the overlap.
- **NaN-unstable sorts (`src/intelligence.rs`):** path ranking and latency percentiles use `total_cmp` with deterministic tie-breaks.

### Model (TinyNetNlp v4.3)
- `dropped/drop/drops` contribute only bigrams, so "speed dropped" is no longer read as MTU.
- Stage-qualified timeout feature (`stage_stream` / `stage_dial` / "mid stream").
- Contrast clauses (`but/however/ولی/اما`): if the clause after the marker contains a fault cue, only that clause is classified; a reassuring tail ("slow but alive") keeps the whole sentence.
- +19 targeted samples (corpus 132; class-interleaved rounds of variable length).

Offline benchmark (Python twin rebuilt from the final `kani_nlp.rs` text, including its corpus; 10 × 300 hostile lines, 20 % junk/normal logs):

| | v0.15.0 | **v0.15.1** |
|---|---|---|
| correct & acting | 85.9 % | **91.9 %** |
| abstained on real symptom | 11.0 % | **6.3 %** |
| wrong action on real symptom | 2.8 % | **1.6 %** |
| action on junk / normal logs | 0.0 % | 0.0 % |
| fresh seeds: correct / wrong | 83.8 / 3.0 % | **89.7 / 2.0 %** |
| never-seen templates: correct / wrong | 73.3 / 0.0 % | **86.4 / 0.0 %** |

These are synthetic logs. Hand-annotated real logs remain the only valid acceptance data.

### Runtime safety envelope (`src/recovery.rs::NlpActionGuard`)
- At most 6 NLP-applied knob changes per rolling minute; one change under evaluation at a time.
- Pre-action baseline (window success ratio, goodput) stored with every change.
- Automatic revert after ≥ 8 events (or 30 s) when success drops ≥ 10 points or goodput ≥ 25 %. Only knobs NLP still owns are restored, so a newer rule-engine decision is never undone. The action kind is then locked for 10 minutes and its learning label is dropped.
- `ReduceChunkSize` steps 14 KiB → 4 KiB → 1200 B instead of jumping straight to survival size.
- One rate-limited (2 lines/s, separate budget) explanation line per change: action, intent, confidence, knob before → after, top evidence words with weights, metrics.
- New metrics, also in `recovery.status`: `khaymali_nlp_reverts_total`, `khaymali_nlp_rate_limited_total`, `khaymali_nlp_persist_failures_total`.

### Tooling
- `tests/stress_harsh.sh`: `REPEATS` (default 3) per profile/step; NLP counters attached to each result.
- `scripts/ab_compare.py` rewritten: medians over repetitions; p95, p99, goodput, NLP actions/reverts; "better/worse" only beyond the run-to-run spread; exit 1 when `active` is worse on `clean`.
- `scripts/make_annotation_set.py`: de-duplicated sampling for hand labelling, plus a template-grouped holdout/dev split in the `promote-nlp-candidate` format.
- Digital twin: seed-derived outage phase and per-period jitter (still deterministic).
- `verify_build_and_tests.sh` and CI run the `v0151_` regression tests; `RUN_AB=1` runs the full A/B.
- Tests that construct `NlpAdvisor` serialize on a shared lock (no environment-variable races).

## [0.15.0] — GitHub-Ready Adaptive Network Intelligence

### Critical Correctness & Security Fixes
- **Locked `Unrelated` class in online learning (`src/kani_nlp.rs`):** `train_online_verified` excludes `NetIntent::Unrelated` from rival-class weight updates so `delta_weights[Unrelated]` and `delta_bias[Unrelated]` remain strictly zero and persisted candidate artifacts always pass loader validation.
- **Zero false positives on bare numbers (`src/kani_nlp.rs`):** `no_known_evidence` requires at least one known network word or atomic `errno` token (`known_words == 0 && !ex.has_atomic`); bare PIDs/ports/hex strings like `"16384"` or `"0x7f3a 0xdeadbeef 12345"` classify safely as `Unrelated` (`KeepNormal`).
- **Rollback preserved across reload (`src/kani_nlp.rs`):** `reload_configured_model` retains both the replaced in-memory model and `.previous.model` on disk so `kani.rollback` remains available after `promote-nlp-candidate` + `kani.reload`.
- **Artifact integrity & durability (`src/kani_nlp.rs`, `src/intelligence.rs`):** `KTMNLP01` v2 adds an 8-byte SHA-256 trailer (backward-compatible with v1 reads), temp-file cleanup on write/rename error, and Unix parent-directory `fsync`.
- **Configured model loading in CLI & RPC (`src/main.rs`, `src/control.rs`):** `diagnose` (single, `--stdin`, `--stdin-combined`) and `kani.diagnose` now honor `KHAYMALI_NLP_MODEL_PATH` via `TinyNetNlp::load_configured_or_pretrained()`.

### Adaptive Intelligence & Telemetry Completion
- **Per-path Entry + Bridge intelligence (`src/entry.rs`, `src/bridge.rs`, `src/health.rs`):** Entry `dial_once` records per-exit path IDs and both Entry/Bridge feed scores into `Exits::update_path_intel`. Opt-in `KHAYMALI_PATH_INTEL=active` (default `shadow`) applies a bounded ±20% soft tie-breaker on `Closed` circuits with `>=5` observations without bypassing circuit breakers or hysteresis.
- **Windowed goodput & real jitter/UDP loss (`src/recovery.rs`, `src/udp_transport.rs`, `src/stats.rs`):** Replaced single-gap goodput with a 5-second sliding byte-completion window stable under 200–300 concurrent clients; wired `ewma_jitter_ms` into `LinkMetrics.jitter_ms`; published real `UDP_LOSS_PER_MILLE` when UDP sessions are active.
- **Automatic calibration collector (`src/intelligence.rs`, `src/control.rs`):** Added bounded `CalibrationCollector` (30s horizon) and control RPCs `intelligence.paths` and `intelligence.export_calibration`.
- **Unified `src/intelligence.rs` & realistic packet twin:** Removed duplicate legacy primitives, migrated `NetworkIntelligence` to `HardResourceBudget`, added `offered_load_kbps` + bounded `service_credit` to `simulate_packet_twin`, and added `--offered-kbps` / `--compare-capacity-kbps` to `khaymali intelligence-lab`.
- **Built-in `khaymali doctor`:** Local zero-dependency host/clock/ulimit/loopback/artifact readiness check.

### GitHub & Deployment Readiness
- Added `.gitignore`, `.github/workflows/ci.yml`, `.github/workflows/release.yml` (static musl `amd64`/`arm64` + provenance attestation), `.github/ISSUE_TEMPLATE/` (with mandatory key-redaction checkbox), hardened `deploy/systemd/*.service`, `deploy/env/*.env.example`, and `deploy/grafana/khaymali-dashboard.json`.
- Fixed `scripts/ab_compare.py` newline & zero-division handling and added `LABEL_FROM_PROFILE=1` replay labeling in `tests/stress_harsh.sh`.
