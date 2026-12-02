# Credit-based per-stream flow control for `mux.rs` — design (not implemented)

Status: design only. Nothing here is in v0.22.15. It must not ship before the tests in section 7 pass.

## 1. Problem (confirmed in code)

In the carrier reader (`mux.rs`, `CMD_DATA` arm of the demux), when a stream's channel
(`STREAM_CHAN_CAP = 128` frames) is full the reader awaits `tx_s.send(item)` for up to 2 s, then resets
that stream. The reader is shared by every stream on the carrier, so one slow consumer can stall all
streams of that carrier for up to 2 s (head-of-line blocking). Shortening the 2 s wait is not an
option: it would reset legitimate slow clients (roadmap rule 5).

## 2. Goal

A stream without receive credit must stop only itself. Memory per stream and per carrier stays bounded.
Old and new peers must interoperate. Credit flow control is receiver buffer protection; it is independent of
congestion control and pacing (roadmap section 1, "architecture note").

## 3. Wire changes (additive)

Existing header: `cmd(1) | stream_id(4) | payload`. Commands 1..10 are in use.
The demux ignores unknown commands (`_ => {}`), so new commands are safe to send only after negotiation.

| cmd | name | payload | direction |
|---|---|---|---|
| 11 | `CMD_FEATURES` | `version(1) | bitmap(4, BE)` | both, once per carrier, first mux frame |
| 12 | `CMD_WINDOW_UPDATE` | `credit_bytes(4, BE)` (increment) | receiver -> sender |

Feature bit 0 = `FLOW_CREDIT`. Credit is active on a carrier only if both sides sent `CMD_FEATURES`
with bit 0 set. Otherwise behavior is exactly today's (2 s wait). `CMD_FEATURES` is itself
authenticated and encrypted by the existing Noise link, so a censor cannot strip it; a downgrade by an active
attacker is not possible without breaking the Noise layer.

## 4. Sender rules

- Per stream: `send_credit: u32`, initialised to `INITIAL_WINDOW` (proposal: 256 KiB) when the stream opens.
- Before sending a `CMD_DATA` of `n` bytes: wait until `send_credit >= n`, then `send_credit -= n`.
  Waiting is per stream (a `Notify`/semaphore per stream), never in the shared carrier writer.
- `CMD_WINDOW_UPDATE` adds credit with `saturating_add`, clamped to `MAX_WINDOW` (proposal: 1 MiB).
- A stream with `send_credit == 0` for longer than `STREAM_STALL_TIMEOUT` (proposal: 60 s, configurable)
  is reset with `CMD_RST`. This is far longer than today's 2 s and only affects that stream.
- Control frames (`PING/PONG/WINDOW_UPDATE/RST/FIN`) never consume credit and are never queued behind data
  of a blocked stream.

## 5. Receiver rules

- Per stream: `buffered_bytes`, `max_window`. The reader enqueues the payload and increases `buffered_bytes`.
  When the application consumes bytes it sends `CMD_WINDOW_UPDATE` once at least `max_window / 4` was
  consumed (avoids a flood of tiny updates).
- A peer that sends more than its credit (`buffered_bytes > max_window`) is protocol-violating: `CMD_RST`
  for that stream; repeated violations close the carrier.
- Hard memory bounds: per stream `MAX_WINDOW`; per carrier `MAX_WINDOW * MUX_MAX_STREAMS_PER_CARRIER (128)`
  = 128 MiB worst case, to be replaced by a carrier-level budget (proposal: 32 MiB) that lowers per-stream
  windows when many streams are open. A frame-rate limit on `CMD_WINDOW_UPDATE` (proposal: 1000/s per
  carrier) prevents control-message abuse.
- On close/reset the stream's counters and notifiers are freed immediately.

## 6. Interaction with session resume

`CMD_RESUME` frames (`ResumeFrame::SeqData/SeqAck/SeqSack`) carry their own sequence/ack state. First version:
resumable streams keep today's behavior (no credit) and credit applies only to non-resumable streams. Combining
them needs its own design (credit must be restored after reattach) and is a later step.

## 7. Acceptance tests (all must pass before merge)

1. Three streams on one carrier: A fast, B slow with a full queue (consumer paused), C fast. A and C throughput
   while B is blocked must stay within 10 % of their throughput without B. Old code: A and C stall.
2. Memory: with 128 streams all paused, RSS growth is below the documented carrier budget.
3. Old peer <-> new peer, both directions, with and without Camo and session resume: transfers complete, no
   rejected frames in logs.
4. Violation: a peer that ignores credit is reset; no panic, no unbounded growth.
5. Slow-link: a stream draining at 50 kbit/s with the remote sending at 100 Mbit/s is never reset while it keeps
   consuming.
6. Fuzz/property tests for `CMD_FEATURES` and `CMD_WINDOW_UPDATE` parsing (short, long, zero, overflow).
7. `tests/neg_security.rs`: add cases for credit overflow, update flood, and downgrade attempts.
8. Benchmark: no regression on `clean` (ab_compare gate) and `stress_harsh.sh` 200/250/300 clients.

## 8. Rollout and rollback

- Release 1: implement behind `KHAYMALI_FLOW_CREDIT=off` (default off). Old behavior unchanged.
- Release 2: default on after the tests above and a soak run.
- Rollback: `KHAYMALI_FLOW_CREDIT=off` on either side disables the feature for that carrier because the
  feature bit is not announced.
