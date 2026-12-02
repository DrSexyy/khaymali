#!/usr/bin/env bash
# One uniform check for every userspace carrier/mode on loopback: does it come up, how fast is a small
# request (p50/p95), how fast is an 8 MB download, and do 60 simultaneous requests all succeed?
# Optional impairment through tests/harsh_proxy.py:  IMPAIR="--delay 80 --jitter 40 --retx 0.05"
# Only stream carriers that need no root are covered (tcp, camo, udp, ktunnel, ws, wss, mux/resume modes);
# GRE / spoof / WireGuard are covered by khaymali_suite_e2e.sh and server_verify.sh.
#   bash tests/protocol_matrix.sh target/release/khaymali
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
B="$(readlink -f "${1:-$HERE/../target/release/khaymali}")"
ONLY="${ONLY:-}"; IMPAIR="${IMPAIR:-}"; BULK_MB="${BULK_MB:-8}"
T=$(mktemp -d); cd "$T" || exit 1; PIDS=""
cleanup(){ for p in $PIDS; do kill "$p" 2>/dev/null; done; rm -rf "$T"; }; trap cleanup EXIT
keys(){ local k; k=$("$B" keygen); eval "$1PK=$(echo "$k"|awk '/public/{print $2}') $1SK=$(echo "$k"|awk '/private/{print $2}')"; }
keys EX; keys EN; SEC=$("$B" secret)
mkdir www; echo DECOY-SITE > www/index.html; head -c $((BULK_MB*1024*1024)) /dev/urandom > www/bulk.bin
python3 -m http.server 8000 --bind 127.0.0.1 --directory www >/dev/null 2>&1 & PIDS="$PIDS $!"
KHAYMALI_KEY=$EXSK "$B" exit --listen 127.0.0.1:6001 --allow "$ENPK" --allow-private 2>exit_plain.log >/dev/null & PIDS="$PIDS $!"
KHAYMALI_KEY=$EXSK "$B" exit --listen 127.0.0.1:6101 --udp-listen 127.0.0.1:6102 --ktunnel-listen 127.0.0.1:6103 \
  --ws-listen 127.0.0.1:6104 --wss-listen 127.0.0.1:6105 --allow "$ENPK" --allow-private \
  --camo-secret "$SEC" --camo-fallback 127.0.0.1:8000 2>exit_camo.log >/dev/null & PIDS="$PIDS $!"
sleep 1.5
front(){ # $1 = real port; echo the port the entry should dial (through the impairment proxy if any)
  if [ -z "$IMPAIR" ]; then echo "$1"; return; fi
  local p=$(( $1 + 1000 )); python3 "$HERE/harsh_proxy.py" 127.0.0.1:$p 127.0.0.1:$1 $IMPAIR 2>/dev/null & PIDS="$PIDS $!"; echo $p
}
cat > probe.py <<'PY'
import asyncio, socket, struct, sys, time
mode = sys.argv[1]
async def one(path, to):
    t0 = time.monotonic()
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", 7080), to)
        w.write(b"\x05\x01\x00"); await w.drain(); await asyncio.wait_for(r.readexactly(2), to)
        w.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack(">H", 8000)); await w.drain()
        rep = await asyncio.wait_for(r.readexactly(10), to)
        if rep[1] != 0: return 0, time.monotonic() - t0
        w.write(("GET %s HTTP/1.0\r\nHost: x\r\n\r\n" % path).encode()); await w.drain()
        n = 0; head = b""
        while True:
            d = await asyncio.wait_for(r.read(65536), to)
            if not d: break
            n += len(d); head = head or d[:12]
        w.close()
        return (n if head.startswith(b"HTTP/1.") else 0), time.monotonic() - t0
    except Exception:
        return 0, time.monotonic() - t0
def pct(v, q): return v[min(len(v) - 1, int(q * len(v)))] if v else 0
async def main():
    if mode == "ready":
        t0 = time.monotonic()
        while time.monotonic() - t0 < 40:
            n, _ = await one("/index.html", 5)
            if n: print("%.1f" % (time.monotonic() - t0)); return
            await asyncio.sleep(0.4)
        print("never")
    elif mode == "seq":
        res = [await one("/index.html", 20) for _ in range(20)]
        ok = sorted(t for n, t in res if n); print("%d/20 p50=%dms p95=%dms" % (len(ok), pct(ok, .5) * 1000, pct(ok, .95) * 1000))
    elif mode == "bulk":
        n, t = await one("/bulk.bin", 120)
        print("%.1f MB/s (%d bytes in %.1fs)" % (n / 1048576 / max(t, 1e-6), n, t) if n else "FAILED")
    elif mode == "conc":
        res = await asyncio.gather(*[one("/index.html", 30) for _ in range(60)])
        ok = sorted(t for n, t in res if n); print("%d/60 p95=%dms" % (len(ok), pct(ok, .95) * 1000))
asyncio.run(main())
PY
declare -a NAMES=(tcp tcp-no-mux tcp-no-resume tcp+camo udp+arq ktunnel ws wss)
declare -A ARGS
ARGS[tcp]="--exit 127.0.0.1:$(front 6001)"
ARGS[tcp-no-mux]="--exit 127.0.0.1:$(front 6001) --no-mux"
ARGS[tcp-no-resume]="--exit 127.0.0.1:$(front 6001) --no-session-resume"
ARGS[tcp+camo]="--exit 127.0.0.1:$(front 6101) --camo-secret $SEC --camo-sni example.com"
ARGS[udp+arq]="--exit udp://127.0.0.1:6102 --camo-secret $SEC --camo-sni example.com"
ARGS[ktunnel]="--exit ktunnel://127.0.0.1:6103 --camo-secret $SEC --camo-sni example.com"
ARGS[ws]="--exit ws://127.0.0.1:$(front 6104) --camo-secret $SEC --camo-sni example.com"
ARGS[wss]="--exit wss://127.0.0.1:$(front 6105) --camo-secret $SEC --camo-sni localhost"
sleep 0.5
printf 'impairment: %s\n' "${IMPAIR:-none}"
printf '%-16s %-9s %-26s %-22s %s\n' CARRIER READY "SMALL x20" "BULK ${BULK_MB}MB" "60 CONCURRENT"
FAILS=0
for n in "${NAMES[@]}"; do
  [ -n "$ONLY" ] && [ "$ONLY" != "$n" ] && continue
  KHAYMALI_KEY=$ENSK "$B" entry --socks 127.0.0.1:7080 --exit-pub "$EXPK" ${ARGS[$n]} --pool 4 2>"entry_$n.log" >/dev/null & E=$!
  r=$(python3 probe.py ready)
  if [ "$r" = never ]; then printf '%-16s %-9s %s\n' "$n" "never" "(see entry_$n.log: $(tail -n1 entry_$n.log | cut -c1-90))"; FAILS=$((FAILS+1)); kill $E 2>/dev/null; wait $E 2>/dev/null; continue; fi
  s=$(python3 probe.py seq); b=$(python3 probe.py bulk); c=$(python3 probe.py conc)
  printf '%-16s %-9s %-26s %-22s %s\n' "$n" "${r}s" "$s" "$b" "$c"
  case "$s" in 20/20*) ;; *) FAILS=$((FAILS+1));; esac; case "$c" in 60/60*) ;; *) FAILS=$((FAILS+1));; esac; [ "$b" = FAILED ] && FAILS=$((FAILS+1))
  kill $E 2>/dev/null; wait $E 2>/dev/null; sleep 0.7
done
echo; [ "$FAILS" = 0 ] && echo "protocol matrix: all carriers OK" || echo "protocol matrix: $FAILS problem(s)"; [ "$FAILS" = 0 ]
