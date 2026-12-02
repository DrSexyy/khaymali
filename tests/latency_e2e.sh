#!/usr/bin/env bash
# Regression test: a path with real latency or loss must not refuse requests.
#
# Bug it covers (found with the userspace harsh proxy, and the cause of the netem failures
# loss5 / lat150_jit50 / lossy_mobile): the reattach supervisor (every 120 ms) treated a session whose
# FIRST AttachReq was still in flight as "detached" and sent epoch 2 meanwhile. The exit then rejected
# epoch 1 as stale and the client got SOCKS "connection refused" (curl rc=97). On loopback the ack
# returns in 1 ms so nothing shows; with ~150 ms between entry and exit roughly one request in six failed.
#
# Needs no root and no tc: delay/loss are produced by tests/harsh_proxy.py.
#   bash tests/latency_e2e.sh target/release/khaymali
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
B="$(readlink -f "${1:-$HERE/../target/release/khaymali}")"
PX="$HERE/harsh_proxy.py"; N="${N:-20}"
PASS=0; FAIL=0
ok(){ echo "  PASS: $1"; PASS=$((PASS+1)); }; bad(){ echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
T=$(mktemp -d); cd "$T" || exit 1; PIDS=""
cleanup(){ for p in $PIDS; do kill "$p" 2>/dev/null; done; rm -rf "$T"; }; trap cleanup EXIT
bg(){ "$@" & PIDS="$PIDS $!"; }
keys(){ local k; k=$("$B" keygen); eval "$1PK=$(echo "$k"|awk '/public/{print $2}') $1SK=$(echo "$k"|awk '/private/{print $2}')"; }
keys EX; keys EN; keys BR; CAMO=$("$B" secret)
mkdir www; echo DECOY-SITE > www/index.html
bg python3 -m http.server 8000 --bind 127.0.0.1 --directory www >/dev/null 2>&1
fetch(){ timeout 25 curl -s -m 20 --socks5-hostname 127.0.0.1:"$1" http://127.0.0.1:8000/index.html | grep -q DECOY-SITE; }
run_seq(){ local port=$1 n=$2 okc=0 i; for i in $(seq 1 "$n"); do fetch "$port" && okc=$((okc+1)); done; echo "$okc"; }

echo "== direct mode: entry -> [delay/loss proxy] -> exit"
KHAYMALI_KEY=$EXSK bg "$B" exit --listen 127.0.0.1:4443 --allow "$ENPK" --allow-private 2>exit1.log >/dev/null
bg python3 "$PX" 127.0.0.1:4453 127.0.0.1:4443 --delay 150 --jitter 50 2>/dev/null
bg python3 "$PX" 127.0.0.1:4454 127.0.0.1:4443 --delay 80 --jitter 40 --retx 0.08 2>/dev/null
sleep 1
KHAYMALI_KEY=$ENSK bg "$B" entry --socks 127.0.0.1:1081 --exit-pub "$EXPK" --exit 127.0.0.1:4453 --pool 4 2>entry1.log >/dev/null
KHAYMALI_KEY=$ENSK bg "$B" entry --socks 127.0.0.1:1082 --exit-pub "$EXPK" --exit 127.0.0.1:4454 --pool 4 2>entry2.log >/dev/null
sleep 4
r=$(run_seq 1081 "$N"); [ "$r" = "$N" ] && ok "latency 150ms +-50: $r/$N sequential requests" || bad "latency 150ms +-50: $r/$N"
r=$(run_seq 1082 "$N"); [ "$r" = "$N" ] && ok "delay 80ms + 8% loss stalls: $r/$N sequential requests" || bad "delay 80ms + 8% loss: $r/$N"
grep -q "attach rejected" exit1.log && bad "exit rejected a resume attach: $(grep -m1 'attach rejected' exit1.log)" || ok "exit rejected no resume attach"

echo "== bridge + camouflage over impaired hops"
KHAYMALI_KEY=$EXSK bg "$B" exit --listen 127.0.0.1:4463 --allow "$ENPK" --allow-private --camo-secret "$CAMO" --camo-fallback 127.0.0.1:8000 2>exit2.log >/dev/null
KHAYMALI_KEY=$ENSK bg "$B" entry --socks 127.0.0.1:1083 --exit-pub "$EXPK" --bridge-listen 127.0.0.1:4464 --allow-bridge "$BRPK" --pool 4 2>entry3.log >/dev/null
bg python3 "$PX" 127.0.0.1:4474 127.0.0.1:4464 --delay 80 --jitter 40 --retx 0.08 2>/dev/null
bg python3 "$PX" 127.0.0.1:4473 127.0.0.1:4463 --delay 80 --jitter 40 --retx 0.08 2>/dev/null
sleep 1
KHAYMALI_KEY=$BRSK bg "$B" bridge --entry 127.0.0.1:4474 --entry-pub "$ENPK" --exit 127.0.0.1:4473 --camo-secret "$CAMO" --camo-sni decoy.test --pool 4 2>bridge.log >/dev/null
up=0; for _ in $(seq 1 120); do fetch 1083 && { up=1; break; }; sleep 0.5; done
[ "$up" = 1 ] && ok "bridge came up over impaired hops" || bad "bridge never came up"
r=$(run_seq 1083 15); [ "$r" = 15 ] && ok "bridge: $r/15 sequential requests" || bad "bridge: $r/15 sequential requests"
grep -q "attach rejected" exit2.log && bad "exit rejected a resume attach (bridge): $(grep -m1 'attach rejected' exit2.log)" || ok "exit rejected no resume attach (bridge)"

echo; echo "latency e2e: $PASS passed, $FAIL failed"; [ "$FAIL" = 0 ]
