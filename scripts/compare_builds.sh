#!/usr/bin/env bash
# A/B comparison of two khaymali binaries under the harsh-network stress suite, with an A/A run
# so run-to-run noise is measured instead of guessed (roadmap sections 21 and rule 13).
#
# Order is ABBA (old, new, new, old) to cancel slow drift (thermal, cache, background load).
#
# Usage:
#   bash scripts/compare_builds.sh OLD_BIN NEW_BIN [OUT_DIR]
#   KHAYMALI_NLP_MODE=active bash scripts/compare_builds.sh old new /tmp/cmp-active
#
# Needs: python3 (same requirements as tests/stress_harsh.sh). No root required.
# Result: OUT_DIR/summary.txt plus the JSON reports. Exit code 1 if NEW is worse than OLD on the
# `clean` profile (ab_compare.py gate) in either ordered pair.
set -uo pipefail

OLD="${1:?usage: compare_builds.sh OLD_BIN NEW_BIN [OUT_DIR]}"
NEW="${2:?usage: compare_builds.sh OLD_BIN NEW_BIN [OUT_DIR]}"
OUT="${3:-/tmp/khaymali-compare}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="${KHAYMALI_NLP_MODE:-shadow}"

[ -x "$OLD" ] || { echo "old binary not executable: $OLD" >&2; exit 2; }
[ -x "$NEW" ] || { echo "new binary not executable: $NEW" >&2; exit 2; }
command -v python3 >/dev/null || { echo "need python3" >&2; exit 2; }
mkdir -p "$OUT"

run() {
  local name="$1" bin="$2"
  echo "=== run $name ($bin, NLP_MODE=$MODE) ==="
  OUT="$OUT/$name" KHAYMALI_NLP_MODE="$MODE" bash "$ROOT/tests/stress_harsh.sh" "$bin" \
    >"$OUT/$name.log" 2>&1 || echo "warning: $name exited non-zero, see $OUT/$name.log"
}

run old1 "$OLD"
run new1 "$NEW"
run new2 "$NEW"
run old2 "$OLD"

: >"$OUT/summary.txt"
rc=0
do_compare() {
  local label="$1" a="$2" b="$3" json="$4"
  {
    echo "##### $label  (A=$a  B=$b)"
    python3 "$ROOT/scripts/ab_compare.py" "$OUT/$a" "$OUT/$b" --json "$OUT/$json"
    echo "exit=$?"
    echo
  } 2>&1 | tee -a "$OUT/summary.txt"
}

do_compare "OLD vs NEW, first pair"  old1 new1 ab_old1_new1.json
do_compare "OLD vs NEW, second pair" old2 new2 ab_old2_new2.json
do_compare "A/A noise floor (OLD vs OLD)" old1 old2 aa_old.json
do_compare "A/A noise floor (NEW vs NEW)" new1 new2 aa_new.json

# Gate: NEW must not be worse than OLD on `clean` in either pair.
for pair in "old1 new1" "old2 new2"; do
  set -- $pair
  python3 "$ROOT/scripts/ab_compare.py" "$OUT/$1" "$OUT/$2" >/dev/null 2>&1 || rc=1
done

echo "summary: $OUT/summary.txt (gate rc=$rc)"
echo "Read the A/A blocks first: any A/B difference smaller than the A/A difference is noise."
exit $rc
