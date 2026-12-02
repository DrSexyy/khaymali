#!/usr/bin/env bash
# Builds the three LTO variants (roadmap section 27) and records build time and binary size.
# Runtime CPU/throughput must then be compared with scripts/compare_builds.sh on the three binaries.
#
# Usage: bash scripts/build_lto_profiles.sh [OUT_DIR]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-/tmp/khaymali-lto}"
mkdir -p "$OUT"
cd "$ROOT"
CSV="$OUT/lto_report.csv"
echo "profile,build_seconds,binary_bytes" >"$CSV"
for p in release release-thin release-nolto; do
  echo "=== building profile $p ==="
  start=$(date +%s)
  cargo build --locked --profile "$p"
  end=$(date +%s)
  # the built-in `release` profile writes to target/release, custom profiles to target/<name>
  bin="target/$p/khaymali"
  [ -x "$bin" ] || { echo "binary not found: $bin" >&2; exit 1; }
  cp "$bin" "$OUT/khaymali-$p"
  echo "$p,$((end - start)),$(stat -c %s "$OUT/khaymali-$p")" | tee -a "$CSV"
done
echo "binaries and $CSV are in $OUT"
