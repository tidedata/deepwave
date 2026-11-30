#!/usr/bin/env bash
# PARITY G32 vectors (genesis, safe mode, new system package with init) at both releases into
# src/exec/testdata/epoch_vectors.jsonl.zst: protocol 141 from mainnet-v1.83.1 (tools/sui), then
# 142 from 1.84 (SUI184, default /data/parity-src/v184; its own target dir, T184). tools/sui is
# restored to the 1.83.1 pin at the end.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
source "$ROOT/tools/env.sh"
SUI184=${SUI184:-/data/parity-src/v184}
SUI1831=${SUI1831:-/data/sui-1.83.1}
T184=${T184:-$ZUI_CACHE/target-pa-g4-184}
OUT="$ROOT/src/exec/testdata/epoch_vectors.jsonl.zst"
tmp=$(mktemp -d)
cp "$HERE/Cargo.lock" "$tmp/Cargo.lock"
# the 1.84 build re-resolves the lock file: the committed one is 1.83.1's
trap 'ln -sfn "$SUI1831" "$ROOT/tools/sui"; cp "$tmp/Cargo.lock" "$HERE/Cargo.lock"; rm -rf "$tmp"' EXIT
cd "$HERE"
ln -sfn "$SUI1831" "$ROOT/tools/sui"
cargo build --release 2>&1 | grep -E "^(error|warning: unused)" || true
ZUI_SUI_SRC="$SUI1831" "$CARGO_TARGET_DIR/release/zui-truth-exec-system" epoch-vectors "$tmp/141.jsonl"
ln -sfn "$SUI184" "$ROOT/tools/sui"
CARGO_TARGET_DIR="$T184" cargo build --release 2>&1 | grep -E "^(error|warning: unused)" || true
ZUI_SETTLE_PV=142 ZUI_SUI_SRC="$SUI184" "$T184/release/zui-truth-exec-system" epoch-vectors "$tmp/142.jsonl"
cat "$tmp/141.jsonl" "$tmp/142.jsonl" | zstd -19 -q -f -o "$OUT"
ls -la "$OUT"
