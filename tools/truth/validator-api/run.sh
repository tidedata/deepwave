#!/usr/bin/env bash
# Validator API vectors (PARITY.md G25-G27) from Mysten's AuthorityServer at both releases:
#   tools/truth/validator-api/run.sh [OUT]      default src/validator/api/testdata
# writes OUT/valapi-v141.txt.zst (mainnet-v1.83.1) and OUT/valapi-v142.txt.zst (1.84 release).
# tools/sui is pointed at each tree in turn and restored to the 1.83.1 pin at the end; the 1.84
# build has its own target dir so the 1.83.1 binaries in the shared one stay.
#   SUI184 (default /data/parity-src/v184), SUI1831 (default /data/sui-1.83.1)
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
source "$ROOT/tools/env.sh"
OUT="${1:-$ROOT/src/validator/api/testdata}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
SUI184=${SUI184:-/data/parity-src/v184}
SUI1831=${SUI1831:-/data/sui-1.83.1}
T184=${T184:-$ZUI_CACHE/target-pa-g4-184}
trap 'ln -sfn "$SUI1831" "$ROOT/tools/sui"' EXIT
cd "$HERE"
ln -sfn "$SUI1831" "$ROOT/tools/sui"
cargo build --release 2>&1 | grep -v "^ *Compiling" | tail -40
"$CARGO_TARGET_DIR/release/zui-truth-valapi" "$OUT/valapi-v141.txt.zst"
ln -sfn "$SUI184" "$ROOT/tools/sui"
# the 1.84 tree pins its own fastcrypto and friends: resolve against its lock file
cp Cargo.lock Cargo.lock.1831
cp "$SUI184/Cargo.lock" Cargo.lock
CARGO_TARGET_DIR="$T184" cargo build --release 2>&1 | grep -v "^ *Compiling" | tail -40
mv Cargo.lock.1831 Cargo.lock
"$T184/release/zui-truth-valapi" "$OUT/valapi-v142.txt.zst"
ls -la "$OUT"/valapi-*
