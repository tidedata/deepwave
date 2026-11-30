#!/usr/bin/env bash
# Prints src/validator/checkpoints/fork_dump_vectors.zig: the texts sui-core 1.84 writes on a
# checkpoint fork, from Mysten's own code paths with fixed inputs: diagnose_split_brain's
# checkpoint_fork_dump.txt body (header with a fixed SystemTime, two sections), the Debug forms it
# diffs (summary with end-of-epoch data, contents V1 and V2 with signatures) and diffy create_patch
# outputs. Fixed bytes only; never talks to a network.
#
#   SUI_SRC=~/src/sui-1.84 OUT=/tmp/fork_dump_vectors.zig ./run.sh
#
# Works on a git worktree of $SUI_SRC (the checkout stays clean); the test module is a child of
# sui-core's lib.rs so it reaches diffy and sui-types exactly as checkpoints/mod.rs does.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
SUI_SRC="${SUI_SRC:-$HOME/src/sui-1.84}"
OUT="${OUT:?set OUT to the Zig file to write}"
mkdir -p "$(dirname "$OUT")"
WORK="${WORK:-$(mktemp -d "${TMPDIR:-/tmp}/zui-fork-dump.XXXXXX")}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/zui/target-swarm}"

git -C "$SUI_SRC" worktree add --detach "$WORK/sui" HEAD >/dev/null
trap 'git -C "$SUI_SRC" worktree remove --force "$WORK/sui" >/dev/null 2>&1 || true' EXIT
cp "$here/zui_fork_dump.rs" "$WORK/sui/crates/sui-core/src/zui_fork_dump.rs"
printf '\n#[cfg(test)]\n#[path = "zui_fork_dump.rs"]\nmod zui_fork_dump;\n' >> "$WORK/sui/crates/sui-core/src/lib.rs"
( cd "$WORK/sui" && ZUI_VECTORS_OUT="$OUT" cargo test -p sui-core --lib zui_fork_dump -- --nocapture --test-threads=1 )
test -s "$OUT" && echo "wrote $OUT ($(wc -l < "$OUT") lines)"
