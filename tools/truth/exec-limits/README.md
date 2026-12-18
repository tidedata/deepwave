# zui-truth-exec-limits

Vectors for rules of the static PTB executor that the corpus does not reach, each run by Mysten's
executor at protocol 142 (execution version 4) and 145 (execution version 5), the reservation
budgets also at 137; see `src/main.rs`.
Built against mainnet-v1.86.1 (`tools/sui`). Move package: `move/typelim`.

```
source tools/env.sh
(cd tools/truth/exec-limits && cargo build --release)
$CARGO_TARGET_DIR/release/zui-truth-exec-limits $ZUI_CORPUS <out dir>
```

Consumed by `src/exec/ptb/exec_limits_test.zig` (`src/exec/testdata/exec_limits.jsonl.zst`,
`devinspect_uids.jsonl`).
