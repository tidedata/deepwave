# zui-truth-pre-exec

Vectors for what a transaction owes before its commands run (sui-types `gas/pre_execution.rs`)
and for the type instantiation charge seen through whole transactions. Needs the mainnet-v1.86.1
tree at `tools/sui`.

```
source tools/env.sh
cargo build --release --manifest-path tools/truth/pre-exec/Cargo.toml
$CARGO_TARGET_DIR/release/zui-truth-pre-exec > src/exec/testdata/pre_exec.jsonl
```

Every transaction is synthetic: one sender, one gas coin, shared `0x2::table::Table<address, bool>`
objects at the ids the charge names, and the package of `../move-vm/synth/ti` published by the
first vector of each version. System packages come from framework snapshot 146 as
`Object::new_system_package(modules, 1, deps, genesis marker)` and are not written to the file.

Each line is in the format of `zui-truth-exec synth`, plus `"signing"`: null when
`sui_transaction_checks::check_transaction_input` accepts the transaction, else the error's
Display text. Rejected transactions are still executed, as a certificate would be.
