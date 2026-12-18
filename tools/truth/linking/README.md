# zui-truth-linking

Transactions whose packages do or do not link together, through Mysten's executor: what
move-vm-runtime `verify_linkage_and_cyclic_checks` decides for a transaction's linkage (execution
version 5: InvalidLinkage at no command) and for a package being published. Needs the
mainnet-v1.86.1 tree at `tools/sui`.

```
source tools/env.sh
cargo build --release --manifest-path tools/truth/linking/Cargo.toml
$CARGO_TARGET_DIR/release/zui-truth-linking | zstd -19 -o src/exec/testdata/linking.jsonl.zst
```

Everything is synthetic: one sender, one gas coin, and small hand-made packages that the tool
publishes and upgrades first through the same executor. System packages come from framework
snapshot 146 as `Object::new_system_package(modules, 1, deps, genesis marker)` and are not written
to the file. Each line is in the format of `zui-truth-exec synth`.
