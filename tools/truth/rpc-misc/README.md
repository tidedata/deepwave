# rpc-misc

Expected values for deepwave's RPC tests, made by Mysten's own code at mainnet-v1.86.1 (`tools/setup-sui.sh`
links that tree as `tools/sui`). Every command prints to stdout unless it says otherwise.

| command | what runs | file |
|---|---|---|
| `effects` | `rpc_proto_conversions`: `TransactionEffects` (V2) to proto, with every accumulator write value, every unchanged consensus object kind and the 1.86 error kinds | `src/serve/vectors/effects-1.86.1.txt` |
| `protocol-config <version>` | `get_epoch.rs` `protocol_config_to_proto` of mainnet's config (binary) | `src/serve/vectors/protocfg/mainnet-<version>-sui-node-1.86.1.bin` |
| `reflection <dir>` | tonic-reflection over sui-rpc's descriptors; rewrites the `.body` files of `<dir>` in place | `src/serve/h2/vectors/refl/` |
| `verifysig <pinned-proofs.json>` | `VerifySignature` of zkLogin signatures: the epoch rules and the dev keys, over pinned fastcrypto and sui-crypto test proofs | `src/serve/vectors/verifysig-zklogin-1.86.1.txt` |
| `layout-limits` | `sui-package-resolver` over framework snapshot 146: whether a type's layout resolves under the RPC's limits, and the smallest value of each limit it resolves with | `src/rpc_exec/vectors/layout-limits-1.86.1.txt` |

```
cargo build --release
target/release/zui-rpc-misc-truth effects
```

`Cargo.lock` is the tree's own lock with this crate added: newer versions of some of its
dependencies do not build.
