# zui-truth-exec

Ground truth for the exec lane, computed by Mysten's code at mainnet-v1.83.1 (`sui-core`,
`sui-types`, `sui-protocol-config` from the `tools/sui` tree, fastcrypto `da61cd4`). The tool
never re-implements what it checks.

```
source tools/env.sh
(cd tools/truth/exec && cargo build --release)          # first build ~4 min (sui-core), shared target dir
T=$CARGO_TARGET_DIR/release/zui-truth-exec
$T state-hash $ZUI_CORPUS $ZUI_CORPUS/vectors/exec-state-hash/truth.jsonl.zst   # ~12 s on 16 threads
$T state-hash-history $ZUI_CORPUS $ZUI_CORPUS/vectors/exec-state-hash/history.jsonl.zst  # ~2 s
$T packages $ZUI_CORPUS <archive gRPC url>                # packages/ part (non-system packages + linkage closure)
$T objects $ZUI_CORPUS <archive gRPC url> $ZUI_CORPUS/vectors/exec-replay/objects.bin.zst  # inputs outside the corpus
$T bench state-hash --iters N --list <file>             # harness baseline
$T bench exec --iters N --list <file>                   # harness baseline
$T funds-sched $ZUI_CORPUS ../../../src/validator/run/testdata/funds_sched.jsonl
$T synth-conservation $ZUI_CORPUS ../../../src/exec/testdata/conservation.jsonl
$T exec-time-obs ../../../src/validator/authority/testdata/exec_time_obs.jsonl
```

`exec-time-obs` (src/exec_time, consumed by src/validator/authority/exec_time_vectors_test.zig):
sui-core's `ExecutionTimeObserver` compiled from its own source (execution_time_estimator.rs
included unmodified; the epoch store and SubmitToConsensus it names are shims, the metrics are
sui-core's) and driven under tokio's paused clock through scripted clock advances, indebted-object
updates and `record_local_observations_timing` calls. One line per scenario (config, every
operation, and after each record the shared observation: generation minus the first, BCS keys,
durations in ns, or null). Variants cover the utilization threshold, diff threshold, min interval,
gas-price weighting, target utilization, LRU eviction and a rate-limit burst (governor's clock is
real time: that case checks the burst count, and the tool asserts it ran in under a second).

`funds-sched` (src/funds.rs, consumed by the deepwave `validator-funds` suite): certified transactions
with funds withdrawals decided by sui-core's own funds withdraw scheduler (its sources compiled in,
src/execution_scheduler) and executed by sui-execution with the scheduler's early error; the
object-withdrawal scenarios call `move/vault` (`balance::withdraw_funds_from_object`), built in-process by Mysten's
`sui_move_build::BuildConfig::new_for_testing()` and published by the tool at 0x7a, with sui-core's `UnsettledObjectWithdrawals`
recording each successful execution as `AuthorityState::execute_certificate` does.

## state-hash (`vectors/exec-state-hash/truth.jsonl.zst`)

One line per corpus checkpoint, in sequence order:

```
{"seq":N,"epoch":E,"pv":P,"path":"v1"|"v2"|"v3","txs":T,"acc":hex32|null,"digest":hex32|null,
 "lookups":["<id hex>:<version>",...],"missing":["<id hex>:<version>",...]}
```

- `acc` is `bcs::to_bytes` of the `GlobalStateHash` returned by
  `sui_core::global_state_hasher::accumulate_effects(store, effects, ProtocolConfig(P, Mainnet))`
  over the checkpoint's effects; `digest` is `acc.digest()` (SHA-256 of the point).
- `path` is the branch `accumulate_effects` takes: `v3` = `enable_effects_v2`, `v2` =
  `simplified_unwrap_then_delete`, else `v1`.
- The store holds exactly the checkpoint's input and output objects (all transactions), keyed by
  (id, version). `missing` lists the keys Rust asked for that it does not hold (sorted); Rust then
  panics and `acc`/`digest` are null. On corpus v1 no checkpoint has missing keys.
- `lookups` lists every `get_object_ref_prior_to_key_deprecated(id, version)` call (sorted). That
  call reads history outside the checkpoint (the wrapped tombstone of an object unwrapped in the
  v1 path); the store answers `None`, so `acc` is the checkpoint-local accumulator. 30 checkpoints
  on corpus v1 make such lookups (all before protocol `simplified_unwrap_then_delete`).

## state-hash-history (`vectors/exec-state-hash/history.jsonl.zst`)

The v1-path history lookups answered `Some(ref)`. For each of the 30 corpus checkpoints whose
v1 accumulation makes lookups, for each answer source and each protocol version, one line:

```
{"seq":N,"answers":"wrapped"|"plain"|"corpus","pv":P,"fixed":bool,
 "history":["<key id>:<key ver>:<id>:<ver>:<digest>" | "<key id>:<key ver>:none",...],
 "acc":hex32|null,"digest":hex32|null}
```

- `wrapped`: every lookup answers `(id, key version - 1, OBJECT_DIGEST_WRAPPED)`.
- `plain`: every lookup answers `(id, key version - 1, [0x11; 32])`, a live-object digest.
- `corpus`: the newest ref of the id below the key version that any corpus effects name
  (written, wrapped, deleted, unwrapped-then-deleted), else `None`. On corpus v1 none exists, so
  these lines equal the `None` answers.
- `pv` is the epoch's own version (`loaded_child_objects_fixed` on) and 2 (flag off, still the
  v1 path). `fixed` is the flag. Rust's `assert!(!fixed || digest.is_wrapped())` panics on
  `plain` at the epoch's version: `acc` is null (30 lines).
- 180 lines; deepwave finishes each lookup with `state_hash.applyHistory` using the same answers.

## deny-order (`src/exec/testdata/deny_order.jsonl`, in the repository)

`$T deny-order $ZUI_CORPUS <out.jsonl>`: coin deny list v2 vectors that carry the executor's
store reads in call order. Every object is synthetic (a sender, its gas coin, `Coin<T>` objects
whose `T` is a struct of a system package, the 0x403 per-type config fields and their
`Setting<bool>` fields); the corpus gives only the system packages of the newest epoch in
`epochs.jsonl`. Each line is one coin-only programmable transaction run by
`sui_execution::executor`:

```
{"name","pv","epoch","rgp","start_ms","tx":hex,"objects":[hex Object],"system":[{"seq","epoch"}],
 "latest":[hex Object],"reads":[{"id":hex,"hit":bool,"what":label}],"status":Debug,"effects":hex,
 "written":[hex Object]}
```

- `reads` is every `ObjectStore::get_object` call on the backing store, in call order, with
  whether the store held the object: the reads of `check_coin_deny_list_v2_during_execution`
  (the tool fails on any other call).
- `latest` is the deny-list state the store held; `system` names the corpus checkpoints that
  wrote the system packages the executor loaded.
- Cases: two coin types (the first denied or paused, the second, both), a type without a config
  object, the global pause and the sender against the recipient by epoch (in force, from the
  next epoch, lifted from the next epoch), and a budget that runs out at `charge_coin_transfers`
  (the smallest budget that reaches the check) or one gas unit earlier.

deepwave's unit tests replay the file through the coin executor and the Move-call executor
(`src/exec/ptb/deny_order_vectors.zig`).

## txn-dump (`src/exec/testdata/coin_regulation.jsonl.zst`, in the repository)

`txn-dump/run.sh <work dir> <out.jsonl> <test dir>...`: Mysten's transactional tests
(`crates/sui-adapter-transactional-tests/tests/<test dir>`) run on a copy of the Sui tree whose
latest executor also writes each programmable transaction it executed, in the `synth` line format
plus `"chain":"unknown"` and `"builtin":true` (system packages are the built-in framework of `pv`
and are left out). `ZUI_DUMP_PV=<n>` runs the tests at an older protocol version. Needs a tree
with protocol 146 (1.86).

## synth-conservation (`src/exec/testdata/conservation.jsonl`, in the repository)

`$T synth-conservation $ZUI_CORPUS <out.jsonl>`: the post-execution SUI conservation check
(`InvariantChecker::check_conservation_invariants`: `check_sui_conserved` under
`simple_conservation_checks`, then `check_address_balance_changes`) as Mysten's executor runs it
(docs/PARITY.md G33). No Move transaction violates conservation (the check guards against
executor bugs), and Mysten's source is not patched: each failing vector hands
`execute_transaction_to_effects` a `SuiGasStatus` on which the tool already called
`track_storage_mutation(phantom id, size, rebate)` (public API). The phantom rebate (or storage
cost) reaches the summary and no object's storage rebate field matches it, so the check fails.
Same line format as `synth-limits` plus `"inject":{"size","rebate"}` and `"panic"` (first line of
the message, no effects) when Rust panicked. Synthetic objects (sender 0x55.., sponsor 0x56..,
1000 SUI gas coins) at the newest corpus epoch and at protocol 137 (gas model 14, legacy):

- bump-only (gas model 15): a phantom rebate or cost on a coin transfer, two smashed gas coins,
  a Move call with an unused owned input and a read-only shared input, sponsored gas, gas from an
  address balance, and the gas coin sent to an address balance: `Outcome::BumpOnly`
  (InvariantViolation, zero gas summary, only the mutable inputs' versions bumped, no gas
  object). In `smash-oog-rebate` the phantom rebate pays for storage that would otherwise run
  out of gas, so it too ends in BumpOnly;
- a Move abort and an out-of-gas transaction with the phantom: `handle_error` resets the storage
  charges, the phantom with them, and the check passes;
- address-balance gas and the gas coin sent to an address balance with no injection: the
  address-balance change check over the gas charger's own events passes;
- legacy (protocol 137): `run_conservation_checks` drops the writes, charges again and re-checks
  against the first summary (still carrying the phantom): Rust panics ("SUI conservation fail in
  tx block"; also the two-coin case, which the phantom keeps from running out of gas). A failing
  transaction resets the phantom and passes, as above.

Consumed by `exec-move-synth` (src/exec/ptb/synth_suite.zig, Move-call executor with
`Inputs.inject_storage`): effects, events and written objects byte-equal; a Rust panic must be
an `.unsupported` naming SUI conservation.

## bench

`bench state-hash`: `accumulate_effects` per checkpoint on decoded effects with a prebuilt store
(decode and store building untimed), one thread, one warm-up pass, median of `--iters` passes,
unit `tx`.

`bench exec`: Mysten's executor (`sui_execution::executor(cfg, true)` then
`execute_transaction_to_effects`) on the coin PTBs and consensus commit prologues the deepwave
exec-replay bench selects. The store serves the checkpoint's input objects, the `packages/` part
and the system packages written by checkpoint 0 and each epoch's last checkpoint (the same
sources as `src/exec/packages.zig`). The warm-up pass prints any transaction whose effects differ
from the certified ones; one thread, median of `--iters` passes, unit `tx`.

## packages (`packages/<id hex>.obj`)

Every package id the corpus transactions name (inputs, MoveCall targets, type arguments), plus
the linkage closure, fetched as raw BCS `Object` from the archive gRPC endpoint and checked
against the reported digest. System packages are not fetched (they come from corpus writes).

## objects (`vectors/exec-replay/objects.bin.zst`)

Input objects the inputs diagnostic could not find in the corpus (shared and owned inputs at the
version the transaction read), fetched from the archive gRPC endpoint. Format: repeated
`u32 LE length` + BCS `Object`. The client decode limit is 256 MiB; each request retries up to 8
times.
