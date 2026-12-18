# zui-truth-move-vm

Ground truth for the move-vm lane's suites, `move-vm-gas`, `move-vm-trace`, `move-vm-load` and `move-vm-arena`. It runs Mysten's
mainnet-v1.83.1 `move-vm-runtime` (the `latest` execution, built by
`sui_adapter_latest::adapter::new_move_runtime` with Sui natives and VM config), metered by
`SuiGasMeter` over `GasStatus` and traced by `move-trace-format`.

```
source tools/env.sh
cargo build --release --manifest-path tools/truth/move-vm/Cargo.toml
$CARGO_TARGET_DIR/release/zui-truth-move-vm build $ZUI_CORPUS $ZUI_CORPUS/vectors
$CARGO_TARGET_DIR/release/zui-truth-move-vm run $ZUI_CORPUS/vectors <id>        # one call: truth + trace
$CARGO_TARGET_DIR/release/zui-truth-move-vm bench call|instr --iters N --list <file>
$CARGO_TARGET_DIR/release/zui-truth-move-vm cut v0|v1|v2|v3 <pv> $ZUI_CORPUS/vectors  # older execution cut
$CARGO_TARGET_DIR/release/zui-truth-move-vm arena corpus|synth $ZUI_CORPUS $ZUI_CORPUS/vectors  # JIT package arena
$CARGO_TARGET_DIR/release/zui-truth-move-vm arena bump $ZUI_CORPUS/vectors/move-vm-arena/bump.jsonl 3000
$CARGO_TARGET_DIR/release/zui-truth-move-vm build-v142|build-v145|build-v147 $ZUI_CORPUS $ZUI_CORPUS/vectors  # one later protocol version
$CARGO_TARGET_DIR/release/zui-truth-move-vm arena v5 $ZUI_CORPUS/vectors  # execution version 5's arena, and type layouts (a 1.86 tree)
```

`build` needs `ZUI_SUI_SRC` (the 1.83.1 tree), which is used for the framework snapshot 140.

## Inputs

- Package objects found in `$ZUI_CORPUS/chk/*.chk`. System packages are skipped: the snapshot is
  used for them instead.
- Framework snapshot 140: 0x1, 0x2, 0x3, 0xb and 0xdee9.
- The synthetic packages in `synth/out/`, built from `synth/` by `synth/build.sh`, which needs
  the `sui` CLI. They are published with `MovePackage::new_initial` and `new_upgraded` at
  protocol 141:
  - `zvm` at 0x5a7e..01.
  - `zvm2`, an upgrade of `zvm` stored at 0x5a7e..02, which adds `up`.
  - `zdep` at 0x5a7e..03, linked to zvm2.

  Every jump table of `zvm::mis` is rotated by one after compiling, so its variant unpacks meet
  the wrong tag.

## Later protocol versions

`build-v142` (a 1.84 tree, `--features sui_184`), `build-v145` (a 1.85 tree, `--features sui_185`,
or a 1.86 one: the same vectors) and `build-v147` (a 1.86 tree, `--features sui_186`) make the
same calls at that version only, over framework snapshot 142, 144 and 146. They
write `packages.bin`, `calls.jsonl`, `natives.txt` and `trace/` under `move-vm-gas/v<pv>` and
`move-vm-trace/v<pv>`, which the gas, trace, aot and diff suites also read. `build-v145` and
`build-v147` add `zti` at 0x5a7e..0a, whose functions instantiate types up to the 128-node limit
and past it: the checks of execution version 5, and from 147 the type instantiation charge
(`type_instantiation_charge_threshold`). `build-v145` also calls it with random deep type
arguments, and adds the packages of `src/nest.rs` at 0x5a7e..10 and up: datatypes that hold
16,384 others and more, the capacity of a VM's size formula cache.

From 1.85 the object runtime refuses a dynamic field operation whose parent it never saw. These
calls have no input objects, so each parent it names is recorded as a synthetic one and the call
runs again.

## vectors/move-vm-gas/packages.bin

Little-endian.

- Header: `"ZUIMVPK1"`, then `u32 count`.
- Then, per package:
  - `version_id[32] original_id[32] u64 version`
  - `u32 n` x (`original[32] version_id[32]`): the linkage table, the package itself included.
  - `u32 n` x (`u32 len module, u32 len name, defining_id[32]`): the type origins.
  - `u32 n` x (`u32 len name, u32 len bytes`): the modules.

## vectors/move-vm-gas/calls.jsonl

One call per line. The truth comes from one `execute_function_bypass_visibility` at gas price 1.

```
{"id", "pv", "gm", "root": <version id hex>, "module": "<original id hex>::<name>", "fn", "fdef",
 "tys": [<display>], "tys_bcs": [<TypeTag BCS hex, defining ids>],
 "args": [["val"|"ref"|"mut", <BCS hex>]], "arg_tys": [<TypeTag hex>], "ret_tys": [<TypeTag hex>],
 "ret_kinds": ["val"|"ref"|"mut"], "budget": <gas units>,
 "truth": {"gas_left": <internal units>, "used": <gas units>, "ins", "hwm_h", "hwm_s", "cur_h", "cur_s",
           "natives", "st": "ok"|"err", "ret": [<hex>], "mut": [[<arg index>, <hex>]],
           "err": {"major", "sub", "loc": "module:<original id>::<name>"|"undefined", "off": [[fdef, pc]]},
           "rt": {"ok": {"writes": [[id, owner bcs, struct tag bcs, value bcs]], "events": [[struct tag bcs, value bcs]],
                         "acc": [[accumulator id, action, address, type bcs, kind, n]], "loaded": [[id, version, modified]],
                         "created": [id], "deleted": [id], "settle": [input sui, output sui]}}
                 | {"err": "<ExecutionErrorKind>"}}}
```

`ret_tys` holds the referent's tag for a returned reference, and `ret` its bytes (read through the
reference after the call). `rt` is `ObjectRuntime::finish` after the call, whatever its status, in
the sui-natives truth tool's format (all hex).

Draws:
- Corpus functions get 3 draws at protocol 141 and one at 119, 123, 124 or 137.
- Synthetic functions get 15 draws spread over all five versions.
- Each successful call is repeated with budgets of used/2 units, its whole used units, and 0 for every tenth call.
- Identical calls are kept once.

## vectors/move-vm-trace

`calls.jsonl` has the same lines, restricted to the traced calls. `trace/<id>.json.zst` is that
call's `MoveTrace` in its compressed JSON form. A call is traced only if it runs at most 20,000
instructions.

## vectors/move-vm-load

`packages.bin` (same format as above) holds every package the build saw, closed linkage or not.
`items.jsonl` has one line per package: `{"root": hex, "pv": 141, "src": "corpus"|"framework"|"synth",
"truth": {"st": "ok"} | {"st": "err", "err": {"major", "sub", "loc", "off"}}}`, where the truth is
`make_vm` over the root's linkage table with every package in the store (`loc` is `undefined`,
`package:<hex>` or `module:<hex>::<name>`; `off` is `[[fdef, offset], ...]`). Set `ZUI_TRUTH_DEBUG=1`
to print the original error under `expect_no_verification_errors`.

Calls (gas and trace) run with sui-adapter's `new_native_extensions` and the sui-natives DEFAULT_CTX
transaction context. The natives deepwave implements are parsed from `src/natives/table.zig` when the tool
is built (`include_str!`, so the list cannot go stale) and written to `vectors/move-vm-gas/natives.txt`
(sorted `addr::module::func` lines); functions reaching any other native are skipped. The deepwave suites
refuse vectors whose `natives.txt` differs from the table they run.

## vectors/move-vm-arena

Protocol 136+ sets `package_arena_size_in_bytes = Some(10_000_000)` (G35). The JIT translates
each package into a bumpalo `Bump` with that allocation limit, and any failed allocation is
PACKAGE_ARENA_LIMIT_REACHED. Publish runs this translation (`jit_package_for_publish`), so the
limit decides which packages can be published. `src/arena.rs` measures it through
`MoveRuntime::resolve_and_cache_package`, using a fresh runtime for each package and limit and
reading `allocated_bytes` from `get_telemetry_report().total_arena_size`.

- `arena corpus` covers every framework snapshot package and every package object in `chk/` and
  `packages/*.obj` (system ids skipped). Each one is run at the real limit, with no limit, and at
  test limits from 448 to 9,000,000 bytes, keeping only limits up to 4x its unlimited arena.
  `packages.bin` uses the move-vm-gas format. `arena.jsonl` has one line per run:
  `{"i", "id", "src", "bytes", "limit" (null = none), "st": "ok"|"arena"|"err:<major>", "ab"}`.
- `arena synth` builds adversarial packages, runs each one through the full protocol-141 publish
  path, and records the verdict, then the arena at the real limit and with no limit. The publish
  path is: tx size, signing-metered verifier, `MovePackage::new_initial` with the 100 KB cap,
  `validate_package`, and the Sui verifier. Files are `synth.bin` and `synth.jsonl`:
  `{"name", "publish", "i", "bytes", "st", "ab", "st_inf", "ab_inf"}`.
- `arena bump` writes random allocation sequences (`[align, size]`) run on
  `ArenaBuilder::new_bounded` at 16 limits, with the `allocated_bytes` after each op (-1 = refused).

Measured at protocol 141 on 2026-11-17 (corpus 8,539 packages, 68,369 runs, 18 s):
- No corpus package comes close to the limit. All 8,539 load at 10 MB. The largest unlimited
  arena is 4,192,960 bytes (`2271fa60..`, 98,409 module bytes).
- The limit can be reached with packages that pass every other publish check. A function's
  parameter types are translated once per function, so one shared signature of 128
  `vector^77<u8>` parameters costs 479,232 arena bytes per function for 2 bytes of handle. That
  stays inside the verifier's 10,000 weighted nodes per function and 500,000 per module.
  `sig/k20/p128/n78` (20 such functions, 10,386 bytes) gets PACKAGE_ARENA_LIMIT_REACHED at
  publish, and 16,775,744 bytes with no limit. The edge is `edge/k19/p128/n78/last54`, which
  publishes with 9,996,672 bytes, while `last55` is refused. Across all 409 synth cases, 108
  publish, 291 are refused by the arena, and 10 fail other checks.
- Bytecode alone peaks at 483,712 bytes (larger bodies hit VALUE_STACK_PUSH_OVERFLOW or the
  100 KB cap). Constants alone peak at 7,201,088 bytes (`vector<vector<u8>>` of 50,000 to 90,000
  empties). Neither reaches the limit alone.

deepwave models this in `src/move/vm/arena.zig`, which reproduces the allocation order, Rust layouts
and bumpalo chunk growth to the byte. The `move-vm-arena` suite checks every line above.

### arena v5

Protocol 143 (execution version 5) sets the limit to 20,000,000, and that JIT fills the arena
differently: types and vtable keys are interned per package, and every parameter, local and field
is a 184-byte `SizedArenaType` with a size formula. `arena v5` (a 1.86 tree and `--features
sui_186`; `ZUI_SUI_SRC` for framework snapshot 146) measures it at protocol 147 and writes
`move-vm-arena/v5`, in the formats above:

- `arena.jsonl`: the packages of `../packages.bin` at the limit, with none, and at smaller limits.
- `synth.bin`, `synth.jsonl`: the framework snapshot, cases from `arena synth`, and packages
  around 20 MB through the protocol 147 publish path.
- `rand.bin`, `rand.jsonl`: 3,000 packages of random modules (structs, enums, generics, every
  instantiation table, constants, calls and types across modules and packages), each with no
  limit and at four random ones.
- `layout.bin`, `layout.jsonl` (also `arena layouts <out dir>`): for types over 1,500 random
  packages, whether `runtime_type_layout` and `annotated_type_layout` succeed at protocol 147
  ("v5", "v5a") and at 142 on the version 4 cut ("v4", "v4a"): "ok" or the major status. The type
  arguments put many substituted field types around 128 nodes.

Measured on 2026-12-16:
- All 8,539 corpus packages load at 20 MB; the largest arena is 4,192,960 bytes.
- `sig/k20/p128/n78`, refused in version 4, takes 762,944 bytes. The limit is reached with slots
  instead: 418 functions of 128 `u8` parameters and 127 `u8` locals (12,056 bytes of modules)
  publish at 19,996,224 bytes, and 419 are refused.
- Of 17,136 types, 12,968 have a layout in both versions, 42 only in version 5 (version 4 also
  counts the parameter each argument replaces), and 4,126 in neither.
- A module with nothing to translate takes 0 or 448 bytes: the empty constant table asks for a
  16-aligned address, and whether bumpalo's static empty chunk has one depends on the build. The
  suite allows both.

## bench

`bench call|instr` times every protocol-141 call that has the default budget, on one thread;
`call-interp`/`instr-interp` keep the calls whose truth has `natives == 0`, `call-native`/`instr-native`
the others. It
reports the median of N passes per call or per executed instruction, as CONTRACTS.md section 7
describes.

## cut: older execution cuts

`cut <vN> <pv> <vectors>` (src/cut.rs) re-runs the move-vm-gas calls that have protocol 141 and the
default budget (each distinct call once) on one of Mysten's older cuts: `move-vm-runtime-vN` and
`move-vm-types-vN` with `sui-adapter-vN` and `sui-move-natives-vN`, all four linked into this binary.
The VM is the cut's `new_move_vm` (with that cut's `all_natives`), one per call, run through a session
whose resolver relocates by the root's linkage table; gas is the cut's `SuiGasMeter` over
`GasStatus` with `cost_table_for_version(gas_model_version)` at protocol `pv`, mainnet. Used so far:
v0 at 17, v1 at 30, v2 at 37, v3 at 103. Needs `ZUI_SUI_SRC`.

The system packages 0x1, 0x2, 0x3, 0xb and 0xdee9 are replaced by the framework snapshot with the
largest number at or below `pv`; a system package that snapshot lacks (0xb before 103) is absent.

- `move-vm-gas/cuts/<vN>/packages.bin`: only those snapshot packages (ZUIMVPK1). Overlay them on
  `move-vm-gas/packages.bin` by version id, after removing every system package from it.
- `move-vm-gas/cuts/<vN>/calls.jsonl`: the same line format, with the source call's `id`, `pv` and
  `gm` of the cut, `fdef` in the old module, and a `TxContext` argument replaced by the bytes the
  adapter passes (`to_bcs_legacy_context` of the DEFAULT_CTX).
- `move-vm-trace/cuts/v3/{calls.jsonl,trace/<id>.json.zst}`: as the latest trace suite, for the
  calls in that suite that run at most 20,000 instructions. Only v3 has a move-trace-format tracer,
  so v0..v2 have no trace vectors. A call whose v3 trace fails (tracer assertion, a recorded
  "TRACING ERROR", or a crash; traces run in a `cut-trace` child process) keeps only its gas vector.

A call the cut cannot reach is dropped and counted by reason: its package or module is absent from
the old framework, the function is missing or reaches a native deepwave lacks, `load_type` or
`load_function` fails (binary format version, linking, verification), its signature or an argument
layout changed, or a native panics on it. Execution errors stay as `err` truth.

`rt` differences: `acc` is `[]` and `settle` is `[0, 0]` before v3. v0's `ObjectRuntime::finish`
reports write kinds instead of id sets: `created` holds the writes of kind Create, `deleted` the
deletions, and `loaded` children have `modified` false (v0 does not record it).
