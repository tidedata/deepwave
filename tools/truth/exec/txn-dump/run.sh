#!/usr/bin/env bash
# run.sh <work dir> <out.jsonl> <test dir>...
#
# Runs Mysten's transactional tests (crates/sui-adapter-transactional-tests/tests/<test dir>) on a
# copy of ../../../sui whose latest executor also writes every programmable transaction it executed
# as a vector line (zui_dump.rs). The copy is <work dir>/sui; $CARGO_TARGET_DIR is used as given.
# The tests of ./tests are added to theirs (test dir "deepwave").
# $ZUI_DUMP_PV pins the protocol version (default: the tree's newest).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$1 out=$2
shift 2
mkdir -p "$work"
rsync -a --delete --exclude /target --exclude /.git "$(cd "$here/../../../sui" && pwd -P)/" "$work/sui/"
cp "$here/zui_dump.rs" "$work/sui/sui-execution/src/zui_dump.rs"
cp -R "$here/tests/." "$work/sui/crates/sui-adapter-transactional-tests/tests/"
python3 -I - "$work/sui" <<'PY'
import sys
root = sys.argv[1]
p = root + "/sui-execution/src/lib.rs"
s = open(p).read()
assert "mod latest;" in s
s = s.replace("mod latest;", "mod latest;\n#[allow(clippy::all)]\nmod zui_dump;", 1)
open(p, "w").write(s)

p = root + "/sui-execution/Cargo.toml"
s = open(p).read()
if "\nbcs.workspace" not in s:
    s = s.replace("[dependencies]\n", "[dependencies]\nbcs.workspace = true\n", 1)
open(p, "w").write(s)

# both Normal-mode entry points of the latest executor
p = root + "/sui-execution/src/latest.rs"
s = open(p).read()
pre = """        let dump = crate::zui_dump::before(
            protocol_config, &input_objects, &transaction_kind, &gas, transaction_signer, transaction_digest,
            *epoch_id, epoch_timestamp_ms, reference_gas_price,
            execution_params.is_ok() && rewritten_inputs.is_none(),
        );
        let recorder = crate::zui_dump::Recorder::new(store);
        let store: &dyn BackingStore = if dump.is_some() { &recorder } else { store };
        let ExecutionOutput {
            inner_store: store_out,
"""
post = """        if let Some(dump) = dump {
            crate::zui_dump::after(dump, recorder, &store_out, &effects);
        }
        (store_out, gas_report_out, effects, timings, result)
"""
a = "        let ExecutionOutput {\n            inner_store: store_out,\n"
b = "        (store_out, gas_report_out, effects, timings, result)\n"
assert s.count(a) == 2 and s.count(b) == 2, (s.count(a), s.count(b))
s = s.replace(a, pre).replace(b, post)
open(p, "w").write(s)

# `--protocol-version` for tests that leave it at the newest
p = root + "/crates/sui-transactional-test-runner/src/test_adapter.rs"
s = open(p).read()
a = "            ProtocolConfig::get_for_version(ProtocolVersion::MAX, chain)\n"
assert s.count(a) == 1
s = s.replace(a, """            let pv = std::env::var("ZUI_DUMP_PV").map_or(ProtocolVersion::MAX, |v| v.parse::<u64>().unwrap().into());
            ProtocolConfig::get_for_version(pv, chain)
""")
open(p, "w").write(s)
PY
cd "$work/sui"
cargo test --release -p sui-adapter-transactional-tests --test tests --no-run
bin=$(cargo test --release -p sui-adapter-transactional-tests --test tests --no-run --message-format=json 2>/dev/null |
    python3 -I -c 'import json,sys
for l in sys.stdin:
    j = json.loads(l)
    if j.get("executable") and j["target"]["name"] == "tests": print(j["executable"])' | tail -1)
cd crates/sui-adapter-transactional-tests
rm -rf "$work/lines"; mkdir -p "$work/lines"
for dir in "$@"; do
    find "tests/$dir" -name '*.move' | sort
done | xargs -P 16 -I{} bash -c '
    t=${1#tests/}; n=$(echo "${t%.move}" | tr / .)
    ZUI_DUMP_NAME="${t%.move}" ZUI_DUMP_FILE="$2/lines/$n.jsonl" "$3" --exact "run_test::$t" >"$2/lines/$n.log" 2>&1 || echo "test failed: $t"
' _ {} "$work" "$bin"
cat $(ls "$work"/lines/*.jsonl | sort) >"$out"
wc -l "$out"
