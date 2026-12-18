# tools/truth/validity

Golden accept/reject vectors for the validator's signing-time checks (lane validity, docs/PARITY.md
G15-G21), computed by Mysten's own code at mainnet-v1.83.1. The tool never re-implements what it
checks: each suite calls the Mysten function (or the same sequence of Mysten functions sui-core
calls) and records Rust's verdict, with the exact `Display` text of the error.

```
source tools/env.sh
(cd tools/truth/validity && cargo build --release)           # shared target dir
$CARGO_TARGET_DIR/release/zui-truth-validity <suite> <out.txt.zst>
```

On another machine, run the same commands there and copy tools/truth/validity/out back.
The vector files are committed next to the Zig tests that embed them.

| suite | Mysten code | Zig test |
|---|---|---|
| `validity` | sui-types `SenderSignedData::validity_check` (signature-scheme flags, system kinds, size limits, `TransactionDataV1::validity_check`, `ProgrammableTransaction::validity_check`, `validate_gasless_transaction`) | src/validator/authority/validity_vectors_test.zig |
| `denycfg` | sui-core `evaluate_deny_configs` and `TransactionDenyConfigManager` (apply_updates, update_for_committee, restart over the same perpetual tables), sui-config `PeerDenySyncConfig::validate`, `check_transaction_for_signing` under the effective config | src/validator/authority/deny_vectors_test.zig |
| `coinreg` (`--features sui_186`, sui 1.86.1) | sui-transaction-checks `check_transaction_input` and the private sui-core checks of `sui::coin_regulation` at signing, copied word for word (coinreg.rs) | src/validator/authority/coinreg_vectors_test.zig |
| `verifier` | sui-transaction-checks `check_non_system_packages_to_be_published` (default `VerifierSigningConfig`): meter boundaries of the shared signing meter and of the regex reference-safety sanity check's own meter (function and module scope, to the unit) | src/validator/authority/pkgverify_test.zig |
| `verifier-corpus <packs dir> <out dir>` | move-bytecode-verifier `code_unit_verifier::verify_function` with the signing config (protocol 141) and a recording regex meter, over every module of `$ZUI_CORPUS/vectors/move-binary/packs`: per function the verdict and the regex meter's units, adds and add-sequence hash; one file per pack, copied to `$ZUI_CORPUS/vectors/move-regex/truth/` | conformance suite `move-regex` (src/move/format/conformance.zig) |

File format (common.rs): zstd of tab-separated lines, `#` comments; the last field is `ok [value]` or
`err <Display>` with `\\`, `\t`, `\n` escaped.
