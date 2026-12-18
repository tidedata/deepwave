//! epoch-vectors (PARITY G32): genesis and end-of-epoch truth from Mysten's own code.
//!
//! - `genesis`: a 4-validator network built by sui-swarm-config's ConfigBuilder (sui-genesis-builder,
//!   seeded rng, fixed chain start), its genesis transaction run again by `sui_execution` exactly as
//!   `create_genesis_transaction` runs it (no inputs, unmetered, epoch 0). Effects V2 at 141/142.
//! - end of epoch over the genesis state (epoch 0 -> 1), each at Chain::Unknown (a new network) and
//!   Chain::Mainnet:
//!   `advance`: a plain ChangeEpoch;
//!   `safe-mode-wrong-epoch`: ChangeEpoch to epoch 5, so `sui_system_state_inner::advance_epoch`
//!     aborts (EAdvancedToWrongEpoch) and `advance_epoch` takes `advance_epoch_safe_mode`;
//!   `safe-mode-rebate`: a storage rebate the storage fund cannot pay (balance::split aborts);
//!   `safe-mode-after-setup`: StoreExecutionTimeObservations before the wrong-epoch ChangeEpoch (the
//!     whole PTB's writes are dropped);
//!   `new-package`: ChangeEpoch with a new system package at version 1 (0xdee9, compiled here by
//!     sui-move-build), whose modules run `init` (with and without a one-time witness; objects
//!     shared, owned, frozen; an event) in `process_system_packages`;
//!   `new-package-safe-mode`: the same after a wrong-epoch abort (ids continue the counter);
//!   `upgrade-and-new`: 0x2 upgraded in place (version 2) and the new package in one ChangeEpoch.
//!   `freeze-list-create`, `freeze-list-create-safe-mode` (feature sui_186, protocol 146 on):
//!     FreezeListCreate before the ChangeEpoch, over the genesis state without the FreezeList its
//!     genesis transaction created (`"drop"`); then the same with the wrong-epoch abort.
//!
//! One JSON line per case: name, pv, chain, epoch, epoch_start_ms, data, digest, effects, events
//! (hex or null), base ("genesis": the case runs over the genesis transaction's output objects).
use anyhow::{Context, Result, bail};
use rand::SeedableRng;
use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::Arc;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::base_types::{ObjectID, ObjectRef, SequenceNumber, VersionNumber};
use sui_types::committee::EpochId;
use sui_types::effects::{TransactionEffects, TransactionEffectsAPI};
use sui_types::error::SuiResult;
use sui_types::object::Object;
use sui_types::storage::ObjectStore;
use sui_types::transaction::{
    ChangeEpoch, EndOfEpochTransactionKind, InputObjectKind, ObjectReadResult, ObjectReadResultKind, StoredExecutionTimeObservations, Transaction,
    TransactionDataAPI, VerifiedTransaction,
};

const GENESIS_MS: u64 = 1_700_000_000_000;
const EPOCH1_MS: u64 = GENESIS_MS + 86_400_000;

fn pv() -> u64 {
    std::env::var("ZUI_SETTLE_PV").ok().and_then(|v| v.parse().ok()).unwrap_or(141)
}

struct Store {
    objects: BTreeMap<ObjectID, Object>,
}

impl sui_types::storage::BackingPackageStore for Store {
    fn get_package_object(&self, id: &ObjectID) -> SuiResult<Option<sui_types::storage::PackageObject>> {
        Ok(self.objects.get(id).filter(|o| o.is_package()).cloned().map(sui_types::storage::PackageObject::new))
    }
}

impl sui_types::storage::RuntimeObjectResolver for Store {
    fn read_child_object(&self, _parent: &ObjectID, child: &ObjectID, bound: SequenceNumber) -> SuiResult<Option<Object>> {
        Ok(self.objects.get(child).filter(|o| o.version() <= bound).cloned())
    }
    fn get_object_received_at_version(&self, _o: &ObjectID, _r: &ObjectID, _v: SequenceNumber, _e: EpochId) -> SuiResult<Option<Object>> {
        Ok(None)
    }
}

impl sui_types::storage::ParentSync for Store {
    fn get_latest_parent_entry_ref_deprecated(&self, _id: ObjectID) -> Option<ObjectRef> {
        None
    }
}

impl ObjectStore for Store {
    fn get_object(&self, id: &ObjectID) -> Option<Object> {
        self.objects.get(id).cloned()
    }
    fn get_object_by_key(&self, id: &ObjectID, version: VersionNumber) -> Option<Object> {
        self.get_object(id).filter(|o| o.version() == version)
    }
}

fn hexb<T: serde::Serialize>(v: &T) -> String {
    hex::encode(bcs::to_bytes(v).unwrap())
}

fn chain_name(c: Chain) -> &'static str {
    match c {
        Chain::Mainnet => "mainnet",
        Chain::Testnet => "testnet",
        Chain::Unknown => "unknown",
    }
}

struct Ran {
    fx: TransactionEffects,
    events: sui_types::effects::TransactionEvents,
    written: BTreeMap<ObjectID, Object>,
    err: Option<String>,
}

/// `execute_transaction_to_effects` unmetered over `store`, inputs from the transaction's input
/// objects (shared objects at their store version), in epoch `epoch`.
fn run(cfg: &ProtocolConfig, store: &Store, tx: &Transaction, epoch: u64, epoch_ms: u64, genesis: bool) -> Result<Ran> {
    let data = tx.data().transaction_data().clone();
    let ex = sui_execution::executor(cfg, true)?;
    let registry = prometheus::Registry::new();
    let metrics = Arc::new(sui_types::metrics::ExecutionMetrics::new(&registry));
    let inputs = if genesis {
        sui_types::transaction::CheckedInputObjects::new_for_genesis(vec![])
    } else {
        let mut reads = vec![];
        for k in data.input_objects()? {
            let o = match k {
                InputObjectKind::SharedMoveObject { id, .. } | InputObjectKind::MovePackage(id) => store.objects.get(&id).cloned().context("input")?,
                _ => bail!("unexpected input {k:?}"),
            };
            reads.push(ObjectReadResult::new(k, ObjectReadResultKind::Object(o)));
        }
        sui_types::transaction::CheckedInputObjects::new_for_replay(sui_types::transaction::InputObjects::new(reads))
    };
    let mut gas = data.gas_data().clone();
    if genesis {
        gas.payment = vec![];
    }
    let (inner, _, fx, _, res) = ex.execute_transaction_to_effects(
        store,
        cfg,
        metrics,
        false,
        sui_types::execution_params::ExecutionOrEarlyError::ok(None),
        &epoch,
        epoch_ms,
        inputs,
        sui_types::base_types::SystemObjectVersions::empty(),
        &sui_types::accumulator_root::EmptyUnsettledObjectFunds,
        gas,
        crate::unmetered(cfg),
        data.kind().clone(),
        None,
        data.sender(),
        *tx.digest(),
        &mut None,
    );
    Ok(Ran { fx, events: inner.events.clone(), written: inner.written, err: res.err().map(|e| format!("{e:?}")) })
}

fn line(name: &str, chain: Chain, epoch: u64, epoch_ms: u64, tx: &Transaction, r: &Ran) -> serde_json::Value {
    serde_json::json!({
        "name": name,
        "pv": pv(),
        "chain": chain_name(chain),
        "epoch": epoch,
        "epoch_start_ms": epoch_ms,
        "base": if name == "genesis" { serde_json::Value::Null } else { serde_json::Value::String("genesis".into()) },
        "data": hexb(tx.data().transaction_data()),
        "digest": hex::encode(tx.digest().inner()),
        "effects": hexb(&r.fx),
        "events": if r.events.data.is_empty() { serde_json::Value::Null } else { serde_json::Value::String(hexb(&r.events)) },
    })
}

/// The test system package: 0xdee9 (a system package address with no package on a new network),
/// three modules: `a` with an `init(A, &mut TxContext)` (one-time witness) that shares one object,
/// sends one to 0x0 and emits an event; `b` with `init(&mut TxContext)` that freezes one object;
/// `c` without init.
fn compile_new_package() -> Result<(Vec<Vec<u8>>, Vec<ObjectID>)> {
    let sui_src = std::env::var("ZUI_SUI_SRC").ok().map(std::path::PathBuf::from).unwrap_or_else(|| {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sui").canonicalize().expect("tools/sui")
    });
    let dir = std::env::temp_dir().join(format!("zui-g32-newsys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sources"))?;
    std::fs::write(
        dir.join("Move.toml"),
        format!(
            "[package]\nname = \"newsys\"\nversion = \"0.0.1\"\nedition = \"2024.beta\"\n\n[dependencies]\nSui = {{ local = \"{}\" }}\n\n[addresses]\nnewsys = \"0xdee9\"\n",
            sui_src.join("crates/sui-framework/packages/sui-framework").display()
        ),
    )?;
    std::fs::write(
        dir.join("sources/a.move"),
        "module newsys::a;\n\
         use sui::event;\n\
         public struct A has drop {}\n\
         public struct Pool has key { id: UID, n: u64 }\n\
         public struct Ticket has key, store { id: UID, n: u64 }\n\
         public struct Started has copy, drop { n: u64 }\n\
         fun init(_w: A, ctx: &mut TxContext) {\n\
             transfer::share_object(Pool { id: object::new(ctx), n: 7 });\n\
             transfer::public_transfer(Ticket { id: object::new(ctx), n: 8 }, @0x0);\n\
             event::emit(Started { n: 9 });\n\
         }\n\
         public fun n(p: &Pool): u64 { p.n }\n",
    )?;
    std::fs::write(dir.join("sources/c.move"), "module newsys::c;\npublic fun three(): u64 { newsys::b::one() + 2 }\n")?;
    std::fs::write(
        dir.join("sources/b.move"),
        "module newsys::b;\n\
         public struct Config has key { id: UID, v: vector<u64> }\n\
         fun init(ctx: &mut TxContext) {\n\
             transfer::freeze_object(Config { id: object::new(ctx), v: vector[1, 2, 3] });\n\
         }\n\
         public fun one(): u64 { 1 }\n",
    )?;
    let pkg = sui_move_build::BuildConfig::new_for_testing().build(&dir)?;
    let modules = pkg.get_package_bytes(false);
    let deps = pkg.get_dependency_storage_package_ids();
    let _ = std::fs::remove_dir_all(&dir);
    Ok((modules, deps))
}

fn change_epoch(epoch: u64, storage_charge: u64, computation_charge: u64, storage_rebate: u64, pkgs: Vec<(SequenceNumber, Vec<Vec<u8>>, Vec<ObjectID>)>) -> EndOfEpochTransactionKind {
    EndOfEpochTransactionKind::ChangeEpoch(ChangeEpoch {
        epoch,
        protocol_version: ProtocolVersion::new(pv()),
        storage_charge,
        computation_charge,
        storage_rebate,
        non_refundable_storage_fee: 0,
        epoch_start_timestamp_ms: EPOCH1_MS,
        system_packages: pkgs,
    })
}

pub fn cmd_epoch_vectors(out: &Path) -> Result<()> {
    let pv = pv();
    let mut lines = vec![];

    // Genesis, as a new network builds it (Chain::Unknown).
    let gcfg = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), Chain::Unknown);
    let net = sui_swarm_config::network_config_builder::ConfigBuilder::new_with_temp_dir()
        .rng(rand::rngs::StdRng::from_seed([7; 32]))
        .committee_size(NonZeroUsize::new(4).unwrap())
        .with_protocol_version(ProtocolVersion::new(pv))
        .with_chain_start_timestamp_ms(GENESIS_MS)
        .build();
    let genesis = &net.genesis;
    let gtx = genesis.transaction().clone();
    let empty = Store { objects: BTreeMap::new() };
    let g = run(&gcfg, &empty, &gtx, 0, GENESIS_MS, true)?;
    if let Some(e) = &g.err {
        bail!("genesis failed: {e}");
    }
    if g.fx != *genesis.effects() {
        bail!("re-executed genesis effects differ from the builder's");
    }
    eprintln!("genesis: {} objects, effects {:?}", g.written.len(), g.fx.status());
    lines.push(line("genesis", Chain::Unknown, 0, GENESIS_MS, &gtx, &g));
    let base: BTreeMap<ObjectID, Object> = g.written.clone();
    for o in genesis.objects() {
        if base.get(&o.id()) != Some(o) {
            bail!("genesis object {} differs from the re-executed write", o.id());
        }
    }

    let (new_modules, new_deps) = compile_new_package()?;
    eprintln!("new package: {} modules, deps {:?}", new_modules.len(), new_deps);
    let start = SequenceNumber::from_u64(1);
    let fw = base.get(&ObjectID::from_single_byte(2)).context("0x2")?;
    let fw_modules: Vec<Vec<u8>> = fw.data.try_as_package().context("0x2 package")?.serialized_module_map().values().cloned().collect();
    let fw_next = fw.version().next();

    #[allow(unused_mut)]
    let mut cases: Vec<(&str, Vec<EndOfEpochTransactionKind>)> = vec![
        ("advance", vec![change_epoch(1, 1_000, 5_000, 0, vec![])]),
        ("safe-mode-wrong-epoch", vec![change_epoch(5, 1_000, 5_000, 0, vec![])]),
        ("safe-mode-rebate", vec![change_epoch(1, 1_000, 5_000, 1_000_000_000_000, vec![])]),
        (
            "safe-mode-after-setup",
            vec![
                EndOfEpochTransactionKind::new_store_execution_time_observations(StoredExecutionTimeObservations::V1(vec![])),
                change_epoch(5, 1_000, 5_000, 0, vec![]),
            ],
        ),
        ("new-package", vec![change_epoch(1, 1_000, 5_000, 0, vec![(start, new_modules.clone(), new_deps.clone())])]),
        ("new-package-safe-mode", vec![change_epoch(5, 1_000, 5_000, 0, vec![(start, new_modules.clone(), new_deps.clone())])]),
        (
            "upgrade-and-new",
            vec![change_epoch(1, 1_000, 5_000, 0, vec![(fw_next, fw_modules.clone(), vec![ObjectID::from_single_byte(1)]), (start, new_modules.clone(), new_deps.clone())])],
        ),
    ];
    #[cfg(feature = "sui_186")]
    if pv >= 146 {
        cases.push(("freeze-list-create", vec![EndOfEpochTransactionKind::new_freeze_list_create(), change_epoch(1, 1_000, 5_000, 0, vec![])]));
        cases.push(("freeze-list-create-safe-mode", vec![EndOfEpochTransactionKind::new_freeze_list_create(), change_epoch(5, 1_000, 5_000, 0, vec![])]));
    }
    if let Ok(only) = std::env::var("ZUI_EPOCH_ONLY") {
        cases.retain(|(n, _)| only.split(',').any(|p| n.starts_with(p)));
    }
    for chain in [Chain::Unknown, Chain::Mainnet] {
        let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), chain);
        for (name, kinds) in &cases {
            let mut store = Store { objects: base.clone() };
            let drop = name.starts_with("freeze-list-create").then(|| ObjectID::from_single_byte(0xcf));
            if let Some(id) = &drop {
                store.objects.remove(id).context("genesis FreezeList")?;
            }
            let tx = VerifiedTransaction::new_end_of_epoch_transaction(kinds.clone()).into_inner();
            let r = run(&cfg, &store, &tx, 0, GENESIS_MS, false)?;
            eprintln!(
                "{name} ({}): {:?} err={:?} changed={} created={} events={}",
                chain_name(chain),
                r.fx.status(),
                r.err,
                r.fx.mutated().len(),
                r.fx.created().len(),
                r.events.data.len()
            );
            if !r.fx.status().is_ok() {
                bail!("{name}: end of epoch failed");
            }
            let mut l = line(name, chain, 0, GENESIS_MS, &tx, &r);
            if let Some(id) = drop {
                l["drop"] = hex::encode(id.as_ref()).into();
            }
            lines.push(l);
        }
    }

    let mut text = String::new();
    for l in &lines {
        text.push_str(&serde_json::to_string(l)?);
        text.push('\n');
    }
    std::fs::write(out, text)?;
    eprintln!("epoch-vectors: {} cases at {} -> {}", lines.len(), pv, out.display());
    Ok(())
}
