//! zui-truth-pre-exec: whole transactions through Mysten's executor and signing checks, for the
//! pre-execution charge (protocol 146 and 147) and the type instantiation charge (147).
//! See README.md for the output format.
use anyhow::{Context, Result, anyhow};
use move_binary_format::CompiledModule;
use move_core_types::account_address::AccountAddress;
use move_core_types::language_storage::StructTag;
use std::collections::HashMap;
use std::sync::Arc;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::base_types::{EpochId, ObjectID, ObjectRef, SequenceNumber, SuiAddress, SystemObjectVersions, VersionNumber};
use sui_types::digests::TransactionDigest;
use sui_types::effects::TransactionEffectsAPI;
use sui_types::error::SuiResult;
use sui_types::execution_params::ExecutionOrEarlyError;
use sui_types::execution_status::ExecutionErrorKind;
use sui_types::object::{MoveObject, Object, Owner};
use sui_types::storage::{BackingPackageStore, ObjectStore, PackageObject, ParentSync, RuntimeObjectResolver};
use sui_types::transaction::{
    Argument, CallArg, CheckedInputObjects, Command, GasData, InputObjectKind, InputObjects, ObjectArg, ObjectReadResult, ObjectReadResultKind,
    ProgrammableMoveCall, ProgrammableTransaction, ReceivingObjects, SharedObjectMutability, TransactionData, TransactionDataAPI, TransactionKind,
};
use sui_types::{Identifier, TypeTag};

const EPOCH: u64 = 2000;
const RGP: u64 = 1000;
const START_MS: u64 = 1_800_000_000_000;
const TI: &[u8] = include_bytes!("../../move-vm/synth/out/zti/ti.mv");

struct Store(HashMap<ObjectID, Object>);

impl ObjectStore for Store {
    fn get_object(&self, id: &ObjectID) -> Option<Object> {
        self.0.get(id).cloned()
    }
    fn get_object_by_key(&self, id: &ObjectID, v: VersionNumber) -> Option<Object> {
        self.0.get(id).filter(|o| o.version() == v).cloned()
    }
}
impl BackingPackageStore for Store {
    fn get_package_object(&self, id: &ObjectID) -> SuiResult<Option<PackageObject>> {
        Ok(self.0.get(id).filter(|o| o.is_package()).cloned().map(PackageObject::new))
    }
}
impl RuntimeObjectResolver for Store {
    fn read_child_object(&self, _p: &ObjectID, c: &ObjectID, v: SequenceNumber) -> SuiResult<Option<Object>> {
        Ok(self.0.get(c).filter(|o| o.version() <= v).cloned())
    }
    fn get_object_received_at_version(&self, _o: &ObjectID, _r: &ObjectID, _v: SequenceNumber, _e: EpochId) -> SuiResult<Option<Object>> {
        Ok(None)
    }
}
impl ParentSync for Store {
    fn get_latest_parent_entry_ref_deprecated(&self, _id: ObjectID) -> Option<ObjectRef> {
        None
    }
}

fn low(n: u8) -> ObjectID {
    ObjectID::from_single_byte(n)
}

fn sui2(module: &str, name: &str, type_params: Vec<TypeTag>) -> TypeTag {
    TypeTag::Struct(Box::new(StructTag { address: AccountAddress::TWO, module: Identifier::new(module).unwrap(), name: Identifier::new(name).unwrap(), type_params }))
}

/// A shared `Table<address, bool>` with this id.
fn table(id: ObjectID, cfg: &ProtocolConfig) -> Result<Object> {
    let mut contents = id.to_vec();
    contents.extend_from_slice(&0u64.to_le_bytes());
    let TypeTag::Struct(tag) = sui2("table", "Table", vec![TypeTag::Address, TypeTag::Bool]) else { unreachable!() };
    let mo = unsafe { MoveObject::new_from_execution((*tag).into(), true, SequenceNumber::from_u64(5), contents, cfg, false)? };
    Ok(Object::new_move(mo, Owner::Shared { initial_shared_version: SequenceNumber::from_u64(3) }, TransactionDigest::new([0x5b; 32])))
}

fn shared(id: ObjectID, mutability: SharedObjectMutability) -> CallArg {
    CallArg::Object(ObjectArg::SharedObject { id, initial_shared_version: SequenceNumber::from_u64(3), mutability })
}

fn call(package: ObjectID, module: &str, function: &str, tys: Vec<TypeTag>, arguments: Vec<Argument>) -> Command {
    Command::MoveCall(Box::new(ProgrammableMoveCall { package, module: module.into(), function: function.into(), type_arguments: tys.into_iter().map(Into::into).collect(), arguments }))
}

#[derive(Clone)]
struct Case {
    name: String,
    budget: u64,
    inputs: Vec<CallArg>,
    commands: Vec<Command>,
    early: bool,
}

struct Ctx {
    pv: u64,
    cfg: ProtocolConfig,
    ex: Arc<dyn sui_execution::Executor + Send + Sync>,
    metrics: Arc<sui_types::metrics::ExecutionMetrics>,
    verifier_metrics: Arc<sui_types::metrics::BytecodeVerifierMetrics>,
    store: Store,
    sender: SuiAddress,
    gas: Object,
}

impl Ctx {
    fn reads(&self, data: &TransactionData) -> Result<InputObjects> {
        let mut reads = vec![];
        for k in data.input_objects()? {
            let o = self.store.0.get(&k.object_id()).with_context(|| format!("input {k:?}"))?;
            reads.push(ObjectReadResult::new(k, ObjectReadResultKind::Object(o.clone())));
        }
        Ok(InputObjects::new(reads))
    }

    /// The vector's line, and the packages it wrote.
    fn run(&self, c: &Case) -> Result<(String, Vec<Object>)> {
        let pt = ProgrammableTransaction { inputs: c.inputs.clone(), commands: c.commands.clone() };
        let gas = GasData { payment: vec![self.gas.compute_object_reference()], owner: self.sender, price: RGP, budget: c.budget };
        let data = TransactionData::new_with_gas_data(TransactionKind::ProgrammableTransaction(pt), self.sender, gas);
        let signing = sui_transaction_checks::check_transaction_input(
            &self.cfg,
            RGP,
            EPOCH,
            &data,
            self.reads(&data)?,
            &ReceivingObjects::from(vec![]),
            &self.verifier_metrics,
            &Default::default(),
        )
        .err()
        .map(|e| e.to_string());
        let params = if c.early {
            ExecutionOrEarlyError::failed(nonempty::NonEmpty::new(ExecutionErrorKind::CertificateDenied), None)
        } else {
            ExecutionOrEarlyError::ok(None)
        };
        let (inner, _, fx, _, _) = self.ex.execute_transaction_to_effects(
            &self.store,
            &self.cfg,
            self.metrics.clone(),
            false,
            params,
            &EPOCH,
            START_MS,
            CheckedInputObjects::new_for_replay(self.reads(&data)?),
            SystemObjectVersions::empty(),
            &sui_types::accumulator_root::EmptyUnsettledObjectFunds,
            data.gas_data().clone(),
            RGP,
            data.kind().clone(),
            None,
            data.sender(),
            data.digest(),
            &mut None,
        );
        eprintln!("{}: {:?} {:?} signing {signing:?}", c.name, fx.status(), fx.gas_cost_summary());
        // the objects that are not system packages, in id order
        let mut objects = vec![];
        for k in data.input_objects()? {
            let id = k.object_id();
            if !matches!(k, InputObjectKind::MovePackage(_)) || !sui_types::is_system_package(id) {
                objects.push(hex::encode(bcs::to_bytes(&self.store.0[&id])?));
            }
        }
        let written: Vec<String> = inner.written.values().map(|o| Ok(hex::encode(bcs::to_bytes(o)?))).collect::<Result<_>>()?;
        let events = if inner.events.data.is_empty() { None } else { Some(hex::encode(bcs::to_bytes(&inner.events)?)) };
        let loaded: Vec<serde_json::Value> = inner
            .loaded_runtime_objects
            .iter()
            .filter(|(id, _)| !inner.written.contains_key(id))
            .map(|(id, m)| serde_json::json!({"id": hex::encode(id), "version": m.version.value()}))
            .collect();
        let mut line = serde_json::json!({
            "name": c.name, "pv": self.pv, "epoch": EPOCH, "rgp": RGP, "start_ms": START_MS,
            "tx": hex::encode(bcs::to_bytes(&data)?), "objects": objects, "latest": [],
            "effects": hex::encode(bcs::to_bytes(&fx)?), "events": events, "written": written, "loaded": loaded,
            "signing": signing,
        });
        if c.early {
            line["early"] = "CertificateDenied".into();
        }
        Ok((line.to_string(), inner.written.values().filter(|o| o.is_package()).cloned().collect()))
    }
}

/// The module of the synthetic package `ti`, republished at 0x0.
fn ti_module() -> Result<Vec<u8>> {
    let mut m = CompiledModule::deserialize_with_defaults(TI).map_err(|e| anyhow!("{e:?}"))?;
    let me = m.self_handle().address;
    m.address_identifiers[me.0 as usize] = AccountAddress::ZERO;
    let mut out = vec![];
    m.serialize_with_version(m.version, &mut out)?;
    Ok(out)
}

fn charge_cases() -> Result<Vec<Case>> {
    use SharedObjectMutability::{Immutable, Mutable};
    let (cf, fa, other) = (low(0xcf), low(0xfa), ObjectID::new([0x77; 32]));
    let t = || vec![TypeTag::Address, TypeTag::Bool];
    let len = |i| call(low(2), "table", "length", t(), vec![Argument::Input(i)]);
    let add = |i| call(low(2), "table", "add", t(), vec![Argument::Input(i), Argument::Input(1), Argument::Input(2)]);
    let key = CallArg::Pure(vec![9; 32]);
    let yes = CallArg::Pure(vec![1]);
    let publish = || -> Result<Command> { Ok(Command::Publish(vec![ti_module()?], vec![low(1), low(2)])) };
    let mut v: Vec<Case> = vec![];
    let mut push = |name: &str, budget: u64, inputs: Vec<CallArg>, commands: Vec<Command>, early: bool| v.push(Case { name: name.into(), budget, inputs, commands, early });
    // mutable_system_object_charge/charge.move, with a table in place of the freeze list
    for b in [1_000_000, 249_999_999, 250_000_000, 250_000_001, 250_999_999, 251_000_000, 251_000_001, 251_999_999, 252_000_000, 254_000_000, 500_000_000] {
        push(&format!("mutable/{b}"), b, vec![shared(cf, Mutable)], vec![len(0)], false);
    }
    push("mutable/write", 500_000_000, vec![shared(cf, Mutable), key.clone(), yes.clone()], vec![add(0)], false);
    push("mutable/fa", 500_000_000, vec![shared(fa, Mutable)], vec![len(0)], false);
    push("mutable/two", 600_000_000, vec![shared(cf, Mutable), shared(fa, Mutable)], vec![len(0), len(1)], false);
    push("mutable/two-short", 500_500_000, vec![shared(cf, Mutable), shared(fa, Mutable)], vec![len(0), len(1)], false);
    push("mutable/unlisted", 500_000_000, vec![shared(other, Mutable)], vec![len(0)], false);
    push("read/listed", 500_000_000, vec![shared(cf, Immutable)], vec![len(0)], false);
    // a coin command only: the input is never used
    push(
        "mutable/unused",
        500_000_000,
        vec![shared(cf, Mutable), CallArg::Pure(5u64.to_le_bytes().to_vec()), CallArg::Pure(vec![8; 32])],
        vec![Command::SplitCoins(Argument::GasCoin, vec![Argument::Input(1)]), Command::TransferObjects(vec![Argument::NestedResult(0, 0)], Argument::Input(2))],
        false,
    );
    // a failing command keeps the charge
    push("mutable/abort", 500_000_000, vec![shared(cf, Mutable), key, yes], vec![add(0), add(0)], false);
    // early errors
    for b in [1_000_000, 250_000_000, 251_000_000, 252_000_000, 500_000_000] {
        push(&format!("early/mutable/{b}"), b, vec![shared(cf, Mutable)], vec![len(0)], true);
    }
    push("early/read", 500_000_000, vec![shared(cf, Immutable)], vec![len(0)], true);
    for b in [500_000_000, 1_100_000_000, 5_000_000_000] {
        push(&format!("early/publish/{b}"), b, vec![], vec![publish()?], true);
    }
    push("early/publish-mutable", 5_000_000_000, vec![shared(cf, Mutable)], vec![publish()?], true);
    push("publish/short", 500_000_000, vec![CallArg::Pure(vec![8; 32])], vec![publish()?, Command::TransferObjects(vec![Argument::Result(0)], Argument::Input(0))], false);
    push("publish/mutable", 5_000_000_000, vec![CallArg::Pure(vec![8; 32]), shared(cf, Mutable)], vec![publish()?, Command::TransferObjects(vec![Argument::Result(0)], Argument::Input(0))], false);
    Ok(v)
}

/// Calls into the published `ti`: no charge at the command's own instantiation, the charge at
/// each generic call, pack and vector literal below it.
fn ti_cases(ti: ObjectID) -> Vec<Case> {
    let mut v: Vec<Case> = vec![];
    let nest = |n: usize| (0..n).fold(TypeTag::U64, |t, _| TypeTag::Vector(Box::new(t)));
    let mut push = |name: String, budget: u64, f: &str, tys: Vec<TypeTag>, inputs: Vec<Vec<u8>>| {
        let args = (0..inputs.len()).map(|i| Argument::Input(i as u16)).collect();
        v.push(Case { name, budget, inputs: inputs.into_iter().map(CallArg::Pure).collect(), commands: vec![call(ti, "ti", f, tys, args)], early: false });
    };
    for n in [0, 1, 2, 60, 124, 126, 127] {
        push(format!("ti/pass/{n}"), 500_000_000, "pass", vec![nest(n)], vec![]);
    }
    for n in [0, 1, 20, 31, 32] {
        push(format!("ti/pass_pair/{n}"), 500_000_000, "pass_pair", vec![nest(n), nest(n)], vec![]);
    }
    for b in [1_000_000, 20_000_000, 1_000_000_000, 5_000_000_000] {
        push(format!("ti/loop_calls/{b}"), b, "loop_calls", vec![nest(11)], vec![399u16.to_le_bytes().to_vec()]);
        push(format!("ti/loop_packs/{b}"), b, "loop_packs", vec![nest(10)], vec![vec![250]]);
        push(format!("ti/loop_vecs/{b}"), b, "loop_vecs", vec![nest(40)], vec![vec![250]]);
    }
    // enough charged instantiations to move the computation bucket, and to run out in the middle
    for (f, n, arg) in [("loop_calls", 11, 399u16.to_le_bytes().to_vec()), ("loop_packs", 10, vec![250]), ("loop_vecs", 40, vec![250])] {
        for b in [4_000_000, 1_000_000_000] {
            let commands = (0..60).map(|_| call(ti, "ti", f, vec![nest(n)], vec![Argument::Input(0)])).collect();
            v.push(Case { name: format!("ti/{f}-60/{b}"), budget: b, inputs: vec![CallArg::Pure(arg.clone())], commands, early: false });
        }
    }
    v
}

fn main() -> Result<()> {
    let registry = prometheus::Registry::new();
    let metrics = Arc::new(sui_types::metrics::ExecutionMetrics::new(&registry));
    let verifier_metrics = Arc::new(sui_types::metrics::BytecodeVerifierMetrics::new(&registry));
    let sender = SuiAddress::from(ObjectID::new([0x55; 32]));
    for pv in [145u64, 146, 147] {
        let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), Chain::Mainnet);
        let mut objs: HashMap<ObjectID, Object> = HashMap::new();
        for p in sui_framework_snapshot::load_bytecode_snapshot(146)? {
            let o = Object::new_system_package(&p.modules(), SequenceNumber::from_u64(1), p.dependencies.clone(), TransactionDigest::genesis_marker());
            objs.insert(p.id, o);
        }
        let gas = Object::with_id_owner_version_for_testing(ObjectID::new([0x6a; 32]), SequenceNumber::from_u64(10), Owner::AddressOwner(sender));
        for o in [gas.clone(), table(low(0xcf), &cfg)?, table(low(0xfa), &cfg)?, table(ObjectID::new([0x77; 32]), &cfg)?] {
            objs.insert(o.id(), o);
        }
        let ex = sui_execution::executor(&cfg, true)?;
        let mut ctx = Ctx { pv, cfg, ex, metrics: metrics.clone(), verifier_metrics: verifier_metrics.clone(), store: Store(objs), sender, gas };
        let mut ti = None;
        for c in charge_cases()? {
            let (line, pkgs) = ctx.run(&Case { name: format!("{pv}/{}", c.name), ..c.clone() })?;
            println!("{line}");
            ti = pkgs.into_iter().next().or(ti);
        }
        let ti = ti.context("publish/mutable wrote no package")?;
        let id = ti.id();
        ctx.store.0.insert(id, ti);
        for c in ti_cases(id) {
            println!("{}", ctx.run(&Case { name: format!("{pv}/{}", c.name), ..c.clone() })?.0);
        }
    }
    Ok(())
}
