//! `zui-truth-exec-limits <corpus> <out dir>`: vectors for rules of the static PTB executor the corpus
//! does not reach, each run by Mysten's executor at protocol 142 (execution version 4) and 145
//! (execution version 5), over synthetic objects and the package move/typelim:
//! - `siglimit/...`: a Move call whose instantiated parameter or return type passes 128 nodes
//!   (v5 `find_function_with_type_limits`, v4 `subst_signature`);
//! - `layout/...`: written objects at and past `max_type_to_layout_nodes`
//!   (`load_type_and_layout_from_struct_for_writeout`);
//! - `reserve/...`: coin-reservation inputs next to another reservation of the same key
//!   (`compute_input_reservations` over the rewritten kind);
//! - `devinspect.jsonl`: `dev_inspect_transaction` with `skip_all_checks`, dynamic fields of a
//!   UID inside a pure value (`record_synthetic_uids_for_arbitrary_values`).
use anyhow::{Context, Result};
use move_core_types::identifier::Identifier;
use move_core_types::language_storage::{StructTag, TypeTag};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::accumulator_root::AccumulatorValue;
use sui_types::base_types::{ObjectID, ObjectRef, SequenceNumber, SuiAddress, VersionNumber};
use sui_types::coin_reservation::ParsedObjectRefWithdrawal;
use sui_types::digests::TransactionDigest;
use sui_types::effects::TransactionEffectsAPI;
use sui_types::error::SuiResult;
use sui_types::full_checkpoint_content::CheckpointData;
use sui_types::object::{MoveObject, Object, Owner};
use sui_types::storage::{BackingPackageStore, ObjectStore, PackageObject, ParentSync, RuntimeObjectResolver};
use sui_types::transaction::{
    Argument, CallArg, Command, FundsWithdrawalArg, GasData, InputObjectKind, ObjectArg, ObjectReadResult, ObjectReadResultKind, ProgrammableMoveCall,
    ProgrammableTransaction, TransactionData, TransactionDataAPI, TransactionKind,
};

/// The corpus's last epoch and the system packages it sees.
struct ExecEnv {
    epoch: u64,
    rgp: u64,
    start_ms: u64,
    system: HashMap<ObjectID, Object>,
}

fn load_env(corpus: &Path) -> Result<ExecEnv> {
    let text = std::fs::read_to_string(corpus.join("epochs.jsonl"))?;
    let mut env = ExecEnv { epoch: 0, rgp: 0, start_ms: 0, system: HashMap::new() };
    let mut seqs = vec![0u64];
    for line in text.lines() {
        let v: serde_json::Value = serde_json::from_str(line)?;
        env.epoch = v["epoch"].as_u64().context("epoch")?;
        env.rgp = v["rgp"].as_u64().context("rgp")?;
        env.start_ms = v["start_ms"].as_u64().context("start_ms")?;
        seqs.extend(v["last"].as_u64());
    }
    for seq in seqs {
        // a blob: a format byte (1, BCS), then the checkpoint
        let Ok(raw) = std::fs::read(corpus.join(format!("chk/{seq}.chk"))) else { continue };
        let cp: CheckpointData = bcs::from_bytes(&raw[1..])?;
        for o in cp.transactions.iter().flat_map(|t| &t.output_objects) {
            if o.is_package() && sui_types::is_system_package(o.id()) {
                env.system.insert(o.id(), o.clone());
            }
        }
    }
    Ok(env)
}

/// The vector's objects (inputs, packages, children) over the system packages.
struct Store<'a> {
    objs: HashMap<ObjectID, Object>,
    system: &'a HashMap<ObjectID, Object>,
}

impl Store<'_> {
    fn package(&self, id: &ObjectID) -> Option<Object> {
        self.system.get(id).or_else(|| self.objs.get(id).filter(|o| o.is_package())).cloned()
    }
}

impl BackingPackageStore for Store<'_> {
    fn get_package_object(&self, id: &ObjectID) -> SuiResult<Option<PackageObject>> {
        Ok(self.package(id).map(PackageObject::new))
    }
}

impl RuntimeObjectResolver for Store<'_> {
    fn read_child_object(&self, _p: &ObjectID, c: &ObjectID, v: SequenceNumber) -> SuiResult<Option<Object>> {
        Ok(self.objs.get(c).filter(|o| o.version() <= v).cloned())
    }
    fn get_object_received_at_version(&self, _o: &ObjectID, _r: &ObjectID, _v: SequenceNumber, _e: u64) -> SuiResult<Option<Object>> {
        Ok(None)
    }
}

impl ParentSync for Store<'_> {
    fn get_latest_parent_entry_ref_deprecated(&self, _id: ObjectID) -> Option<ObjectRef> {
        None
    }
}

impl ObjectStore for Store<'_> {
    fn get_object(&self, id: &ObjectID) -> Option<Object> {
        self.objs.get(id).cloned().or_else(|| self.package(id))
    }
    fn get_object_by_key(&self, id: &ObjectID, version: VersionNumber) -> Option<Object> {
        self.get_object(id).filter(|o| o.version() == version)
    }
}

fn fw(module: &str, name: &str, params: Vec<TypeTag>) -> StructTag {
    StructTag { address: move_core_types::account_address::AccountAddress::TWO, module: Identifier::new(module).unwrap(), name: Identifier::new(name).unwrap(), type_params: params }
}

fn is_reservation(d: &sui_types::digests::ObjectDigest) -> bool {
    sui_types::coin_reservation::ParsedDigest::is_coin_reservation_digest(d)
}

fn oid(tag: u8) -> ObjectID {
    ObjectID::new([tag; 32])
}

fn pkg_id() -> ObjectID {
    oid(0x7c)
}

fn call(package: ObjectID, module: &str, function: &str, ty: Vec<TypeTag>, arguments: Vec<Argument>) -> Command {
    Command::MoveCall(Box::new(ProgrammableMoveCall { package, module: module.into(), function: function.into(), type_arguments: ty.into_iter().map(Into::into).collect(), arguments }))
}

fn sui() -> TypeTag {
    sui_types::gas_coin::GAS::type_tag()
}

fn tok() -> TypeTag {
    TypeTag::Struct(Box::new(StructTag { address: pkg_id().into(), module: Identifier::new("lim").unwrap(), name: Identifier::new("TOK").unwrap(), type_params: vec![] }))
}

/// `vector<..<u8>>` of `nodes` type nodes.
fn vecs(nodes: usize) -> TypeTag {
    (1..nodes).fold(TypeTag::U8, |t, _| TypeTag::Vector(Box::new(t)))
}

/// The typelim package at `pkg_id()`, and an upgrade of it whose last function definition moved
/// to the front.
fn packages(env: &ExecEnv, cfg: &ProtocolConfig) -> Result<(Object, Object)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("move/typelim");
    let built = sui_move_build::BuildConfig::new_for_testing().build(&path).with_context(|| format!("sui move build {}", path.display()))?;
    let mut m = built.get_modules().find(|m| m.self_id().name().as_str() == "lim").context("lim module")?.clone();
    let self_addr = m.module_handles[m.self_handle_idx().0 as usize].address;
    m.address_identifiers[self_addr.0 as usize] = pkg_id().into();
    let mut deps = Vec::new();
    for id in [ObjectID::from_single_byte(1), ObjectID::from_single_byte(2)] {
        let o = env.system.get(&id).context("system package")?;
        deps.push(o.data.try_as_package().context("package")?.clone());
    }
    let d = TransactionDigest::new([0x7a; 32]);
    let v1 = Object::new_package(std::slice::from_ref(&m), d, cfg, &deps)?;
    let mut m2 = m.clone();
    let n = m2.function_defs.len();
    m2.function_defs.swap(0, n - 1);
    let v2 = Object::new_upgraded_package(v1.data.try_as_package().context("package")?, oid(0x7d), &[m2], d, cfg, &deps)?;
    Ok((v1, v2))
}

#[derive(Default, Clone)]
struct Ptb {
    inputs: Vec<CallArg>,
    /// The inputs as sui-core rewrites them (coin reservations as sender withdrawals).
    rewritten: Vec<CallArg>,
    cmds: Vec<Command>,
    objs: Vec<Object>,
}

impl Ptb {
    fn arg(&mut self, a: CallArg, b: CallArg) -> Argument {
        self.inputs.push(a);
        self.rewritten.push(b);
        Argument::Input(self.inputs.len() as u16 - 1)
    }
    fn raw(&mut self, v: Vec<u8>) -> Argument {
        self.arg(CallArg::Pure(v.clone()), CallArg::Pure(v))
    }
    fn pure<T: serde::Serialize>(&mut self, v: &T) -> Argument {
        self.raw(bcs::to_bytes(v).unwrap())
    }
    fn obj(&mut self, o: &Object) -> Argument {
        let a = CallArg::Object(ObjectArg::ImmOrOwnedObject(o.compute_object_reference()));
        self.objs.push(o.clone());
        self.arg(a.clone(), a)
    }
    fn withdraw(&mut self, amount: u64, coin: TypeTag) -> Argument {
        let a = CallArg::FundsWithdrawal(FundsWithdrawalArg::balance_from_sender(amount, coin));
        self.arg(a.clone(), a)
    }
    fn cmd(&mut self, c: Command) -> u16 {
        self.cmds.push(c);
        self.cmds.len() as u16 - 1
    }
}

fn balance_of(t: TypeTag) -> TypeTag {
    TypeTag::Struct(Box::new(fw("balance", "Balance", vec![t])))
}

struct Gen<'a> {
    env: &'a ExecEnv,
    metrics: Arc<sui_types::metrics::ExecutionMetrics>,
    sender: SuiAddress,
    gas: Object,
    v1: Object,
    v2: Object,
    lines: Vec<String>,
    inspect: Vec<String>,
}

impl Gen<'_> {
    /// A coin reservation of `owner`'s `Balance<coin>` as an object reference.
    fn reservation(&self, owner: SuiAddress, coin: TypeTag, amount: u64) -> ObjectRef {
        let acc = AccumulatorValue::get_field_id(owner, &balance_of(coin)).unwrap();
        ParsedObjectRefWithdrawal::new(*acc.inner(), self.env.epoch, amount).encode(SequenceNumber::new(), sui_types::digests::get_mainnet_chain_identifier())
    }
    fn reserve(&self, p: &mut Ptb, coin: TypeTag, amount: u64) -> Argument {
        let r = self.reservation(self.sender, coin.clone(), amount);
        p.arg(CallArg::Object(ObjectArg::ImmOrOwnedObject(r)), CallArg::FundsWithdrawal(FundsWithdrawalArg::balance_from_sender(amount, coin)))
    }

    /// Runs `p` and writes its line. `inspect`: `dev_inspect_transaction` with every check
    /// skipped, over `children` too.
    fn emit(&mut self, name: &str, pv: u64, p: &Ptb, payment: Option<Vec<ObjectRef>>, budget: u64, with_v2: bool, inspect: Option<&[Object]>) -> Result<()> {
        let (rgp, start_ms) = (self.env.rgp, self.env.start_ms);
        let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), Chain::Mainnet);
        let ex = sui_execution::executor(&cfg, true)?;
        let gas_data = GasData { payment: payment.unwrap_or_else(|| vec![self.gas.compute_object_reference()]), owner: self.sender, price: rgp, budget };
        let pt = ProgrammableTransaction { inputs: p.inputs.clone(), commands: p.cmds.clone() };
        let data = TransactionData::new_with_gas_data(TransactionKind::ProgrammableTransaction(pt), self.sender, gas_data);
        let kind = TransactionKind::ProgrammableTransaction(ProgrammableTransaction { inputs: p.rewritten.clone(), commands: p.cmds.clone() });
        let flags: Vec<bool> = p.inputs.iter().zip(&p.rewritten).map(|(a, b)| a != b).collect();
        let flags = flags.iter().any(|x| *x).then_some(flags);
        let mut objs: HashMap<ObjectID, Object> = HashMap::new();
        for o in [&self.gas, &self.v1].into_iter().chain(p.objs.iter()).chain(with_v2.then_some(&self.v2)) {
            objs.insert(o.id(), o.clone());
        }
        objs.extend(inspect.unwrap_or(&[]).iter().map(|o| (o.id(), o.clone())));
        let store = Store { objs, system: &self.env.system };
        let mut reads = Vec::new();
        for k in data.input_objects()? {
            if let InputObjectKind::ImmOrOwnedMoveObject(r) = &k {
                if is_reservation(&r.2) {
                    continue;
                }
            }
            if let InputObjectKind::MovePackage(id) = &k {
                if let Some(o) = store.get_package_object(id)? {
                    reads.push(ObjectReadResult::new(k, ObjectReadResultKind::Object(o.object().clone())));
                }
                continue;
            }
            let o = store.objs.get(&k.object_id()).context("input object")?;
            reads.push(ObjectReadResult::new(k, ObjectReadResultKind::Object(o.clone())));
        }
        let inputs = sui_types::transaction::CheckedInputObjects::new_for_replay(sui_types::transaction::InputObjects::new(reads));
        let params = sui_types::execution_params::ExecutionOrEarlyError::ok(None);
        let sysv = sui_types::base_types::SystemObjectVersions::empty();
        let mut line = serde_json::json!({ "name": format!("{name}-pv{pv}"), "pv": pv, "epoch": self.env.epoch, "rgp": rgp, "start_ms": start_ms, "tx": hex::encode(bcs::to_bytes(&data)?) });
        let (inner, fx) = if inspect.is_some() {
            let (inner, _, fx, res) = ex.dev_inspect_transaction(
                &store, &cfg, self.metrics.clone(), false, params, &self.env.epoch, start_ms, inputs, sysv, data.gas_data().clone(), rgp, kind, flags, self.sender, data.digest(), true,
            );
            let returns = res.ok().map(|cmds| cmds.iter().map(|(_, rets)| rets.iter().map(|(b, _)| hex::encode(b)).collect::<Vec<_>>()).collect::<Vec<_>>());
            eprintln!("{name} (pv {pv}): {:?} {returns:?} loaded {:?}", fx.status(), inner.loaded_runtime_objects.keys());
            line["returns"] = serde_json::to_value(returns)?;
            (inner, fx)
        } else {
            let (inner, _, fx, _, _) = ex.execute_transaction_to_effects(
                &store, &cfg, self.metrics.clone(), false, params, &self.env.epoch, start_ms, inputs, sysv, &sui_types::accumulator_root::EmptyUnsettledObjectFunds,
                data.gas_data().clone(), rgp, kind, flags, self.sender, data.digest(), &mut None,
            );
            eprintln!("{name} (pv {pv}): {:?} {:?}", fx.status(), fx.gas_cost_summary());
            (inner, fx)
        };
        let hexs = |v: Vec<&Object>| -> Result<Vec<String>> { v.into_iter().map(|o| Ok(hex::encode(bcs::to_bytes(o)?))).collect() };
        let mut all = vec![&self.gas];
        all.extend(&p.objs);
        if bcs::to_bytes(&data)?.windows(32).any(|w| w == pkg_id().as_ref()) {
            all.push(&self.v1);
        }
        if with_v2 {
            all.push(&self.v2);
        }
        line["objects"] = serde_json::to_value(hexs(all)?)?;
        line["latest"] = serde_json::to_value(hexs(inspect.unwrap_or(&[]).iter().collect())?)?;
        line["effects"] = hex::encode(bcs::to_bytes(&fx)?).into();
        line["events"] = (!inner.events.data.is_empty()).then(|| hex::encode(bcs::to_bytes(&inner.events).unwrap())).into();
        line["written"] = serde_json::to_value(hexs(inner.written.values().collect())?)?;
        let loaded: Vec<serde_json::Value> =
            inner.loaded_runtime_objects.iter().filter(|(id, _)| !inner.written.contains_key(id)).map(|(id, m)| serde_json::json!({"id": hex::encode(id), "version": m.version.value()})).collect();
        line["loaded"] = loaded.into();
        if inspect.is_some() { self.inspect.push(line.to_string()) } else { self.lines.push(line.to_string()) }
        Ok(())
    }
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [corpus, out] = args.as_slice() else { anyhow::bail!("usage: zui-truth-exec-limits <corpus> <out dir>") };
    let (corpus, out) = (Path::new(corpus), Path::new(out));
    let env = load_env(corpus)?;
    let registry = prometheus::Registry::new();
    let metrics = Arc::new(sui_types::metrics::ExecutionMetrics::new(&registry));
    let sender = SuiAddress::from(oid(0x55));
    let other = SuiAddress::from(oid(0x99));
    let prev = TransactionDigest::new([0x5b; 32]);
    let gas = Object::new_move(MoveObject::new_gas_coin(SequenceNumber::from_u64(100), oid(0x9a), 1_000_000_000_000), Owner::AddressOwner(sender), prev);
    let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(145), Chain::Mainnet);
    let (v1, v2) = packages(&env, &cfg)?;
    let mut g = Gen { env: &env, metrics, sender, gas, v1, v2, lines: vec![], inspect: vec![] };
    let two = ObjectID::from_single_byte(2);
    let big = 1_000_000_000u64;

    for pv in [142u64, 145] {
        // ---- siglimit
        let mut sig = |name: &str, f: &str, tys: Vec<TypeTag>, upgraded: bool| -> Result<()> {
            let mut p = Ptb::default();
            let pkg = if upgraded { oid(0x7d) } else { pkg_id() };
            p.cmd(call(pkg, "lim", "ok", vec![], vec![]));
            p.cmd(call(pkg, "lim", f, tys, vec![]));
            g.emit(&format!("siglimit/{name}"), pv, &p, None, big, upgraded, None)
        };
        sig("ref-112", "by_ref", vec![vecs(11)], false)?; // v5 112 nodes, v4 122
        sig("ref-122", "by_ref", vec![vecs(12)], false)?; // v5 122, v4 132
        sig("ref-132", "by_ref", vec![vecs(13)], false)?;
        sig("ret-121", "ret", vec![vecs(12)], false)?; // v4 131
        sig("ret-141", "ret", vec![vecs(14)], false)?;
        sig("ret-v5-128", "ret9", vec![vecs(13), vecs(10)], false)?; // 1 + 117 + 10
        sig("ret-v5-129", "ret9", vec![vecs(13), vecs(11)], false)?;
        sig("ret-v4-128", "ret9", vec![vecs(12), vecs(9)], false)?; // 118 + 10
        sig("ret-v4-129", "ret9", vec![vecs(12), vecs(10)], false)?;
        // the original package id, and the name of the upgrade's first definition
        sig("upgraded", "ret", vec![vecs(14)], true)?;

        // ---- layout
        for f in ["over", "at", "past", "enumat", "enumpast"] {
            let mut p = Ptb::default();
            let to = p.pure(&sender);
            p.cmd(call(pkg_id(), "lim", "ok", vec![], vec![]));
            p.cmd(call(pkg_id(), "lim", f, vec![], vec![to]));
            g.emit(&format!("layout/{f}"), pv, &p, None, big, false, None)?;
        }
        let mut p = Ptb::default();
        p.cmd(call(pkg_id(), "lim", "share_over", vec![], vec![]));
        g.emit("layout/share-over", pv, &p, None, big, false, None)?;
    }

    for pv in [137u64, 142, 145] {
        // ---- reserve: `n` from a reservation to `other`
        let n = 2 * big;
        let send = |g: &Gen, coin: TypeTag, n: u64| -> Ptb {
            let mut p = Ptb::default();
            let c = g.reserve(&mut p, coin, n);
            let to = p.pure(&other);
            p.cmd(Command::TransferObjects(vec![c], to));
            p
        };
        let redeem = |p: &mut Ptb, coin: TypeTag, n: u64| {
            let w = p.withdraw(n, coin.clone());
            let to = p.pure(&other);
            let r = p.cmd(call(two, "coin", "redeem_funds", vec![coin], vec![w]));
            p.cmd(Command::TransferObjects(vec![Argument::Result(r)], to));
        };
        let gas_res = g.reservation(sender, sui(), big);
        let real = g.gas.compute_object_reference();
        let p = send(&g, sui(), n);
        g.emit("reserve/coin-gas", pv, &p, None, big, false, None)?;
        g.emit("reserve/address-gas", pv, &p, Some(vec![]), big, false, None)?;
        g.emit("reserve/reserved-gas", pv, &p, Some(vec![gas_res]), big, false, None)?;
        g.emit("reserve/coin-and-reserved-gas", pv, &p, Some(vec![real, gas_res]), big, false, None)?;
        let p1 = send(&g, sui(), 1);
        g.emit("reserve/coin-and-reserved-gas-1", pv, &p1, Some(vec![real, gas_res]), big, false, None)?;
        let mut p = send(&g, sui(), n);
        redeem(&mut p, sui(), 500);
        g.emit("reserve/withdrawal-sui", pv, &p, None, big, false, None)?;
        let mut p = send(&g, tok(), n);
        redeem(&mut p, tok(), 500);
        g.emit("reserve/withdrawal-tok", pv, &p, None, big, false, None)?;
        // two reservations of one key, and one nothing uses
        let mut p = send(&g, sui(), n);
        let c = g.reserve(&mut p, sui(), 7);
        let to = p.pure(&other);
        p.cmd(Command::TransferObjects(vec![c], to));
        g.reserve(&mut p, sui(), 11);
        g.emit("reserve/three", pv, &p, Some(vec![]), big, false, None)?;
        // the commands fail
        let mut p = send(&g, sui(), n);
        p.cmd(call(pkg_id(), "lim", "ret", vec![TypeTag::U8], vec![]));
        g.emit("reserve/abort", pv, &p, Some(vec![]), big, false, None)?;
    }

    // ---- dev inspect: a Bag built from bytes, its one field stored at `at`
    let bag = oid(0xb5);
    let field = |at: u64| -> Result<Object> {
        let id = sui_types::dynamic_field::derive_dynamic_field_id(bag, &TypeTag::U64, &bcs::to_bytes(&9u64)?)?;
        let mut c = id.to_vec();
        c.extend_from_slice(&9u64.to_le_bytes());
        c.extend_from_slice(&77u64.to_le_bytes());
        let mo = unsafe { MoveObject::new_from_execution_with_limit(fw("dynamic_field", "Field", vec![TypeTag::U64, TypeTag::U64]).into(), false, SequenceNumber::from_u64(at), c, 512)? };
        Ok(Object::new_move(mo, Owner::ObjectOwner(bag.into()), TransactionDigest::new([0x5c; 32])))
    };
    let bytes = || {
        let mut b = bag.to_vec();
        b.extend_from_slice(&1u64.to_le_bytes());
        b
    };
    let real_bag = {
        let mo = unsafe { MoveObject::new_from_execution_with_limit(fw("bag", "Bag", vec![]).into(), true, SequenceNumber::from_u64(3), bytes(), 512)? };
        Object::new_move(mo, Owner::AddressOwner(sender), TransactionDigest::new([0x5c; 32]))
    };
    for pv in [142u64, 145] {
        let cases = |f: &str, tys: Vec<TypeTag>, real: Option<&Object>| -> Ptb {
            let mut p = Ptb::default();
            let b = p.raw(bytes());
            let k = p.pure(&9u64);
            if let Some(o) = real {
                p.obj(o);
            }
            p.cmd(call(two, "bag", "length", vec![], vec![b]));
            p.cmd(call(two, "bag", f, tys, vec![b, k]));
            p
        };
        let u = TypeTag::U64;
        let child = [field(5)?];
        g.emit("uids/contains", pv, &cases("contains", vec![u.clone()], None), None, big, false, Some(&child))?;
        g.emit("uids/contains-at-root", pv, &cases("contains", vec![u.clone()], None), None, big, false, Some(&[field(100)?]))?;
        g.emit("uids/contains-past-root", pv, &cases("contains", vec![u.clone()], None), None, big, false, Some(&[field(101)?]))?;
        g.emit("uids/contains-none", pv, &cases("contains", vec![u.clone()], None), None, big, false, Some(&[]))?;
        g.emit("uids/contains-typed", pv, &cases("contains_with_type", vec![u.clone(), u.clone()], None), None, big, false, Some(&child))?;
        // a real input with the same UID keeps its own root version (3): the field is newer
        g.emit("uids/contains-input-root", pv, &cases("contains", vec![u.clone()], Some(&real_bag)), None, big, false, Some(&child))?;
        let mut p = Ptb::default();
        let b = p.raw(bytes());
        let k = p.pure(&9u64);
        p.cmd(call(two, "bag", "remove", vec![u.clone(), u.clone()], vec![b, k]));
        p.cmd(call(two, "bag", "destroy_empty", vec![], vec![b]));
        g.emit("uids/remove", pv, &p, None, big, false, Some(&child))?;
    }

    std::fs::create_dir_all(out)?;
    for (file, lines) in [("exec_limits.jsonl", &g.lines), ("devinspect_uids.jsonl", &g.inspect)] {
        let mut f = std::fs::File::create(out.join(file))?;
        for l in lines {
            writeln!(f, "{l}")?;
        }
        eprintln!("exec-limits: {file}: {} vectors", lines.len());
    }
    Ok(())
}
