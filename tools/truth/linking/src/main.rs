//! zui-truth-linking: transactions whose packages do or do not link together, through Mysten's
//! executor. See README.md.
use anyhow::{Context, Result, ensure};
use move_binary_format::file_format::*;
use move_core_types::account_address::AccountAddress;
use move_core_types::language_storage::StructTag;
use std::collections::HashMap;
use std::sync::Arc;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::base_types::{EpochId, ObjectID, ObjectRef, SequenceNumber, SuiAddress, SystemObjectVersions, VersionNumber};
use sui_types::digests::TransactionDigest;
use sui_types::effects::{TransactionEffects, TransactionEffectsAPI};
use sui_types::error::SuiResult;
use sui_types::execution_params::ExecutionOrEarlyError;
use sui_types::move_package::MovePackage;
use sui_types::object::{MoveObject, Object, Owner};
use sui_types::storage::{BackingPackageStore, ObjectStore, PackageObject, ParentSync, RuntimeObjectResolver};
use sui_types::transaction::{
    Argument, CallArg, CheckedInputObjects, Command, GasData, InputObjects, ObjectArg, ObjectReadResult, ObjectReadResultKind, ProgrammableMoveCall,
    ProgrammableTransaction, TransactionData, TransactionDataAPI, TransactionKind,
};
use sui_types::{Identifier, TypeTag};

const EPOCH: u64 = 2000;
const RGP: u64 = 1000;
const START_MS: u64 = 1_800_000_000_000;
const BUDGET: u64 = 5_000_000_000;
const FRAMEWORK: u64 = 146;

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

/// `public fun <name>(): u64 { <each call, its result dropped>; <k> }`
struct Fun<'a> {
    name: &'a str,
    k: u64,
    calls: Vec<(ObjectID, &'a str, &'a str)>,
}

fn f<'a>(name: &'a str, k: u64, calls: &[(ObjectID, &'a str, &'a str)]) -> Fun<'a> {
    Fun { name, k, calls: calls.to_vec() }
}

/// A module with those functions, the empty structs `structs`, an `init` if asked, and a
/// constant of `pad` bytes. Address 0x0 stands for the package itself.
fn module(name: &str, structs: &[&str], funs: &[Fun], init: bool, pad: usize) -> Result<Vec<u8>> {
    let id = |s: &str| Identifier::new(s).unwrap();
    let mut m = CompiledModule {
        version: 7,
        publishable: true,
        self_module_handle_idx: ModuleHandleIndex(0),
        module_handles: vec![ModuleHandle { address: AddressIdentifierIndex(0), name: IdentifierIndex(0) }],
        datatype_handles: vec![],
        function_handles: vec![],
        field_handles: vec![],
        friend_decls: vec![],
        struct_def_instantiations: vec![],
        function_instantiations: vec![],
        field_instantiations: vec![],
        signatures: vec![Signature(vec![]), Signature(vec![SignatureToken::U64])],
        identifiers: vec![id(name), id("dummy")],
        address_identifiers: vec![AccountAddress::ZERO],
        constant_pool: vec![],
        metadata: vec![],
        struct_defs: vec![],
        function_defs: vec![],
        enum_defs: vec![],
        enum_def_instantiations: vec![],
        variant_handles: vec![],
        variant_instantiation_handles: vec![],
    };
    let ident = |m: &mut CompiledModule, s: &str| -> IdentifierIndex {
        let i = m.identifiers.iter().position(|x| x.as_str() == s).unwrap_or_else(|| {
            m.identifiers.push(id(s));
            m.identifiers.len() - 1
        });
        IdentifierIndex(i as u16)
    };
    let handle = |m: &mut CompiledModule, at: AccountAddress, s: &str| -> ModuleHandleIndex {
        let a = m.address_identifiers.iter().position(|x| *x == at).unwrap_or_else(|| {
            m.address_identifiers.push(at);
            m.address_identifiers.len() - 1
        });
        let h = ModuleHandle { address: AddressIdentifierIndex(a as u16), name: ident(m, s) };
        let i = m.module_handles.iter().position(|x| *x == h).unwrap_or_else(|| {
            m.module_handles.push(h);
            m.module_handles.len() - 1
        });
        ModuleHandleIndex(i as u16)
    };
    let fun_handle = |m: &mut CompiledModule, module: ModuleHandleIndex, s: &str, parameters: u16, return_: u16| -> FunctionHandleIndex {
        let h = FunctionHandle { module, name: ident(m, s), parameters: SignatureIndex(parameters), return_: SignatureIndex(return_), type_parameters: vec![] };
        let i = m.function_handles.iter().position(|x| *x == h).unwrap_or_else(|| {
            m.function_handles.push(h);
            m.function_handles.len() - 1
        });
        FunctionHandleIndex(i as u16)
    };
    for s in structs {
        let name = ident(&mut m, s);
        m.datatype_handles.push(DatatypeHandle { module: ModuleHandleIndex(0), name, abilities: AbilitySet::EMPTY | Ability::Drop, type_parameters: vec![] });
        m.struct_defs.push(StructDefinition {
            struct_handle: DatatypeHandleIndex(m.datatype_handles.len() as u16 - 1),
            field_information: StructFieldInformation::Declared(vec![FieldDefinition { name: IdentifierIndex(1), signature: TypeSignature(SignatureToken::Bool) }]),
        });
    }
    for x in funs {
        let function = fun_handle(&mut m, ModuleHandleIndex(0), x.name, 0, 1);
        let mut code = vec![];
        for (at, module, name) in &x.calls {
            let h = handle(&mut m, (*at).into(), module);
            code.push(Bytecode::Call(fun_handle(&mut m, h, name, 0, 1)));
            code.push(Bytecode::Pop);
        }
        code.extend([Bytecode::LdU64(x.k), Bytecode::Ret]);
        m.function_defs.push(FunctionDefinition { function, visibility: Visibility::Public, is_entry: false, acquires_global_resources: vec![], code: Some(CodeUnit { locals: SignatureIndex(0), code, jump_tables: vec![] }) });
    }
    if init {
        let h = handle(&mut m, AccountAddress::TWO, "tx_context");
        let name = ident(&mut m, "TxContext");
        m.datatype_handles.push(DatatypeHandle { module: h, name, abilities: AbilitySet::EMPTY | Ability::Drop, type_parameters: vec![] });
        let t = DatatypeHandleIndex(m.datatype_handles.len() as u16 - 1);
        m.signatures.push(Signature(vec![SignatureToken::MutableReference(Box::new(SignatureToken::Datatype(t)))]));
        let function = fun_handle(&mut m, ModuleHandleIndex(0), "init", 2, 0);
        let code = vec![Bytecode::MoveLoc(0), Bytecode::Pop, Bytecode::Ret];
        m.function_defs.push(FunctionDefinition { function, visibility: Visibility::Private, is_entry: false, acquires_global_resources: vec![], code: Some(CodeUnit { locals: SignatureIndex(0), code, jump_tables: vec![] }) });
    }
    if pad > 0 {
        m.constant_pool.push(Constant { type_: SignatureToken::Vector(Box::new(SignatureToken::U8)), data: bcs::to_bytes(&vec![7u8; pad])? });
    }
    let mut out = vec![];
    m.serialize_with_version(m.version, &mut out)?;
    Ok(out)
}

fn low(n: u8) -> ObjectID {
    ObjectID::from_single_byte(n)
}

fn call(package: ObjectID, module: &str, function: &str, arguments: Vec<Argument>) -> Command {
    Command::MoveCall(Box::new(ProgrammableMoveCall { package, module: module.into(), function: function.into(), type_arguments: vec![], arguments }))
}

/// A published package: its current version's id and its UpgradeCap.
#[derive(Clone, Copy)]
struct P {
    id: ObjectID,
    cap: ObjectID,
}

struct Ctx {
    pv: u64,
    cfg: ProtocolConfig,
    ex: Arc<dyn sui_execution::Executor + Send + Sync>,
    metrics: Arc<sui_types::metrics::ExecutionMetrics>,
    store: Store,
    sender: SuiAddress,
    gas: Object,
}

type Tx = (Vec<CallArg>, Vec<Command>);

impl Ctx {
    fn exec(&self, (inputs, commands): Tx) -> Result<(TransactionData, TransactionEffects, Option<Vec<u8>>, Vec<Object>)> {
        let pt = ProgrammableTransaction { inputs, commands };
        let gas = GasData { payment: vec![self.gas.compute_object_reference()], owner: self.sender, price: RGP, budget: BUDGET };
        let data = TransactionData::new_with_gas_data(TransactionKind::ProgrammableTransaction(pt), self.sender, gas);
        let mut reads = vec![];
        for k in data.input_objects()? {
            let o = self.store.0.get(&k.object_id()).with_context(|| format!("input {k:?}"))?;
            reads.push(ObjectReadResult::new(k, ObjectReadResultKind::Object(o.clone())));
        }
        let (inner, _, fx, _, _) = self.ex.execute_transaction_to_effects(
            &self.store,
            &self.cfg,
            self.metrics.clone(),
            false,
            ExecutionOrEarlyError::ok(None),
            &EPOCH,
            START_MS,
            CheckedInputObjects::new_for_replay(InputObjects::new(reads)),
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
        let events = if inner.events.data.is_empty() { None } else { Some(bcs::to_bytes(&inner.events)?) };
        Ok((data, fx, events, inner.written.values().cloned().collect()))
    }

    /// Runs a setup transaction and keeps what it wrote, except the gas coin.
    fn apply(&mut self, tx: Tx) -> Result<(ObjectID, Option<ObjectID>)> {
        let (_, fx, _, written) = self.exec(tx)?;
        ensure!(fx.status().is_ok(), "setup: {:?}", fx.status());
        let pkg = written.iter().find(|o| o.is_package()).context("no package")?.id();
        let cap = written.iter().find(|o| o.struct_tag().is_some_and(|t| t.name.as_str() == "UpgradeCap")).map(|o| o.id());
        for o in written {
            // the same transaction twice makes the same ids
            ensure!(!o.is_package() || !self.store.0.contains_key(&o.id()), "setup: package made twice");
            if o.id() != self.gas.id() {
                self.store.0.insert(o.id(), o);
            }
        }
        Ok((pkg, cap))
    }

    fn publish_tx(&self, before: Vec<Command>, modules: Vec<Vec<u8>>, deps: &[ObjectID]) -> Tx {
        let deps = [low(1), low(2)].into_iter().chain(deps.iter().copied()).collect();
        let n = before.len() as u16;
        let mut cmds = before;
        cmds.extend([Command::Publish(modules, deps), Command::TransferObjects(vec![Argument::Result(n)], Argument::Input(0))]);
        (vec![CallArg::Pure(self.sender.to_vec())], cmds)
    }

    fn upgrade_tx(&self, p: P, before: Vec<Command>, modules: Vec<Vec<u8>>, deps: &[ObjectID]) -> Tx {
        let deps: Vec<ObjectID> = [low(1), low(2)].into_iter().chain(deps.iter().copied()).collect();
        let digest = MovePackage::compute_digest_for_modules_and_deps(&modules, &deps, true).to_vec();
        let n = before.len() as u16;
        let mut cmds = before;
        cmds.extend([
            call(low(2), "package", "authorize_upgrade", vec![Argument::Input(0), Argument::Input(1), Argument::Input(2)]),
            Command::Upgrade(modules, deps, p.id, Argument::Result(n)),
            call(low(2), "package", "commit_upgrade", vec![Argument::Input(0), Argument::Result(n + 1)]),
        ]);
        let cap = CallArg::Object(ObjectArg::ImmOrOwnedObject(self.store.0[&p.cap].compute_object_reference()));
        (vec![cap, CallArg::Pure(vec![0]), CallArg::Pure(bcs::to_bytes(&digest).unwrap())], cmds)
    }

    fn publish(&mut self, modules: Vec<Vec<u8>>, deps: &[ObjectID]) -> Result<P> {
        let (id, cap) = self.apply(self.publish_tx(vec![], modules, deps))?;
        Ok(P { id, cap: cap.context("no cap")? })
    }

    fn upgrade(&mut self, p: P, modules: Vec<Vec<u8>>, deps: &[ObjectID]) -> Result<P> {
        Ok(P { id: self.apply(self.upgrade_tx(p, vec![], modules, deps))?.0, cap: p.cap })
    }

    /// A coin of the sender of type `<package>::<module>::<name>`, made up.
    fn coin(&mut self, n: u8, package: ObjectID, module: &str, name: &str) -> Result<CallArg> {
        let t = TypeTag::Struct(Box::new(StructTag { address: package.into(), module: Identifier::new(module)?, name: Identifier::new(name)?, type_params: vec![] }));
        let id = ObjectID::new([n; 32]);
        let mut contents = id.to_vec();
        contents.extend_from_slice(&1000u64.to_le_bytes());
        let mo = unsafe { MoveObject::new_from_execution(sui_types::coin::Coin::type_(t).into(), true, SequenceNumber::from_u64(5), contents, &self.cfg, false)? };
        let o = Object::new_move(mo, Owner::AddressOwner(self.sender), TransactionDigest::new([0x5b; 32]));
        let r = o.compute_object_reference();
        self.store.0.insert(id, o);
        Ok(CallArg::Object(ObjectArg::ImmOrOwnedObject(r)))
    }

    fn vector(&self, name: &str, tx: Tx) -> Result<()> {
        let (data, fx, events, written) = self.exec(tx)?;
        eprintln!("{}/{name}: {:?} {:?}", self.pv, fx.status(), fx.gas_cost_summary());
        let mut objects: Vec<&Object> = self.store.0.values().filter(|o| !sui_types::is_system_package(o.id())).collect();
        objects.sort_by_key(|o| o.id());
        let hexs = |v: Vec<&Object>| -> Result<Vec<String>> { v.into_iter().map(|o| Ok(hex::encode(bcs::to_bytes(o)?))).collect() };
        let line = serde_json::json!({
            "name": format!("{}/{name}", self.pv), "pv": self.pv, "epoch": EPOCH, "rgp": RGP, "start_ms": START_MS,
            "tx": hex::encode(bcs::to_bytes(&data)?), "objects": hexs(objects)?, "latest": [],
            "effects": hex::encode(bcs::to_bytes(&fx)?), "events": events.map(hex::encode), "written": hexs(written.iter().collect())?,
        });
        println!("{line}");
        Ok(())
    }
}

/// Module cycles across packages: `a` and `b` start with no dependencies; each is upgraded
/// against the other's first version, so each upgrade links and the two upgrades together do not.
fn cycles(c: &mut Ctx) -> Result<()> {
    let a1 = c.publish(vec![module("a", &[], &[f("f", 1, &[])], false, 0)?], &[])?;
    let b1 = c.publish(vec![module("b", &[], &[f("g", 2, &[])], false, 0)?], &[])?;
    let a2 = c.upgrade(a1, vec![module("a", &["T"], &[f("f", 1, &[]), f("h", 3, &[(b1.id, "b", "g")])], false, 0)?], &[b1.id])?;
    let b2 = c.upgrade(b1, vec![module("b", &["T"], &[f("g", 2, &[]), f("k", 4, &[(a1.id, "a", "f")])], false, 0)?], &[a1.id])?;
    // the same two packages with the new calls in modules of their own: the packages depend on
    // each other, no module does
    let x1 = c.publish(vec![module("a", &[], &[f("f", 5, &[])], false, 0)?], &[])?;
    let y1 = c.publish(vec![module("b", &[], &[f("g", 6, &[])], false, 0)?], &[])?;
    let x2 = c.upgrade(x1, vec![module("a", &["T"], &[f("f", 5, &[])], false, 0)?, module("a2", &[], &[f("h", 3, &[(y1.id, "b", "g")])], false, 0)?], &[y1.id])?;
    let y2 = c.upgrade(y1, vec![module("b", &["T"], &[f("g", 6, &[])], false, 0)?, module("b2", &[], &[f("k", 4, &[(x1.id, "a", "f")])], false, 0)?], &[x1.id])?;

    c.vector("cycle/one-side", (vec![], vec![call(a2.id, "a", "h", vec![])]))?;
    c.vector("cycle/other-side", (vec![], vec![call(b2.id, "b", "k", vec![])]))?;
    c.vector("cycle/packages-only", (vec![], vec![call(x2.id, "a2", "h", vec![]), call(y2.id, "b2", "k", vec![])]))?;
    c.vector("cycle/no-cycle-publish", c.publish_tx(vec![], vec![module("m", &[], &[f("x", 1, &[(x1.id, "a2", "h"), (y1.id, "b2", "k")])], true, 0)?], &[x2.id, y2.id]))?;
    let to = CallArg::Pure(vec![8; 32]);
    let transfer = |x: CallArg, y: CallArg| (vec![x, y, to.clone()], vec![Command::TransferObjects(vec![Argument::Input(0), Argument::Input(1)], Argument::Input(2))]);
    let (cx, cy) = (c.coin(0x21, x2.id, "a", "T")?, c.coin(0x22, y2.id, "b", "T")?);
    c.vector("cycle/packages-only-types", transfer(cx.clone(), cy))?;
    let (ca, cb) = (c.coin(0x23, a2.id, "a", "T")?, c.coin(0x24, b2.id, "b", "T")?);
    c.vector("cycle/one-type", (vec![ca.clone(), to.clone()], vec![Command::TransferObjects(vec![Argument::Input(0)], Argument::Input(1))]))?;
    if c.pv >= 143 {
        c.vector("cycle/calls", (vec![], vec![call(a2.id, "a", "f", vec![]), call(b2.id, "b", "g", vec![])]))?;
        c.vector("cycle/types", transfer(ca, cb))?;
        c.vector("cycle/publish-init", c.publish_tx(vec![], vec![module("m", &[], &[f("x", 1, &[])], true, 0)?], &[a2.id, b2.id]))?;
        c.vector("cycle/publish", c.publish_tx(vec![call(a1.id, "a", "f", vec![])], vec![module("m", &[], &[f("x", 1, &[])], false, 0)?], &[a2.id, b2.id]))?;
        // a dependency that imports the package being upgraded, next to the package's own first version
        let z1 = c.publish(vec![module("a", &[], &[f("f", 1, &[])], false, 0)?, module("o", &[], &[f("f", 1, &[])], false, 0)?], &[])?;
        let w1 = c.publish(vec![module("b", &[], &[f("g", 2, &[(z1.id, "a", "f")])], false, 0)?], &[z1.id])?;
        let up = |calls: &[(ObjectID, &'static str, &'static str)]| -> Result<Vec<Vec<u8>>> { Ok(vec![module("a", &[], &[f("f", 1, &[])], false, 0)?, module("o", &[], &[f("f", 1, calls)], false, 0)?]) };
        c.vector("cycle/upgrade-own-older", c.upgrade_tx(z1, vec![], up(&[(w1.id, "b", "g")])?, &[w1.id, z1.id]))?;
        c.vector("cycle/upgrade-own-older-unused", c.upgrade_tx(z1, vec![], up(&[])?, &[z1.id]))?;
    }
    // an upgrade that names the package's own older version as a dependency: the new version
    // replaces it in the linkage
    if c.pv >= 143 {
        let o = || module("o", &[], &[f("f", 9, &[])], false, 0);
        let e = || -> Result<Vec<u8>> {
            let mut m = CompiledModule::deserialize_with_defaults(&module("e", &["T"], &[f("f", 9, &[])], false, 0)?)?;
            m.function_defs[0].visibility = Visibility::Private;
            m.function_defs[0].is_entry = true;
            let mut out = vec![];
            m.serialize_with_version(m.version, &mut out)?;
            Ok(out)
        };
        let q1 = c.publish(vec![o()?], &[])?;
        c.vector("own-older/upgrade-init", c.upgrade_tx(q1, vec![], vec![o()?, module("i", &[], &[f("x", 1, &[])], true, 0)?], &[q1.id]))?;
        let q2 = c.upgrade(q1, vec![o()?, e()?], &[q1.id])?;
        c.vector("own-older/call", (vec![], vec![call(q2.id, "o", "f", vec![])]))?;
        c.vector("own-older/entry", (vec![], vec![call(q2.id, "e", "f", vec![])]))?;
        let t = c.coin(0x25, q2.id, "e", "T")?;
        c.vector("own-older/type", (vec![t, to.clone()], vec![Command::TransferObjects(vec![Argument::Input(0)], Argument::Input(1)), call(q2.id, "e", "f", vec![])]))?;
        c.vector("own-older/dependency", c.publish_tx(vec![], vec![module("m", &[], &[f("x", 1, &[(q1.id, "o", "f")])], true, 0)?], &[q2.id]))?;
    }
    // inside one package
    let me = ObjectID::ZERO;
    let m = |name: &str, deps: &[&'static str]| -> Result<Vec<u8>> { module(name, &[], &[f("f", 1, &deps.iter().map(|d| (me, *d, "f")).collect::<Vec<_>>())], false, 0) };
    c.vector("cycle/in-package", c.publish_tx(vec![], vec![m("a", &["b"])?, m("b", &["a"])?], &[]))?;
    c.vector("cycle/in-package-reached", c.publish_tx(vec![], vec![m("a", &["b"])?, m("b", &["a"])?, m("c", &["a"])?], &[]))?;
    c.vector("cycle/in-package-long", c.publish_tx(vec![], vec![m("a", &["b"])?, m("b", &["c"])?, m("c", &["a"])?, m("d", &["e", "a"])?, m("e", &[])?], &[]))?;
    c.vector("cycle/in-package-diamond", c.publish_tx(vec![], vec![m("a", &[])?, m("b", &["a"])?, m("c", &["a"])?, m("d", &["b", "c", "a"])?], &[]))?;
    Ok(())
}

/// Linkages that are not closed: `e` was built against the second version of `d`.
fn closure(c: &mut Ctx) -> Result<()> {
    let d1 = c.publish(vec![module("d", &[], &[f("v1", 1, &[])], false, 0)?], &[])?;
    let d2 = c.upgrade(d1, vec![module("d", &[], &[f("v1", 1, &[]), f("v2", 2, &[])], false, 0)?, module("n", &[], &[f("v", 2, &[])], false, 0)?], &[])?;
    let e = c.publish(vec![module("e", &[], &[f("u", 1, &[(d1.id, "d", "v2")])], false, 0)?], &[d2.id])?;
    // uses only what the first version has
    let e0 = c.publish(vec![module("e", &[], &[f("u", 1, &[(d1.id, "d", "v1")])], false, 0)?], &[d2.id])?;
    // uses a module the first version lacks
    let en = c.publish(vec![module("e", &[], &[f("u", 1, &[(d1.id, "n", "v")])], false, 0)?], &[d2.id])?;
    // links to `d` without importing it
    let eu = c.publish(vec![module("e", &[], &[f("u", 1, &[])], false, 0)?], &[d2.id])?;
    let up = c.publish(vec![module("p", &[], &[f("x", 1, &[])], false, 0)?], &[])?;
    let before = || vec![call(up.id, "p", "x", vec![])];
    let p = |init: bool, pad: usize| module("m", &[], &[f("x", 1, &[])], init, pad);
    for (name, deps) in [
        ("missing", vec![e.id]),
        ("older", vec![e.id, d1.id]),
        ("older-module", vec![en.id, d1.id]),
        ("older-unused", vec![e0.id, d1.id]),
        ("missing-unused", vec![eu.id]),
        ("whole", vec![e.id, d2.id]),
        ("whole-module", vec![en.id, d2.id]),
    ] {
        for init in [true, false] {
            let s = if init { "init" } else { "plain" };
            // execution version 4 meets an open linkage at the first command that makes a VM
            // (VMVerificationOrDeserializationError), which deepwave does not model
            if c.pv < 143 && init && matches!(name, "missing" | "older" | "older-module") {
                continue;
            }
            c.vector(&format!("closure/publish-{s}/{name}"), c.publish_tx(before(), vec![p(init, 0)?], &deps))?;
            let mods = vec![module("p", &[], &[f("x", 1, &[])], false, 0)?, module("q", &[], &[f("x", 1, &[])], init, 0)?];
            c.vector(&format!("closure/upgrade-{s}/{name}"), c.upgrade_tx(up, vec![], mods, &deps))?;
        }
    }
    // the publish is paid by the byte before the linkage is refused
    for pad in [1_000, 20_000, 45_000] {
        let mods = (0..3).map(|i| module(&format!("m{i}"), &[], &[f("x", 1, &[])], i == 0, pad)).collect::<Result<Vec<_>>>()?;
        c.vector(&format!("closure/publish-paid/{pad}"), c.publish_tx(vec![], mods, &[e.id]))?;
    }
    c.vector("closure/call", (vec![], vec![call(e.id, "e", "u", vec![]), call(d1.id, "d", "v1", vec![])]))?;
    Ok(())
}

fn main() -> Result<()> {
    let registry = prometheus::Registry::new();
    let metrics = Arc::new(sui_types::metrics::ExecutionMetrics::new(&registry));
    let sender = SuiAddress::from(ObjectID::new([0x55; 32]));
    let mut system: HashMap<ObjectID, Object> = HashMap::new();
    for p in sui_framework_snapshot::load_bytecode_snapshot(FRAMEWORK)? {
        system.insert(p.id, Object::new_system_package(&p.modules(), SequenceNumber::from_u64(1), p.dependencies.clone(), TransactionDigest::genesis_marker()));
    }
    let gas = Object::with_id_owner_version_for_testing(ObjectID::new([0x6a; 32]), SequenceNumber::from_u64(10), Owner::AddressOwner(sender));
    for pv in [142u64, 145, 147] {
        for part in [cycles, closure] {
            let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), Chain::Mainnet);
            let mut objs = system.clone();
            objs.insert(gas.id(), gas.clone());
            let ex = sui_execution::executor(&cfg, true)?;
            part(&mut Ctx { pv, cfg, ex, metrics: metrics.clone(), store: Store(objs), sender, gas: gas.clone() })?;
        }
    }
    Ok(())
}
