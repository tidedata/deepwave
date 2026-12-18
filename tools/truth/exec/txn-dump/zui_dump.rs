//! Execution vectors from Mysten's own transactional tests: what `latest::Executor` was given and
//! what it returned, one JSON line per programmable transaction in the format of `zui-truth-exec
//! synth` (exec/src/synth.rs), appended to `$ZUI_DUMP_FILE`. `run.sh` compiles this file into a
//! copy of the Sui tree's `sui-execution` crate.
//!
//! The store is wrapped so every object the executor read is recorded: `objects` are the inputs
//! and the objects read at a version or under a bound, `latest` the ones read through
//! `get_object`, `loaded` the reads the transaction did not write. System packages are left out:
//! the tests' genesis installs the built-in framework of `pv` (`"builtin":true`). The VM keeps the
//! packages it loaded between transactions, so every user package the process has seen goes along.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::Mutex;
use sui_types::base_types::{ConsensusObjectVersion, EpochId, ObjectID, ObjectRef, SequenceNumber, SuiAddress, VersionNumber};
use sui_types::digests::TransactionDigest;
use sui_types::effects::{TransactionEffects, TransactionEffectsAPI};
use sui_types::error::SuiResult;
use sui_types::inner_temporary_store::InnerTemporaryStore;
use sui_types::object::Object;
use sui_types::storage::{BackingPackageStore, BackingStore, ObjectStore, PackageObject, ParentSync, RuntimeObjectResolver};
use sui_types::transaction::{GasData, TransactionData, TransactionDataV1, TransactionExpiration, TransactionKind};

pub(crate) struct Recorder<'a> {
    inner: &'a dyn BackingStore,
    at_version: Mutex<BTreeMap<(ObjectID, SequenceNumber), Object>>,
    latest: Mutex<BTreeMap<ObjectID, Object>>,
}

impl<'a> Recorder<'a> {
    pub(crate) fn new(inner: &'a dyn BackingStore) -> Self {
        Self { inner, at_version: Default::default(), latest: Default::default() }
    }
    fn record(&self, o: &Object) {
        self.at_version.lock().unwrap().insert((o.id(), o.version()), o.clone());
    }
}

impl BackingPackageStore for Recorder<'_> {
    fn get_package_object(&self, id: &ObjectID) -> SuiResult<Option<PackageObject>> {
        let p = self.inner.get_package_object(id)?;
        if let Some(p) = &p {
            self.record(p.object());
        }
        Ok(p)
    }
}

impl RuntimeObjectResolver for Recorder<'_> {
    fn read_child_object(&self, parent: &ObjectID, child: &ObjectID, bound: SequenceNumber) -> SuiResult<Option<Object>> {
        let o = self.inner.read_child_object(parent, child, bound)?;
        if let Some(o) = &o {
            self.record(o);
        }
        Ok(o)
    }
    fn get_object_received_at_version(&self, owner: &ObjectID, id: &ObjectID, version: SequenceNumber, epoch: EpochId) -> SuiResult<Option<Object>> {
        let o = self.inner.get_object_received_at_version(owner, id, version, epoch)?;
        if let Some(o) = &o {
            self.record(o);
        }
        Ok(o)
    }
}

impl ObjectStore for Recorder<'_> {
    fn get_object(&self, id: &ObjectID) -> Option<Object> {
        let o = self.inner.get_object(id)?;
        self.latest.lock().unwrap().insert(*id, o.clone());
        Some(o)
    }
    fn get_object_by_key(&self, id: &ObjectID, version: VersionNumber) -> Option<Object> {
        let o = self.inner.get_object_by_key(id, version)?;
        self.record(&o);
        Some(o)
    }
    fn load_implicitly_read_system_object(&self, id: &ObjectID, version: ConsensusObjectVersion) -> Option<Object> {
        let o = self.inner.load_implicitly_read_system_object(id, version)?;
        self.record(&o);
        Some(o)
    }
}

impl ParentSync for Recorder<'_> {
    fn get_latest_parent_entry_ref_deprecated(&self, id: ObjectID) -> Option<ObjectRef> {
        self.inner.get_latest_parent_entry_ref_deprecated(id)
    }
}

/// The inputs of one execution, taken before the executor consumes them.
pub(crate) struct Before {
    inputs: Vec<Object>,
    data: TransactionData,
    digest: TransactionDigest,
    pv: u64,
    epoch: EpochId,
    start_ms: u64,
    rgp: u64,
}

pub(crate) fn before(
    cfg: &sui_protocol_config::ProtocolConfig,
    inputs: &sui_types::transaction::CheckedInputObjects,
    kind: &TransactionKind,
    gas: &GasData,
    sender: SuiAddress,
    digest: TransactionDigest,
    epoch: EpochId,
    start_ms: u64,
    rgp: u64,
    plain: bool,
) -> Option<Before> {
    std::env::var_os("ZUI_DUMP_FILE")?;
    if !plain || !matches!(kind, TransactionKind::ProgrammableTransaction(_)) || !cfg.enable_coin_regulation() {
        return None;
    }
    let data = TransactionData::V1(TransactionDataV1 { kind: kind.clone(), sender, gas_data: gas.clone(), expiration: TransactionExpiration::None });
    Some(Before {
        inputs: inputs.inner().iter_objects().cloned().collect(),
        data,
        digest,
        pv: cfg.version.as_u64(),
        epoch,
        start_ms,
        rgp,
    })
}

fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn objs<'a>(it: impl Iterator<Item = &'a Object>) -> String {
    it.map(|o| format!("\"{}\"", hex(&bcs::to_bytes(o).unwrap()))).collect::<Vec<_>>().join(",")
}

fn system_package(o: &Object) -> bool {
    o.is_package() && sui_types::is_system_package(o.id())
}

pub(crate) fn after(b: Before, store: Recorder<'_>, out: &InnerTemporaryStore, fx: &TransactionEffects) {
    static SEEN: Mutex<BTreeSet<TransactionDigest>> = Mutex::new(BTreeSet::new());
    let mut seen = SEEN.lock().unwrap();
    // the fullnode executes what the validator executed
    if !seen.insert(b.digest) {
        return;
    }
    static PACKAGES: Mutex<BTreeMap<ObjectID, Object>> = Mutex::new(BTreeMap::new());
    let mut packages = PACKAGES.lock().unwrap();
    let reads = store.at_version.into_inner().unwrap();
    let latest = store.latest.into_inner().unwrap();
    let input_ids: BTreeSet<ObjectID> = b.inputs.iter().map(|o| o.id()).collect();
    let mut objects: BTreeMap<(ObjectID, SequenceNumber), &Object> = reads.iter().map(|(k, o)| (*k, o)).collect();
    for o in packages.values() {
        objects.insert((o.id(), o.version()), o);
    }
    for o in &b.inputs {
        objects.insert((o.id(), o.version()), o);
    }
    let changed: BTreeSet<ObjectID> = fx.object_changes().iter().map(|c| c.id).collect();
    let loaded = reads
        .values()
        .chain(latest.values())
        .filter(|o| !o.is_package() && !input_ids.contains(&o.id()) && !changed.contains(&o.id()))
        .map(|o| (o.id(), o.version().value()))
        .collect::<BTreeSet<_>>();
    let events = if out.events.data.is_empty() { "null".to_string() } else { format!("\"{}\"", hex(&bcs::to_bytes(&out.events).unwrap())) };
    let name = std::env::var("ZUI_DUMP_NAME").unwrap_or_default();
    let line = format!(
        "{{\"name\":\"{name}/{}\",\"pv\":{},\"chain\":\"unknown\",\"builtin\":true,\"epoch\":{},\"rgp\":{},\"start_ms\":{},\"digest\":\"{}\",\"tx\":\"{}\",\"objects\":[{}],\"latest\":[{}],\"effects\":\"{}\",\"events\":{events},\"written\":[{}],\"loaded\":[{}]}}\n",
        seen.len(),
        b.pv,
        b.epoch,
        b.rgp,
        b.start_ms,
        hex(b.digest.inner()),
        hex(&bcs::to_bytes(&b.data).unwrap()),
        objs(objects.values().copied().filter(|o| !system_package(o))),
        objs(latest.values().filter(|o| !system_package(o))),
        hex(&bcs::to_bytes(fx).unwrap()),
        objs(out.written.values()),
        loaded.iter().map(|(id, v)| format!("{{\"id\":\"{}\",\"version\":{v}}}", hex(id.as_ref()))).collect::<Vec<_>>().join(","),
    );
    drop(objects);
    for o in reads.values().chain(out.written.values()) {
        if o.is_package() && !system_package(o) {
            packages.insert(o.id(), o.clone());
        }
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(std::env::var_os("ZUI_DUMP_FILE").unwrap()).unwrap();
    f.write_all(line.as_bytes()).unwrap();
}
