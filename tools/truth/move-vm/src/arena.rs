//! `arena corpus|synth <corpus> <vectors>`: the JIT's package arena (`package_arena_size_in_bytes`,
//! move-vm-runtime cache/arena.rs, parity row G35), measured with Mysten's own code.
//!
//! Every package goes through `MoveRuntime::resolve_and_cache_package` (validate_package, then
//! jit/execution/translate.rs into a bumpalo `Bump` with `set_allocation_limit`) on a fresh
//! runtime whose `runtime_limits_config.package_arena_size` is the limit under test. A package
//! that loads reports the arena's `allocated_bytes()` through the runtime telemetry
//! (`total_arena_size`: the runtime holds that one package); one that does not reports its
//! status (PACKAGE_ARENA_LIMIT_REACHED is "arena").
//!
//! `corpus` runs every corpus package object and every framework snapshot package at the
//! protocol limit (10 MB, `package_arena_size_in_bytes` from 136, the same default before) and at
//! smaller limits, which put real packages on both sides of the bump's halving and limit checks.
//! `synth` builds adversarial packages (below), runs each through the publish path of protocol
//! 141 (signing-time metered verifier, deserialization, `MovePackage::new_initial` with its size
//! limit, `validate_package` with its JIT, the Sui verifier) and measures the ones that pass.
//!
//! Output: <vectors>/move-vm-arena/{packages.bin, arena.jsonl} (corpus) and
//! {synth.bin, synth.jsonl} (synth). README.md has the formats, and those of `arena v5`.
use super::*;
use move_binary_format::file_format::{
    AddressIdentifierIndex, CodeUnit, DatatypeHandle, DatatypeHandleIndex, DatatypeTyParameter, EnumDefInstantiation, EnumDefInstantiationIndex,
    EnumDefinition, EnumDefinitionIndex, FieldDefinition, FieldHandle, FieldHandleIndex, FieldInstantiation, FunctionDefinition, FunctionHandle,
    FunctionHandleIndex, FunctionInstantiation, FunctionInstantiationIndex, IdentifierIndex, ModuleHandle, ModuleHandleIndex, Signature,
    SignatureIndex, StructDefInstantiation, StructDefinition, StructDefinitionIndex, StructFieldInformation, TypeSignature, VariantDefinition,
    VariantHandle, VariantInstantiationHandle,
};
use move_core_types::resolver::IntraPackageName;
use move_core_types::vm_status::StatusCode;
use move_vm_runtime::cache::move_cache::ResolvedPackageResult;
use move_vm_runtime::natives::functions::{NativeFunctionTable, NativeFunctions};

/// The protocol's limit (`package_arena_size_in_bytes`) and the bump's effective "none".
pub const LIMIT: u64 = 10_000_000;
const INF: u64 = u64::MAX;
/// Extra limits for the corpus: real packages land on both sides of each.
const TEST_LIMITS: [u64; 10] = [448, 1_000, 4_000, 16_000, 60_000, 200_000, 700_000, 2_000_000, 5_000_000, 9_000_000];

pub fn cmd_arena(args: &[String]) -> Result<()> {
    match args.first().map(|s| s.as_str()) {
        Some("corpus") => cmd_corpus(&args[1..]),
        Some("synth") => cmd_synth(&args[1..]),
        Some("bump") => cmd_bump(&args[1..]),
        Some("v5") => cmd_v5(&args[1..]),
        Some("layouts") => cmd_layouts(Path::new(args.get(1).ok_or_else(|| anyhow!("out dir"))?)),
        _ => bail!("usage: zui-truth-move-vm arena corpus|synth <corpus> <vectors> | arena bump <out.jsonl> <sequences> | arena v5 <vectors> [<out dir>] | arena layouts <out dir>"),
    }
}

struct One<'a>(&'a SerializedPackage);

impl ModuleResolver for One<'_> {
    type Error = anyhow::Error;
    fn get_packages_static<const N: usize>(&self, ids: [AccountAddress; N]) -> Result<[Option<SerializedPackage>; N]> {
        Ok(ids.map(|id| (id == self.0.version_id).then(|| self.0.clone())))
    }
    fn get_packages<'a>(&self, ids: impl ExactSizeIterator<Item = &'a AccountAddress>) -> Result<Vec<Option<SerializedPackage>>> {
        Ok(ids.map(|id| (*id == self.0.version_id).then(|| self.0.clone())).collect())
    }
}

fn runtime_with_limit(table: &NativeFunctionTable, cfg: &ProtocolConfig, limit: u64) -> Result<MoveRuntime> {
    let mut vmc = sui_adapter_latest::adapter::vm_config(cfg);
    vmc.runtime_limits_config.package_arena_size = Some(limit);
    let natives = NativeFunctions::new(table.clone()).map_err(|e| anyhow!("natives: {e:?}"))?;
    Ok(MoveRuntime::new(natives, vmc))
}

/// ("ok", allocated_bytes) or (status, 0): "arena" for PACKAGE_ARENA_LIMIT_REACHED, else "err:<major>".
pub fn measure(table: &NativeFunctionTable, cfg: &ProtocolConfig, sp: &SerializedPackage, limit: u64) -> Result<(String, u64)> {
    let rt = runtime_with_limit(table, cfg, limit)?;
    Ok(match rt.resolve_and_cache_package(One(sp), sp.version_id) {
        Ok(ResolvedPackageResult::Found(_)) => {
            let t = rt.get_telemetry_report();
            if t.package_cache_count != 1 {
                bail!("{} packages cached", t.package_cache_count);
            }
            ("ok".into(), t.total_arena_size)
        }
        Ok(ResolvedPackageResult::NotFound) => bail!("package not found"),
        Err(e) if e.major_status() == StatusCode::PACKAGE_ARENA_LIMIT_REACHED => ("arena".into(), 0),
        Err(e) => (format!("err:{}", e.major_status() as u64), 0),
    })
}

fn module_bytes(sp: &SerializedPackage) -> usize {
    sp.modules.values().map(|m| m.len()).sum()
}

fn cmd_corpus(args: &[String]) -> Result<()> {
    let corpus = PathBuf::from(args.first().ok_or_else(|| anyhow!("corpus dir"))?);
    let out = PathBuf::from(args.get(1).ok_or_else(|| anyhow!("vectors dir"))?).join("move-vm-arena");
    let sui = PathBuf::from(std::env::var("ZUI_SUI_SRC").map_err(|_| anyhow!("ZUI_SUI_SRC"))?);
    let t0 = Instant::now();
    // Every framework snapshot (distinct bytes) and every corpus package object.
    let mut pkgs: Vec<Pkg> = vec![];
    let mut seen = BTreeSet::new();
    let snaps = sui.join("crates/sui-framework-snapshot/bytecode_snapshot");
    let mut vers: Vec<u64> = std::fs::read_dir(&snaps)?.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect();
    vers.sort();
    for v in vers {
        for mp in framework_move_packages_at(&sui, v)? {
            let sp = mp.into_serialized_move_package().map_err(|e| anyhow!("{e:?}"))?;
            if seen.insert(bcs::to_bytes(&sp.modules)?) {
                pkgs.push(Pkg { sp, src: "framework" });
            }
        }
    }
    let nf = pkgs.len();
    // corpus package objects: the checkpoints' and packages/<id>.obj (zui-truth-exec packages)
    let mut user: BTreeMap<AccountAddress, Pkg> = corpus_packages(&corpus)?.into_iter().map(|p| (p.sp.version_id, p)).collect();
    if let Ok(rd) = std::fs::read_dir(corpus.join("packages")) {
        let mut files: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).filter(|p| p.extension().is_some_and(|x| x == "obj")).collect();
        files.sort();
        for f in files {
            let obj: sui_types::object::Object = bcs::from_bytes(&std::fs::read(&f)?).with_context(|| format!("decode {}", f.display()))?;
            let Some(pkg) = obj.data.try_as_package() else { continue };
            let id: AccountAddress = pkg.id().into();
            if is_system(&id) || id.to_vec()[..31].iter().all(|b| *b == 0) {
                continue;
            }
            if let Ok(sp) = pkg.into_serialized_move_package() {
                user.entry(sp.version_id).or_insert(Pkg { sp, src: "corpus" });
            }
        }
    }
    pkgs.extend(user.into_values());
    eprintln!("{} framework snapshot packages, {} corpus packages", nf, pkgs.len() - nf);
    let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(top_pv()), Chain::Mainnet);
    let table = sui_move_natives_latest::all_natives(true, &cfg);
    let limits: Vec<u64> = [LIMIT, INF].into_iter().chain(TEST_LIMITS).collect();
    let rows: Vec<Vec<serde_json::Value>> = pkgs
        .par_iter()
        .enumerate()
        .map(|(i, p)| -> Result<Vec<serde_json::Value>> {
            let mut rows = vec![];
            let mut inf_ab = 0;
            for &l in &limits {
                let (st, ab) = measure(&table, &cfg, &p.sp, l)?;
                if l == INF {
                    inf_ab = ab;
                }
                // a limit far above what the package uses only repeats the unlimited result
                if l != LIMIT && l != INF && inf_ab != 0 && l > 4 * inf_ab {
                    continue;
                }
                let lj = if l == INF { serde_json::Value::Null } else { l.into() };
                rows.push(serde_json::json!({"i": i, "id": p.sp.version_id.to_hex(), "src": p.src, "bytes": module_bytes(&p.sp), "limit": lj, "st": st, "ab": ab}));
            }
            Ok(rows)
        })
        .collect::<Result<_>>()?;
    let _ = std::fs::remove_dir_all(&out);
    std::fs::create_dir_all(&out)?;
    write_packages(&out.join("packages.bin"), &pkgs.iter().collect::<Vec<_>>())?;
    let mut f = std::io::BufWriter::new(std::fs::File::create(out.join("arena.jsonl"))?);
    let (mut max_ab, mut max_at, mut n_fail, mut by_st) = (0u64, String::new(), 0u64, BTreeMap::<String, u64>::new());
    for r in rows.iter().flatten() {
        writeln!(f, "{r}")?;
        let st = r["st"].as_str().unwrap().to_string();
        if r["limit"] == LIMIT {
            *by_st.entry(st.clone()).or_default() += 1;
            if st == "arena" {
                n_fail += 1;
            }
        }
        if r["limit"].is_null() {
            let ab = r["ab"].as_u64().unwrap();
            if ab > max_ab {
                max_ab = ab;
                max_at = format!("{} {} ({} module bytes)", r["src"], r["id"], r["bytes"]);
            }
        }
    }
    f.flush()?;
    eprintln!(
        "{} packages, {} rows in {:.0?}; at {LIMIT}: {by_st:?}, {n_fail} over the arena limit; largest unlimited arena {max_ab} bytes: {max_at}",
        pkgs.len(),
        rows.iter().map(|r| r.len()).sum::<usize>(),
        t0.elapsed()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The bump allocator alone

/// `arena bump <out.jsonl> <n>`: `n` random allocation sequences on move-vm-runtime's public
/// `ArenaBuilder::new_bounded` (the package arena: bumpalo `Bump::new` with
/// `set_allocation_limit`), one line each: {"seed", "limit" (null: none), "ops": [[align, size], ...],
/// "res": [allocated_bytes after the op, or -1 when it fails]}. Sizes are whole elements of
/// u8/u16/u32/u64/u128 (alignment 1/2/4/8/16), zero included; failed ops leave the arena as it
/// was and the sequence goes on.
fn cmd_bump(args: &[String]) -> Result<()> {
    use move_vm_runtime::cache::arena::ArenaBuilder;
    let out = PathBuf::from(args.first().ok_or_else(|| anyhow!("out.jsonl"))?);
    let n: u64 = args.get(1).map(|s| s.parse()).transpose()?.unwrap_or(2000);
    let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(top_pv()), Chain::Mainnet);
    let limits = [0u64, 1, 447, 448, 449, 960, 1_000, 4_000, 4_032, 4_033, 12_000, 65_000, 300_000, 1_000_000, LIMIT, INF];
    let mut f = std::io::BufWriter::new(std::fs::File::create(&out)?);
    for seed in 0..n {
        let mut r = Rng(seed.wrapping_mul(0x2545f4914f6cdd1d) ^ 0xa7e4a);
        let limit = limits[r.below(limits.len() as u64) as usize];
        let mut vmc = sui_adapter_latest::adapter::vm_config(&cfg);
        vmc.runtime_limits_config.package_arena_size = Some(limit);
        let a = ArenaBuilder::new_bounded(&vmc);
        let steps = 1 + r.below(200);
        // most sequences stay small; some reach megabytes
        let scale = [64u64, 512, 4_096, 65_536, 1 << 20, 4 << 20][r.below(6) as usize];
        let (mut ops, mut res) = (vec![], vec![]);
        for _ in 0..steps {
            let align = 1u64 << r.below(5);
            let mut count = match r.below(10) {
                0 => 0,
                1..=6 => r.below(1 + scale / 8 / align),
                _ => r.below(1 + scale / align),
            } as usize;
            // An empty 16-aligned slice on the never-used arena is placed at bumpalo's static
            // EMPTY_CHUNK, whose address mod 16 depends on the binary (seeds below 50 keep it to
            // record this build's answer).
            if seed >= 50 && count == 0 && align == 16 && a.allocated_bytes() == 0 {
                count = 1;
            }
            let ok = match align {
                1 => a.alloc_vec(std::iter::repeat_n(0u8, count)).is_ok(),
                2 => a.alloc_vec(std::iter::repeat_n(0u16, count)).is_ok(),
                4 => a.alloc_vec(std::iter::repeat_n(0u32, count)).is_ok(),
                8 => a.alloc_vec(std::iter::repeat_n(0u64, count)).is_ok(),
                _ => a.alloc_vec(std::iter::repeat_n(0u128, count)).is_ok(),
            };
            ops.push([align, count as u64 * align]);
            res.push(if ok { a.allocated_bytes() as i64 } else { -1 });
        }
        let lj = if limit == INF { serde_json::Value::Null } else { limit.into() };
        writeln!(f, "{}", serde_json::json!({"seed": seed, "limit": lj, "ops": ops, "res": res}))?;
    }
    f.flush()?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Adversarial packages

/// One module `m` at address 0 (publish substitutes the package id), with an empty signature 0.
pub fn base_module() -> CompiledModule {
    CompiledModule {
        version: move_binary_format::file_format_common::VERSION_7,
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
        signatures: vec![Signature(vec![])],
        identifiers: vec![Identifier::new("m").unwrap()],
        address_identifiers: vec![AccountAddress::ZERO],
        constant_pool: vec![],
        metadata: vec![],
        struct_defs: vec![],
        function_defs: vec![],
        enum_defs: vec![],
        enum_def_instantiations: vec![],
        variant_handles: vec![],
        variant_instantiation_handles: vec![],
    }
}

fn nested_vec(nodes: usize) -> SignatureToken {
    let mut t = SignatureToken::U8;
    for _ in 1..nodes {
        t = SignatureToken::Vector(Box::new(t));
    }
    t
}

/// Adds `fun <name>(<params>) { <code> }` (private), the parameters being signature `params`.
fn add_fn(m: &mut CompiledModule, name: &str, params: u16, locals: u16, code: Vec<Bytecode>) {
    m.identifiers.push(Identifier::new(name).unwrap());
    m.function_handles.push(FunctionHandle {
        module: ModuleHandleIndex(0),
        name: IdentifierIndex((m.identifiers.len() - 1) as u16),
        parameters: SignatureIndex(params),
        return_: SignatureIndex(0),
        type_parameters: vec![],
    });
    m.function_defs.push(FunctionDefinition {
        function: FunctionHandleIndex((m.function_handles.len() - 1) as u16),
        visibility: Visibility::Private,
        is_entry: false,
        acquires_global_resources: vec![],
        code: Some(CodeUnit { locals: SignatureIndex(locals), code, jump_tables: vec![] }),
    });
}

/// Signature amplification: `k` functions whose parameters are one shared signature of `p`
/// tokens of `nodes` nodes (vector^(nodes-1)<u8>), plus one with `last` such parameters. The
/// JIT translates a function's parameter types once per function (alloc_function), so a few
/// bytes per function buy p * nodes * 48 arena bytes. The verifier bounds it per function
/// (10_000 weighted type nodes, parameters + returns + locals) and per module (500_000).
fn sig_package(k: usize, p: usize, nodes: usize, last: usize) -> Vec<CompiledModule> {
    let mut m = base_module();
    m.signatures.push(Signature(vec![nested_vec(nodes); p]));
    // the pool has no duplicates (DUPLICATE_ELEMENT)
    let g = if last == p || last == 0 {
        1
    } else {
        m.signatures.push(Signature(vec![nested_vec(nodes); last]));
        2
    };
    for i in 0..k {
        add_fn(&mut m, &format!("f{i}"), 1, 0, vec![Bytecode::Ret]);
    }
    if last > 0 {
        add_fn(&mut m, "g", g, 0, vec![Bytecode::Ret]);
    }
    vec![m]
}

/// The most instructions: functions of `LdTrue; Pop` pairs (1 byte each, 48 arena bytes each),
/// up to the code-offset limit per function, `n` instructions in all.
fn code_package(n: usize) -> Vec<CompiledModule> {
    let mut m = base_module();
    let mut left = n;
    let mut i = 0;
    while left > 0 {
        let pairs = (left.min(65_000) / 2).max(1);
        let mut code = vec![];
        for _ in 0..pairs {
            code.push(Bytecode::LdTrue);
            code.push(Bytecode::Pop);
        }
        code.push(Bytecode::Ret);
        add_fn(&mut m, &format!("c{i}"), 0, 0, code);
        left = left.saturating_sub(pairs * 2 + 1);
        i += 1;
    }
    vec![m]
}

/// Constants: `vector<vector<u8>>` of empty vectors (1 byte each, one 48-byte ConstantValue
/// each), in constants of at most `per` elements, `n` elements in all.
fn const_package(n: usize, per: usize) -> Vec<CompiledModule> {
    let mut m = base_module();
    let mut left = n;
    while left > 0 {
        let c = left.min(per);
        let mut data = vec![];
        let mut x = c as u64;
        loop {
            let b = (x & 0x7f) as u8;
            x >>= 7;
            if x == 0 {
                data.push(b);
                break;
            }
            data.push(b | 0x80);
        }
        data.extend(std::iter::repeat_n(0u8, c));
        m.constant_pool.push(Constant { type_: SignatureToken::Vector(Box::new(SignatureToken::Vector(Box::new(SignatureToken::U8)))), data });
        left -= c;
    }
    vec![m]
}

/// The publish path of a protocol 141 transaction: "ok" with the stored package, or the stage
/// that refused it.
fn publish(cfg: &ProtocolConfig, table: &NativeFunctionTable, fw: &[MovePackage], mut modules: Vec<CompiledModule>) -> Result<(String, Option<SerializedPackage>)> {
    let bytes: Vec<Vec<u8>> = modules
        .iter()
        .map(|m| {
            let mut b = vec![];
            m.serialize_with_version(m.version, &mut b).map(|_| b).map_err(|e| anyhow!("serialize: {e:?}"))
        })
        .collect::<Result<_>>()?;
    let total: usize = bytes.iter().map(|b| b.len()).sum();
    if total as u64 > cfg.max_tx_size_bytes() {
        return Ok((format!("tx-size:{total}"), None));
    }
    // Signing: sui-transaction-checks check_non_system_packages_to_be_published (the
    // VerifierSigningConfig defaults: 2.2M meter units per function, module and package).
    {
        let bc = cfg.binary_config(Some(true));
        let ms: Vec<CompiledModule> = match bytes.iter().map(|b| CompiledModule::deserialize_with_config(b, &bc)).collect::<Result<Vec<_>, _>>() {
            Ok(ms) => ms,
            Err(e) => return Ok((format!("deserialize-signing:{:?}", e.major_status()), None)),
        };
        let vc = cfg.verifier_config(Some((10_000, 10_000, 2_200_000)));
        let mut meter = sui_verifier_latest::meter::SuiVerifierMeter::new(move_vm_config::verifier::MeterConfig {
            max_per_fun_meter_units: Some(2_200_000),
            max_per_mod_meter_units: Some(2_200_000),
            max_per_pkg_meter_units: Some(2_200_000),
        });
        let metrics = Arc::new(sui_types::metrics::BytecodeVerifierMetrics::new(&prometheus::Registry::new()));
        if let Err(e) = sui_adapter_latest::adapter::run_metered_move_bytecode_verifier(&ms, &vc, &mut meter, &metrics) {
            return Ok((format!("signing-meter:{e}"), None));
        }
    }
    // Execution: deserialize_package, publish_and_init_package.
    let bc = cfg.binary_config(None);
    for (b, m) in bytes.iter().zip(modules.iter_mut()) {
        match CompiledModule::deserialize_with_config(b, &bc) {
            Ok(d) => *m = d,
            Err(e) => return Ok((format!("deserialize:{:?}", e.major_status()), None)),
        }
    }
    let id = sui_types::base_types::ObjectID::new([0xa7; 32]);
    sui_adapter_latest::adapter::substitute_package_id(&mut modules, id).map_err(|e| anyhow!("{e:?}"))?;
    let deps: Vec<&MovePackage> = fw.iter().filter(|p| matches!(u16::from_be_bytes([p.id().to_vec()[30], p.id().to_vec()[31]]), 1 | 2)).collect();
    let mp = match MovePackage::new_initial(&modules, cfg, deps.iter().copied()) {
        Ok(mp) => mp,
        Err(e) => return Ok((format!("package:{:?}", e.kind()), None)),
    };
    let sp = mp.into_serialized_move_package().map_err(|e| anyhow!("{e:?}"))?;
    let rt = runtime_with_limit(table, cfg, cfg.package_arena_size_in_bytes_as_option().unwrap_or(LIMIT))?;
    let store = Store {
        by_version: fw
            .iter()
            .map(|p| Ok((AccountAddress::from(p.id()), Pkg { sp: p.into_serialized_move_package().map_err(|e| anyhow!("{e:?}"))?, src: "framework" })))
            .collect::<Result<_>>()?,
    };
    let mut gs = GasStatus::new_unmetered();
    if let Err(e) = rt.validate_package(&store, *id, sp.clone(), &mut SuiGasMeter(&mut gs), native_extensions(cfg)?) {
        let st = if e.major_status() == StatusCode::PACKAGE_ARENA_LIMIT_REACHED { "arena".to_string() } else { format!("vm:{:?}", e.major_status()) };
        return Ok((st, Some(sp)));
    }
    for m in &modules {
        if let Err(e) = sui_verifier_latest::verifier::sui_verify_module_unmetered(m, &BTreeMap::new(), &cfg.verifier_config(None)) {
            return Ok((format!("sui-verifier:{e:?}"), Some(sp)));
        }
    }
    Ok(("ok".into(), Some(sp)))
}

fn cmd_synth(args: &[String]) -> Result<()> {
    let out = PathBuf::from(args.get(1).ok_or_else(|| anyhow!("vectors dir"))?).join("move-vm-arena");
    let sui = PathBuf::from(std::env::var("ZUI_SUI_SRC").map_err(|_| anyhow!("ZUI_SUI_SRC"))?);
    let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(top_pv()), Chain::Mainnet);
    let table = sui_move_natives_latest::all_natives(true, &cfg);
    let fw = framework_move_packages(&sui)?;
    eprintln!(
        "protocol {}: package_arena_size_in_bytes {:?}, max_move_package_size {}, max_tx_size_bytes {}",
        top_pv(),
        cfg.package_arena_size_in_bytes_as_option(),
        cfg.max_move_package_size(),
        cfg.max_tx_size_bytes()
    );
    // (name, modules)
    let mut cases: Vec<(String, Vec<CompiledModule>)> = vec![];
    // the per-function verifier budget is 10_000 weighted nodes: 128 parameters of 78 nodes
    for k in [1, 2, 4, 8, 16, 20, 21, 22, 24, 32, 50, 51] {
        cases.push((format!("sig/k{k}/p128/n78"), sig_package(k, 128, 78, 0)));
    }
    // one over the per-function budget, and a parameter one over the JIT's 128 nodes
    cases.push(("sig/k1/p128/n79".into(), sig_package(1, 128, 79, 0)));
    cases.push(("sig/k1/p1/n129".into(), sig_package(1, 1, 129, 0)));
    for n in [10_000, 50_000, 90_000, 99_000, 102_000, 130_000] {
        cases.push((format!("code/n{n}"), code_package(n)));
    }
    for n in [10_000, 50_000, 90_000, 101_000, 130_000] {
        cases.push((format!("const/n{n}"), const_package(n, 50_000)));
    }
    let mut rows = vec![];
    let mut pkgs: Vec<Pkg> = vec![];
    let record = |name: &str, modules: Vec<CompiledModule>, rows: &mut Vec<serde_json::Value>, pkgs: &mut Vec<Pkg>| -> Result<String> {
        let (verdict, sp) = publish(&cfg, &table, &fw, modules)?;
        let mut row = serde_json::json!({"name": name, "publish": verdict});
        if let Some(sp) = sp {
            let (st, ab) = measure(&table, &cfg, &sp, LIMIT)?;
            let (st_inf, ab_inf) = measure(&table, &cfg, &sp, INF)?;
            row["i"] = pkgs.len().into();
            row["bytes"] = module_bytes(&sp).into();
            row["st"] = st.into();
            row["ab"] = ab.into();
            row["st_inf"] = st_inf.into();
            row["ab_inf"] = ab_inf.into();
            pkgs.push(Pkg { sp, src: "synth" });
        }
        eprintln!("{row}");
        rows.push(row);
        Ok(verdict)
    };
    for (name, ms) in cases {
        record(&name, ms, &mut rows, &mut pkgs)?;
    }
    // The boundary: the most whole functions that fit, then one more function with 1..128
    // parameters; and the same with 77-node parameters (other remainders mod the chunk sizes).
    for nodes in [78usize, 77, 40] {
        let mut k = 1;
        while matches!(publish(&cfg, &table, &fw, sig_package(k + 1, 128, nodes, 0))?.0.as_str(), "ok") {
            k += 1;
        }
        for last in 1..=128 {
            let name = format!("edge/k{k}/p128/n{nodes}/last{last}");
            record(&name, sig_package(k, 128, nodes, last), &mut rows, &mut pkgs)?;
        }
    }
    std::fs::create_dir_all(&out)?;
    write_packages(&out.join("synth.bin"), &pkgs.iter().collect::<Vec<_>>())?;
    let mut f = std::io::BufWriter::new(std::fs::File::create(out.join("synth.jsonl"))?);
    for r in &rows {
        writeln!(f, "{r}")?;
    }
    f.flush()?;
    // per family: largest arena that publishes, smallest package refused by the arena
    let mut fam: BTreeMap<String, (u64, String, Option<(u64, String)>)> = BTreeMap::new();
    for r in &rows {
        let name = r["name"].as_str().unwrap();
        let e = fam.entry(name.split('/').next().unwrap().to_string()).or_insert((0, String::new(), None));
        if r["publish"] == "ok" && r["ab"].as_u64().unwrap_or(0) > e.0 {
            *e = (r["ab"].as_u64().unwrap(), name.to_string(), e.2.clone());
        }
        if r["publish"] == "arena" {
            let b = r["bytes"].as_u64().unwrap();
            if e.2.as_ref().is_none_or(|(x, _)| b < *x) {
                e.2 = Some((b, name.to_string()));
            }
        }
    }
    for (k, (ab, at, refused)) in fam {
        eprintln!("{k}: largest published arena {ab} bytes ({at}); smallest refused by the arena: {refused:?}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Execution version 5: `arena v5 <vectors>`

/// Protocol and framework snapshot of the `v5` run (execution version 5 starts at 143).
const V5_PV: u64 = 147;
const V5_SNAPSHOT: u64 = 146;
/// `package_arena_size_in_bytes` from protocol 143.
const LIMIT5: u64 = 20_000_000;
const TEST_LIMITS5: [u64; 8] = [448, 1_000, 4_000, 16_000, 60_000, 200_000, 700_000, 2_000_000];

fn row(i: usize, p: &Pkg, limit: u64, st: String, ab: u64) -> serde_json::Value {
    let lj = if limit == INF { serde_json::Value::Null } else { limit.into() };
    serde_json::json!({"i": i, "id": p.sp.version_id.to_hex(), "src": p.src, "bytes": module_bytes(&p.sp), "limit": lj, "st": st, "ab": ab})
}

fn write_rows(path: &Path, rows: impl Iterator<Item = serde_json::Value>) -> Result<()> {
    let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
    for r in rows {
        writeln!(f, "{r}")?;
    }
    f.flush()?;
    Ok(())
}

/// `arena v5 <vectors>`: the same measurements for execution version 5 (interned types and keys,
/// size formulas, 20 MB), written to <vectors>/move-vm-arena/v5: `arena.jsonl` over the corpus'
/// `../packages.bin`, `synth.bin`/`synth.jsonl` (the 10 MB cases again, the framework snapshot
/// and packages around 20 MB) and `rand.bin`/`rand.jsonl` (random modules). Needs a 1.86 tree.
fn cmd_v5(args: &[String]) -> Result<()> {
    let base = PathBuf::from(args.first().ok_or_else(|| anyhow!("vectors dir"))?).join("move-vm-arena");
    let out = PathBuf::from(args.get(1).cloned().unwrap_or(base.join("v5").display().to_string()));
    let sui = PathBuf::from(std::env::var("ZUI_SUI_SRC").map_err(|_| anyhow!("ZUI_SUI_SRC"))?);
    std::fs::create_dir_all(&out)?;
    let cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(V5_PV), Chain::Mainnet);
    if cfg.package_arena_size_in_bytes_as_option() != Some(LIMIT5) {
        bail!("package_arena_size_in_bytes {:?}", cfg.package_arena_size_in_bytes_as_option());
    }
    let table = sui_move_natives_latest::all_natives(true, &cfg);
    let fw = framework_move_packages_at(&sui, V5_SNAPSHOT)?;
    // corpus
    let pkgs = read_packages(&base.join("packages.bin"))?;
    let limits: Vec<u64> = [INF, LIMIT5].into_iter().chain(TEST_LIMITS5).collect();
    let rows: Vec<Vec<serde_json::Value>> = pkgs
        .par_iter()
        .enumerate()
        .map(|(i, p)| -> Result<Vec<serde_json::Value>> {
            let mut rows = vec![];
            let mut inf_ab = 0;
            for &l in &limits {
                if l != INF && l != LIMIT5 && inf_ab != 0 && l > 4 * inf_ab {
                    continue;
                }
                let (st, ab) = measure(&table, &cfg, &p.sp, l)?;
                if l == INF {
                    inf_ab = ab;
                }
                rows.push(row(i, p, l, st, ab));
            }
            Ok(rows)
        })
        .collect::<Result<_>>()?;
    let max = rows.iter().flatten().filter(|r| r["limit"].is_null()).max_by_key(|r| r["ab"].as_u64().unwrap()).cloned();
    let refused = rows.iter().flatten().filter(|r| r["limit"] == LIMIT5 && r["st"] != "ok").count();
    eprintln!("corpus: {} packages, {} rows, {refused} refused at {LIMIT5}, largest {max:?}", pkgs.len(), rows.iter().map(|r| r.len()).sum::<usize>());
    write_rows(&out.join("arena.jsonl"), rows.into_iter().flatten())?;
    drop(pkgs);

    // adversarial and framework packages at the protocol limit and none
    let mut srows = vec![];
    let mut spk: Vec<Pkg> = vec![];
    let mut record = |name: String, publish: String, sp: SerializedPackage| -> Result<()> {
        let (st, ab) = measure(&table, &cfg, &sp, LIMIT5)?;
        let (st_inf, ab_inf) = measure(&table, &cfg, &sp, INF)?;
        let r = serde_json::json!({"name": name, "publish": publish, "i": spk.len(), "bytes": module_bytes(&sp), "st": st, "ab": ab, "st_inf": st_inf, "ab_inf": ab_inf});
        eprintln!("{r}");
        srows.push(r);
        spk.push(Pkg { sp, src: "synth" });
        Ok(())
    };
    for mp in &fw {
        record(format!("framework/{}", mp.id()), "-".into(), mp.into_serialized_move_package().map_err(|e| anyhow!("{e:?}"))?)?;
    }
    // every kind of bytecode, enum and generic the synth packages of move-vm-gas have
    let gas = base.parent().unwrap().join("move-vm-gas/packages.bin");
    for p in read_packages(&gas)? {
        if p.sp.version_id.to_vec()[..2] == [0x5a, 0x7e] {
            record(format!("gas/{}", p.sp.version_id.to_hex()), "-".into(), p.sp)?;
        }
    }
    let mut cases: Vec<(String, Vec<CompiledModule>)> = vec![];
    for k in [1, 20, 22, 50] {
        cases.push((format!("sig/k{k}/p128/n78"), sig_package(k, 128, 78, 0)));
    }
    cases.push(("sig/k1/p1/n128".into(), sig_package(1, 1, 128, 0)));
    cases.push(("sig/k1/p1/n129".into(), sig_package(1, 1, 129, 0)));
    cases.push(("code/n99000".into(), code_package(99_000)));
    for n in [50_000, 90_000] {
        cases.push((format!("const/n{n}"), const_package(n, 50_000)));
    }
    for (name, ms) in cases {
        let (verdict, sp) = publish(&cfg, &table, &fw, ms)?;
        if let Some(sp) = sp {
            record(name, verdict, sp)?;
        } else {
            eprintln!("{name}: {verdict}");
        }
    }
    // the edge: the most functions of one shared (params, locals) pair that publish, then one
    // more with 1..n parameters
    for shape in [Shape::Prim, Shape::Nested, Shape::Params] {
        let at = |k: usize, last: usize| publish(&cfg, &table, &fw, shape_package(shape, k, last));
        let (mut lo, mut hi) = (1usize, 2_000usize);
        if at(lo, 0)?.0 != "ok" {
            bail!("{shape:?}: {}", at(lo, 0)?.0);
        }
        while lo + 1 < hi {
            let mid = (lo + hi) / 2;
            if at(mid, 0)?.0 == "ok" { lo = mid } else { hi = mid }
        }
        eprintln!("{shape:?}: {lo} functions publish, {}: {}", lo + 1, at(lo + 1, 0)?.0);
        for k in [lo / 2, lo, lo + 1] {
            let (v, sp) = at(k, 0)?;
            if let Some(sp) = sp {
                record(format!("edge/{shape:?}/k{k}"), v, sp)?;
            }
        }
        for last in 1..=shape_params(shape) {
            let (v, sp) = at(lo, last)?;
            if let Some(sp) = sp {
                record(format!("edge/{shape:?}/k{lo}/last{last}"), v, sp)?;
            }
        }
    }
    write_packages(&out.join("synth.bin"), &spk.iter().collect::<Vec<_>>())?;
    write_rows(&out.join("synth.jsonl"), srows.into_iter())?;

    // random modules
    let made: Vec<(Pkg, Vec<serde_json::Value>)> = (0..3_000u64)
        .into_par_iter()
        .map(|seed| -> Result<(Pkg, Vec<serde_json::Value>)> {
            let mut r = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x5a7e);
            let p = Pkg { sp: random_package(&mut r, seed, true)?, src: "rand" };
            let (st, ab) = measure(&table, &cfg, &p.sp, INF)?;
            let mut rows = vec![row(seed as usize, &p, INF, st, ab)];
            for _ in 0..4 {
                let l = 1 + r.below(ab * 5 / 4 + 1_000);
                let (st, ab) = measure(&table, &cfg, &p.sp, l)?;
                rows.push(row(seed as usize, &p, l, st, ab));
            }
            Ok((p, rows))
        })
        .collect::<Result<_>>()?;
    let mut by: BTreeMap<String, u64> = BTreeMap::new();
    for (_, rows) in &made {
        *by.entry(rows[0]["st"].as_str().unwrap().into()).or_default() += 1;
    }
    eprintln!("random: {} packages, with no limit: {by:?}", made.len());
    write_packages(&out.join("rand.bin"), &made.iter().map(|(p, _)| p).collect::<Vec<_>>())?;
    write_rows(&out.join("rand.jsonl"), made.into_iter().flat_map(|(_, r)| r))?;
    cmd_layouts(&out)
}

/// Type layouts over random packages: which types have a runtime and an annotated layout under
/// execution version 5 (147) and 4 (142). Type arguments are sized so that many substituted field
/// types land around 128 nodes.
fn cmd_layouts(out: &Path) -> Result<()> {
    let cfg5 = ProtocolConfig::get_for_version(ProtocolVersion::new(V5_PV), Chain::Mainnet);
    let cfg4 = ProtocolConfig::get_for_version(ProtocolVersion::new(142), Chain::Mainnet);
    let t5 = sui_move_natives_latest::all_natives(true, &cfg5);
    let t4 = sui_move_natives_v4::all_natives(true, &cfg4);
    let made: Vec<(Pkg, Vec<serde_json::Value>)> = (0..1_500u64)
        .into_par_iter()
        .map(|seed| -> Result<(Pkg, Vec<serde_json::Value>)> {
            let mut r = Rng(seed.wrapping_mul(0x9e3779b97f4a7c15) ^ 0x1a70);
            let p = Pkg { sp: random_package(&mut r, seed, false)?, src: "rand" };
            let dts: Vec<(Identifier, Identifier, usize)> = p
                .sp
                .modules
                .iter()
                .flat_map(|(n, b)| {
                    let m = CompiledModule::deserialize_with_defaults(b).unwrap();
                    let own = |h: DatatypeHandleIndex| {
                        let h = &m.datatype_handles[h.0 as usize];
                        (n.clone(), m.identifiers[h.name.0 as usize].clone(), h.type_parameters.len())
                    };
                    m.struct_defs.iter().map(|d| own(d.struct_handle)).chain(m.enum_defs.iter().map(|d| own(d.enum_handle))).collect::<Vec<_>>()
                })
                .collect();
            let mut rows = vec![];
            if dts.is_empty() {
                return Ok((p, rows));
            }
            let rt5 = MoveRuntime::new(NativeFunctions::new(t5.clone()).map_err(|e| anyhow!("{e:?}"))?, sui_adapter_latest::adapter::vm_config(&cfg5));
            let vm5 = rt5.make_vm(One(&p.sp), LinkageContext::new(p.sp.linkage_table.clone()).map_err(|e| anyhow!("{e:?}"))?).map_err(|e| anyhow!("{e:?}"))?;
            let rt4 = move_vm_runtime_v4::runtime::MoveRuntime::new(
                move_vm_runtime_v4::natives::functions::NativeFunctions::new(t4.clone()).map_err(|e| anyhow!("{e:?}"))?,
                sui_adapter_v4::adapter::vm_config(&cfg4),
            );
            let vm4 = rt4
                .make_vm(One(&p.sp), move_vm_runtime_v4::shared::linkage_context::LinkageContext::new(p.sp.linkage_table.clone()).map_err(|e| anyhow!("{e:?}"))?)
                .map_err(|e| anyhow!("{e:?}"))?;
            for _ in 0..12 {
                let (m, n, np) = dts[r.below(dts.len() as u64) as usize].clone();
                let mut left = 127usize;
                let mut args = vec![];
                for k in 0..np {
                    let rest = np - k - 1;
                    let most = (left - rest).min(if r.below(3) == 0 { 127 } else { 70 });
                    let size = if r.below(4) == 0 { 1 } else { 1 + r.below(most as u64) as usize };
                    left -= size;
                    args.push((1..size).fold(TypeTag::U8, |t, _| TypeTag::Vector(Box::new(t))));
                }
                let tag = TypeTag::Struct(Box::new(StructTag { address: p.sp.original_id, module: m, name: n, type_params: args }));
                let st = |r: Result<(), StatusCode>| match r {
                    Ok(()) => "ok".to_string(),
                    Err(c) => format!("{}", c as u64),
                };
                rows.push(serde_json::json!({"i": seed, "tag": hex::encode(bcs::to_bytes(&tag)?),
                    "v5": st(vm5.runtime_type_layout(&tag).map(|_| ()).map_err(|e| e.major_status())),
                    "v5a": st(vm5.annotated_type_layout(&tag).map(|_| ()).map_err(|e| e.major_status())),
                    "v4": st(vm4.runtime_type_layout(&tag).map(|_| ()).map_err(|e| e.major_status())),
                    "v4a": st(vm4.annotated_type_layout(&tag).map(|_| ()).map_err(|e| e.major_status())),
                }));
            }
            Ok((p, rows))
        })
        .collect::<Result<_>>()?;
    let mut by: BTreeMap<String, u64> = BTreeMap::new();
    for r in made.iter().flat_map(|(_, r)| r) {
        *by.entry(format!("v5 {} {} v4 {} {}", r["v5"], r["v5a"], r["v4"], r["v4a"])).or_default() += 1;
    }
    eprintln!("layouts: {by:#?}");
    write_packages(&out.join("layout.bin"), &made.iter().map(|(p, _)| p).collect::<Vec<_>>())?;
    write_rows(&out.join("layout.jsonl"), made.into_iter().flat_map(|(_, r)| r))
}

/// What fills a version 5 arena: a `SizedArenaType` (184 bytes) per parameter and local slot
/// however small the type, and a size formula entry per datatype node and per type parameter.
#[derive(Clone, Copy, Debug)]
enum Shape {
    /// 128 `u8` parameters and 127 `u8` locals
    Prim,
    /// parameters `S<S<..S<u8>>>`
    Nested,
    /// parameters `P<T0, .., T7>` of a generic function
    Params,
}

fn shape_params(s: Shape) -> usize {
    match s {
        Shape::Prim => 128,
        Shape::Nested => 30,
        Shape::Params => 128,
    }
}

/// `k` functions with the shape's full signatures and, with `last`, one of `last` parameters,
/// in modules of 250 functions.
fn shape_package(shape: Shape, k: usize, last: usize) -> Vec<CompiledModule> {
    let mut out = vec![];
    let mut left = k;
    while left > 0 {
        let n = left.min(250);
        left -= n;
        let mut m = base_module();
        m.identifiers[0] = Identifier::new(format!("m{}", out.len())).unwrap();
        let np = match shape {
            Shape::Prim => 0,
            Shape::Nested => 1,
            Shape::Params => 8,
        };
        let tok = match shape {
            Shape::Prim => SignatureToken::U8,
            Shape::Nested | Shape::Params => {
                m.identifiers.push(Identifier::new("S").unwrap());
                m.identifiers.push(Identifier::new("x").unwrap());
                m.datatype_handles.push(DatatypeHandle {
                    module: ModuleHandleIndex(0),
                    name: IdentifierIndex(1),
                    abilities: AbilitySet::EMPTY,
                    type_parameters: vec![DatatypeTyParameter { constraints: AbilitySet::EMPTY, is_phantom: false }; np],
                });
                m.struct_defs.push(StructDefinition {
                    struct_handle: DatatypeHandleIndex(0),
                    field_information: StructFieldInformation::Declared(vec![FieldDefinition { name: IdentifierIndex(2), signature: TypeSignature(SignatureToken::TypeParameter(0)) }]),
                });
                if matches!(shape, Shape::Nested) {
                    let mut t = SignatureToken::U8;
                    for _ in 0..60 {
                        t = SignatureToken::DatatypeInstantiation(Box::new((DatatypeHandleIndex(0), vec![t])));
                    }
                    t
                } else {
                    SignatureToken::DatatypeInstantiation(Box::new((DatatypeHandleIndex(0), (0..np as u16).map(SignatureToken::TypeParameter).collect())))
                }
            }
        };
        m.signatures.push(Signature(vec![tok.clone(); shape_params(shape)]));
        let locals = if matches!(shape, Shape::Prim) {
            m.signatures.push(Signature(vec![tok.clone(); 127]));
            2
        } else {
            0
        };
        let abort = || vec![Bytecode::LdU64(0), Bytecode::Abort];
        for i in 0..n {
            add_fn(&mut m, &format!("f{i}"), 1, locals, abort());
        }
        if left == 0 && last > 0 {
            let g = if last == shape_params(shape) {
                1
            } else {
                m.signatures.push(Signature(vec![tok.clone(); last]));
                m.signatures.len() as u16 - 1
            };
            add_fn(&mut m, "g", g, 0, abort());
        }
        if matches!(shape, Shape::Params) {
            for h in &mut m.function_handles {
                h.type_parameters = vec![AbilitySet::EMPTY; np];
            }
        }
        out.push(m);
    }
    out
}

/// Random modules over one package address and two others: structs and enums (generic, nested,
/// with names shared between datatypes and functions), function signatures, every instantiation
/// table, constants, calls into the package and, with `external`, calls and datatypes out of it. Bodies end in `abort`, so any
/// signature verifies.
fn random_package(r: &mut Rng, seed: u64, external: bool) -> Result<SerializedPackage> {
    let me = AccountAddress::new([0xa7; 32]);
    let others = [AccountAddress::new([0xb1; 32]), AccountAddress::new([0xb2; 32])];
    let n_mod = 1 + r.below(4) as usize;
    // module names in random order against their dependency order
    let mut names: Vec<usize> = (0..n_mod).collect();
    for i in (1..n_mod).rev() {
        names.swap(i, r.below(i as u64 + 1) as usize);
    }
    // datatypes defined so far in the package: (module index, name, number of type parameters)
    let mut defined: Vec<(usize, String, usize)> = vec![];
    // plain functions (no parameters) defined so far: (module index, name)
    let mut funs: Vec<(usize, String)> = vec![];
    let mut modules: BTreeMap<Identifier, Vec<u8>> = BTreeMap::new();
    let mut origins = indexmap::IndexMap::new();
    for mi in 0..n_mod {
        let mut b = Gen { m: base_module(), ids: BTreeMap::new(), others, types: vec![], sigs: BTreeMap::new() };
        b.m.address_identifiers = vec![me, others[0], others[1]];
        b.m.identifiers.clear();
        let mname = format!("m{}", names[mi]);
        let self_name = b.ident(&mname);
        b.m.module_handles[0].name = self_name;
        b.sigs.insert(vec![], 0);
        // handles of earlier modules of the package and of two external modules
        let mut mh: BTreeMap<usize, u16> = BTreeMap::new();
        for (dm, name, np) in defined.clone() {
            if r.below(2) == 0 {
                continue;
            }
            let h = b.module_of(&mut mh, dm, &format!("m{}", names[dm]));
            b.datatype(h, &name, np);
        }
        let ext: Vec<u16> = (0..if external { 2 } else { 0 }).map(|k| {
            let n = b.ident(&format!("ext{k}"));
            b.m.module_handles.push(ModuleHandle { address: AddressIdentifierIndex(1 + k as u16), name: n });
            b.m.module_handles.len() as u16 - 1
        }).collect();
        for k in 0..if external { r.below(4) } else { 0 } {
            let e = ext[r.below(2) as usize];
            let np = r.below(4) as usize;
            b.datatype(e, &format!("n{k}"), np);
        }
        // own datatypes, each over the ones before it
        let mut n_names = 0;
        for _ in 0..r.below(6) {
            let name = format!("n{n_names}");
            n_names += 1;
            let np = r.below(5) as usize;
            let nf = |r: &mut Rng| [0, 1, 2, 5][r.below(4) as usize];
            let is_enum = r.below(3) == 0;
            let shape: Vec<Vec<SignatureToken>> = (0..if is_enum { 1 + r.below(5) } else { 1 })
                .map(|_| (0..nf(r)).map(|_| b.ty(r, np, 12)).collect())
                .collect();
            let h = b.datatype(0, &name, np);
            let mut defs: Vec<Vec<FieldDefinition>> = shape
                .into_iter()
                .map(|fs| fs.into_iter().enumerate().map(|(i, t)| FieldDefinition { name: b.ident(&format!("x{i}")), signature: TypeSignature(t) }).collect())
                .collect();
            if is_enum {
                let variants: Vec<VariantDefinition> = defs.into_iter().enumerate().map(|(i, fields)| VariantDefinition { variant_name: b.ident(&format!("V{i}")), fields }).collect();
                b.m.enum_defs.push(EnumDefinition { enum_handle: DatatypeHandleIndex(h), variants });
            } else {
                if defs[0].is_empty() {
                    defs[0].push(FieldDefinition { name: b.ident("d"), signature: TypeSignature(SignatureToken::Bool) });
                }
                b.m.struct_defs.push(StructDefinition { struct_handle: DatatypeHandleIndex(h), field_information: StructFieldInformation::Declared(defs.remove(0)) });
            }
            defined.push((mi, name.clone(), np));
            origins.insert(IntraPackageName { module_name: Identifier::new(mname.clone())?, type_name: Identifier::new(name)? }, me);
        }
        // instantiations of own datatypes (closed arguments)
        let mut seen = BTreeSet::new();
        for d in 0..b.m.struct_defs.len() {
            let np = b.m.datatype_handles[b.m.struct_defs[d].struct_handle.0 as usize].type_parameters.len();
            let nf = match &b.m.struct_defs[d].field_information {
                StructFieldInformation::Declared(f) => f.len(),
                _ => 0,
            };
            for f in 0..nf.min(r.below(3) as usize) {
                b.m.field_handles.push(FieldHandle { owner: StructDefinitionIndex(d as u16), field: f as u16 });
                if np > 0 {
                    let s = b.sig_of(r, np, 0, 8);
                    b.m.field_instantiations.push(FieldInstantiation { handle: FieldHandleIndex(b.m.field_handles.len() as u16 - 1), type_parameters: SignatureIndex(s) });
                }
            }
            for _ in 0..if np > 0 { r.below(3) } else { 0 } {
                let s = b.sig_of(r, np, 0, 8);
                if seen.insert((d, s)) {
                    b.m.struct_def_instantiations.push(StructDefInstantiation { def: StructDefinitionIndex(d as u16), type_parameters: SignatureIndex(s) });
                }
            }
        }
        let mut seen = BTreeSet::new();
        for d in 0..b.m.enum_defs.len() {
            let np = b.m.datatype_handles[b.m.enum_defs[d].enum_handle.0 as usize].type_parameters.len();
            for v in 0..b.m.enum_defs[d].variants.len() {
                b.m.variant_handles.push(VariantHandle { enum_def: EnumDefinitionIndex(d as u16), variant: v as u16 });
            }
            for _ in 0..if np > 0 { r.below(3) } else { 0 } {
                let s = b.sig_of(r, np, 0, 8);
                if seen.insert((d, s)) {
                    b.m.enum_def_instantiations.push(EnumDefInstantiation { def: EnumDefinitionIndex(d as u16), type_parameters: SignatureIndex(s) });
                    for v in 0..b.m.enum_defs[d].variants.len() {
                        b.m.variant_instantiation_handles.push(VariantInstantiationHandle { enum_def: EnumDefInstantiationIndex(b.m.enum_def_instantiations.len() as u16 - 1), variant: v as u16 });
                    }
                }
            }
        }
        // constants
        for c in 0..r.below(5) {
            let n = r.below(40) as usize;
            let vu8 = SignatureToken::Vector(Box::new(SignatureToken::U8));
            let (type_, data) = match r.below(6) {
                0 => (SignatureToken::U128, vec![c as u8; 16]),
                1 => (vu8, [vec![n as u8], vec![c as u8; n]].concat()),
                2 => (SignatureToken::Vector(Box::new(SignatureToken::U64)), [vec![n as u8], vec![c as u8; n * 8]].concat()),
                3 => (SignatureToken::Vector(Box::new(SignatureToken::U128)), [vec![n as u8], vec![c as u8; n * 16]].concat()),
                4 => (SignatureToken::Vector(Box::new(SignatureToken::Address)), [vec![n as u8], vec![c as u8; n * 32]].concat()),
                _ => (SignatureToken::Vector(Box::new(vu8)), [vec![n as u8], (0..n).flat_map(|i| [vec![(i % 7) as u8], vec![c as u8; i % 7]].concat()).collect()].concat()),
            };
            let k = Constant { type_, data };
            if !b.m.constant_pool.contains(&k) {
                b.m.constant_pool.push(k);
            }
        }
        // functions called: earlier modules' and external ones
        let mut callees: Vec<u16> = vec![];
        for (dm, name) in funs.clone() {
            if r.below(2) == 0 {
                let h = b.module_of(&mut mh, dm, &format!("m{}", names[dm]));
                callees.push(b.function(h, &name, 0, 0, 0));
            }
        }
        for k in 0..if external { r.below(4) } else { 0 } {
            callees.push(b.function(ext[r.below(2) as usize], &format!("n{k}"), 0, 0, 0));
        }
        let mut gen_callees = vec![];
        for k in 0..if external { r.below(3) } else { 0 } {
            let np = 1 + r.below(3) as usize;
            let h = b.function(ext[k as usize % 2], &format!("g{k}"), 0, 0, np);
            let s = b.sig_of(r, np, 0, 8);
            b.m.function_instantiations.push(FunctionInstantiation { handle: FunctionHandleIndex(h), type_parameters: SignatureIndex(s) });
            gen_callees.push(b.m.function_instantiations.len() as u16 - 1);
        }
        for _ in 0..1 + r.below(6) {
            let name = format!("n{n_names}");
            n_names += 1;
            let plain = r.below(3) == 0;
            let np = if plain { 0 } else { r.below(4) as usize };
            let count = |r: &mut Rng| [0, 1, 3, 9][r.below(4) as usize];
            let (ps, rs) = if plain { (0, 0) } else { (b.sig_refs(r, np), { let n = count(r).min(3); b.sig_of(r, n, np, 20) }) };
            let ls = { let n = count(r); b.sig_of(r, n, np, 20) };
            let h = b.function(0, &name, ps, rs, np);
            let mut code = vec![];
            for _ in 0..r.below(8) {
                match r.below(6) {
                    0 => code.extend([Bytecode::LdU128(Box::new(7)), Bytecode::Pop]),
                    1 => code.extend([Bytecode::LdU256(Box::new(move_core_types::u256::U256::from(7u8))), Bytecode::Pop]),
                    2 if !callees.is_empty() => code.push(Bytecode::Call(FunctionHandleIndex(callees[r.below(callees.len() as u64) as usize]))),
                    3 if !gen_callees.is_empty() => code.push(Bytecode::CallGeneric(FunctionInstantiationIndex(gen_callees[r.below(gen_callees.len() as u64) as usize]))),
                    _ => code.extend([Bytecode::LdTrue, Bytecode::Pop]),
                }
            }
            code.extend([Bytecode::LdU64(seed), Bytecode::Abort]);
            b.m.function_defs.push(FunctionDefinition {
                function: FunctionHandleIndex(h),
                visibility: Visibility::Public,
                is_entry: false,
                acquires_global_resources: vec![],
                code: Some(CodeUnit { locals: SignatureIndex(ls), code, jump_tables: vec![] }),
            });
            if plain {
                funs.push((mi, name));
                callees.push(h);
            }
        }
        let mut bytes = vec![];
        b.m.serialize_with_version(b.m.version, &mut bytes).map_err(|e| anyhow!("serialize: {e:?}"))?;
        modules.insert(Identifier::new(mname)?, bytes);
    }
    let mut sid = [0xa7u8; 32];
    sid[..8].copy_from_slice(&seed.to_be_bytes());
    let version_id = AccountAddress::new(sid);
    Ok(SerializedPackage { version_id, original_id: me, modules, linkage_table: BTreeMap::from([(me, version_id)]), type_origin_table: origins, version: 1 })
}

struct Gen {
    m: CompiledModule,
    ids: BTreeMap<String, u16>,
    others: [AccountAddress; 2],
    /// datatype handles usable in types: (handle, number of type parameters)
    types: Vec<(u16, usize)>,
    sigs: BTreeMap<Vec<SignatureToken>, u16>,
}

impl Gen {
    fn ident(&mut self, s: &str) -> IdentifierIndex {
        if let Some(i) = self.ids.get(s) {
            return IdentifierIndex(*i);
        }
        let i = self.m.identifiers.len() as u16;
        self.m.identifiers.push(Identifier::new(s).unwrap());
        self.ids.insert(s.into(), i);
        IdentifierIndex(i)
    }
    fn module_of(&mut self, mh: &mut BTreeMap<usize, u16>, key: usize, name: &str) -> u16 {
        if let Some(h) = mh.get(&key) {
            return *h;
        }
        let n = self.ident(name);
        self.m.module_handles.push(ModuleHandle { address: AddressIdentifierIndex(0), name: n });
        let h = self.m.module_handles.len() as u16 - 1;
        mh.insert(key, h);
        h
    }
    fn datatype(&mut self, module: u16, name: &str, np: usize) -> u16 {
        let n = self.ident(name);
        self.m.datatype_handles.push(DatatypeHandle {
            module: ModuleHandleIndex(module),
            name: n,
            abilities: AbilitySet::EMPTY,
            type_parameters: vec![DatatypeTyParameter { constraints: AbilitySet::EMPTY, is_phantom: false }; np],
        });
        let h = self.m.datatype_handles.len() as u16 - 1;
        self.types.push((h, np));
        h
    }
    fn function(&mut self, module: u16, name: &str, ps: u16, rs: u16, np: usize) -> u16 {
        let n = self.ident(name);
        let fh = FunctionHandle { module: ModuleHandleIndex(module), name: n, parameters: SignatureIndex(ps), return_: SignatureIndex(rs), type_parameters: vec![AbilitySet::EMPTY; np] };
        if let Some(i) = self.m.function_handles.iter().position(|x| x.module == fh.module && x.name == fh.name) {
            return i as u16;
        }
        self.m.function_handles.push(fh);
        self.m.function_handles.len() as u16 - 1
    }
    /// A type over `np` parameters of about at most `budget` nodes.
    fn ty(&self, r: &mut Rng, np: usize, budget: usize) -> SignatureToken {
        use SignatureToken as S;
        let x = r.below(10);
        if budget > 1 && x < 3 {
            return S::Vector(Box::new(self.ty(r, np, budget - 1)));
        }
        if budget > 1 && x < 7 && !self.types.is_empty() {
            let (h, n) = self.types[r.below(self.types.len() as u64) as usize];
            if n == 0 {
                return S::Datatype(DatatypeHandleIndex(h));
            }
            return S::DatatypeInstantiation(Box::new((DatatypeHandleIndex(h), (0..n).map(|_| self.ty(r, np, (budget - 1) / n)).collect())));
        }
        if np > 0 && x < 9 {
            return S::TypeParameter(r.below(np as u64) as u16);
        }
        [S::Bool, S::U8, S::U16, S::U32, S::U64, S::U128, S::U256, S::Address][r.below(8) as usize].clone()
    }
    fn sig(&mut self, toks: Vec<SignatureToken>) -> u16 {
        if let Some(i) = self.sigs.get(&toks) {
            return *i;
        }
        let i = self.m.signatures.len() as u16;
        self.m.signatures.push(Signature(toks.clone()));
        self.sigs.insert(toks, i);
        i
    }
    fn sig_of(&mut self, r: &mut Rng, n: usize, np: usize, budget: usize) -> u16 {
        let t = (0..n).map(|_| self.ty(r, np, budget)).collect();
        self.sig(t)
    }
    fn sig_refs(&mut self, r: &mut Rng, np: usize) -> u16 {
        let n = [0, 1, 3, 9][r.below(4) as usize];
        let t = (0..n)
            .map(|_| {
                let t = self.ty(r, np, 20);
                match r.below(4) {
                    0 => SignatureToken::Reference(Box::new(t)),
                    1 => SignatureToken::MutableReference(Box::new(t)),
                    _ => t,
                }
            })
            .collect();
        self.sig(t)
    }
}
