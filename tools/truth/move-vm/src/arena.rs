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
//! {synth.bin, synth.jsonl} (synth). README.md has the formats.
use super::*;
use move_binary_format::file_format::{
    AddressIdentifierIndex, CodeUnit, FunctionDefinition, FunctionHandle, FunctionHandleIndex, IdentifierIndex, ModuleHandle,
    ModuleHandleIndex, Signature, SignatureIndex,
};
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
        _ => bail!("usage: zui-truth-move-vm arena corpus|synth <corpus> <vectors> | arena bump <out.jsonl> <sequences>"),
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
fn base_module() -> CompiledModule {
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
