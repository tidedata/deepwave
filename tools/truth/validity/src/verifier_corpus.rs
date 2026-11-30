//! Suite `verifier-corpus` (PARITY.md G37): Mysten's regex reference-safety sanity check over
//! every module of the corpus packs (`$ZUI_CORPUS/vectors/move-binary/packs/pack-NNN.mvp`, each
//! module a u32 LE length and its bytes), as signing runs it: protocol 141, `binary_config(Some
//! (true))`, `verifier_config(Some(VerifierSigningConfig::default().limits_for_signing()))`.
//!
//! Per module: `verify_module_with_config_metered_up_to_code_units`, then
//! `code_unit_verifier::verify_function` for each function in order until one fails (as
//! `verify_module` does), with a dummy main meter (the classic pass never times out) and a
//! recording regex meter that never trips. For each function it records the verdict and what the
//! regex meter's function scope was charged: units, number of adds and a hash of the adds in
//! order, so a port that charges the same sequence trips any limit at the same add.
//!
//! One file per pack, `<out>/pack-NNN.txt.zst` (corpus: `vectors/move-regex/truth/`). Line:
//! `pack-NNN:i \t record`, record `d` (does not deserialize), `u <major>` (fails before
//! code units) or `;`-separated `fidx:verdict:units:adds:hash` (verdict `ok` or the major status
//! number, hash FNV-1a 64 over each add's units as 16 LE bytes, in hex).

use crate::common::Out;
use move_binary_format::errors::PartialVMResult;
use move_binary_format::file_format::{CompiledModule, FunctionDefinitionIndex, TableIndex};
use move_bytecode_verifier::ability_cache::AbilityCache;
use move_bytecode_verifier::code_unit_verifier;
use move_bytecode_verifier::verifier::verify_module_with_config_metered_up_to_code_units;
use move_bytecode_verifier_meter::{Meter, Scope, dummy::DummyMeter};
use std::collections::HashMap;
use sui_config::verifier_signing_config::VerifierSigningConfig;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};

const PV: u64 = 141;
const FNV_OFFSET: u64 = 0xcbf29ce484222325;

/// Records the function scope's adds; never errors.
struct Rec {
    fun: u128,
    module: u128,
    pkg: u128,
    adds: u64,
    hash: u64,
}

impl Meter for Rec {
    fn enter_scope(&mut self, _name: &str, scope: Scope) {
        match scope {
            Scope::Function => {
                self.fun = 0;
                self.adds = 0;
                self.hash = FNV_OFFSET;
            }
            Scope::Module => self.module = 0,
            Scope::Package => self.pkg = 0,
            Scope::Transaction => {}
        }
    }

    fn transfer(&mut self, from: Scope, to: Scope, factor: f32) -> PartialVMResult<()> {
        let units = match from {
            Scope::Function => self.fun,
            Scope::Module => self.module,
            Scope::Package => self.pkg,
            Scope::Transaction => 0,
        };
        self.add(to, (units as f32 * factor) as u128)
    }

    fn add(&mut self, scope: Scope, units: u128) -> PartialVMResult<()> {
        match scope {
            Scope::Function => {
                self.fun = self.fun.saturating_add(units);
                self.adds += 1;
                for b in units.to_le_bytes() {
                    self.hash = (self.hash ^ b as u64).wrapping_mul(0x100000001b3);
                }
            }
            Scope::Module => self.module = self.module.saturating_add(units),
            Scope::Package => self.pkg = self.pkg.saturating_add(units),
            Scope::Transaction => {}
        }
        Ok(())
    }
}

fn record(pc: &ProtocolConfig, bytes: &[u8]) -> String {
    let bc = pc.binary_config(Some(true));
    let m = match CompiledModule::deserialize_with_config(bytes, &bc) {
        Ok(m) => m,
        Err(_) => return "d".to_string(),
    };
    let vc = pc.verifier_config(Some(VerifierSigningConfig::default().limits_for_signing()));
    let cache = &mut AbilityCache::new(&m);
    if let Err(e) = verify_module_with_config_metered_up_to_code_units(&vc, &m, cache, &mut DummyMeter) {
        return format!("u {}", e.major_status() as u64);
    }
    let mut name_def_map = HashMap::new();
    for (idx, func_def) in m.function_defs().iter().enumerate() {
        let fh = m.function_handle_at(func_def.function);
        name_def_map.insert(fh.name, FunctionDefinitionIndex(idx as u16));
    }
    let mut rec = Rec { fun: 0, module: 0, pkg: 0, adds: 0, hash: FNV_OFFSET };
    rec.enter_scope(m.self_id().name().as_str(), Scope::Module);
    let mut out = vec![];
    for (idx, fdef) in m.function_defs().iter().enumerate() {
        let r = code_unit_verifier::verify_function(
            &vc,
            FunctionDefinitionIndex(idx as TableIndex),
            fdef,
            &m,
            cache,
            &name_def_map,
            &mut DummyMeter,
            &mut rec,
        );
        let v = match &r {
            Ok(_) => "ok".to_string(),
            Err(e) => (e.major_status() as u64).to_string(),
        };
        out.push(format!("{idx}:{v}:{}:{}:{:x}", rec.fun, rec.adds, rec.hash));
        if r.is_err() {
            break;
        }
    }
    out.join(";")
}

const HEADER: &str = "suite verifier-corpus: the regex reference safety sanity check per function (sui 1.83.1 code_unit_verifier::verify_function,\n\
     protocol 141 signing configs, dummy main meter, recording regex meter) over every module of one corpus pack\n\
     pack:module\td | u <major> | fidx:verdict:units:adds:fnv64;...";

/// Writes `<out_dir>/pack-NNN.txt.zst` for every `<packs_dir>/pack-NNN.mvp`.
pub fn run(packs_dir: &str, out_dir: &str) -> anyhow::Result<()> {
    let pc = ProtocolConfig::get_for_version(ProtocolVersion::new(PV), Chain::Mainnet);
    let mut packs: Vec<_> = std::fs::read_dir(packs_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.ends_with(".mvp"))
        .collect();
    packs.sort();
    // packs in parallel, written in order
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<std::sync::Mutex<Option<Vec<String>>>> = packs.iter().map(|_| std::sync::Mutex::new(None)).collect();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(24);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| loop {
                let j = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if j >= packs.len() {
                    break;
                }
                let bytes = std::fs::read(format!("{packs_dir}/{}", packs[j])).expect("read pack");
                let mut recs = vec![];
                let mut i = 0usize;
                while i < bytes.len() {
                    let n = u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as usize;
                    let m = &bytes[i + 4..i + 4 + n];
                    i += 4 + n;
                    // a verifier panic on malformed input is recorded as such
                    recs.push(std::panic::catch_unwind(|| record(&pc, m)).unwrap_or_else(|_| "panic".to_string()));
                }
                eprintln!("{}: {} modules", packs[j], recs.len());
                *results[j].lock().unwrap() = Some(recs);
            });
        }
    });
    let (mut mods, mut fns) = (0usize, 0usize);
    std::fs::create_dir_all(out_dir)?;
    for (p, r) in packs.iter().zip(results) {
        let name = p.trim_end_matches(".mvp");
        let mut out = Out::new(HEADER);
        for (k, rec) in r.into_inner().unwrap().unwrap().into_iter().enumerate() {
            if rec.contains(':') {
                fns += rec.matches(';').count() + 1;
            }
            out.push(&[format!("{name}:{k}"), rec]);
            mods += 1;
        }
        out.write(&format!("{out_dir}/{name}.txt.zst"))?;
    }
    eprintln!("{mods} modules, {fns} function records");
    Ok(())
}
