//! Suite `verifier` (PARITY.md G19): `check_non_system_packages_to_be_published`, the signing-time
//! package verification with the default `VerifierSigningConfig` (2.2M meter units per function,
//! module and package, 10_000 back edges per function and module, regex reference safety sanity
//! check at 2.2M units). One meter is shared by every module of every Publish/Upgrade command.
//!
//! Line: `id \t pv \t commands \t verdict`. `commands` is `;`-separated, each `P:` (Publish) or
//! `U:` (Upgrade) followed by the `,`-separated module bytes in hex (empty for no modules). The
//! verdict is `ok` or `err <UserInputError Display>`.
//!
//! The meter families search the smallest size that times out and record that size and the one
//! below it, so the error text (which names the scope and its current/new/max units) pins the
//! meter accounting down to the unit.

use crate::common::{Out, verdict};
use move_binary_format::file_format::{
    AbilitySet, AddressIdentifierIndex, Bytecode, CodeUnit, CompiledModule, DatatypeHandle,
    DatatypeHandleIndex, FieldDefinition, FieldHandle, FieldHandleIndex, FunctionDefinition,
    FunctionHandle, FunctionHandleIndex, IdentifierIndex, ModuleHandle, ModuleHandleIndex,
    Signature, SignatureIndex, SignatureToken, StructDefinition, StructDefinitionIndex,
    StructFieldInformation, TypeSignature, Visibility, empty_module,
};
use move_core_types::account_address::AccountAddress;
use move_core_types::identifier::Identifier;
use std::sync::Arc;
use sui_config::verifier_signing_config::VerifierSigningConfig;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::base_types::{ObjectDigest, ObjectID, SequenceNumber, SuiAddress};
use sui_types::error::UserInputError;
use sui_types::metrics::BytecodeVerifierMetrics;
use sui_types::transaction::{Argument, Command, ProgrammableTransaction, TransactionData};

const PV: u64 = 141;

/// A module under construction: interned identifiers and signatures (the duplication checker
/// rejects repeats).
struct Mod {
    m: CompiledModule,
}

impl Mod {
    fn new(name: &str) -> Self {
        let mut m = empty_module();
        m.identifiers[0] = Identifier::new(name).unwrap();
        m.address_identifiers[0] = AccountAddress::ZERO;
        m.module_handles[0] = ModuleHandle { address: AddressIdentifierIndex(0), name: IdentifierIndex(0) };
        m.self_module_handle_idx = ModuleHandleIndex(0);
        Self { m }
    }

    fn ident(&mut self, s: &str) -> IdentifierIndex {
        if let Some(i) = self.m.identifiers.iter().position(|x| x.as_str() == s) {
            return IdentifierIndex(i as u16);
        }
        // `<SELF>` is not a valid identifier (so it never deserializes); build it unchecked
        self.m.identifiers.push(unsafe { Identifier::new_unchecked(s) });
        IdentifierIndex((self.m.identifiers.len() - 1) as u16)
    }

    fn sig(&mut self, toks: Vec<SignatureToken>) -> SignatureIndex {
        let s = Signature(toks);
        if let Some(i) = self.m.signatures.iter().position(|x| *x == s) {
            return SignatureIndex(i as u16);
        }
        self.m.signatures.push(s);
        SignatureIndex((self.m.signatures.len() - 1) as u16)
    }

    fn fun(&mut self, name: &str, locals: Vec<SignatureToken>, code: Vec<Bytecode>) -> &mut Self {
        self.fun_sig(name, vec![], vec![], locals, code)
    }

    fn fun_sig(
        &mut self,
        name: &str,
        params: Vec<SignatureToken>,
        ret: Vec<SignatureToken>,
        locals: Vec<SignatureToken>,
        code: Vec<Bytecode>,
    ) -> &mut Self {
        let name = self.ident(name);
        let parameters = self.sig(params);
        let return_ = self.sig(ret);
        let locals = self.sig(locals);
        self.m.function_handles.push(FunctionHandle {
            module: ModuleHandleIndex(0),
            name,
            parameters,
            return_,
            type_parameters: vec![],
        });
        self.m.function_defs.push(FunctionDefinition {
            function: FunctionHandleIndex((self.m.function_handles.len() - 1) as u16),
            visibility: Visibility::Public,
            is_entry: false,
            acquires_global_resources: vec![],
            code: Some(CodeUnit { locals, code, jump_tables: vec![] }),
        });
        self
    }

    /// `struct <name> has copy, drop { f0: u64, .. }`: its datatype handle and field handles.
    fn add_struct(&mut self, name: &str, fields: usize) -> (DatatypeHandleIndex, Vec<FieldHandleIndex>) {
        let name = self.ident(name);
        self.m.datatype_handles.push(DatatypeHandle {
            module: ModuleHandleIndex(0),
            name,
            abilities: AbilitySet::EMPTY | move_binary_format::file_format::Ability::Copy | move_binary_format::file_format::Ability::Drop,
            type_parameters: vec![],
        });
        let dh = DatatypeHandleIndex((self.m.datatype_handles.len() - 1) as u16);
        let fds = (0..fields)
            .map(|i| FieldDefinition { name: self.ident(&format!("f{i}")), signature: TypeSignature(T::U64) })
            .collect();
        self.m.struct_defs.push(StructDefinition { struct_handle: dh, field_information: StructFieldInformation::Declared(fds) });
        let sd = StructDefinitionIndex((self.m.struct_defs.len() - 1) as u16);
        let fhs = (0..fields)
            .map(|i| {
                self.m.field_handles.push(FieldHandle { owner: sd, field: i as u16 });
                FieldHandleIndex((self.m.field_handles.len() - 1) as u16)
            })
            .collect();
        (dh, fhs)
    }

    fn bytes(&self) -> Vec<u8> {
        let mut b = vec![];
        self.m.serialize_with_version(self.m.version, &mut b).unwrap();
        b
    }
}

use Bytecode as B;
use SignatureToken as T;

fn ok_mod(name: &str) -> Vec<u8> {
    Mod::new(name).fun("f", vec![], vec![B::Ret]).bytes()
}

/// An extra (unused) `<SELF>` identifier. The deserializer rejects it, so Rust passes these
/// before `meter_module_bytes` reaches its `<SELF>` check.
fn self_mod(name: &str) -> Vec<u8> {
    let mut m = Mod::new(name);
    m.fun("f", vec![], vec![B::Ret]);
    m.ident("<SELF>");
    m.bytes()
}

/// Fails the Move verifier with a status that is not a timeout (a value left on the stack).
fn stack_mod(name: &str) -> Vec<u8> {
    Mod::new(name).fun("f", vec![], vec![B::LdU64(1), B::Ret]).bytes()
}

/// `x = 0; r = &mut x; <tail>`
fn borrow_mod(name: &str, tail: Vec<Bytecode>) -> Vec<u8> {
    let mut code = vec![B::LdU64(0), B::StLoc(0), B::MutBorrowLoc(0), B::StLoc(1)];
    code.extend(tail);
    Mod::new(name).fun("f", vec![T::U64, T::MutableReference(Box::new(T::U64))], code).bytes()
}

/// `n` self loops `loop { if (true) continue }` in each of `fns` functions (the last one gets
/// `extra` more).
fn loops_mod(name: &str, fns: usize, n: usize, extra: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    for f in 0..fns {
        let k = n + if f + 1 == fns { extra } else { 0 };
        let mut code = vec![];
        for i in 0..k {
            code.push(B::LdTrue);
            code.push(B::BrTrue((2 * i) as u16));
        }
        code.push(B::Ret);
        m.fun(&format!("f{f}"), vec![], code);
    }
    m.bytes()
}

/// Reference-heavy body: `x = 0` then `n` times `r_(i mod R) = &x`.
fn refs_code(n: usize) -> (Vec<SignatureToken>, Vec<Bytecode>) {
    const R: usize = 100;
    let mut locals = vec![T::U64];
    locals.extend((0..R).map(|_| T::Reference(Box::new(T::U64))));
    let mut code = vec![B::LdU64(0), B::StLoc(0)];
    for i in 0..n {
        code.push(B::ImmBorrowLoc(0));
        code.push(B::StLoc((1 + i % R) as u8));
    }
    code.push(B::Ret);
    (locals, code)
}

/// `fns` reference-heavy functions of size `n` (the last one of size `last`).
fn refs_mod(name: &str, fns: usize, n: usize, last: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    for f in 0..fns {
        let (l, c) = refs_code(if f + 1 == fns { last } else { n });
        m.fun(&format!("f{f}"), l, c);
    }
    m.bytes()
}

/// `fns` functions of `n` `Nop`s (the last one `last`): cheap for the Move verifier, 15 units per
/// instruction for the Sui id leak verifier, whose function units are never reset.
fn nops_mod(name: &str, fns: usize, n: usize, last: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    for f in 0..fns {
        let k = if f + 1 == fns { last } else { n };
        let mut code = vec![B::Nop; k];
        code.push(B::Ret);
        m.fun(&format!("f{f}"), vec![], code);
    }
    m.bytes()
}

/// A reference-heavy function and then one that fails the Move verifier without timing out.
fn heavy_then_fail_mod(name: &str, n: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    let (l, c) = refs_code(n);
    m.fun("heavy", l, c);
    m.fun("bad", vec![], vec![B::LdU64(1), B::Ret]);
    m.bytes()
}

// -- regex reference safety sanity check families (PARITY.md G37) --------------------------------
// That check runs on its own meter (2.2M units per function and per module) after the classic
// reference safety pass, so reference-heavy code times out there first. Each shape below
// exercises a different part of the regex borrow graph (label, field, call `.*`, vector, join).

/// `refs_code(n)` with `k` `Nop`s before the `Ret`: one regex meter unit each (STEP_BASE_COST),
/// which pins the trip to the unit.
fn refs_nops_code(n: usize, k: usize) -> (Vec<SignatureToken>, Vec<Bytecode>) {
    let (l, mut c) = refs_code(n);
    let ret = c.pop().unwrap();
    c.extend(std::iter::repeat_n(B::Nop, k));
    c.push(ret);
    (l, c)
}

fn refs_nops_mod(name: &str, n: usize, k: usize) -> Vec<u8> {
    let (l, c) = refs_nops_code(n, k);
    Mod::new(name).fun("f", l, c).bytes()
}

/// `y = 0; m = &mut y; m2 = copy m; *m = 1; drop m2`: the classic pass rejects the write
/// (WRITEREF_EXISTS_BORROW_ERROR, not a timeout), the regex pass accepts it (an epsilon alias).
/// `base` is the first free local after the `refs_code` locals.
fn writeref_alias_tail(base: u8) -> (Vec<SignatureToken>, Vec<Bytecode>) {
    let (y, m, m2) = (base, base + 1, base + 2);
    let locals = vec![T::U64, T::MutableReference(Box::new(T::U64)), T::MutableReference(Box::new(T::U64))];
    let code = vec![
        B::LdU64(0), B::StLoc(y), B::MutBorrowLoc(y), B::StLoc(m), B::CopyLoc(m), B::StLoc(m2),
        B::LdU64(1), B::MoveLoc(m), B::WriteRef, B::MoveLoc(m2), B::Pop,
    ];
    (locals, code)
}

/// `refs_code(n)` and then the classic-only rejection: the regex pass still runs (the classic
/// failure is not a complexity one) and its meter trip turns the module's pass into a timeout.
fn refs_classic_fail_mod(name: &str, n: usize) -> Vec<u8> {
    let (mut l, mut c) = refs_code(n);
    let ret = c.pop().unwrap();
    let (tl, tc) = writeref_alias_tail(l.len() as u8);
    l.extend(tl);
    c.extend(tc);
    c.push(ret);
    Mod::new(name).fun("f", l, c).bytes()
}

/// Regex module scope: `f0` (refs_code(n0), just under the function limit), then `k` `Nop`s in
/// `f1`, then a function the classic pass rejects with a timeout status (COPYLOC_EXISTS_BORROW).
/// When f1's regex units transferred to the module scope pass 2.2M, the BoundMeter's
/// CONSTRAINT_NOT_SATISFIED (not a timeout) ends the module's verification before `bad`: ok.
fn regex_module_mod(name: &str, n0: usize, k: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    let (l, c) = refs_code(n0);
    m.fun("f0", l, c);
    let mut code = vec![B::Nop; k];
    code.push(B::Ret);
    m.fun("f1", vec![], code);
    m.fun(
        "bad",
        vec![T::U64, T::MutableReference(Box::new(T::U64))],
        vec![B::LdU64(0), B::StLoc(0), B::MutBorrowLoc(0), B::StLoc(1), B::CopyLoc(0), B::Pop, B::Ret],
    );
    m.bytes()
}

const R: usize = 100;

fn imm(t: SignatureToken) -> SignatureToken {
    T::Reference(Box::new(t))
}

/// `s = S { 0, 0 }` then `n` times `r_(i mod R) = &s.f_(i mod 2)`: two-label paths.
fn field_refs_mod(name: &str, n: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    let (dh, fhs) = m.add_struct("S", 2);
    let mut locals = vec![T::Datatype(dh)];
    locals.extend((0..R).map(|_| imm(T::U64)));
    let mut code = vec![B::LdU64(0), B::LdU64(0), B::Pack(StructDefinitionIndex(0)), B::StLoc(0)];
    for i in 0..n {
        code.extend([B::ImmBorrowLoc(0), B::ImmBorrowField(fhs[i % 2]), B::StLoc((1 + i % R) as u8)]);
    }
    code.push(B::Ret);
    m.fun("f", locals, code);
    m.bytes()
}

/// `pick(a: &u64, b: &u64): &u64` and `x = 0; y = 0` then `n` times `r_(i mod R) = pick(&x, &y)`:
/// transferability checks and `.*` extensions of two sources.
fn call_refs_mod(name: &str, n: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    m.fun_sig("pick", vec![imm(T::U64), imm(T::U64)], vec![imm(T::U64)], vec![], vec![B::MoveLoc(1), B::Pop, B::MoveLoc(0), B::Ret]);
    let mut locals = vec![T::U64, T::U64];
    locals.extend((0..R).map(|_| imm(T::U64)));
    let mut code = vec![B::LdU64(0), B::StLoc(0), B::LdU64(0), B::StLoc(1)];
    for i in 0..n {
        code.extend([B::ImmBorrowLoc(0), B::ImmBorrowLoc(1), B::Call(FunctionHandleIndex(0)), B::StLoc((2 + i % R) as u8)]);
    }
    code.push(B::Ret);
    m.fun("f", locals, code);
    m.bytes()
}

/// `pickm(a: &mut u64, b: &u64): &mut u64`, `x_0..x_R = 0; y = 0`, then `n` times
/// `m_(i mod R) = pickm(&mut x_(i mod (R + 1)), &y)` (no live result borrows the `x` it
/// re-borrows): mutable `.*` extensions, imm/mut transferability.
fn call_mut_refs_mod(name: &str, n: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    let mt = || T::MutableReference(Box::new(T::U64));
    m.fun_sig("pickm", vec![mt(), imm(T::U64)], vec![mt()], vec![], vec![B::MoveLoc(1), B::Pop, B::MoveLoc(0), B::Ret]);
    let y = (R + 1) as u8;
    let mut locals: Vec<_> = (0..=R + 1).map(|_| T::U64).collect();
    locals.extend((0..R).map(|_| mt()));
    let mut code = vec![];
    for j in 0..=R + 1 {
        code.extend([B::LdU64(0), B::StLoc(j as u8)]);
    }
    for i in 0..n {
        let x = (i % (R + 1)) as u8;
        code.extend([B::MutBorrowLoc(x), B::ImmBorrowLoc(y), B::Call(FunctionHandleIndex(0)), B::StLoc((R + 2 + i % R) as u8)]);
    }
    code.push(B::Ret);
    m.fun("f", locals, code);
    m.bytes()
}

/// `v = vector[]` then `n` times `r_(i mod R) = vector::borrow(&v, 0)`: freeze and the
/// VecImmBorrow call.
fn vec_refs_mod(name: &str, n: usize) -> Vec<u8> {
    let mut m = Mod::new(name);
    let el = m.sig(vec![T::U64]);
    let mut locals = vec![T::Vector(Box::new(T::U64))];
    locals.extend((0..R).map(|_| imm(T::U64)));
    let mut code = vec![B::VecPack(el, 0), B::StLoc(0)];
    for i in 0..n {
        code.extend([B::ImmBorrowLoc(0), B::LdU64(0), B::VecImmBorrow(el), B::StLoc((1 + i % R) as u8)]);
    }
    code.push(B::Ret);
    m.fun("f", locals, code);
    m.bytes()
}

/// `x = 0`, every `r_i = &x`, then a loop whose body re-borrows `n` times into the `r_i` and
/// copies `r_(i-1)` into `r_i` (new paths reach the loop head, so the join changes the state
/// and the body runs again).
fn loop_refs_mod(name: &str, n: usize) -> Vec<u8> {
    let mut locals = vec![T::U64];
    locals.extend((0..R).map(|_| imm(T::U64)));
    let mut code = vec![B::LdU64(0), B::StLoc(0)];
    for i in 0..R {
        code.extend([B::ImmBorrowLoc(0), B::StLoc((1 + i) as u8)]);
    }
    let head = code.len() as u16;
    for i in 0..n {
        let r = 1 + i % R;
        if i % 3 == 2 {
            code.extend([B::CopyLoc((1 + (i + R - 1) % R) as u8), B::StLoc(r as u8)]);
        } else {
            code.extend([B::ImmBorrowLoc(0), B::StLoc(r as u8)]);
        }
    }
    code.extend([B::LdTrue, B::BrTrue(head), B::Ret]);
    Mod::new(name).fun("f", locals, code).bytes()
}

enum Cmd {
    P(Vec<Vec<u8>>),
    U(Vec<Vec<u8>>),
}

struct Ctx {
    pv: u64,
    pc: ProtocolConfig,
    metrics: Arc<BytecodeVerifierMetrics>,
    signing: VerifierSigningConfig,
    /// The default config with the regex reference safety sanity check never timing out.
    no_regex: VerifierSigningConfig,
    /// Run cases under `no_regex`.
    regex_off: bool,
    out: Out,
}

impl Ctx {
    fn check(&self, cmds: &[Cmd]) -> Result<(), UserInputError> {
        self.check_with(cmds, if self.regex_off { &self.no_regex } else { &self.signing })
    }

    fn check_with(&self, cmds: &[Cmd], signing: &VerifierSigningConfig) -> Result<(), UserInputError> {
        let commands = cmds
            .iter()
            .map(|c| match c {
                Cmd::P(m) => Command::Publish(m.clone(), vec![]),
                Cmd::U(m) => Command::Upgrade(m.clone(), vec![], ObjectID::from_single_byte(0xab), Argument::Input(0)),
            })
            .collect();
        let pt = ProgrammableTransaction { inputs: vec![], commands };
        let gas = (ObjectID::from_single_byte(0xee), SequenceNumber::from_u64(1), ObjectDigest::new([7; 32]));
        let td = TransactionData::new_programmable(SuiAddress::ZERO, vec![gas], pt, 10_000_000, 1000);
        sui_transaction_checks::check_non_system_packages_to_be_published(&td, &self.pc, &self.metrics, signing)
    }

    /// Why a module passes or fails, unmetered: deserialize, Move verifier, Sui verifier.
    fn diag(&self, b: &[u8]) -> String {
        let bc = self.pc.binary_config(Some(true));
        let m = match CompiledModule::deserialize_with_config(b, &bc) {
            Ok(m) => m,
            Err(e) => return format!("deserialize: {e}"),
        };
        let vc = self.pc.verifier_config(Some(self.signing.limits_for_signing()));
        if let Err(e) = move_bytecode_verifier::verify_module_with_config_unmetered(&vc, &m) {
            return format!("move: {e}");
        }
        match sui_verifier_latest::verifier::sui_verify_module_unmetered(&m, &Default::default(), &vc) {
            Ok(()) => "passes unmetered".to_string(),
            Err(e) => format!("sui: {e}"),
        }
    }

    fn case(&mut self, id: &str, cmds: Vec<Cmd>) -> bool {
        let r = self.check(&cmds);
        let enc: Vec<String> = cmds
            .iter()
            .map(|c| {
                let (tag, m) = match c {
                    Cmd::P(m) => ("P", m),
                    Cmd::U(m) => ("U", m),
                };
                format!("{tag}:{}", m.iter().map(hex::encode).collect::<Vec<_>>().join(","))
            })
            .collect();
        let v = verdict(&r, |_| None);
        let cfg = if self.regex_off {
            "no-regex"
        } else if verdict(&self.check_with(&cmds, &self.no_regex), |_| None) == v {
            "default"
        } else {
            // the regex reference safety sanity check decides this case
            "default-regex"
        };
        self.out.push(&[id.to_string(), self.pv.to_string(), cfg.to_string(), enc.join(";"), v]);
        r.is_err()
    }

    /// Smallest n in (lo, hi] whose commands fail; records n - 1 and n. `lo` must pass and `hi`
    /// must fail.
    fn boundary(&mut self, id: &str, lo: usize, hi: usize, f: impl Fn(usize) -> Vec<Cmd>) -> Option<usize> {
        if self.check(&f(lo)).is_err() || self.check(&f(hi)).is_ok() {
            eprintln!("{id}: no boundary in ({lo}, {hi}]: lo {:?}, hi {:?}", self.check(&f(lo)), self.check(&f(hi)));
            for n in [lo, hi] {
                for cmd in f(n) {
                    let (Cmd::P(ms) | Cmd::U(ms)) = cmd;
                    for b in ms {
                        eprintln!("  n {n}: {}", self.diag(&b));
                    }
                }
            }
            return None;
        }
        let (mut lo, mut hi) = (lo, hi);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if self.check(&f(mid)).is_err() { hi = mid } else { lo = mid }
        }
        eprintln!("{id}: boundary {hi}");
        self.case(&format!("{id}_{lo}"), f(lo));
        self.case(&format!("{id}_{hi}"), f(hi));
        Some(hi)
    }

    /// Smallest n in (lo, hi] whose verdict differs from lo's (either way round); records n - 1
    /// and n.
    fn change(&mut self, id: &str, lo: usize, hi: usize, f: impl Fn(usize) -> Vec<Cmd>) -> Option<usize> {
        let v = |c: &Self, n: usize| verdict(&c.check(&f(n)), |_| None);
        let at_lo = v(self, lo);
        if v(self, hi) == at_lo {
            eprintln!("{id}: no change in ({lo}, {hi}]: {at_lo}");
            return None;
        }
        let (mut lo, mut hi) = (lo, hi);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if v(self, mid) == at_lo { lo = mid } else { hi = mid }
        }
        eprintln!("{id}: change at {hi}");
        self.case(&format!("{id}_{lo}"), f(lo));
        self.case(&format!("{id}_{hi}"), f(hi));
        Some(hi)
    }

    fn set_pv(&mut self, pv: u64) {
        self.pv = pv;
        self.pc = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), Chain::Mainnet);
    }
}

pub fn run(out_path: &str) -> anyhow::Result<()> {
    let registry = prometheus::Registry::new();
    let mut c = Ctx {
        pv: PV,
        pc: ProtocolConfig::get_for_version(ProtocolVersion::new(PV), Chain::Mainnet),
        metrics: Arc::new(BytecodeVerifierMetrics::new(&registry)),
        signing: VerifierSigningConfig::default(),
        no_regex: {
            let mut c = VerifierSigningConfig::default();
            c.sanity_check_with_regex_reference_safety = Some(usize::MAX);
            c
        },
        regex_off: false,
        out: Out::new(
            "suite verifier: check_non_system_packages_to_be_published (sui 1.83.1), default VerifierSigningConfig\n\
             cfg: default (VerifierSigningConfig::default()), default-regex (the same, but the regex reference safety\n\
             sanity check decides the case: Rust without it answers differently), no-regex (that check never times out)\n\
             id\tpv\tcfg\tcommands (P:|U: then module hex, `,` between modules, `;` between commands)\tverdict",
        ),
    };

    // plain outcomes
    c.case("empty_publish", vec![Cmd::P(vec![])]);
    c.case("pass_one", vec![Cmd::P(vec![ok_mod("a")])]);
    c.case("pass_publish_upgrade", vec![Cmd::P(vec![ok_mod("a"), ok_mod("b")]), Cmd::U(vec![ok_mod("c")])]);
    c.case("move_fail_not_timeout", vec![Cmd::P(vec![stack_mod("a")])]);
    c.case("deserialize_fail", vec![Cmd::P(vec![vec![0xde, 0xad, 0xbe, 0xef]])]);
    c.case("deserialize_fail_hides_self", vec![Cmd::P(vec![self_mod("a"), vec![0xa1, 0x1c, 0xeb, 0x0b]])]);
    c.case("self_identifier", vec![Cmd::P(vec![self_mod("a")])]);
    c.case("self_identifier_upgrade", vec![Cmd::P(vec![ok_mod("a")]), Cmd::U(vec![ok_mod("b"), self_mod("c")])]);
    let borrowloc = || borrow_mod("bl", vec![B::MutBorrowLoc(0), B::Pop, B::Ret]);
    let copyloc = || borrow_mod("cl", vec![B::CopyLoc(0), B::Pop, B::Ret]);
    let moveloc = || borrow_mod("ml", vec![B::MoveLoc(0), B::Pop, B::Ret]);
    c.case("borrowloc_exists_borrow", vec![Cmd::P(vec![borrowloc()])]);
    c.case("copyloc_exists_borrow", vec![Cmd::P(vec![copyloc()])]);
    c.case("moveloc_exists_borrow", vec![Cmd::P(vec![moveloc()])]);
    c.case("self_checked_before_verify", vec![Cmd::P(vec![borrowloc(), self_mod("s")])]);
    c.case("first_package_first", vec![Cmd::P(vec![borrowloc()]), Cmd::P(vec![self_mod("s")])]);
    c.case("second_module_times_out", vec![Cmd::P(vec![ok_mod("a"), copyloc()])]);

    // back edges per module (per function needs more than the 1024 basic blocks allow)
    c.case("back_edges_module_10000", vec![Cmd::P(vec![loops_mod("be", 10, 1000, 0)])]);
    c.case("back_edges_module_10001", vec![Cmd::P(vec![loops_mod("be", 10, 1000, 1)])]);

    // The regex reference safety sanity check's own meter (2.2M units per function) trips long
    // before the shared meter on reference-heavy code.
    let br = c.boundary("fun_meter_regex", 1, 9_500, |n| vec![Cmd::P(vec![refs_mod("fr", 1, n, n)])]).expect("fun_meter_regex");
    // to the unit: the largest refs_code under the limit, then Nops
    c.change("fun_meter_regex_unit", 0, 60_000, move |k| vec![Cmd::P(vec![refs_nops_mod("fu", br - 1, k)])]);
    // the regex pass runs after a classic rejection that is not about complexity
    c.change("fun_meter_regex_after_classic_reject", 1, 9_500, |n| vec![Cmd::P(vec![refs_classic_fail_mod("cr", n)])]);
    // the regex meter's module scope: CONSTRAINT_NOT_SATISFIED from the transfer ends the module
    c.change("mod_meter_regex_unit", 0, 60_000, move |k| vec![Cmd::P(vec![regex_module_mod("mr", br - 2, k)])]);
    // a fresh regex meter per module: two modules each just under the function limit pass
    c.case("regex_meter_per_module", vec![Cmd::P(vec![refs_mod("pa", 1, br - 1, br - 1), refs_mod("pb", 1, br - 1, br - 1)])]);
    c.case("regex_meter_per_module_cmds", vec![Cmd::P(vec![refs_mod("qa", 1, br - 1, br - 1)]), Cmd::U(vec![refs_mod("qb", 1, br - 1, br - 1)])]);
    // other graph shapes, each at its regex meter boundary
    c.change("fun_meter_regex_fields", 1, 4_500, |n| vec![Cmd::P(vec![field_refs_mod("rf", n)])]);
    c.change("fun_meter_regex_call", 1, 3_000, |n| vec![Cmd::P(vec![call_refs_mod("rc", n)])]);
    c.change("fun_meter_regex_call_mut", 1, 3_000, |n| vec![Cmd::P(vec![call_mut_refs_mod("rm", n)])]);
    c.change("fun_meter_regex_vector", 1, 3_000, |n| vec![Cmd::P(vec![vec_refs_mod("rv", n)])]);
    c.change("fun_meter_regex_loop", 1, 9_000, |n| vec![Cmd::P(vec![loop_refs_mod("rl", n)])]);
    // accepted by both passes, well under the limits
    c.case("regex_ok_fields", vec![Cmd::P(vec![field_refs_mod("af", 50)])]);
    c.case("regex_ok_call", vec![Cmd::P(vec![call_refs_mod("ac", 50)])]);
    c.case("regex_ok_call_mut", vec![Cmd::P(vec![call_mut_refs_mod("am", 50)])]);
    c.case("regex_ok_vector", vec![Cmd::P(vec![vec_refs_mod("av", 50)])]);
    c.case("regex_ok_loop", vec![Cmd::P(vec![loop_refs_mod("al", 50)])]);
    c.case("regex_ok_classic_reject", vec![Cmd::P(vec![refs_classic_fail_mod("ak", 50)])]);

    // The shared meter, with the regex sanity check out of the way.
    c.regex_off = true;

    // meter boundaries. A basic block holds at most max_push_size (10_000) pushes, so a one-block
    // reference-heavy function stays under 10_000 borrows; the function limit sits below that.
    let b = c.boundary("fun_meter", 1, 9_500, |n| vec![Cmd::P(vec![refs_mod("fm", 1, n, n)])]).expect("fun_meter");
    let (third, part) = (b / 2, b * 3 / 4);
    c.boundary("mod_meter", 1, b - 1, |n| vec![Cmd::P(vec![refs_mod("mm", 3, n, n)])]);
    c.boundary("mod_meter_last_fn", 1, b - 1, move |n| vec![Cmd::P(vec![refs_mod("ml", 2, part, n)])]);
    c.boundary("pkg_meter", 1, b - 1, |n| vec![Cmd::P(vec![refs_mod("p1", 1, n, n), refs_mod("p2", 1, n, n), refs_mod("p3", 1, n, n)])]);
    c.boundary("pkg_meter_across_commands", 1, b - 1, |n| {
        vec![Cmd::P(vec![refs_mod("c1", 1, n, n)]), Cmd::U(vec![refs_mod("c2", 1, n, n)]), Cmd::P(vec![refs_mod("c3", 1, n, n)])]
    });
    c.boundary("pkg_meter_after_move_failure", 1, b - 1, move |n| {
        vec![Cmd::P(vec![heavy_then_fail_mod("h1", part), refs_mod("h2", 1, n, n)])]
    });
    c.boundary("pkg_meter_three_parts", 1, b - 1, move |n| {
        vec![Cmd::P(vec![refs_mod("t1", 1, third, third)]), Cmd::P(vec![refs_mod("t2", 1, third, third)]), Cmd::P(vec![refs_mod("t3", 1, third, third), refs_mod("t4", 1, n, n)])]
    });

    // The Sui verifier's meter: only the id leak verifier charges it, and protocol 140 turned
    // that verifier off (disable_id_leak_verifier), so this runs at 139.
    c.set_pv(139);
    c.case("pv139_pass", vec![Cmd::P(vec![ok_mod("a")])]);
    c.boundary("sui_id_leak_meter", 1, 65_000, |n| vec![Cmd::P(vec![nops_mod("nl", 3, 60_000, n)])]);
    c.boundary("sui_id_leak_meter_second_module", 1, 65_000, |n| vec![Cmd::P(vec![ok_mod("a"), nops_mod("nb", 3, 60_000, n)])]);
    c.set_pv(PV);

    c.out.write(out_path)
}
