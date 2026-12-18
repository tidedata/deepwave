//! Packages at 0x5a7e..10 and up whose datatypes hold each other over many modules and packages,
//! for the type size formulae of execution version 5 (type_size_formulae.rs): they are resolved
//! per datatype, at any nesting, into a cache of SIZE_FORMULA_CACHE_CAPACITY (16,384) entries per
//! VM. `nest`: one chain of 16,390 structs. `wide`: 16,385 structs, few of them deep. `back`: a
//! generic struct over both.
use crate::*;
use move_binary_format::file_format::*;

const PER_MODULE: usize = 200;
const PER_PACKAGE: usize = 8;

struct Plan {
    first: u8,
    /// Structs, outermost first: a struct's fields are structs of a higher index; none is `u64`.
    fields: Vec<Vec<usize>>,
    /// Structs per module, outermost first.
    cut: Vec<usize>,
    /// Structs a module makes functions for.
    probes: Vec<usize>,
}

fn addr(n: usize) -> AccountAddress {
    let mut a = [0u8; 32];
    a[0] = 0x5a;
    a[1] = 0x7e;
    a[31] = n as u8;
    AccountAddress::new(a)
}

/// The chain: struct `i` holds struct `i + 1`.
fn chain() -> Plan {
    let n = 16_390;
    let probe = |len: usize| n - len;
    Plan {
        first: 0x10,
        fields: (0..n).map(|i| if i + 1 < n { vec![i + 1] } else { vec![] }).collect(),
        cut: cuts(n, PER_MODULE),
        probes: [1, 125, 126, 127, 128, 129, 600, 5000, 16_383, 16_384, 16_385, 16_390].map(probe).to_vec(),
    }
}

/// Per module a root, 6 groups of 32 and 192 leaves; a root also holds the next module's root.
/// The last module has fewer leaves, so that the first root is 16,384 structs; `X` before it
/// makes 16,385.
fn wide() -> Plan {
    let mut fields: Vec<Vec<usize>> = vec![vec![1]];
    let mut cut = vec![200];
    let mut left = 16_384usize;
    let mut probes = vec![0];
    while left > 0 {
        let root = fields.len();
        let here = left.min(199);
        let leaves = here - 1 - (here - 1).div_ceil(33);
        let groups = (here - 1) - leaves;
        left -= here;
        let mut f: Vec<usize> = (0..groups).map(|g| root + 1 + g).collect();
        if left > 0 {
            f.push(root + here);
        }
        fields.push(f);
        for g in 0..groups {
            fields.push((g * 32..leaves.min((g + 1) * 32)).map(|l| root + 1 + groups + l).collect());
        }
        fields.extend((0..leaves).map(|_| vec![]));
        if root > 1 {
            cut.push(here);
        }
        probes.extend([root, root + 1]);
    }
    Plan { first: 0x20, fields, cut, probes }
}

fn cuts(n: usize, per: usize) -> Vec<usize> {
    (0..n.div_ceil(per)).map(|i| per.min(n - i * per)).collect()
}

struct B(CompiledModule);

impl B {
    fn new(a: AccountAddress, name: &str) -> B {
        let mut b = B(crate::arena::base_module());
        b.0.address_identifiers = vec![a];
        b.0.identifiers = vec![Identifier::new(name).unwrap()];
        b
    }
    fn ident(&mut self, s: &str) -> IdentifierIndex {
        let i = Identifier::new(s).unwrap();
        let at = self.0.identifiers.iter().position(|x| *x == i).unwrap_or_else(|| {
            self.0.identifiers.push(i);
            self.0.identifiers.len() - 1
        });
        IdentifierIndex(at as u16)
    }
    fn module(&mut self, a: AccountAddress, name: &str) -> ModuleHandleIndex {
        let at = self.0.address_identifiers.iter().position(|x| *x == a).unwrap_or_else(|| {
            self.0.address_identifiers.push(a);
            self.0.address_identifiers.len() - 1
        });
        let h = ModuleHandle { address: AddressIdentifierIndex(at as u16), name: self.ident(name) };
        let at = self.0.module_handles.iter().position(|x| *x == h).unwrap_or_else(|| {
            self.0.module_handles.push(h);
            self.0.module_handles.len() - 1
        });
        ModuleHandleIndex(at as u16)
    }
    fn datatype(&mut self, module: ModuleHandleIndex, name: &str, params: usize) -> DatatypeHandleIndex {
        let h = DatatypeHandle {
            module,
            name: self.ident(name),
            abilities: AbilitySet::PRIMITIVES,
            type_parameters: vec![DatatypeTyParameter { constraints: AbilitySet::EMPTY, is_phantom: false }; params],
        };
        let at = self.0.datatype_handles.iter().position(|x| x.module == h.module && x.name == h.name).unwrap_or_else(|| {
            self.0.datatype_handles.push(h);
            self.0.datatype_handles.len() - 1
        });
        DatatypeHandleIndex(at as u16)
    }
    fn sig(&mut self, s: Vec<SignatureToken>) -> SignatureIndex {
        let s = Signature(s);
        let at = self.0.signatures.iter().position(|x| *x == s).unwrap_or_else(|| {
            self.0.signatures.push(s);
            self.0.signatures.len() - 1
        });
        SignatureIndex(at as u16)
    }
    fn func(&mut self, name: &str, ty_params: usize, code: Vec<Bytecode>) -> FunctionHandleIndex {
        let name = self.ident(name);
        self.0.function_handles.push(FunctionHandle {
            module: ModuleHandleIndex(0),
            name,
            parameters: SignatureIndex(0),
            return_: SignatureIndex(0),
            type_parameters: vec![AbilitySet::EMPTY; ty_params],
        });
        let function = FunctionHandleIndex((self.0.function_handles.len() - 1) as u16);
        self.0.function_defs.push(FunctionDefinition {
            function,
            visibility: Visibility::Public,
            is_entry: false,
            acquires_global_resources: vec![],
            code: Some(CodeUnit { locals: SignatureIndex(0), code, jump_tables: vec![] }),
        });
        function
    }
    /// `vec<n>`: an empty vector of `t`. `arg<n>`: a call with type argument `t`.
    fn probe(&mut self, sink: FunctionHandleIndex, n: &str, t: SignatureToken) {
        let s = self.sig(vec![t]);
        self.func(&format!("vec{n}"), 0, vec![Bytecode::VecPack(s, 0), Bytecode::Pop, Bytecode::Ret]);
        self.0.function_instantiations.push(FunctionInstantiation { handle: sink, type_parameters: s });
        let i = FunctionInstantiationIndex((self.0.function_instantiations.len() - 1) as u16);
        self.func(&format!("arg{n}"), 0, vec![Bytecode::CallGeneric(i), Bytecode::Ret]);
        // the vector after the call: the datatypes the call resolved are not counted again
        self.func(&format!("both{n}"), 0, vec![Bytecode::CallGeneric(i), Bytecode::VecPack(s, 0), Bytecode::Pop, Bytecode::Ret]);
    }
}

fn name_of(i: usize) -> String {
    let (a, b) = ((b'A' + (i / 36) as u8) as char, b"0123456789abcdefghijklmnopqrstuvwxyz"[i % 36] as char);
    format!("{a}{b}")
}

fn build(p: &Plan) -> Vec<(AccountAddress, Vec<CompiledModule>)> {
    let mut start = vec![0usize];
    for c in &p.cut {
        start.push(start.last().unwrap() + c);
    }
    assert_eq!(*start.last().unwrap(), p.fields.len());
    let module_of = |i: usize| start.partition_point(|s| *s <= i) - 1;
    let pkg_of = |m: usize| addr(p.first as usize + m / PER_PACKAGE);
    let mut out: Vec<(AccountAddress, Vec<CompiledModule>)> = vec![];
    for m in 0..p.cut.len() {
        let mut b = B::new(pkg_of(m), &format!("m{m}"));
        for i in start[m]..start[m + 1] {
            b.datatype(ModuleHandleIndex(0), &name_of(i - start[m]), 0);
        }
        for i in start[m]..start[m + 1] {
            let name = b.ident("f");
            let names: Vec<_> = (0..p.fields[i].len()).map(|k| if k == 0 { name } else { b.ident(&format!("f{k}")) }).collect();
            let mut fields = vec![];
            for (f, name) in p.fields[i].iter().zip(names) {
                let fm = module_of(*f);
                let h = b.module(pkg_of(fm), &format!("m{fm}"));
                let d = b.datatype(h, &name_of(f - start[fm]), 0);
                fields.push(FieldDefinition { name, signature: TypeSignature(SignatureToken::Datatype(d)) });
            }
            if fields.is_empty() {
                fields.push(FieldDefinition { name, signature: TypeSignature(SignatureToken::U64) });
            }
            b.0.struct_defs.push(StructDefinition { struct_handle: DatatypeHandleIndex((i - start[m]) as u16), field_information: StructFieldInformation::Declared(fields) });
        }
        let here: Vec<usize> = p.probes.iter().copied().filter(|i| module_of(*i) == m).collect();
        if !here.is_empty() {
            let sink = b.func("sink", 1, vec![Bytecode::Ret]);
            for i in here {
                b.probe(sink, &format!("_{}", p.fields.len() - i), SignatureToken::Datatype(DatatypeHandleIndex((i - start[m]) as u16)));
            }
        }
        match out.last_mut() {
            Some((a, ms)) if *a == pkg_of(m) => ms.push(b.0),
            _ => out.push((pkg_of(m), vec![b.0])),
        }
    }
    out
}

/// `back`: `G<T> { x: vector<T> }` over a root of each, in one VM: both fill one cache.
fn back(chain_root: (AccountAddress, String, String), wide_root: (AccountAddress, String, String)) -> CompiledModule {
    let mut b = B::new(addr(0x30), "back");
    let g = b.datatype(ModuleHandleIndex(0), "G", 1);
    let ms = [chain_root, wide_root].map(|(a, m, s)| {
        let h = b.module(a, &m);
        SignatureToken::Datatype(b.datatype(h, &s, 0))
    });
    let f = b.ident("f");
    let mut decl = |h: DatatypeHandleIndex, t: SignatureToken| {
        b.0.struct_defs.push(StructDefinition {
            struct_handle: h,
            field_information: StructFieldInformation::Declared(vec![FieldDefinition { name: f, signature: TypeSignature(t) }]),
        })
    };
    decl(g, SignatureToken::Vector(Box::new(SignatureToken::TypeParameter(0))));
    let sink = b.func("sink", 1, vec![Bytecode::Ret]);
    let [c, w] = ms;
    let of = |t: &SignatureToken| SignatureToken::DatatypeInstantiation(Box::new((g, vec![t.clone()])));
    b.probe(sink, "_chain", of(&c));
    b.probe(sink, "_wide", of(&w));
    let sw = b.sig(vec![of(&w)]);
    let i = FunctionInstantiationIndex(0); // sink<G<chain>>, `_chain`'s
    // each fits the cache alone, not both
    b.func("arg_chain_vec_wide", 0, vec![Bytecode::CallGeneric(i), Bytecode::VecPack(sw, 0), Bytecode::Pop, Bytecode::Ret]);
    b.func("vec_wide_arg_chain", 0, vec![Bytecode::VecPack(sw, 0), Bytecode::Pop, Bytecode::CallGeneric(i), Bytecode::Ret]);
    b.0
}

/// Published at `cfg`'s protocol, dependencies first.
pub fn packages(cfg: &ProtocolConfig) -> Result<Vec<MovePackage>> {
    let mut all: Vec<MovePackage> = vec![];
    let mut roots = vec![];
    for p in [chain(), wide()] {
        for (_, ms) in build(&p).iter().rev() {
            let deps: Vec<&MovePackage> = all.iter().filter(|d| d.id().to_vec()[31] & 0xf0 == p.first & 0xf0).collect();
            let mp = MovePackage::new_initial(ms, cfg, deps.into_iter()).map_err(|e| anyhow!("nest {:x}: {e:?}", p.first))?;
            all.push(mp);
        }
        // roots over 600 and 16,185 structs
        let i = if p.first == 0x10 { p.fields.len() - 600 } else { p.cut[0] };
        let mut at = 0;
        let mut m = 0;
        while at + p.cut[m] <= i {
            at += p.cut[m];
            m += 1;
        }
        roots.push((addr(p.first as usize + m / PER_PACKAGE), format!("m{m}"), name_of(i - at)));
    }
    let w = roots.pop().unwrap();
    let c = roots.pop().unwrap();
    all.push(MovePackage::new_initial(&[back(c, w)], cfg, all.iter().collect::<Vec<_>>().into_iter()).map_err(|e| anyhow!("back: {e:?}"))?);
    Ok(all)
}
