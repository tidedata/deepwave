//! The JIT's package arena (move-vm-runtime 1.83.1 = 1.84: cache/arena.rs, jit/execution/
//! translate.rs), modeled to the byte so the same packages fail with PACKAGE_ARENA_LIMIT_REACHED.
//!
//! Rust translates a package into one bumpalo 3.19.1 `Bump` (`Bump::new()`, MIN_ALIGN 1) with
//! `set_allocation_limit(package_arena_size)`: `package_arena_size_in_bytes`, 10_000_000 from
//! protocol 136 and the same `DEFAULT_ARENA_SIZE` before. Every `alloc_vec` / `alloc_box` of the
//! translation that the bump cannot place fails the whole package. The limit counts chunk
//! capacity (`allocated_bytes`), not bytes used: chunks double, page-rounded, and a chunk that
//! would cross the limit is halved down to the request before the request fails.
//!
//! Reachable within the publish limits (tools/truth/move-vm `arena synth`, README there): the
//! JIT translates a function's parameter, local and return types once per function, so one
//! shared 128-parameter signature (10_000 weighted type nodes, the verifier's per-function
//! budget) costs 479_232 arena bytes per function for about 16 serialized bytes. 20 such
//! functions (10_386 bytes) pass every other protocol-141 publish check and fail here (16_775_744
//! bytes unbounded); 19 plus one of 54 parameters publish at 9_996_672, 55 parameters do not.
//! No corpus or framework package comes close: the largest is 4_192_960 bytes.
//!
//! `translate` replays the translation's allocations in Rust's order with the Rust layouts
//! below (x86_64 and aarch64, rustc 1.98/1.99: `-Zprint-type-sizes` of move-vm-runtime), the
//! JIT's per-type node limit (`TypeSize::for_type_traversal`, VM_MAX_TYPE_NODES_REACHED) and
//! constant decoding (VERIFIER_INVARIANT_VIOLATION) at the points where Rust meets them, so the
//! first error is Rust's first error. Truth: the move-vm-arena suite (every corpus and framework
//! package at the protocol limit and at smaller ones, adversarial packages, random sequences on
//! the bare arena) and the tests at the end of this file.
//!
//! Execution version 5 (`Model.v5`, protocol 143, limit 20_000_000) translates differently: types
//! and vtable keys are interned per package (type_interner.rs, key_interner.rs) and every
//! runtime-sized type carries a size formula (shared/type_size_formulae.rs `ArenaTypeSizeFormula`)
//! whose terms, keys and applications live in the arena. `V5` replays that. Bytes then come from
//! slots (184 per parameter, local or field however small its type) and from datatype nodes, not
//! from repeated type nodes: the 20 functions above take 0.8 MB, and 419 functions of 128
//! parameters and 127 locals (12 KB of modules) reach the limit. Truth: move-vm-arena/v5 (README there).
const std = @import("std");
const move_format = @import("move_format");

const ff = move_format.file_format;
const Token = ff.Token;

/// `package_arena_size_in_bytes` (and `DEFAULT_ARENA_SIZE`) of execution version 4.
pub const LIMIT: usize = 10_000_000;
/// The same of execution version 5 (from protocol 143).
pub const LIMIT_V5: usize = 20_000_000;

/// Whose translation is replayed: execution version 4's, or version 5's and later.
pub const Model = enum {
    v4,
    v5,

    pub fn of(execution_version: u64) Model {
        return if (execution_version >= 5) .v5 else .v4;
    }
    /// `DEFAULT_ARENA_SIZE`.
    pub fn limit(m: Model) usize {
        return switch (m) {
            .v4 => LIMIT,
            .v5 => LIMIT_V5,
        };
    }
};

// ---------------------------------------------------------------------------------------------
// bumpalo 3.19.1 `Bump<1>` with an allocation limit

const CHUNK_ALIGN = 16;
const FOOTER_SIZE = 48; // ChunkFooter: data, layout (2 words), prev, ptr, allocated_bytes
const OVERHEAD = 64; // round_up(MALLOC_OVERHEAD 16 + FOOTER_SIZE, CHUNK_ALIGN)
const DEFAULT_CHUNK_SIZE_WITHOUT_FOOTER = 512 - OVERHEAD;
const TYPICAL_PAGE_SIZE = 4096;

pub const Bump = struct {
    /// `set_allocation_limit`; null is none.
    limit: ?usize,
    /// `allocated_bytes()`: the sizes (without footer) of every chunk so far.
    allocated: usize = 0,
    /// The current chunk's size without footer; 0 while the bump is on the static EMPTY_CHUNK.
    cur: usize = 0,
    /// The bump finger as an offset from the current chunk's start (bumpalo bumps downward from
    /// the end; chunk starts are 16-aligned, so offsets align like the addresses).
    pos: usize = 0,
    /// The alignment of the address of bumpalo's static EMPTY_CHUNK (a `ChunkFooter`, align 8),
    /// which only an empty slice of 16-aligned elements on a never-used bump reads: there the
    /// fast path rounds the finger down, and when that goes below the empty chunk's start it
    /// takes the slow path and allocates a first chunk. The address mod 16 is fixed by the
    /// Rust binary's link; `arena bump` records the truth build's (seeds below 50).
    empty_align: usize = 16,

    pub fn init(limit: ?usize) Bump {
        return .{ .limit = limit };
    }

    /// `try_alloc_layout(size, align)` (align <= 16, size a multiple of align); false is AllocErr
    /// (the bump is then unchanged).
    pub fn alloc(b: *Bump, size: usize, al: usize) bool {
        std.debug.assert(al <= CHUNK_ALIGN and size % al == 0);
        if (b.fast(size, al)) return true;
        return b.slow(size, al);
    }

    fn fast(b: *Bump, size: usize, al: usize) bool {
        if (b.cur == 0) {
            // EMPTY_CHUNK: start == finger; only a zero-sized request fits, after rounding
            return size == 0 and (al == 1 or b.empty_align % al == 0);
        }
        if (al == 1) {
            if (size > b.pos) return false;
            b.pos -= size;
            return true;
        }
        const aligned = b.pos & ~(al - 1);
        if (size > aligned) return false;
        b.pos = aligned - size;
        return true;
    }

    /// `new_chunk_memory_details(Some(base), layout).new_size_without_footer`.
    fn chunkSize(base: usize, size: usize, al: usize) ?usize {
        const a = @max(CHUNK_ALIGN, al);
        var n = @max(base, std.mem.alignForward(usize, size, a));
        if (n < TYPICAL_PAGE_SIZE) {
            n = std.math.ceilPowerOfTwo(usize, n + OVERHEAD) catch return null;
            n -= OVERHEAD;
        } else {
            n = (std.math.add(usize, n, OVERHEAD) catch return null);
            n = std.mem.alignForward(usize, n, TYPICAL_PAGE_SIZE) - OVERHEAD;
        }
        return n;
    }

    /// `alloc_layout_slow`: a new chunk about twice the current one, halved until it fits the
    /// limit or is smaller than the request (or the default first chunk).
    fn slow(b: *Bump, size: usize, al: usize) bool {
        // `allocation_limit_remaining`: none once over the limit (bumpalo never gets there)
        const remaining: ?usize = if (b.limit) |l| (if (b.allocated > l) null else l - b.allocated) else null;
        const min_new = @max(size, DEFAULT_CHUNK_SIZE_WITHOUT_FOOTER);
        var base = @max(std.math.mul(usize, b.cur, 2) catch return false, min_new);
        while (true) {
            const bypass = if (b.limit) |l| size < l and base >= size and l < DEFAULT_CHUNK_SIZE_WITHOUT_FOOTER and b.allocated == 0 else false;
            if (!(base >= min_new or bypass)) return false;
            const n = chunkSize(base, size, al) orelse return false;
            base /= 2;
            if (remaining) |r| if (r < n) continue;
            b.allocated += n;
            b.cur = n;
            b.pos = n;
            const ok = b.fast(size, al);
            std.debug.assert(ok);
            return true;
        }
    }
};

// ---------------------------------------------------------------------------------------------
// Rust layouts (size, align) of what translate.rs allocates

const L = struct { size: usize, al: usize };
const ARENA_TYPE: L = .{ .size = 48, .al = 8 }; // jit::execution::ast::ArenaType
const DT_INST: L = .{ .size = 64, .al = 8 }; // (VirtualTableKey, ArenaVec<ArenaType>)
const INTRA_PACKAGE_KEY: L = .{ .size = 8, .al = 4 };
const STRUCT_DEF: L = .{ .size = 120, .al = 8 };
const ENUM_DEF: L = .{ .size = 96, .al = 8 };
const VARIANT_DEF: L = .{ .size = 64, .al = 8 };
const DT_TY_PARAM: L = .{ .size = 2, .al = 1 }; // DatatypeTyParameter
const ABILITY_SET: L = .{ .size = 1, .al = 1 };
const IDENTIFIER_KEY: L = .{ .size = 4, .al = 4 };
const DATATYPE: L = .{ .size = 16, .al = 8 };
const DESCRIPTOR: L = .{ .size = 88, .al = 8 }; // DatatypeDescriptor
const ARENA_VEC: L = .{ .size = 24, .al = 8 }; // ArenaVec<_> (signatures, jump tables)
const STRUCT_INST: L = .{ .size = 56, .al = 8 };
const ENUM_INST: L = .{ .size = 80, .al = 8 };
const U16: L = .{ .size = 2, .al = 2 }; // variant field counts, jump table offsets
const FIELD_HANDLE: L = .{ .size = 48, .al = 8 };
const FIELD_INST: L = .{ .size = 48, .al = 8 };
const VARIANT_INST: L = .{ .size = 16, .al = 8 };
const CONSTANT: L = .{ .size = 112, .al = 16 };
const CONSTANT_VALUE: L = .{ .size = 48, .al = 16 };
const FUNCTION: L = .{ .size = 224, .al = 8 };
const FUNCTION_INST: L = .{ .size = 48, .al = 8 };
const BYTECODE: L = .{ .size = 48, .al = 8 };
const BOX_U128: L = .{ .size = 16, .al = 16 };
const BOX_U256: L = .{ .size = 32, .al = 8 }; // move_core_types U256

/// Execution version 5's layouts where they differ (or are new).
const V5L = struct {
    const ARENA_TYPE: L = .{ .size = 16, .al = 8 };
    const KEY: L = .{ .size = 40, .al = 4 }; // VirtualTableKey
    const PTR: L = .{ .size = 8, .al = 8 }; // VMPointer<_>
    const DT_INST: L = .{ .size = 32, .al = 8 }; // (VMPointer<VirtualTableKey>, ArenaVec<VMPointer<ArenaType>>)
    const SIZED_TYPE: L = .{ .size = 184, .al = 8 }; // SizedArenaType
    const TERM: L = .{ .size = 16, .al = 8 }; // LinearTerm, MaxPlusTerm
    const APPLICATION: L = .{ .size = 48, .al = 8 };
    const ARGUMENT: L = .{ .size = 6, .al = 2 };
    const STRUCT_DEF: L = .{ .size = 88, .al = 8 };
    const ENUM_DEF: L = .{ .size = 64, .al = 8 };
    const VARIANT_DEF: L = .{ .size = 64, .al = 8 };
    const DESCRIPTOR: L = .{ .size = 264, .al = 8 };
    const STRUCT_INST: L = .{ .size = 24, .al = 8 };
    const ENUM_INST: L = .{ .size = 48, .al = 8 };
    const FIELD_HANDLE: L = .{ .size = 16, .al = 8 };
    const FIELD_INST: L = .{ .size = 16, .al = 8 };
    const CONSTANT: L = .{ .size = 64, .al = 16 };
    const FUNCTION: L = .{ .size = 192, .al = 8 };
    const FUNCTION_INST: L = .{ .size = 24, .al = 8 };
    const BYTECODE: L = .{ .size = 24, .al = 8 };
};

/// `TypeSize::for_type_traversal`: MAX_TYPE_INSTANTIATION_NODES (depth 256 cannot trip first).
const MAX_TYPE_NODES = 128;

pub const Outcome = union(enum) {
    /// `allocated_bytes()` of the finished arena.
    ok: usize,
    err: ff.StatusCode,
};

const Fail = error{Fail};

const T = struct {
    bump: Bump,
    err: ff.StatusCode = .UNKNOWN_INVARIANT_VIOLATION_ERROR,

    fn fail(t: *T, code: ff.StatusCode) Fail {
        t.err = code;
        return error.Fail;
    }

    fn vec(t: *T, n: usize, l: L) Fail!void {
        if (!t.bump.alloc(n * l.size, l.al)) return t.fail(.PACKAGE_ARENA_LIMIT_REACHED);
    }

    /// `make_arena_type`: preorder node count (error on the 129th node), allocations in post
    /// order.
    fn ty(t: *T, tok: Token) Fail!void {
        var nodes: usize = 0;
        _ = try t.tyAt(tok, 0, &nodes);
    }

    /// The node at `tok[i]`; returns its subtree's length.
    fn tyAt(t: *T, tok: Token, i: usize, nodes: *usize) Fail!usize {
        nodes.* += 1;
        if (nodes.* > MAX_TYPE_NODES) return t.fail(.VM_MAX_TYPE_NODES_REACHED);
        const n = tok[i];
        switch (n.tag) {
            .Vector, .Reference, .MutableReference => {
                const len = try t.tyAt(tok, i + 1, nodes);
                try t.vec(1, ARENA_TYPE);
                return 1 + len;
            },
            .DatatypeInstantiation => {
                var j = i + 1;
                for (0..n.arity) |_| j += try t.tyAt(tok, j, nodes);
                try t.vec(n.arity, ARENA_TYPE);
                try t.vec(1, DT_INST);
                return j - i;
            },
            else => return 1,
        }
    }

    fn types(t: *T, toks: []const Token) Fail!void {
        for (toks) |tok| try t.ty(tok);
        try t.vec(toks.len, ARENA_TYPE);
    }

    fn fieldTypes(t: *T, fields: []const ff.FieldDefinition) Fail!void {
        for (fields) |f| try t.ty(f.signature);
        try t.vec(fields.len, ARENA_TYPE);
        try t.vec(fields.len, IDENTIFIER_KEY);
    }

    fn module(t: *T, cm: *const ff.CompiledModule) Fail!void {
        try t.vec(cm.datatype_handles.len, INTRA_PACKAGE_KEY); // initialize_type_refs
        // datatypes: structs, enums (outer vec first, variants after), descriptors
        for (cm.struct_defs) |sd| {
            if (sd.native) return t.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR);
            try t.fieldTypes(sd.fields);
            try t.vec(cm.datatype_handles[sd.struct_handle].type_parameters.len, DT_TY_PARAM);
        }
        try t.vec(cm.struct_defs.len, STRUCT_DEF);
        for (cm.enum_defs) |ed| try t.vec(cm.datatype_handles[ed.enum_handle].type_parameters.len, DT_TY_PARAM);
        try t.vec(cm.enum_defs.len, ENUM_DEF);
        for (cm.enum_defs) |ed| {
            for (ed.variants) |v| try t.fieldTypes(v.fields);
            try t.vec(ed.variants.len, VARIANT_DEF);
        }
        for (0..cm.struct_defs.len + cm.enum_defs.len) |_| try t.vec(1, DATATYPE);
        try t.vec(cm.struct_defs.len + cm.enum_defs.len, DESCRIPTOR);
        // cache_signatures
        for (cm.signatures) |sig| try t.types(sig);
        try t.vec(cm.signatures.len, ARENA_VEC);
        try t.vec(cm.struct_def_instantiations.len, STRUCT_INST);
        for (cm.enum_def_instantiations) |ei| try t.vec(cm.enum_defs[ei.def].variants.len, U16);
        try t.vec(cm.enum_def_instantiations.len, ENUM_INST);
        try t.vec(cm.field_handles.len, FIELD_HANDLE);
        try t.vec(cm.field_instantiations.len, FIELD_INST);
        // constants: the value (decoded whole first), then its type
        for (cm.constant_pool) |c| {
            try constant(t, c);
            try t.ty(c.type_);
        }
        try t.vec(cm.constant_pool.len, CONSTANT);
        try t.vec(cm.variant_instantiation_handles.len, VARIANT_INST);
        // preallocate_functions
        for (cm.function_defs) |fd| {
            const h = cm.function_handles[fd.function];
            try t.types(cm.signatures[h.parameters]);
            if (fd.code) |code| try t.types(cm.signatures[code.locals]);
            try t.types(cm.signatures[h.return_]);
            try t.vec(h.type_parameters.len, ABILITY_SET);
        }
        try t.vec(cm.function_defs.len, FUNCTION);
        try t.vec(cm.function_instantiations.len, FUNCTION_INST);
        // function_bodies: jump tables, wide immediates, the code
        for (cm.function_defs) |fd| {
            const code = fd.code orelse continue;
            for (code.jump_tables) |jt| try t.vec(jt.offsets.len, U16);
            try t.vec(code.jump_tables.len, ARENA_VEC);
            for (code.code) |ins| switch (ins.op) {
                .LdU128 => try t.vec(1, BOX_U128),
                .LdU256 => try t.vec(1, BOX_U256),
                else => {},
            };
            try t.vec(code.code.len, BYTECODE);
        }
    }
};

/// Execution version 5's translation (jit/execution/translate.rs), allocation by allocation.
const V5 = struct {
    t: T,
    a: std.mem.Allocator,
    keys: std.HashMapUnmanaged(Key, u32, Key.Ctx, 80) = .empty,
    types: std.HashMapUnmanaged([]const u32, u32, NodeCtx, 80) = .empty,
    cm: *const ff.CompiledModule = undefined,
    /// Interned keys of the module's datatype and function handles (NONE: not met yet).
    dt_keys: []u32 = &.{},
    fn_keys: []u32 = &.{},
    /// The formula being built (`Linearizer`): arguments per application, and how many distinct
    /// keys and parameters it names (`*_seen[x] == gen`: counted).
    apps: std.ArrayList(u32) = .empty,
    n_keys: usize = 0,
    gen: u32 = 0,
    key_seen: std.ArrayList(u32) = .empty,
    param_seen: std.ArrayList(u32) = .empty,

    const NONE = std.math.maxInt(u32);
    const Error = Fail || std.mem.Allocator.Error;

    /// VirtualTableKey: package address, module, member.
    const Key = struct {
        address: *const [32]u8,
        module: []const u8,
        member: []const u8,

        const Ctx = struct {
            pub fn hash(_: Ctx, k: Key) u64 {
                var h = std.hash.Wyhash.init(0);
                h.update(k.address);
                h.update(std.mem.asBytes(&k.module.len));
                h.update(k.module);
                h.update(k.member);
                return h.final();
            }
            pub fn eql(_: Ctx, x: Key, y: Key) bool {
                return std.mem.eql(u8, x.member, y.member) and std.mem.eql(u8, x.module, y.module) and std.mem.eql(u8, x.address, y.address);
            }
        };
    };
    const NodeCtx = struct {
        pub fn hash(_: NodeCtx, k: []const u32) u64 {
            return std.hash.Wyhash.hash(0, std.mem.sliceAsBytes(k));
        }
        pub fn eql(_: NodeCtx, x: []const u32, y: []const u32) bool {
            return std.mem.eql(u32, x, y);
        }
    };

    /// `VirtualTableKeyInterner::intern`.
    fn key(v: *V5, module_handle: usize, name: usize) Error!u32 {
        const mh = v.cm.module_handles[module_handle];
        const gop = try v.keys.getOrPut(v.a, .{
            .address = &v.cm.address_identifiers[mh.address],
            .module = v.cm.identifiers[mh.name],
            .member = v.cm.identifiers[name],
        });
        if (!gop.found_existing) {
            gop.value_ptr.* = v.keys.count() - 1;
            try v.t.vec(1, V5L.KEY);
            try v.key_seen.append(v.a, 0);
        }
        return gop.value_ptr.*;
    }

    fn datatypeKey(v: *V5, h: usize) Error!u32 {
        if (v.dt_keys[h] == NONE) v.dt_keys[h] = try v.key(v.cm.datatype_handles[h].module, v.cm.datatype_handles[h].name);
        return v.dt_keys[h];
    }

    fn functionKey(v: *V5, h: usize) Error!u32 {
        if (v.fn_keys[h] == NONE) v.fn_keys[h] = try v.key(v.cm.function_handles[h].module, v.cm.function_handles[h].name);
        return v.fn_keys[h];
    }

    /// `translate.rs call`: a call out of the package keeps its key (`CallType::Virtual`).
    fn call(v: *V5, h: usize) Error!void {
        if (v.fn_keys[h] != NONE) return;
        const address = &v.cm.address_identifiers[v.cm.module_handles[v.cm.function_handles[h].module].address];
        if (std.mem.eql(u8, address, v.cm.selfAddress())) return;
        _ = try v.functionKey(h);
    }

    /// `ArenaTypeInterner::intern`: `node` is the type's head and its interned operands.
    fn node(v: *V5, n: []const u32, args: ?usize) Error!u32 {
        const gop = try v.types.getOrPut(v.a, n);
        if (gop.found_existing) return gop.value_ptr.*;
        gop.key_ptr.* = try v.a.dupe(u32, n);
        gop.value_ptr.* = v.types.count() - 1;
        if (args) |k| {
            try v.t.vec(k, V5L.PTR);
            try v.t.vec(1, V5L.DT_INST);
        }
        try v.t.vec(1, V5L.ARENA_TYPE);
        return gop.value_ptr.*;
    }

    const At = struct { len: usize, id: u32 };

    /// `make_arena_type_impl` for the node at `tok[i]`.
    fn tyAt(v: *V5, tok: Token, i: usize, nodes: *usize) Error!At {
        nodes.* += 1;
        if (nodes.* > MAX_TYPE_NODES) return v.t.fail(.VM_MAX_TYPE_NODES_REACHED);
        const n = tok[i];
        const head: u32 = @intFromEnum(n.tag);
        switch (n.tag) {
            .Vector, .Reference, .MutableReference => {
                const e = try v.tyAt(tok, i + 1, nodes);
                return .{ .len = 1 + e.len, .id = try v.node(&.{ head, e.id }, null) };
            },
            .DatatypeInstantiation => {
                var buf: [2 + MAX_TYPE_NODES]u32 = undefined;
                var j = i + 1;
                for (0..n.arity) |k| {
                    const e = try v.tyAt(tok, j, nodes);
                    buf[2 + k] = e.id; // k < MAX_TYPE_NODES: each argument counted a node
                    j += e.len;
                }
                buf[0] = head;
                buf[1] = try v.datatypeKey(n.idx);
                return .{ .len = j - i, .id = try v.node(buf[0 .. 2 + @as(usize, n.arity)], n.arity) };
            },
            .Datatype => return .{ .len = 1, .id = try v.node(&.{ head, try v.datatypeKey(n.idx) }, null) },
            .TypeParameter => return .{ .len = 1, .id = try v.node(&.{ head, n.idx }, null) },
            else => return .{ .len = 1, .id = try v.node(&.{head}, null) },
        }
    }

    /// `make_unsized_type`.
    fn ty(v: *V5, tok: Token) Error!void {
        var nodes: usize = 0;
        _ = try v.tyAt(tok, 0, &nodes);
    }

    fn startFormula(v: *V5) void {
        v.apps.clearRetainingCapacity();
        v.n_keys = 0;
        v.gen += 1;
    }

    /// Counts parameter `p` once per formula and form.
    fn param(v: *V5, p: usize, count: *usize) Error!void {
        while (v.param_seen.items.len <= p) try v.param_seen.append(v.a, 0);
        if (v.param_seen.items[p] == v.gen) return;
        v.param_seen.items[p] = v.gen;
        count.* += 1;
    }

    /// `Linearizer::emit_datatype_application`: one entry per datatype node, arguments first.
    /// Returns the node's length.
    fn emit(v: *V5, tok: Token, i: usize) Error!usize {
        const n = tok[i];
        var j = i + 1;
        for (0..if (n.tag == .DatatypeInstantiation) n.arity else 0) |_| {
            while (isWrapper(tok[j].tag)) j += 1;
            j += if (isDatatype(tok[j].tag)) try v.emit(tok, j) else 1;
        }
        // checked_as!(index, u16)
        if (v.apps.items.len > std.math.maxInt(u16)) return v.t.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR);
        const k = v.dt_keys[n.idx];
        if (v.key_seen.items[k] != v.gen) {
            v.key_seen.items[k] = v.gen;
            v.n_keys += 1;
        }
        try v.apps.append(v.a, if (n.tag == .DatatypeInstantiation) n.arity else 0);
        return j - i;
    }

    /// `visit_field`: the applications of a field or term, or its parameter into `locals`.
    fn visit(v: *V5, tok: Token, locals: *usize) Error!void {
        var i: usize = 0;
        while (isWrapper(tok[i].tag)) i += 1;
        if (isDatatype(tok[i].tag)) _ = try v.emit(tok, i) else if (tok[i].tag == .TypeParameter) try v.param(tok[i].idx, locals);
    }

    /// `Linearizer::finish`, then the four forms' terms (`into_arena`; empty ones take nothing,
    /// not even alignment).
    fn finishFormula(v: *V5, syntactic: usize, locals: usize) Error!void {
        for (v.apps.items) |n| if (n > 0) try v.t.vec(n, V5L.ARGUMENT);
        if (v.n_keys > 0) try v.t.vec(v.n_keys, V5L.PTR);
        if (v.apps.items.len > 0) try v.t.vec(v.apps.items.len, V5L.APPLICATION);
        for ([4]usize{ syntactic, syntactic, locals, locals }) |n| if (n > 0) try v.t.vec(n, V5L.TERM);
    }

    /// `make_sized_type`: the type, then `ArenaTypeSizeFormula::from_term`.
    fn sized(v: *V5, tok: Token) Error!void {
        try v.ty(tok);
        v.startFormula();
        var params: usize = 0;
        for (tok) |n| if (n.tag == .TypeParameter) try v.param(n.idx, &params);
        v.gen += 1;
        var locals: usize = 0;
        try v.visit(tok, &locals);
        try v.finishFormula(params, locals);
    }

    fn sizedVec(v: *V5, toks: []const Token) Error!void {
        for (toks) |tok| try v.sized(tok);
        try v.t.vec(toks.len, V5L.SIZED_TYPE);
    }

    fn fieldTypes(v: *V5, fields: []const ff.FieldDefinition) Error!void {
        for (fields) |f| try v.sized(f.signature);
        try v.t.vec(fields.len, V5L.SIZED_TYPE);
        try v.t.vec(fields.len, IDENTIFIER_KEY);
    }

    fn module(v: *V5, cm: *const ff.CompiledModule) Error!void {
        v.cm = cm;
        v.dt_keys = try v.a.alloc(u32, cm.datatype_handles.len);
        @memset(v.dt_keys, NONE);
        v.fn_keys = try v.a.alloc(u32, cm.function_handles.len);
        @memset(v.fn_keys, NONE);
        const t = &v.t;
        try t.vec(cm.datatype_handles.len, INTRA_PACKAGE_KEY); // initialize_type_refs
        // datatypes: structs, enums (outer vec first, variants after), descriptors
        for (cm.struct_defs) |sd| {
            _ = try v.datatypeKey(sd.struct_handle);
            if (sd.native) return t.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR);
            try v.fieldTypes(sd.fields);
            try t.vec(cm.datatype_handles[sd.struct_handle].type_parameters.len, DT_TY_PARAM);
        }
        try t.vec(cm.struct_defs.len, V5L.STRUCT_DEF);
        for (cm.enum_defs) |ed| {
            _ = try v.datatypeKey(ed.enum_handle);
            try t.vec(cm.datatype_handles[ed.enum_handle].type_parameters.len, DT_TY_PARAM);
        }
        try t.vec(cm.enum_defs.len, V5L.ENUM_DEF);
        for (cm.enum_defs) |ed| {
            for (ed.variants) |vd| try v.fieldTypes(vd.fields);
            try t.vec(ed.variants.len, V5L.VARIANT_DEF);
        }
        // ArenaTypeSizeFormula::from_datatype, each after its `Datatype` box
        for (cm.struct_defs) |sd| {
            try t.vec(1, DATATYPE);
            v.startFormula();
            var locals: usize = 0;
            for (sd.fields) |f| try v.visit(f.signature, &locals);
            try v.finishFormula(cm.datatype_handles[sd.struct_handle].type_parameters.len, locals);
        }
        for (cm.enum_defs) |ed| {
            try t.vec(1, DATATYPE);
            v.startFormula();
            var locals: usize = 0;
            for (ed.variants) |vd| for (vd.fields) |f| try v.visit(f.signature, &locals);
            try v.finishFormula(cm.datatype_handles[ed.enum_handle].type_parameters.len, locals);
        }
        try t.vec(cm.struct_defs.len + cm.enum_defs.len, V5L.DESCRIPTOR);
        // cache_signatures
        for (cm.signatures) |sig| try v.sizedVec(sig);
        try t.vec(cm.signatures.len, ARENA_VEC);
        try t.vec(cm.struct_def_instantiations.len, V5L.STRUCT_INST);
        for (cm.enum_def_instantiations) |ei| try t.vec(cm.enum_defs[ei.def].variants.len, U16);
        try t.vec(cm.enum_def_instantiations.len, V5L.ENUM_INST);
        try t.vec(cm.field_handles.len, V5L.FIELD_HANDLE);
        try t.vec(cm.field_instantiations.len, V5L.FIELD_INST);
        for (cm.constant_pool) |c| {
            try constant(t, c);
            try v.ty(c.type_);
        }
        try t.vec(cm.constant_pool.len, V5L.CONSTANT);
        try t.vec(cm.variant_instantiation_handles.len, VARIANT_INST);
        // preallocate_functions (locals have no size formula)
        for (cm.function_defs) |fd| {
            const h = cm.function_handles[fd.function];
            _ = try v.functionKey(fd.function);
            try v.sizedVec(cm.signatures[h.parameters]);
            if (fd.code) |code| {
                for (cm.signatures[code.locals]) |tok| try v.ty(tok);
                try t.vec(cm.signatures[code.locals].len, V5L.SIZED_TYPE);
            }
            try v.sizedVec(cm.signatures[h.return_]);
            try t.vec(h.type_parameters.len, ABILITY_SET);
        }
        try t.vec(cm.function_defs.len, V5L.FUNCTION);
        for (cm.function_instantiations) |fi| try v.call(fi.handle);
        try t.vec(cm.function_instantiations.len, V5L.FUNCTION_INST);
        // function_bodies: jump tables, wide immediates and keys of calls, the code
        for (cm.function_defs) |fd| {
            const code = fd.code orelse continue;
            for (code.jump_tables) |jt| try t.vec(jt.offsets.len, U16);
            try t.vec(code.jump_tables.len, ARENA_VEC);
            for (code.code) |ins| switch (ins.op) {
                .LdU128 => try t.vec(1, BOX_U128),
                .LdU256 => try t.vec(1, BOX_U256),
                .Call => try v.call(ins.idx),
                else => {},
            };
            try t.vec(code.code.len, V5L.BYTECODE);
        }
    }
};

fn isWrapper(tag: ff.Tag) bool {
    return tag == .Vector or tag == .Reference or tag == .MutableReference;
}

fn isDatatype(tag: ff.Tag) bool {
    return tag == .Datatype or tag == .DatatypeInstantiation;
}

/// A constant's value: decoded whole first, then moved into the arena.
fn constant(t: *T, c: ff.Constant) Fail!void {
    var r: Reader = .{ .bytes = c.data };
    constWalk(c.type_, &r, null) catch return t.fail(.VERIFIER_INVARIANT_VIOLATION);
    if (r.pos != c.data.len) return t.fail(.VERIFIER_INVARIANT_VIOLATION);
    r.pos = 0;
    constWalk(c.type_, &r, t) catch |e| return switch (e) {
        error.Fail => error.Fail,
        else => t.fail(.VERIFIER_INVARIANT_VIOLATION),
    };
}

const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,

    fn take(r: *Reader, n: usize) error{Bad}![]const u8 {
        if (r.bytes.len - r.pos < n) return error.Bad;
        defer r.pos += n;
        return r.bytes[r.pos..][0..n];
    }
    /// BCS ULEB128 as u32: canonical, at most 2^32 - 1.
    fn uleb(r: *Reader) error{Bad}!u64 {
        var x: u64 = 0;
        var shift: u6 = 0;
        while (true) {
            const b = (try r.take(1))[0];
            x |= @as(u64, b & 0x7f) << shift;
            if (b & 0x80 == 0) {
                if (b == 0 and shift > 0) return error.Bad;
                if (x > std.math.maxInt(u32)) return error.Bad;
                return x;
            }
            if (shift >= 28) return error.Bad;
            shift += 7;
        }
    }
};

/// Element layout of a `PrimVec` (`Vec<u8>` .. `Vec<AccountAddress>`), and its BCS width.
fn primVec(tag: ff.Tag) ?struct { l: L, width: usize } {
    return switch (tag) {
        .U8 => .{ .l = .{ .size = 1, .al = 1 }, .width = 1 },
        .Bool => .{ .l = .{ .size = 1, .al = 1 }, .width = 1 },
        .U16 => .{ .l = .{ .size = 2, .al = 2 }, .width = 2 },
        .U32 => .{ .l = .{ .size = 4, .al = 4 }, .width = 4 },
        .U64 => .{ .l = .{ .size = 8, .al = 8 }, .width = 8 },
        .U128 => .{ .l = .{ .size = 16, .al = 16 }, .width = 16 },
        .U256 => .{ .l = .{ .size = 32, .al = 8 }, .width = 32 },
        .Address => .{ .l = .{ .size = 32, .al = 1 }, .width = 32 },
        else => null,
    };
}

/// `Value::deserialize_constant` (layouts of primitives and vectors only) and, with `t`, the
/// allocations of `into_constant_value`: a `PrimVec` is one slice of its elements, any other
/// vector its elements first, then a slice of `ConstantValue`s.
fn constWalk(tok: Token, r: *Reader, t: ?*T) (error{Bad} || Fail)!void {
    switch (tok[0].tag) {
        .Vector => {
            const n = try r.uleb();
            const elem = tok[1..];
            if (primVec(elem[0].tag)) |p| {
                const bytes = try r.take(std.math.mul(usize, n, p.width) catch return error.Bad);
                if (elem[0].tag == .Bool) for (bytes) |b| if (b > 1) return error.Bad;
                if (t) |tt| try tt.vec(n, p.l);
                return;
            }
            if (elem[0].tag != .Vector) return error.Bad;
            if (n > r.bytes.len - r.pos) return error.Bad; // each element takes a byte
            for (0..n) |_| try constWalk(elem, r, t);
            if (t) |tt| try tt.vec(n, CONSTANT_VALUE);
        },
        .Bool => if ((try r.take(1))[0] > 1) return error.Bad,
        .U8, .U16, .U32, .U64, .U128, .U256, .Address => _ = try r.take(primVec(tok[0].tag).?.width),
        else => return error.Bad,
    }
}

/// Rust's module translation order (translate.rs `modules`): roots in module-id order (one
/// address, so by name), each after its in-package dependencies, depth first with an explicit
/// stack. `cms` is in name order (and, verified, all at the package's address). Null on a dependency cycle (an invariant violation in Rust;
/// the linker refuses cycles before).
fn order(scratch: std.mem.Allocator, cms: []const ff.CompiledModule) std.mem.Allocator.Error!?[]usize {
    const n = cms.len;
    const State = enum { not_visited, visiting, visited };
    const state = try scratch.alloc(State, n);
    @memset(state, .not_visited);
    // in-package dependencies of each module, in module-handle order
    const deps = try scratch.alloc([]usize, n);
    for (cms, deps) |*cm, *d| {
        var list: std.ArrayList(usize) = .empty;
        const self = cm.selfHandle();
        for (cm.module_handles) |mh| {
            if (mh.address == self.address and mh.name == self.name) continue;
            if (!std.mem.eql(u8, &cm.address_identifiers[mh.address], cm.selfAddress())) continue;
            const name = cm.identifiers[mh.name];
            // `cms` is sorted by name and every module has the package's address
            var lo: usize = 0;
            var hi: usize = n;
            while (lo < hi) {
                const mid = (lo + hi) / 2;
                switch (std.mem.order(u8, cms[mid].selfName(), name)) {
                    .eq => {
                        if (std.mem.eql(u8, cms[mid].selfAddress(), cm.selfAddress())) try list.append(scratch, mid);
                        break;
                    },
                    .lt => lo = mid + 1,
                    .gt => hi = mid,
                }
            }
        }
        d.* = list.items;
    }
    var out: std.ArrayList(usize) = .empty;
    var stack: std.ArrayList(usize) = .empty;
    for (0..n) |root| {
        if (state[root] == .visited) continue;
        try stack.append(scratch, root);
        while (stack.pop()) |cur| switch (state[cur]) {
            .visited => {},
            .visiting => {
                try out.append(scratch, cur);
                state[cur] = .visited;
            },
            .not_visited => {
                var unvisited: std.ArrayList(usize) = .empty;
                for (deps[cur]) |d| {
                    if (d == cur) continue;
                    switch (state[d]) {
                        .visited => {},
                        .visiting => return null,
                        .not_visited => try unvisited.append(scratch, d),
                    }
                }
                if (unvisited.items.len == 0) {
                    try out.append(scratch, cur);
                    state[cur] = .visited;
                } else {
                    state[cur] = .visiting;
                    try stack.append(scratch, cur);
                    try stack.appendSlice(scratch, unvisited.items);
                }
            },
        };
    }
    return out.items;
}

/// `jit::translate_package`'s arena for one package (its modules in name order, as the
/// verifier passed them): the finished arena's `allocated_bytes()`, or the first error.
pub fn translate(scratch: std.mem.Allocator, cms: []const ff.CompiledModule, model: Model, limit: ?usize) std.mem.Allocator.Error!Outcome {
    const ord = (try order(scratch, cms)) orelse return .{ .err = .UNKNOWN_INVARIANT_VIOLATION_ERROR };
    if (model == .v5) {
        var v: V5 = .{ .t = .{ .bump = .init(limit) }, .a = scratch };
        for (ord) |i| v.module(&cms[i]) catch |e| return switch (e) {
            error.Fail => .{ .err = v.t.err },
            error.OutOfMemory => error.OutOfMemory,
        };
        return .{ .ok = v.t.bump.allocated };
    }
    var t: T = .{ .bump = .init(limit) };
    for (ord) |i| t.module(&cms[i]) catch return .{ .err = t.err };
    return .{ .ok = t.bump.allocated };
}

// ---------------------------------------------------------------------------------------------
// Tests

test "bump: chunks double, page-rounded, halved to fit the limit" {
    var b = Bump.init(null);
    try std.testing.expect(b.alloc(0, 8)); // the empty chunk takes empty requests
    try std.testing.expectEqual(@as(usize, 0), b.allocated);
    try std.testing.expect(b.alloc(8, 8));
    try std.testing.expectEqual(@as(usize, 448), b.allocated);
    try std.testing.expect(b.alloc(441, 1)); // 449 > 448: a second chunk of 960
    try std.testing.expectEqual(@as(usize, 448 + 960), b.allocated);
    try std.testing.expect(b.alloc(5000, 8)); // 2 * 960 < 5000: 5000 rounded to the page
    try std.testing.expectEqual(@as(usize, 448 + 960 + 8192 - 64), b.allocated);
    // a limit halves the doubled chunk down to what fits, then refuses
    var c = Bump.init(2000);
    try std.testing.expect(c.alloc(448, 1));
    try std.testing.expect(c.alloc(400, 1)); // wants 960, 1552 left: fits
    try std.testing.expectEqual(@as(usize, 448 + 960), c.allocated);
    // 560 left in the chunk, 592 under the limit: 1984 and 960 do not fit, 480 < 600 ends it
    try std.testing.expect(!c.alloc(600, 8));
    try std.testing.expectEqual(@as(usize, 448 + 960), c.allocated);
    try std.testing.expect(c.alloc(552, 8)); // still fits the chunk (560 rounded down to 8)
    // halving 1920 gives 1984, 960, then 480 (a 960 chunk) and 240 (< 448): 592 bytes of
    // limit left that no chunk can use
    try std.testing.expect(!c.alloc(448, 8));
    try std.testing.expect(!c.alloc(16, 8));
    try std.testing.expect(c.alloc(8, 8));
    try std.testing.expectEqual(@as(usize, 448 + 960), c.allocated);
}

/// tools/truth/move-vm `arena synth` `sig_package(k, p, nodes, last)`: module `m` with `k`
/// private functions `fun f<i>(<p> parameters of vector^(nodes-1)<u8>) { ret }` sharing one
/// signature, and `g` with `last` such parameters (none when 0).
fn sigModule(a: std.mem.Allocator, k: usize, p: usize, nodes: usize, last: usize) !ff.CompiledModule {
    const tok = try a.alloc(ff.Node, nodes);
    for (tok[0 .. nodes - 1]) |*n| n.* = .{ .tag = .Vector };
    tok[nodes - 1] = .{ .tag = .U8 };
    var sigs: std.ArrayList([]const Token) = .empty;
    try sigs.append(a, &.{});
    const full = try a.alloc(Token, p);
    @memset(full, tok);
    try sigs.append(a, full);
    var g: u16 = 1;
    if (last != p and last != 0) {
        const part = try a.alloc(Token, last);
        @memset(part, tok);
        try sigs.append(a, part);
        g = 2;
    }
    const n_fns = k + @intFromBool(last > 0);
    const handles = try a.alloc(ff.FunctionHandle, n_fns);
    const defs = try a.alloc(ff.FunctionDefinition, n_fns);
    const ret = try a.dupe(ff.Instr, &.{.{ .op = .Ret }});
    for (handles, defs, 0..) |*h, *d, i| {
        h.* = .{ .module = 0, .name = @intCast(i + 1), .parameters = if (i < k) 1 else g, .return_ = 0, .type_parameters = &.{} };
        d.* = .{ .function = @intCast(i), .visibility = .Private, .is_entry = false, .acquires = &.{}, .code = .{ .locals = 0, .code = ret, .jump_tables = &.{} } };
    }
    const idents = try a.alloc([]const u8, n_fns + 1);
    for (idents, 0..) |*s, i| s.* = if (i == 0) "m" else try std.fmt.allocPrint(a, "f{d}", .{i - 1});
    return .{
        .version = 7,
        .module_handles = try a.dupe(ff.ModuleHandle, &.{.{ .address = 0, .name = 0 }}),
        .identifiers = idents,
        .address_identifiers = try a.dupe([32]u8, &.{@as([32]u8, @splat(0xa7))}),
        .signatures = sigs.items,
        .function_handles = handles,
        .function_defs = defs,
    };
}

fn sigOutcome(k: usize, last: usize, limit: ?usize) !Outcome {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const cms = try a.dupe(ff.CompiledModule, &.{try sigModule(a, k, 128, 78, last)});
    return translate(a, cms, .v4, limit);
}

// Expected numbers come from `zui-truth-move-vm arena synth` (Mysten JIT, protocol 141,
// every case below also run through Mysten publish verification).
test "arena: shared 128-parameter signatures, Mysten allocated_bytes and the 10 MB edge" {
    try std.testing.expectEqual(Outcome{ .ok = 1_047_360 }, try sigOutcome(1, 0, LIMIT));
    try std.testing.expectEqual(Outcome{ .ok = 8_387_200 }, try sigOutcome(8, 0, LIMIT));
    try std.testing.expectEqual(Outcome{ .ok = 9_988_544 }, try sigOutcome(19, 53, LIMIT));
    try std.testing.expectEqual(Outcome{ .ok = 9_996_672 }, try sigOutcome(19, 54, LIMIT));
    try std.testing.expectEqual(Outcome{ .err = .PACKAGE_ARENA_LIMIT_REACHED }, try sigOutcome(19, 55, LIMIT));
    try std.testing.expectEqual(Outcome{ .err = .PACKAGE_ARENA_LIMIT_REACHED }, try sigOutcome(20, 0, LIMIT));
    try std.testing.expectEqual(Outcome{ .ok = 16_775_744 }, try sigOutcome(19, 55, null));
    try std.testing.expectEqual(Outcome{ .ok = 16_775_744 }, try sigOutcome(20, 0, null));
}

/// `k` functions of 128 `u8` parameters and 127 `u8` locals with the body `abort 0`, 250 a module.
fn slotModules(a: std.mem.Allocator, k: usize) ![]ff.CompiledModule {
    const cms = try a.alloc(ff.CompiledModule, (k + 249) / 250);
    for (cms, 0..) |*cm, i| {
        cm.* = try sigModule(a, @min(250, k - 250 * i), 128, 1, 0);
        const idents = try a.dupe([]const u8, cm.identifiers);
        idents[0] = try std.fmt.allocPrint(a, "m{d}", .{i});
        cm.identifiers = idents;
        const sigs = try a.alloc([]const Token, 3);
        sigs[0..2].* = cm.signatures[0..2].*;
        sigs[2] = cm.signatures[1][0..127];
        cm.signatures = sigs;
        const defs = try a.dupe(ff.FunctionDefinition, cm.function_defs);
        const body = try a.dupe(ff.Instr, &.{ .{ .op = .LdU64 }, .{ .op = .Abort } });
        for (defs) |*d| d.code = .{ .locals = 2, .code = body, .jump_tables = &.{} };
        cm.function_defs = defs;
    }
    return cms;
}

// Expected numbers come from `zui-truth-move-vm arena v5` (Mysten JIT, protocol 147): the
// sig/, edge/Prim/ and rand rows named below; sig/ and edge/ also ran through Mysten publish.
test "arena: execution version 5, Mysten allocated_bytes and the 20 MB edge" {
    try std.testing.expectEqual(Model.v4, Model.of(4));
    try std.testing.expectEqual(Model.v5, Model.of(5));
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    // sig/k1, k20, k50 of p128/n78: interned types, so 20 functions no longer reach a limit
    for ([_][2]usize{ .{ 1, 75_008 }, .{ 20, 762_944 }, .{ 50, 1_549_312 } }) |c| {
        const cms = try a.dupe(ff.CompiledModule, &.{try sigModule(a, c[0], 128, 78, 0)});
        try std.testing.expectEqual(Outcome{ .ok = c[1] }, try translate(a, cms, .v5, LIMIT_V5));
    }
    // edge/Prim: 12,056 bytes of modules fit, one function more does not
    try std.testing.expectEqual(Outcome{ .ok = 12_558_208 }, try translate(a, try slotModules(a, 209), .v5, LIMIT_V5));
    try std.testing.expectEqual(Outcome{ .ok = 19_996_224 }, try translate(a, try slotModules(a, 418), .v5, LIMIT_V5));
    try std.testing.expectEqual(Outcome{ .err = .PACKAGE_ARENA_LIMIT_REACHED }, try translate(a, try slotModules(a, 419), .v5, LIMIT_V5));
    try std.testing.expectEqual(Outcome{ .ok = 25_141_056 }, try translate(a, try slotModules(a, 419), .v5, null));
}

test "arena: execution version 5 over structs, enums, generics and calls out of the package" {
    const Row = struct { hex: []const u8, cases: []const struct { ?usize, ?usize } };
    const rows = [_]Row{
        .{ // rand/1673
            .hex = "a11ceb0b070000050a010006020604030a15041f04052320074328086b6006cb01120add010f0cec016d000001010202000300000109000003000000020a000003000000000b00000000010102000308000a0a0800080003010a0d0f090a0f030a0d0800080002080008000800026d3004657874300465787431026e30027830027831027832027833027834026730026731026e31a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b20410000000000000000000000000000000000002050403050a04060a0f0703080102010000030c380138014a07000000000000000000000000000000000000000000000000000000000000000132070000000000000000000000000000000108014a070000000000000000000000000000000000000000000000000000000000000001068906000000000000270000",
            .cases = &.{ .{ null, 15_552 }, .{ 19_684, 15_552 }, .{ 13_999, 11_456 }, .{ 7_498, null } },
        },
        .{ // rand/896
            .hex = "a11ceb0b070000050a010006020618031e0b042902052b26075131088201600ce2013f11a1023713d80206000001010202010300000204000100000205000200000000000300010000010e0000010000040000000001000105090a010e0b0202020d08000b03010a08000a08000a0f020a0a0b020208000b01010800026d3004657874300465787431026e30026e31026e32027830027831027832027833027834025630025631025632026730a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b201010000020f3207000000000000000000000000000000013800080108010801080132070000000000000000000000000000000106800300000000000027000302030b02060b02020a0a09000a0800070a0a0b01010a09000c010609000d05060b01010800070a0a0900080a010909000a0b0101080000000001000200",
            .cases = &.{ .{ null, 15_552 }, .{ 17_586, 15_552 }, .{ 9_027, null }, .{ 3_042, null } },
        },
    };
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for (rows) |r| {
        const bytes = try a.alloc(u8, r.hex.len / 2);
        _ = try std.fmt.hexToBytes(bytes, r.hex);
        const cm = (try move_format.deserialize(a, bytes, &.{})).ok;
        for (r.cases) |c| {
            const want: Outcome = if (c[1]) |n| .{ .ok = n } else .{ .err = .PACKAGE_ARENA_LIMIT_REACHED };
            try std.testing.expectEqual(want, try translate(a, &.{cm}, .v5, c[0]));
        }
    }
}
