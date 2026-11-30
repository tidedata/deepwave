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
const std = @import("std");
const move_format = @import("move_format");

const ff = move_format.file_format;
const Token = ff.Token;

/// `package_arena_size_in_bytes` (and `DEFAULT_ARENA_SIZE`).
pub const LIMIT: usize = 10_000_000;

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
            var r: Reader = .{ .bytes = c.data };
            constWalk(c.type_, &r, null) catch return t.fail(.VERIFIER_INVARIANT_VIOLATION);
            if (r.pos != c.data.len) return t.fail(.VERIFIER_INVARIANT_VIOLATION);
            r.pos = 0;
            constWalk(c.type_, &r, t) catch |e| return switch (e) {
                error.Fail => error.Fail,
                else => t.fail(.VERIFIER_INVARIANT_VIOLATION),
            };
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
pub fn translate(scratch: std.mem.Allocator, cms: []const ff.CompiledModule, limit: ?usize) std.mem.Allocator.Error!Outcome {
    const ord = (try order(scratch, cms)) orelse return .{ .err = .UNKNOWN_INVARIANT_VIOLATION_ERROR };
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
    return translate(a, cms, limit);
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
