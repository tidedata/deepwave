//! regex_reference_safety (move-bytecode-verifier 1.83.1, `regex_reference_safety/mod.rs` and
//! `abstract_state.rs`; 1.84 is identical): reference safety over the regex borrow graph
//! (regex_graph.zig). Sui runs it only at signing, as the sanity check after the classic
//! reference safety pass (`reference_safety_with_optional_regex_sanity_check`, verify.zig), with
//! its own meter (PARITY.md G37).
//!
//! The pass only ever reports pass or fail to its caller (the status of a failure is not
//! surfaced), but where it fails, and every meter charge before that, must match Rust's to the
//! unit: a meter trip on the way is a different outcome than a rejection.
const std = @import("std");
const ff = @import("../file_format.zig");
const c = @import("common.zig");
const cfgm = @import("cfg.zig");
const cp = @import("code_passes.zig");
const rg = @import("regex_graph.zig");

const Allocator = std.mem.Allocator;
const Ctx = c.Ctx;
const E = c.E;
const Instr = ff.Instr;
const Label = rg.Label;

/// abstract_state.rs `Label`: Local(u8), Field(u16), VariantField(enum def, tag, field).
fn lLocal(i: u16) Label {
    return i;
}
fn lField(i: u16) Label {
    return (1 << 48) | @as(u64, i);
}
fn lVariant(e: u16, tag: u16, f: u16) Label {
    return (2 << 48) | (@as(u64, e) << 32) | (@as(u64, tag) << 16) | f;
}

const STEP_BASE_COST: u128 = 1;
const JOIN_BASE_COST: u128 = 10;

/// A non-reference value on the stack or in `locals`.
const NONREF: u32 = std.math.maxInt(u32);
/// The local root is reference 0 in canonical form, and keeps that id when refreshed.
const LOCAL_ROOT: u32 = 0;

/// abstract_state.rs `AbstractState`: the references held by locals (`NONREF` for none) and
/// the graph.
const St = struct {
    locals: []u32,
    graph: rg.Graph,
};

const ValStack = cp.AbstractStack(u32, struct {
    fn eq(x: u32, y: u32) bool {
        return x == y;
    }
}.eq);

/// mod.rs `ReferenceSafetyAnalysis` and the transfer functions.
const RX = struct {
    pub const State = St;
    ctx: *Ctx,
    cfg: *const c.Config,
    f: *const cp.Fn,
    arena: Allocator,
    meter: *c.Meter,
    env: *rg.Env,
    stack: ValStack = .{},

    fn err(r: *RX, s: c.StatusCode, off: u16) error{Vm} {
        return r.f.err(r.ctx, s, off);
    }

    pub fn clone(r: *RX, s: *const St) E!St {
        return .{ .locals = try r.arena.dupe(u32, s.locals), .graph = try s.graph.clone(r.arena) };
    }

    // -- predicates (abstract_state.rs "Core Predicates") ---------------------------------

    /// `is_writable`: no extension other than epsilon (aliases).
    fn isWritable(r: *RX, st: *const St, id: u32) E!bool {
        const out = try st.graph.borrowedBy(r.env, id);
        for (out) |e| {
            if (e.s == id) continue;
            for (e.ids) |x| if (!r.env.rs.get(x).isEpsilon()) return false;
        }
        return true;
    }

    /// `are_transferrable`: `refs` (sorted, distinct) can be passed to a call or returned.
    fn areTransferrable(r: *RX, st: *const St, refs: []const u32) E!bool {
        // every borrowed_by is computed (and charged) before anything is checked
        for (refs) |id| _ = try st.graph.borrowedBy(r.env, id);
        for (refs) |id| _ = try st.graph.isMutable(r.env, id);
        for (refs) |id| {
            const is_mut = try st.graph.isMutable(r.env, id);
            for (st.graph.outgoing(id)) |e| {
                if (e.s == id) continue;
                if (!is_mut) {
                    // an imm ref borrowed by a mut ref in the set
                    if (contains(refs, e.s) and try st.graph.isMutable(r.env, e.s)) return false;
                } else {
                    // a mut ref with a non-epsilon extension, or an alias in the set
                    for (e.ids) |x| if (!r.env.rs.get(x).isEpsilon() or contains(refs, e.s)) return false;
                }
            }
        }
        return true;
    }

    /// `is_local_borrowed`: a path from the local root starting with local#idx (and, excluding
    /// aliases, not just that label).
    fn isLocalBorrowed(r: *RX, st: *const St, idx: u16, exclude_alias: bool) E!bool {
        const l = lLocal(idx);
        const out = try st.graph.borrowedBy(r.env, LOCAL_ROOT);
        for (out) |e| {
            if (e.s == LOCAL_ROOT) continue;
            for (e.ids) |x| {
                const p = r.env.rs.get(x);
                if (p.startsWith(l) and !(exclude_alias and p.isLabel(l))) return true;
            }
        }
        return false;
    }

    /// `is_any_local_borrowed`.
    fn isAnyLocalBorrowed(r: *RX, st: *const St) E!bool {
        const out = try st.graph.borrowedBy(r.env, LOCAL_ROOT);
        for (out) |e| if (e.s != LOCAL_ROOT) return true;
        return false;
    }

    // -- instruction entry points -------------------------------------------------------------

    fn releaseValue(r: *RX, st: *St, v: u32) E!void {
        if (v != NONREF) try st.graph.release(r.env, v);
    }

    fn extend(r: *RX, st: *St, src: u32, mutable: bool, ext: rg.Ext) E!u32 {
        return st.graph.extendBy(r.env, &.{src}, mutable, ext);
    }

    /// `freeze_ref`.
    fn freeze(r: *RX, st: *St, id: u32) E!u32 {
        const frozen = try r.extend(st, id, false, .epsilon);
        try st.graph.release(r.env, id);
        return frozen;
    }

    /// `vector_op`.
    fn vectorOp(r: *RX, st: *St, off: u16, v: u32, mut: bool) E!void {
        if (v == NONREF) return r.ctx.invariant();
        if (mut and !try r.isWritable(st, v)) return r.err(.VEC_UPDATE_EXISTS_MUTABLE_BORROW_ERROR, off);
        try st.graph.release(r.env, v);
    }

    /// `AbstractState::call`: `args` are the argument values, `rets` the return kinds (null:
    /// not a reference, else whether it is mutable). Pushes the return values.
    fn call(r: *RX, st: *St, off: u16, args: []const u32, rets: []const ?bool, code: c.StatusCode) E!void {
        var sources: std.ArrayList(u32) = .empty;
        for (args) |v| if (v != NONREF) try sortedInsert(r.arena, &sources, v);
        if (!try r.areTransferrable(st, sources.items)) return r.err(code, off);
        var muts: std.ArrayList(bool) = .empty;
        for (rets) |k| if (k) |m| try muts.append(r.arena, m);
        const new_refs = try r.arena.alloc(u32, muts.items.len);
        try st.graph.extendByDotStarForCall(r.env, sources.items, muts.items, new_refs);
        for (sources.items) |id| try st.graph.release(r.env, id);
        var k: usize = 0;
        for (rets) |kind| {
            if (kind != null) {
                try r.push(new_refs[k]);
                k += 1;
            } else try r.push(NONREF);
        }
    }

    fn callHandle(r: *RX, st: *St, off: u16, fh_idx: u16) E!void {
        const m = r.f.m;
        const fh = &m.function_handles[fh_idx];
        const np = m.signatures[fh.parameters].len;
        const args = try r.arena.alloc(u32, np);
        for (args) |*a| a.* = try r.pop();
        const ret_sig = m.signatures[fh.return_];
        const rets = try r.arena.alloc(?bool, ret_sig.len);
        for (ret_sig, rets) |t, *k| k.* = switch (t[0].tag) {
            .Reference => false,
            .MutableReference => true,
            else => null,
        };
        try r.call(st, off, args, rets, .CALL_BORROWED_MUTABLE_REFERENCE_ERROR);
    }

    /// `AbstractState::ret`.
    fn ret(r: *RX, st: *St, off: u16) E!void {
        const n = r.f.ret.len;
        const vals = try r.arena.alloc(u32, n);
        var i = n;
        while (i > 0) {
            i -= 1;
            vals[i] = try r.pop();
        }
        for (st.locals) |*v| if (v.* != NONREF) {
            const id = v.*;
            v.* = NONREF;
            try st.graph.release(r.env, id);
        };
        if (try r.isAnyLocalBorrowed(st)) return r.err(.UNSAFE_RET_LOCAL_OR_RESOURCE_STILL_BORROWED, off);
        var refs: std.ArrayList(u32) = .empty;
        for (vals) |v| if (v != NONREF) try sortedInsert(r.arena, &refs, v);
        if (!try r.areTransferrable(st, refs.items)) return r.err(.RET_BORROWED_MUTABLE_REFERENCE_ERROR, off);
        for (refs.items) |id| try st.graph.release(r.env, id);
    }

    fn unpackVariantRef(r: *RX, st: *St, ed: u16, tag: u16, nfields: usize, mut: bool) E!void {
        const id = try r.popRef();
        const out = try r.arena.alloc(u32, nfields);
        for (out, 0..) |*o, i| o.* = try r.extend(st, id, mut, .{ .label = lVariant(ed, tag, @intCast(i)) });
        try st.graph.release(r.env, id);
        for (out) |v| try r.push(v);
    }

    // -- abstract interpreter entry points --------------------------------------------------

    /// `AbstractState::canonicalize`: local root 0, the reference of local i becomes i + 1.
    fn canonicalize(r: *RX, st: *St) E!void {
        const map = try r.arena.alloc(?u32, @max(st.graph.fresh, 1));
        @memset(map, null);
        map[LOCAL_ROOT] = 0;
        for (st.locals, 0..) |*v, i| if (v.* != NONREF) {
            if (v.* >= map.len or map[v.*] != null) return r.ctx.invariant();
            map[v.*] = @intCast(i + 1);
            v.* = @intCast(i + 1);
        };
        try st.graph.canonicalize(r.env, map);
    }

    /// `join` (AbstractDomain): locals that `post` does not hold are released from `pre`, then
    /// the graphs are joined; JOIN_BASE_COST before and after.
    pub fn join(r: *RX, pre: *St, post: *const St) E!bool {
        try r.meter.add(r.ctx, .Function, JOIN_BASE_COST);
        var changed = false;
        for (pre.locals, post.locals) |*x, y| {
            if (x.* == NONREF) continue;
            if (y == NONREF) {
                const id = x.*;
                x.* = NONREF;
                try pre.graph.release(r.env, id);
                changed = true;
            } else if (x.* != y) return r.ctx.invariant();
        }
        if (try pre.graph.join(r.env, &post.graph)) changed = true;
        try r.meter.add(r.ctx, .Function, JOIN_BASE_COST);
        return changed;
    }

    /// `TransferFunctions::execute`: refresh at the block's first instruction, canonicalize
    /// after its last, the stack empty at both.
    pub fn execute(r: *RX, st: *St, ins: Instr, off: u16, first: u16, last: u16) E!void {
        if (off == first) {
            if (r.stack.len != 0) return r.ctx.invariant();
            st.graph.refresh();
        }
        try r.exec(st, ins, off);
        if (off == last) {
            if (r.stack.len != 0) return r.ctx.invariant();
            try r.canonicalize(st);
        }
    }

    fn pop(r: *RX) E!u32 {
        return r.stack.pop() catch r.ctx.invariant();
    }
    fn popRef(r: *RX) E!u32 {
        const v = try r.pop();
        if (v == NONREF) return r.ctx.invariant();
        return v;
    }
    fn popValue(r: *RX) E!void {
        if ((try r.pop()) != NONREF) return r.ctx.invariant();
    }
    fn push(r: *RX, v: u32) E!void {
        r.stack.pushN(r.arena, v, 1) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else r.ctx.invariant();
    }
    fn pushN(r: *RX, v: u32, n: u64) E!void {
        r.stack.pushN(r.arena, v, n) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else r.ctx.invariant();
    }

    /// mod.rs `execute_inner`.
    fn exec(r: *RX, st: *St, ins: Instr, off: u16) E!void {
        try r.meter.add(r.ctx, .Function, STEP_BASE_COST);
        const m = r.f.m;
        switch (ins.op) {
            .Pop => try r.releaseValue(st, try r.pop()),
            .CopyLoc => {
                const v = st.locals[ins.idx];
                if (v != NONREF) {
                    try r.push(try r.extend(st, v, try st.graph.isMutable(r.env, v), .epsilon));
                } else try r.push(NONREF);
            },
            .MoveLoc => {
                const v = st.locals[ins.idx];
                if (v != NONREF) {
                    st.locals[ins.idx] = NONREF;
                    try r.push(v);
                } else if (try r.isLocalBorrowed(st, ins.idx, false)) {
                    return r.err(.MOVELOC_EXISTS_BORROW_ERROR, off);
                } else try r.push(NONREF);
            },
            .StLoc => {
                const nv = try r.pop();
                if (try r.isLocalBorrowed(st, ins.idx, true)) return r.err(.STLOC_UNSAFE_TO_DESTROY_ERROR, off);
                const old = st.locals[ins.idx];
                if (old != NONREF) {
                    st.locals[ins.idx] = NONREF;
                    try st.graph.release(r.env, old);
                }
                st.locals[ins.idx] = nv;
            },
            .FreezeRef => try r.push(try r.freeze(st, try r.popRef())),
            .Eq, .Neq => {
                const v1 = try r.pop();
                const v2 = try r.pop();
                try r.releaseValue(st, v1);
                try r.releaseValue(st, v2);
                try r.push(NONREF);
            },
            .ReadRef => {
                try st.graph.release(r.env, try r.popRef());
                try r.push(NONREF);
            },
            .WriteRef => {
                const id = try r.popRef();
                try r.popValue();
                if (!try r.isWritable(st, id)) return r.err(.WRITEREF_EXISTS_BORROW_ERROR, off);
                try st.graph.release(r.env, id);
            },
            .MutBorrowLoc, .ImmBorrowLoc => try r.push(try r.extend(st, LOCAL_ROOT, ins.op == .MutBorrowLoc, .{ .label = lLocal(ins.idx) })),
            .MutBorrowField, .ImmBorrowField, .MutBorrowFieldGeneric, .ImmBorrowFieldGeneric => {
                const field = switch (ins.op) {
                    .MutBorrowField, .ImmBorrowField => ins.idx,
                    else => m.field_instantiations[ins.idx].handle,
                };
                const id = try r.popRef();
                const mut = ins.op == .MutBorrowField or ins.op == .MutBorrowFieldGeneric;
                const nr = try r.extend(st, id, mut, .{ .label = lField(field) });
                try st.graph.release(r.env, id);
                try r.push(nr);
            },
            .Call => try r.callHandle(st, off, ins.idx),
            .CallGeneric => try r.callHandle(st, off, m.function_instantiations[ins.idx].handle),
            .Ret => try r.ret(st, off),
            .Branch, .Nop => {},
            .CastU8, .CastU16, .CastU32, .CastU64, .CastU128, .CastU256, .Not => {
                try r.popValue();
                try r.push(NONREF);
            },
            .BrTrue, .BrFalse => try r.popValue(),
            .Abort => {
                try r.popValue();
                @memset(st.locals, NONREF);
                st.graph.releaseAll();
            },
            .LdTrue, .LdFalse, .LdU8, .LdU16, .LdU32, .LdU64, .LdU128, .LdU256, .LdConst => try r.push(NONREF),
            .Add, .Sub, .Mul, .Mod, .Div, .BitOr, .BitAnd, .Xor, .Shl, .Shr, .Or, .And, .Lt, .Gt, .Le, .Ge => {
                try r.popValue();
                try r.popValue();
                try r.push(NONREF);
            },
            .Pack, .PackGeneric => {
                const sd = if (ins.op == .Pack) ins.idx else m.struct_def_instantiations[ins.idx].def;
                for (0..m.struct_defs[sd].fields.len) |_| try r.popValue();
                try r.push(NONREF);
            },
            .Unpack, .UnpackGeneric => {
                const sd = if (ins.op == .Unpack) ins.idx else m.struct_def_instantiations[ins.idx].def;
                try r.popValue();
                try r.pushN(NONREF, m.struct_defs[sd].fields.len);
            },
            .VecPack => {
                if (ins.imm != 0) {
                    const v = r.stack.popEqN(ins.imm) catch return r.ctx.invariant();
                    if (v != NONREF) return r.ctx.invariant();
                }
                try r.push(NONREF);
            },
            .VecLen => {
                try r.vectorOp(st, off, try r.pop(), false);
                try r.push(NONREF);
            },
            .VecImmBorrow => {
                try r.popValue();
                const imm = try r.freeze(st, try r.popRef());
                try r.call(st, off, &.{imm}, &.{false}, .VEC_BORROW_ELEMENT_EXISTS_MUTABLE_BORROW_ERROR);
            },
            .VecMutBorrow => {
                try r.popValue();
                const vec = try r.pop();
                try r.call(st, off, &.{vec}, &.{true}, .VEC_BORROW_ELEMENT_EXISTS_MUTABLE_BORROW_ERROR);
            },
            .VecPushBack => {
                try r.popValue();
                try r.vectorOp(st, off, try r.pop(), true);
            },
            .VecPopBack => {
                try r.vectorOp(st, off, try r.pop(), true);
                try r.push(NONREF);
            },
            .VecUnpack => {
                try r.popValue();
                try r.pushN(NONREF, ins.imm);
            },
            .VecSwap => {
                try r.popValue();
                try r.popValue();
                try r.vectorOp(st, off, try r.pop(), true);
            },
            .PackVariant, .PackVariantGeneric => {
                const ed, const tag = variantOf(m, ins);
                for (0..m.enum_defs[ed].variants[tag].fields.len) |_| try r.popValue();
                try r.push(NONREF);
            },
            .UnpackVariant, .UnpackVariantGeneric => {
                const ed, const tag = variantOf(m, ins);
                try r.popValue();
                try r.pushN(NONREF, m.enum_defs[ed].variants[tag].fields.len);
            },
            .UnpackVariantImmRef, .UnpackVariantMutRef, .UnpackVariantGenericImmRef, .UnpackVariantGenericMutRef => {
                const ed, const tag = variantOf(m, ins);
                const mut = ins.op == .UnpackVariantMutRef or ins.op == .UnpackVariantGenericMutRef;
                try r.unpackVariantRef(st, ed, tag, m.enum_defs[ed].variants[tag].fields.len, mut);
            },
            .VariantSwitch => try st.graph.release(r.env, try r.popRef()),
            // the deprecated global storage operations: "Unsupported deprecated bytecode"
            else => return r.ctx.invariant(),
        }
    }
};

fn variantOf(m: *const ff.CompiledModule, ins: Instr) struct { u16, u16 } {
    return switch (ins.op) {
        .PackVariant, .UnpackVariant, .UnpackVariantImmRef, .UnpackVariantMutRef => .{ m.variant_handles[ins.idx].enum_def, m.variant_handles[ins.idx].variant },
        else => blk: {
            const h = m.variant_instantiation_handles[ins.idx];
            break :blk .{ m.enum_def_instantiations[h.enum_def].def, h.variant };
        },
    };
}

fn contains(sorted: []const u32, x: u32) bool {
    return std.sort.binarySearch(u32, sorted, x, struct {
        fn cmp(k: u32, v: u32) std.math.Order {
            return std.math.order(k, v);
        }
    }.cmp) != null;
}

fn sortedInsert(a: Allocator, l: *std.ArrayList(u32), x: u32) Allocator.Error!void {
    var i: usize = l.items.len;
    while (i > 0 and l.items[i - 1] > x) i -= 1;
    if (i > 0 and l.items[i - 1] == x) return;
    try l.insert(a, i, x);
}

/// `regex_reference_safety::verify`: `AbstractState::new` (the reference parameters, then the
/// local root, metered), then the abstract interpreter, all charged to `meter`.
pub fn verify(ctx: *Ctx, arena: Allocator, cfg: *const c.Config, f: *const cp.Fn, meter: *c.Meter) E!void {
    var rs = try rg.Regexes.init(arena);
    var env: rg.Env = .{ .arena = arena, .rs = &rs, .gm = .{ .ctx = ctx, .meter = meter } };
    var st: St = .{ .locals = try arena.alloc(u32, f.numLocals()), .graph = .{} };
    @memset(st.locals, NONREF);
    for (f.params, 0..) |p, i| if (ff.isReference(p)) {
        st.locals[i] = try st.graph.addRef(&env, ff.isMutableReference(p));
    };
    const root = try st.graph.extendBy(&env, &.{}, true, .epsilon);
    {
        const map = try arena.alloc(?u32, st.graph.fresh);
        @memset(map, null);
        map[root] = LOCAL_ROOT;
        for (st.locals, 0..) |*v, i| if (v.* != NONREF) {
            map[v.*] = @intCast(i + 1);
            v.* = @intCast(i + 1);
        };
        try st.graph.canonicalize(&env, map);
    }
    var x: RX = .{ .ctx = ctx, .cfg = cfg, .f = f, .arena = arena, .meter = meter, .env = &env };
    try cfgm.analyze(RX, &x, ctx, meter, arena, f.g, f.code.code, st);
}

test {
    std.testing.refAllDecls(@This());
}
