//! The VM side of the native ABI (CONTRACTS.md 6.2 / 6.3): a `NativeTable` over the natives
//! lane's table. Arguments are converted from VM values to `types.layout.Value` by their
//! instantiated parameter types (references are read through), the native runs against the
//! host's transaction context and object runtime, `&mut` arguments are written back through
//! their references, and results are converted back to owned VM values by the return types.
//!
//! `Host` plays the part of the native extensions sui-adapter builds for a transaction
//! (`NativesCostTable` is the protocol config the natives read directly, `TransactionContext`,
//! `ObjectRuntime`).
const std = @import("std");
const natives = @import("natives");
const types_mod = @import("types");
const protocol = @import("protocol");
const loader = @import("loader.zig");
const value = @import("value.zig");
const vm_types = @import("types.zig");
const gas = @import("gas.zig");
const hash = @import("hash");
const interp = @import("interp.zig");

const Allocator = std.mem.Allocator;
const abi = natives.abi;
const LV = abi.Value;
const Layout = abi.Layout;
const TypeTag = abi.TypeTag;
const Type = loader.Type;
const Value = value.Value;

pub const Host = struct {
    cfg: *const protocol.ProtocolConfig,
    tx: abi.TxContext,
    rt: abi.ObjectRuntime = .{},
    /// Transaction-lifetime memory for everything the object runtime keeps: ids, transfers,
    /// events, child objects, received objects, accumulator events and the layout values and type
    /// tags they hold. null = the session arena. Natives that keep nothing run on the call-scoped
    /// LIFO instead.
    tx_arena: ?Allocator = null,
    /// VM copies of the child objects `borrow_child_object(_mut)` returned references to, by the
    /// object runtime's slot. The VM reads and writes the copy; `finish` (and a removal of that
    /// child) converts mutably borrowed copies back into fresh layout slices, so a shared slice
    /// (the child's fingerprint) is never written in place (CONTRACTS 6.3 aliasing rule).
    /// The copies' values live in the session heap: call `finish` before the session's memory goes.
    shadows: std.AutoArrayHashMapUnmanaged(*LV, Shadow) = .empty,
    /// exec-history-vm: address ranges of the VM copies of mutably borrowed children (every
    /// Value slot, container header and container array in the tree when it was borrowed), under
    /// the v0..v2 and pre-`minimize_child_object_mutations` rule: a write into one marks the
    /// child dirty (old `GlobalValue` status). A write that replaces or reallocates part of the
    /// tree marks it first, so stale ranges only ever point at already dirty children.
    watch: std.ArrayList(Watch) = .empty,
    /// Native type arguments (tags and layouts) by type, kept by the caller for the runtime's
    /// life; null computes them per call.
    ty_cache: ?*TyArgCache = null,
    /// DevInspect<true> (`Mode::allow_arbitrary_function_calls`): natives can be called with
    /// type arguments their Move callers never pass, so a native's result may not have the shape
    /// of its declared type (a native written for `Balance<T>` asked for a `u256`). Rust's VM
    /// values are dynamically typed: the native boundary checks only the number of return
    /// values (`call_native_with_args`), the value travels on, and it fails where it is first
    /// read against its type. The values here are built from the declared type, so each result
    /// is checked first. Off: no check.
    ///
    /// A native that says what layout its value has (`Outcome.ok.actual`) gets Rust's behaviour:
    /// when the value would not serialize as the declared type (`serializesAs`) it is built with
    /// its own layout, pushed, and the session is marked `tainted`: from there only instructions
    /// that move values run (`Session.taintedLoop`), and the executor fails the command where
    /// sui-node's `tracked_results` cannot serialize the result. Any other mismatch stops the
    /// call (`ill_typed`).
    arbitrary_calls: bool = false,
    /// A native under `arbitrary_calls` returned a value that is not of its declared type and
    /// did not say what it is; the call failed with an invariant error the executor must not
    /// report as sui-node's answer.
    ill_typed: bool = false,

    pub fn table(h: *const Host) interp.NativeTable {
        // `lookup` reads only the execution version off the host: one memo key per version.
        return .{ .ctx = h, .lookupFn = lookup, .memo_key = 0x4f53_0000 + (h.cfg.execution_version orelse 0) };
    }

    /// `ObjectRuntime::finish`, after writing back every child object the VM borrowed mutably.
    /// `gpa` must outlive the results (and is used for the write-back slices).
    pub fn finish(h: *Host, gpa: Allocator) loader.LoadError!abi.ObjectRuntime.Finish {
        for (h.shadows.keys(), h.shadows.values()) |slot, sh| if (sh.mutable) {
            slot.* = if (sh.layout) |l| try toLayoutL(gpa, l, sh.val.*) else try toLayout(gpa, sh.ty, sh.val.*);
        };
        return h.rt.finishFor(gpa, h.cfg); // exec-history-vm: per-cut results shape
    }

    fn txArena(h: *const Host, ctx: *interp.NativeContext) Allocator {
        return h.tx_arena orelse ctx.arena();
    }

    /// Writes back the VM copy of the child `id` (before a native reads its slot).
    fn flushChild(h: *Host, a: Allocator, id: *const [32]u8) loader.LoadError!void {
        const co = h.rt.store.get(id.*) orelse return;
        const sh = h.shadows.get(&co.value) orelse return;
        if (sh.mutable) co.value = if (sh.layout) |l| try toLayoutL(a, l, sh.val.*) else try toLayout(a, sh.ty, sh.val.*);
    }
};

/// `layout`: the child's layout when known at borrow time (a type-parameter return, from the
/// call's type arguments); the write-back then walks it instead of instantiating field types.
const Shadow = struct { val: *Value, ty: *const Type, mutable: bool, layout: ?*const Layout = null };

/// The layout of signature token `tok` (a type parameter, or a reference to one, `inner`)
/// from the call's resolved type arguments; null for any other token.
fn tokLayout(tok: anytype, tys: []const abi.TyArg) ?*const Layout {
    const i: usize = if (tok.len == 1 and tok[0].tag == .TypeParameter)
        0
    else if (tok.len == 2 and (tok[0].tag == .Reference or tok[0].tag == .MutableReference) and tok[1].tag == .TypeParameter)
        1
    else
        return null;
    const idx = tok[i].idx;
    if (idx >= tys.len) return null;
    return tys[idx].layout;
}
const Watch = struct { lo: usize, hi: usize, slot: *LV };

/// exec-history-vm: children are modified by the dirty flag, not by fingerprint.
pub fn legacyDirty(cfg: *const protocol.ProtocolConfig) bool {
    return (cfg.execution_version orelse 0) < 3 or !cfg.feature_flags.minimize_child_object_mutations;
}

fn watchTree(h: *Host, a: Allocator, slot: *LV, v: *const Value) Allocator.Error!void {
    try h.watch.append(a, .{ .lo = @intFromPtr(v), .hi = @intFromPtr(v) + @sizeOf(Value), .slot = slot });
    if (v.tag != .container) return;
    const c = v.cont();
    try h.watch.append(a, .{ .lo = @intFromPtr(c), .hi = @intFromPtr(c) + @sizeOf(value.Container), .slot = slot });
    if (c.kind.isPrimVec()) {
        const b = c.bytes();
        if (b.len > 0) try h.watch.append(a, .{ .lo = @intFromPtr(b.ptr), .hi = @intFromPtr(b.ptr) + b.len, .slot = slot });
        return;
    }
    for (c.values()) |*e| try watchTree(h, a, slot, e);
}

fn noteWrite(ext: ?*anyopaque, addr: usize) void {
    const h: *Host = @ptrCast(@alignCast(ext orelse return));
    for (h.watch.items) |w| if (addr >= w.lo and addr < w.hi) {
        for (h.rt.store.values()) |co| if (&co.value == w.slot) {
            co.dirty = true;
        };
    };
}

/// Natives that keep nothing past the call (their memory is the call-scoped LIFO): move-stdlib,
/// hashing and crypto, address, types, protocol_config, tx_context reads and
/// dynamic_field::hash_type_and_key. Everything else reaches the object runtime.
fn keepsNothing(short: u16, module: []const u8, func: []const u8) bool {
    if (short == 1) return true;
    if (short != 2) return false;
    const pure = [_][]const u8{ "address", "hash", "hmac", "types", "protocol_config", "ed25519", "ecdsa_k1", "ecdsa_r1", "bls12381", "ecvrf", "poseidon", "zklogin_verified_id", "zklogin_verified_issuer", "vdf", "rangeproofs", "groth16", "group_ops" };
    for (pure) |p| if (std.mem.eql(u8, module, p)) return true;
    if (std.mem.eql(u8, module, "tx_context")) return std.mem.startsWith(u8, func, "native_");
    if (std.mem.eql(u8, module, "dynamic_field")) return std.mem.eql(u8, func, "hash_type_and_key");
    return false;
}

fn shortAddr(addr: *const [32]u8) ?u16 {
    for (addr[0..30]) |b| if (b != 0) return null;
    return std.mem.readInt(u16, addr[30..32], .big);
}

fn lookup(hp: ?*const anyopaque, addr: *const [32]u8, module: []const u8, func_in: []const u8) ?interp.Native {
    for (addr[0..30]) |b| if (b != 0) return null;
    const short = std.mem.readInt(u16, addr[30..32], .big);
    var func = func_in;
    // exec-history-vm: frameworks before execution version 4 declare `type_name::get` and
    // `get_with_original_ids` native; the v0..v3 natives are the latest `with_defining_ids` and
    // `with_original_ids`.
    if (hp) |p| {
        const h: *const Host = @ptrCast(@alignCast(p));
        if ((h.cfg.execution_version orelse 0) < 4 and short == 1 and std.mem.eql(u8, module, "type_name")) {
            if (std.mem.eql(u8, func, "get")) func = "with_defining_ids";
            if (std.mem.eql(u8, func, "get_with_original_ids")) func = "with_original_ids";
        }
    }
    // Bulk vector natives work on the VM's vectors in place (the generic path would convert
    // the whole vector on every call).
    if (short == 1 and std.mem.eql(u8, module, "vector")) {
        const Vn = struct { name: []const u8, f: interp.NativeFn };
        const vns = [_]Vn{
            .{ .name = "reverse", .f = vecReverse },
            .{ .name = "keep_range", .f = vecKeepRange },
            .{ .name = "copy_range", .f = vecCopyRange },
            .{ .name = "replace_range", .f = vecReplaceRange },
            .{ .name = "borrow", .f = vecBorrow },
            .{ .name = "borrow_mut", .f = vecBorrow },
        };
        inline for (vns) |v| if (std.mem.eql(u8, func, v.name)) return .{ .call = v.f };
    }
    // Hot natives on the VM's own values (no layout-value conversion), gas as src/natives charges.
    if (fastNative(short, module, func)) |f| return .{ .call = f };
    // `object::borrow_uid` returns a reference into its argument: done on the VM's value.
    if (short == 2 and std.mem.eql(u8, module, "object") and std.mem.eql(u8, func, "borrow_uid")) return .{ .call = borrowUid };
    const f = natives.table.lookup(short, module, func) orelse return null;
    return .{ .call = call, .data = @ptrCast(f) };
}

fn call(ctx: *interp.NativeContext, data: ?*const anyopaque, ty_args: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    const f: abi.NativeFn = @ptrCast(@alignCast(data.?));
    const host: *Host = @ptrCast(@alignCast(ctx.ext orelse return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null)));
    const func = ctx.func;
    const m = func.module;
    const short = shortAddr(&m.pkg.original_id) orelse return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null);
    // Native memory is call-scoped (the LIFO region, released when the native returns) unless
    // the native can keep what it is given (the object runtime): then it is the transaction's.
    const scratch = ctx.scratch();
    const keeps = !keepsNothing(short, m.name, func.name);
    const arena = if (keeps) host.txArena(ctx) else scratch;
    const heap = ctx.heap();
    const lim = Limits.of(ctx.session.cfg);

    const tys = try scratch.alloc(abi.TyArg, ty_args.len);
    for (ty_args, tys) |t, *o| {
        if (host.ty_cache) |tc| if (try tc.get(t, lim)) |hit| {
            o.* = hit;
            if (!keeps) o.annotated = null;
            continue;
        };
        const tag = try typeTag(arena, t, .defining);
        const rtag = try typeTag(arena, t, .original);
        const layout = try layoutLimited(arena, t, lim);
        o.* = .{
            .tag = tag,
            .runtime_tag = rtag,
            .layout = layout,
            .annotated = if (keeps) try annotatedLimited(arena, t, lim) else null,
            .layout_nodes = try typeLayoutNodes(scratch, t, if (host.ty_cache) |tc| tc.forms() else null),
        };
    }
    const is_df = short == 2 and std.mem.eql(u8, m.name, "dynamic_field");
    // The removed child's slot is read by the native: write the VM's copy back first.
    if (is_df and std.mem.eql(u8, func.name, "remove_child_object") and args.len == 2 and args[1].tag == .address)
        try host.flushChild(arena, args[1].box());
    // borrow_child_object_mut reads its `&mut UID` and never writes it.
    const writes_back = !(is_df and std.mem.eql(u8, func.name, "borrow_child_object_mut"));
    const params = try scratch.alloc(*const Type, func.params.len);
    for (func.params, params) |tok, *p| p.* = try vm_types.instantiate(scratch, m, tok, ty_args);
    const largs = try arena.alloc(LV, args.len);
    for (args, params, largs, func.params) |a, p, *o, tok| {
        // A type-parameter argument walks its type argument's layout (no field instantiation).
        const pl = tokLayout(tok, tys);
        o.* = switch (p.*) {
            .ref, .mut_ref => |inner| if (pl) |l| try toLayoutL(arena, l, readThrough(a)) else try toLayout(arena, inner, readThrough(a)),
            else => blk: {
                const lv = if (pl) |l| try toLayoutL(arena, l, a) else try toLayout(arena, p, a);
                heap.drop(a);
                break :blk lv;
            },
        };
    }
    // A type over the layout limits: the natives that walk its values get the shape of these.
    for (tys, ty_args, 0..) |*o, t, i| if (o.layout == null) {
        o.shape = try argShape(arena, t, @intCast(i), func.params, largs);
    };
    var nctx = abi.Ctx.init(arena, host.cfg, ctx.gas_budget, &host.tx, &host.rt);
    const out = try f(&nctx, tys, largs);
    switch (out) {
        .err => |e| return ctx.fail(e.status, e.sub),
        .ok, .abort => {},
    }
    // The layout of return value 0 when it is not a value of its declared type (see `arbitrary_calls`).
    var as_is: ?*const Layout = null;
    if (host.arbitrary_calls) switch (try resultTyping(scratch, m, func, tys, ty_args, params, largs, writes_back, out)) {
        .typed => {},
        .as_is => |l| {
            as_is = l;
            ctx.session.tainted = true;
        },
        .unknown => {
            host.ill_typed = true;
            return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null);
        },
    };
    // `&mut` arguments: the native updated `largs[i]` in place.
    if (writes_back) for (args, params, largs, func.params) |a, p, lv, tok| switch (p.*) {
        .mut_ref => |inner| writeThrough(heap, a, if (tokLayout(tok, tys)) |l| try fromLayoutL(heap, l, lv) else try fromLayout(heap, inner, lv)),
        else => {},
    };
    switch (out) {
        .ok => |o| {
            if (o.ref) |slot| {
                // One reference into the object runtime's stable slot: the VM gets a reference to
                // its own copy of the value (one copy per slot for the transaction).
                if (func.returns.len != 1 or o.rets.len != 0) return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null);
                const txa = host.txArena(ctx);
                const rty = try vm_types.instantiate(txa, m, func.returns[0], ty_args);
                const inner: *const Type, const mutable = switch (rty.*) {
                    .ref => |i| .{ i, false },
                    .mut_ref => |i| .{ i, true },
                    else => return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null),
                };
                const gop = try host.shadows.getOrPut(txa, slot);
                if (!gop.found_existing) {
                    const pv = try txa.create(Value);
                    // the layout lives in the runtime's type-argument cache or the transaction arena
                    const rl: ?*const Layout = if (keeps) tokLayout(func.returns[0], tys) else null;
                    pv.* = if (rl) |l| try fromLayoutL(heap, l, slot.*) else try fromLayout(heap, inner, slot.*);
                    // type arguments live in the caller's LIFO frame: keep a deep copy
                    gop.value_ptr.* = .{ .val = pv, .ty = try cloneType(txa, inner), .mutable = mutable, .layout = rl };
                } else if (mutable) gop.value_ptr.mutable = true;
                // exec-history-vm: watch writes into a mutable borrow under the old rule.
                if (mutable and legacyDirty(host.cfg)) {
                    try watchTree(host, txa, slot, gop.value_ptr.val);
                    ctx.session.write_hook = noteWrite;
                }
                const rets = try scratch.alloc(Value, 1);
                rets[0] = Value.refSlot(gop.value_ptr.val);
                return .{ .cost = o.cost, .outcome = .{ .ok = rets } };
            }
            if (o.rets.len != func.returns.len) return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null);
            const rets = try scratch.alloc(Value, o.rets.len);
            for (func.returns, o.rets, rets, 0..) |tok, lv, *r, i| {
                if (i == 0) if (as_is) |l| {
                    r.* = try fromLayoutL(heap, l, lv);
                    continue;
                };
                if (tokLayout(tok, tys)) |l| {
                    r.* = try fromLayoutL(heap, l, lv);
                    continue;
                }
                const rt = try vm_types.instantiate(scratch, m, tok, ty_args);
                r.* = try fromLayout(heap, rt, lv);
            }
            return .{ .cost = o.cost, .outcome = .{ .ok = rets } };
        },
        .abort => |a| return .{ .cost = a.cost, .outcome = .{ .abort = a.code } },
        .err => unreachable,
    }
}

/// `v` has the shape of a value of layout `l` (what `fromLayoutL` and `fromLayout` assume).
pub fn conforms(l: *const Layout, v: LV) bool {
    return switch (l.*) {
        .bool => v == .bool,
        .u8 => v == .u8,
        .u16 => v == .u16,
        .u32 => v == .u32,
        .u64 => v == .u64,
        .u128 => v == .u128,
        .u256 => v == .u256,
        .address => v == .address,
        .signer => v == .signer,
        .vector => |e| switch (v) {
            .bytes => e.* == .u8,
            .vector => |items| for (items) |it| {
                if (!conforms(e, it)) break false;
            } else true,
            else => false,
        },
        .@"struct" => |sl| blk: {
            if (v != .@"struct" or v.@"struct".len != sl.@"0".len) break :blk false;
            for (sl.@"0", v.@"struct") |*fl, it| if (!conforms(fl, it)) break :blk false;
            break :blk true;
        },
        .@"enum" => |el| blk: {
            if (v != .variant or v.variant.tag >= el.@"0".len) break :blk false;
            const fields = el.@"0"[v.variant.tag];
            if (fields.len != v.variant.fields.len) break :blk false;
            for (fields, v.variant.fields) |*fl, it| if (!conforms(fl, it)) break :blk false;
            break :blk true;
        },
    };
}

/// The layout of `t` as far as the values `vs` of it reach: a datatype none of them holds is an
/// empty struct, a variant none of them is has no fields. The full layout of a type over the
/// limits has no bound (each level of structs can multiply it by 32); this one has the size of
/// the values, and walks them as the full one does.
pub fn shapeOf(arena: Allocator, t: *const Type, vs: []const *const LV) loader.LoadError!*const Layout {
    const out = try arena.create(Layout);
    out.* = switch (t.*) {
        inline .bool, .u8, .u16, .u32, .u64, .u128, .u256, .address, .signer => |_, tag| @unionInit(Layout, @tagName(tag), {}),
        .vector => |e| blk: {
            var n: usize = 0;
            if (e.* == .vector or e.* == .datatype) for (vs) |v| {
                if (v.* == .vector) n += v.vector.len;
            };
            const items = try arena.alloc(*const LV, n);
            n = 0;
            if (items.len > 0) for (vs) |v| if (v.* == .vector) for (v.vector) |*x| {
                items[n] = x;
                n += 1;
            };
            break :blk .{ .vector = try shapeOf(arena, e, items) };
        },
        .datatype => |d| blk: {
            if (vs.len == 0) {
                const sl = try arena.create(types_mod.layout.MoveStructLayout);
                sl.* = .{ .@"0" = &.{} };
                break :blk .{ .@"struct" = sl };
            }
            if (!d.dt.is_enum) {
                const sl = try arena.create(types_mod.layout.MoveStructLayout);
                sl.* = .{ .@"0" = try fieldShapes(arena, d, d.dt.fields, null, vs) };
                break :blk .{ .@"struct" = sl };
            }
            const variants = try arena.alloc([]const Layout, d.dt.variants.len);
            for (d.dt.variants, variants, 0..) |vd, *o, i| {
                o.* = for (vs) |v| {
                    if (v.* == .variant and v.variant.tag == i) break try fieldShapes(arena, d, vd.fields, i, vs);
                } else &.{};
            }
            const el = try arena.create(types_mod.layout.MoveEnumLayout);
            el.* = .{ .@"0" = variants };
            break :blk .{ .@"enum" = el };
        },
        .ref, .mut_ref, .param => return error.BadModule,
    };
    return out;
}

/// The shapes of a struct's fields (or of variant `tag`'s) in the values `vs`.
fn fieldShapes(arena: Allocator, d: Type.Inst, fields: anytype, tag: ?usize, vs: []const *const LV) loader.LoadError![]const Layout {
    const out = try arena.alloc(Layout, fields.len);
    const items = try arena.alloc(*const LV, vs.len);
    for (fields, out, 0..) |fd, *o, i| {
        var n: usize = 0;
        for (vs) |v| {
            const fs: []const LV = if (tag) |k| (if (v.* == .variant and v.variant.tag == k) v.variant.fields else &.{}) else if (v.* == .@"struct") v.@"struct" else &.{};
            if (i >= fs.len) continue;
            items[n] = &fs[i];
            n += 1;
        }
        o.* = (try shapeOf(arena, try vm_types.instantiate(arena, d.dt.module, fd.signature, d.args), items[0..n])).*;
    }
    return out;
}

/// `shapeOf` over the arguments of type `T`, `vector<T>` or a reference to either, for type
/// argument `idx` (no native nests a type parameter deeper and walks its values).
fn argShape(arena: Allocator, t: *const Type, idx: u16, params: []const loader.Token, largs: []const LV) loader.LoadError!*const Layout {
    var vs: std.ArrayList(*const LV) = .empty;
    for (params, largs) |tok, *lv| {
        const in = if (tok[0].tag == .Reference or tok[0].tag == .MutableReference) tok[1..] else tok;
        const last = in[in.len - 1];
        if (last.tag != .TypeParameter or last.idx != idx) continue;
        if (in.len == 1) try vs.append(arena, lv);
        if (in.len == 2 and in[0].tag == .Vector and lv.* == .vector) for (lv.vector) |*x| try vs.append(arena, x);
    }
    return shapeOf(arena, t, vs.items);
}

fn isPrimLayout(l: *const Layout) bool {
    return switch (l.*) {
        .bool, .u8, .u16, .u32, .u64, .u128, .u256, .address => true,
        .signer, .vector, .@"struct", .@"enum" => false,
    };
}

/// A value `v` built with layout `src` serializes under layout `dst`: the move-vm serializer's
/// rules for a (layout, value) pair (values_impl.rs `AnnotatedValue<MoveTypeLayout, Value>`),
/// where the value's container kinds are the ones `src` gives it. Scalars need the same kind.
/// A vector of bool, u8, u16, u32, u64, u128, u256 or address is its own container kind and
/// needs exactly that element layout, also when it is empty; any other vector is checked element
/// by element, so an empty one serializes under every element layout. Structs and variants
/// need the same field count and each field in turn. (A struct of one address also serializes
/// as a signer in Rust; no native returns one, and it counts as a mismatch here.)
pub fn serializesAs(src: *const Layout, v: LV, dst: *const Layout) bool {
    switch (src.*) {
        .bool, .u8, .u16, .u32, .u64, .u128, .u256, .address, .signer => return std.meta.activeTag(src.*) == std.meta.activeTag(dst.*),
        .vector => |se| {
            const de = switch (dst.*) {
                .vector => |d| d,
                else => return false,
            };
            if (isPrimLayout(se)) return std.meta.activeTag(se.*) == std.meta.activeTag(de.*);
            const items = switch (v) {
                .vector => |x| x,
                else => return false,
            };
            for (items) |it| if (!serializesAs(se, it, de)) return false;
            return true;
        },
        .@"struct" => |ss| {
            const ds = switch (dst.*) {
                .@"struct" => |d| d,
                else => return false,
            };
            if (v != .@"struct" or ss.@"0".len != ds.@"0".len or v.@"struct".len != ss.@"0".len) return false;
            for (ss.@"0", v.@"struct", ds.@"0") |*sf, it, *df| if (!serializesAs(sf, it, df)) return false;
            return true;
        },
        .@"enum" => |se| {
            const de = switch (dst.*) {
                .@"enum" => |d| d,
                else => return false,
            };
            if (v != .variant or v.variant.tag >= se.@"0".len or v.variant.tag >= de.@"0".len) return false;
            const sfs = se.@"0"[v.variant.tag];
            const dfs = de.@"0"[v.variant.tag];
            if (sfs.len != dfs.len or v.variant.fields.len != sfs.len) return false;
            for (sfs, v.variant.fields, dfs) |*sf, it, *df| if (!serializesAs(sf, it, df)) return false;
            return true;
        },
    }
}

const ResultTyping = union(enum) {
    /// Every value the native hands back has the shape of its declared type.
    typed,
    /// Return value 0 is a value of this layout that does not serialize as its declared type.
    as_is: *const Layout,
    /// A value that is not of its declared type, of a layout the native did not give.
    unknown,
};

/// `Host.arbitrary_calls`: the values the native hands back (its `&mut` arguments, its return
/// values, the slot behind a returned reference) against their declared types.
fn resultTyping(scratch: Allocator, m: *loader.Module, func: *const loader.Function, tys: []const abi.TyArg, ty_args: []const *const Type, params: []const *const Type, largs: []const LV, writes_back: bool, out: abi.Outcome) loader.LoadError!ResultTyping {
    const of = struct {
        fn layout(a: Allocator, tok: anytype, tys_: []const abi.TyArg, t: *const Type, v: *const LV) loader.LoadError!*const Layout {
            if (tokLayout(tok, tys_)) |l| return l;
            const inner: *const Type = switch (t.*) {
                .ref, .mut_ref => |i| i,
                else => t,
            };
            return shapeOf(a, inner, &.{v});
        }
    };
    if (writes_back) for (params, largs, func.params) |p, lv, tok| {
        if (p.* == .mut_ref and !conforms(try of.layout(scratch, tok, tys, p, &lv), lv)) return .unknown;
    };
    const o = switch (out) {
        .ok => |o| o,
        else => return .typed,
    };
    if (o.ref) |slot| {
        if (func.returns.len != 1) return .typed;
        const rty = try vm_types.instantiate(scratch, m, func.returns[0], ty_args);
        return if (conforms(try of.layout(scratch, func.returns[0], tys, rty, slot), slot.*)) .typed else .unknown;
    }
    if (o.rets.len != func.returns.len) return .typed;
    var as_is: ?*const Layout = null;
    for (func.returns, o.rets, 0..) |tok, lv, i| {
        const rt = try vm_types.instantiate(scratch, m, tok, ty_args);
        const declared = try of.layout(scratch, tok, tys, rt, &lv);
        if (i == 0) if (o.actual) |actual| {
            // the native built the value with `actual`: Rust's serializer decides
            if (!conforms(actual, lv)) return .unknown;
            if (!serializesAs(actual, lv, declared)) as_is = actual;
            continue;
        };
        if (!conforms(declared, lv)) return .unknown;
    }
    return if (as_is) |l| .{ .as_is = l } else .typed;
}

/// A VM value against a type as move-vm's typed serializer accepts it (`typed_serialize` with
/// the type's layout): what sui-node's `tracked_results` does with every command result. Only
/// a session that was `tainted` holds values that can fail it.
pub fn valueSerializesAs(arena: Allocator, t: *const Type, v: Value) loader.LoadError!bool {
    switch (t.*) {
        .bool => return v.tag == .bool,
        .u8 => return v.tag == .u8,
        .u16 => return v.tag == .u16,
        .u32 => return v.tag == .u32,
        .u64 => return v.tag == .u64,
        .u128 => return v.tag == .u128,
        .u256 => return v.tag == .u256,
        .address => return v.tag == .address,
        .signer => {
            if (v.tag != .container) return false;
            const c = v.cont();
            return c.kind == .struct_ and c.len == 1 and c.values()[0].tag == .address;
        },
        .vector => |e| {
            if (v.tag != .container) return false;
            const c = v.cont();
            if (c.kind.isPrimVec()) return c.kind == e.vecKind();
            if (c.kind != .vec) return false;
            for (c.values()) |x| if (!try valueSerializesAs(arena, e, x)) return false;
            return true;
        },
        .datatype => |d| {
            if (v.tag != .container) return false;
            const c = v.cont();
            const fields = if (d.dt.is_enum) blk: {
                if (c.kind != .variant or c.tag >= d.dt.variants.len) return false;
                break :blk d.dt.variants[c.tag].fields;
            } else blk: {
                if (c.kind != .struct_) return false;
                break :blk d.dt.fields;
            };
            if (c.len != fields.len) return false;
            for (fields, c.values()) |f, x| {
                if (!try valueSerializesAs(arena, try vm_types.instantiate(arena, d.dt.module, f.signature, d.args), x)) return false;
            }
            return true;
        },
        // a reference result is read through before it is serialized; not a tainted value
        .ref, .mut_ref => return true,
        .param => return false,
    }
}

// ---------------------------------------------------------------------------------------------
// References

/// The referent of a reference argument (not copied; primitive elements are read by value).
fn readThrough(r: Value) Value {
    return switch (r.tag) {
        .ref_slot => r.slot().*,
        .ref_elem => elemValue(r.cont(), r.b),
        else => r,
    };
}

/// A primitive vector element as a value whose 32-byte payload points into the vector.
fn elemValue(c: *const value.Container, i: u64) Value {
    const w = c.kind.width();
    const p = c.data + i * w;
    return switch (c.kind) {
        .vec_u8 => Value.u8_(p[0]),
        .vec_bool => Value.bool_(p[0] != 0),
        .vec_u16 => Value.u16_(std.mem.readInt(u16, p[0..2], .little)),
        .vec_u32 => Value.u32_(std.mem.readInt(u32, p[0..4], .little)),
        .vec_u64 => Value.u64_(std.mem.readInt(u64, p[0..8], .little)),
        .vec_u128 => Value.u128_(std.mem.readInt(u128, p[0..16], .little)),
        .vec_u256 => Value.boxed(.u256, p[0..32]),
        .vec_address => Value.boxed(.address, p[0..32]),
        else => unreachable,
    };
}

fn writeThrough(heap: value.Heap, r: Value, v: Value) void {
    switch (r.tag) {
        .ref_slot => {
            heap.drop(r.slot().*);
            r.slot().* = v;
        },
        .ref_elem => {
            value.writeElem(r.cont(), r.b, v);
            heap.drop(v);
        },
        else => unreachable,
    }
}

/// Native type arguments by type: the type tags (defining and original ids), the layout under
/// the call's limits, and the annotated layout. A key is the type's structure
/// (datatypes by pointer, stable while the runtime that loaded them lives) and the limits; the
/// owner drops the cache with that runtime. Natives only read what a type argument points to.
pub const TyArgCache = struct {
    arena: std.heap.ArenaAllocator,
    map: std.StringHashMapUnmanaged(abi.TyArg) = .empty,
    /// Node count forms of the datatypes met so far. A type argument can hold every datatype of a
    /// linkage: they are resolved once, not once per type argument or native call.
    node_forms: NodeForms = .{ .arena = undefined },

    pub fn init(gpa: Allocator) TyArgCache {
        return .{ .arena = .init(gpa) };
    }

    pub fn deinit(c: *TyArgCache) void {
        c.arena.deinit();
    }

    pub fn bytes(c: *const TyArgCache) usize {
        return c.arena.queryCapacity();
    }

    fn forms(c: *TyArgCache) *NodeForms {
        c.node_forms.arena = c.arena.allocator();
        return &c.node_forms;
    }

    /// The cached type argument for `t` (computed on a miss); null for a type with no key
    /// (references, parameters, or more nodes than a type can have).
    pub fn get(c: *TyArgCache, t: *const Type, lim: Limits) Allocator.Error!?abi.TyArg {
        // the limits, then at most 10 bytes a node (MAX_TYPE_INSTANTIATION_NODES): without the
        // cache a native call in a loop builds the layouts again each time, in memory the
        // transaction keeps
        var buf: [2 * @sizeOf(u64) + 2 + 128 * 10]u8 = undefined;
        var w: KeyWriter = .{ .buf = &buf };
        w.put(std.mem.asBytes(&lim.max_depth));
        w.put(std.mem.asBytes(&lim.max_nodes));
        w.put(&.{ @intFromBool(lim.legacy), @intFromEnum(lim.field) });
        if (!w.ty(t) or w.over) return null;
        const key = buf[0..w.len];
        if (c.map.get(key)) |hit| return hit;
        const a = c.arena.allocator();
        const layout = try layoutLimited(a, t, lim);
        const v: abi.TyArg = .{
            .tag = try typeTag(a, t, .defining),
            .runtime_tag = try typeTag(a, t, .original),
            .layout = layout,
            .annotated = try annotatedLimited(a, t, lim),
            .layout_nodes = blk: {
                var scratch = std.heap.ArenaAllocator.init(c.arena.child_allocator);
                defer scratch.deinit();
                break :blk try typeLayoutNodes(scratch.allocator(), t, c.forms());
            },
        };
        try c.map.put(a, try a.dupe(u8, key), v);
        return v;
    }

    const KeyWriter = struct {
        buf: []u8,
        len: usize = 0,
        over: bool = false,
        fn put(w: *KeyWriter, b: []const u8) void {
            if (w.len + b.len > w.buf.len) {
                w.over = true;
                return;
            }
            @memcpy(w.buf[w.len..][0..b.len], b);
            w.len += b.len;
        }
        fn ty(w: *KeyWriter, t: *const Type) bool {
            w.put(&.{@intFromEnum(std.meta.activeTag(t.*))});
            switch (t.*) {
                .vector => |e| return w.ty(e),
                .datatype => |d| {
                    w.put(std.mem.asBytes(&@intFromPtr(d.dt)));
                    w.put(&.{@truncate(d.args.len)});
                    if (d.args.len > 255) return false;
                    for (d.args) |x| if (!w.ty(x)) return false;
                    return true;
                },
                .ref, .mut_ref, .param => return false,
                else => return true,
            }
        }
    };
};

// ---------------------------------------------------------------------------------------------
// VM values <-> layout values

pub fn toLayout(arena: Allocator, t: *const Type, v: Value) loader.LoadError!LV {
    return switch (t.*) {
        .bool => .{ .bool = v.a != 0 },
        .u8 => .{ .u8 = @truncate(v.a) },
        .u16 => .{ .u16 = @truncate(v.a) },
        .u32 => .{ .u32 = @truncate(v.a) },
        .u64 => .{ .u64 = v.a },
        .u128 => .{ .u128 = v.asU128() },
        .u256 => .{ .u256 = v.asU256() },
        .address => .{ .address = v.box().* },
        .signer => .{ .signer = v.cont().values()[0].box().* },
        .vector => |e| blk: {
            const c = v.cont();
            if (c.kind == .vec_u8) break :blk .{ .bytes = try arena.dupe(u8, c.data[0..c.len]) };
            const items = try arena.alloc(LV, c.len);
            if (c.kind.isPrimVec()) {
                primToLayout(c, items);
            } else for (items, c.values()) |*it, x| {
                it.* = try toLayout(arena, e, x);
            }
            break :blk .{ .vector = items };
        },
        .datatype => |d| blk: {
            const c = v.cont();
            const fields = if (d.dt.is_enum) d.dt.variants[c.tag].fields else d.dt.fields;
            const items = try arena.alloc(LV, fields.len);
            for (fields, c.values(), items) |fd, x, *it| {
                it.* = try toLayout(arena, try vm_types.instantiate(arena, d.dt.module, fd.signature, d.args), x);
            }
            break :blk if (d.dt.is_enum) .{ .variant = .{ .tag = @intCast(c.tag), .fields = items } } else .{ .@"struct" = items };
        },
        .ref, .mut_ref, .param => unreachable,
    };
}

pub fn fromLayout(h: value.Heap, t: *const Type, v: LV) loader.LoadError!Value {
    return switch (t.*) {
        .bool => Value.bool_(v.bool),
        .u8 => Value.u8_(v.u8),
        .u16 => Value.u16_(v.u16),
        .u32 => Value.u32_(v.u32),
        .u64 => Value.u64_(v.u64),
        .u128 => Value.u128_(v.u128),
        .u256 => h.u256_(v.u256),
        .address => Value.boxed(.address, try h.box32(v.address)),
        .signer => blk: {
            const c = try h.newContainer(.struct_, 1);
            c.values()[0] = Value.boxed(.address, try h.box32(v.signer));
            break :blk Value.container(c);
        },
        .vector => |e| blk: {
            const k = e.vecKind();
            if (v == .bytes) break :blk try bytesFromLayout(h, v.bytes);
            const items = v.vector;
            const c = try h.newContainer(k, items.len);
            if (k.isPrimVec()) {
                primFromLayout(c, items);
            } else for (items, c.values()) |it, *x| {
                x.* = try fromLayout(h, e, it);
            }
            break :blk Value.container(c);
        },
        .datatype => |d| blk: {
            const tag: u16, const items = if (d.dt.is_enum) .{ v.variant.tag, v.variant.fields } else .{ 0, v.@"struct" };
            const fields = if (d.dt.is_enum) d.dt.variants[tag].fields else d.dt.fields;
            const c = try h.newContainer(if (d.dt.is_enum) .variant else .struct_, fields.len);
            c.tag = tag;
            for (fields, items, c.values()) |fd, it, *x| {
                x.* = try fromLayout(h, try vm_types.instantiate(h.arena, d.dt.module, fd.signature, d.args), it);
            }
            break :blk Value.container(c);
        },
        .ref, .mut_ref, .param => unreachable,
    };
}

/// A primitive vector's elements as layout values (`toLayout` of each element).
fn primToLayout(c: *const value.Container, items: []LV) void {
    const p = c.data;
    switch (c.kind) {
        .vec_u8 => for (items, 0..) |*it, i| {
            it.* = .{ .u8 = p[i] };
        },
        .vec_bool => for (items, 0..) |*it, i| {
            it.* = .{ .bool = p[i] != 0 };
        },
        .vec_u16 => for (items, 0..) |*it, i| {
            it.* = .{ .u16 = std.mem.readInt(u16, p[i * 2 ..][0..2], .little) };
        },
        .vec_u32 => for (items, 0..) |*it, i| {
            it.* = .{ .u32 = std.mem.readInt(u32, p[i * 4 ..][0..4], .little) };
        },
        .vec_u64 => for (items, 0..) |*it, i| {
            it.* = .{ .u64 = std.mem.readInt(u64, p[i * 8 ..][0..8], .little) };
        },
        .vec_u128 => for (items, 0..) |*it, i| {
            it.* = .{ .u128 = std.mem.readInt(u128, p[i * 16 ..][0..16], .little) };
        },
        .vec_u256 => for (items, 0..) |*it, i| {
            it.* = .{ .u256 = std.mem.readInt(u256, p[i * 32 ..][0..32], .little) };
        },
        .vec_address => for (items, 0..) |*it, i| {
            it.* = .{ .address = p[i * 32 ..][0..32].* };
        },
        else => unreachable,
    }
}

/// Layout values into a new primitive vector's elements (`fromLayout` + `writeElem` of each).
/// A packed `vector<u8>` layout value as a VM `vector<u8>`.
fn bytesFromLayout(h: value.Heap, b: []const u8) loader.LoadError!Value {
    const c = try h.newContainer(.vec_u8, b.len);
    @memcpy(c.data[0..b.len], b);
    return Value.container(c);
}

fn primFromLayout(c: *value.Container, items: []const LV) void {
    const p = c.data;
    switch (c.kind) {
        .vec_u8 => for (items, 0..) |it, i| {
            p[i] = it.u8;
        },
        .vec_bool => for (items, 0..) |it, i| {
            p[i] = @intFromBool(it.bool);
        },
        .vec_u16 => for (items, 0..) |it, i| std.mem.writeInt(u16, p[i * 2 ..][0..2], it.u16, .little),
        .vec_u32 => for (items, 0..) |it, i| std.mem.writeInt(u32, p[i * 4 ..][0..4], it.u32, .little),
        .vec_u64 => for (items, 0..) |it, i| std.mem.writeInt(u64, p[i * 8 ..][0..8], it.u64, .little),
        .vec_u128 => for (items, 0..) |it, i| std.mem.writeInt(u128, p[i * 16 ..][0..16], it.u128, .little),
        .vec_u256 => for (items, 0..) |it, i| std.mem.writeInt(u256, p[i * 32 ..][0..32], it.u256, .little),
        .vec_address => for (items, 0..) |it, i| {
            p[i * 32 ..][0..32].* = it.address;
        },
        else => unreachable,
    }
}

/// `Type.vecKind` of a vector whose element has layout `e`.
fn vecKindOf(e: *const Layout) value.Kind {
    return switch (e.*) {
        .u8 => .vec_u8,
        .u16 => .vec_u16,
        .u32 => .vec_u32,
        .u64 => .vec_u64,
        .u128 => .vec_u128,
        .u256 => .vec_u256,
        .bool => .vec_bool,
        .address => .vec_address,
        else => .vec,
    };
}

/// `toLayout` walking a layout instead of a type: the same layout value for a value of the
/// type the layout was made from (no field types instantiated).
pub fn toLayoutL(arena: Allocator, l: *const Layout, v: Value) loader.LoadError!LV {
    return switch (l.*) {
        .bool => .{ .bool = v.a != 0 },
        .u8 => .{ .u8 = @truncate(v.a) },
        .u16 => .{ .u16 = @truncate(v.a) },
        .u32 => .{ .u32 = @truncate(v.a) },
        .u64 => .{ .u64 = v.a },
        .u128 => .{ .u128 = v.asU128() },
        .u256 => .{ .u256 = v.asU256() },
        .address => .{ .address = v.box().* },
        .signer => .{ .signer = v.cont().values()[0].box().* },
        .vector => |e| blk: {
            const c = v.cont();
            if (c.kind == .vec_u8) break :blk .{ .bytes = try arena.dupe(u8, c.data[0..c.len]) };
            const items = try arena.alloc(LV, c.len);
            if (c.kind.isPrimVec()) {
                primToLayout(c, items);
            } else for (items, c.values()) |*it, x| {
                it.* = try toLayoutL(arena, e, x);
            }
            break :blk .{ .vector = items };
        },
        .@"struct" => |sl| blk: {
            const c = v.cont();
            const fields = sl.@"0";
            const items = try arena.alloc(LV, fields.len);
            for (fields, c.values(), items) |*fl, x, *it| it.* = try toLayoutL(arena, fl, x);
            break :blk .{ .@"struct" = items };
        },
        .@"enum" => |el| blk: {
            const c = v.cont();
            const fields = el.@"0"[c.tag];
            const items = try arena.alloc(LV, fields.len);
            for (fields, c.values(), items) |*fl, x, *it| it.* = try toLayoutL(arena, fl, x);
            break :blk .{ .variant = .{ .tag = @intCast(c.tag), .fields = items } };
        },
    };
}

/// `fromLayout` walking a layout instead of a type.
pub fn fromLayoutL(h: value.Heap, l: *const Layout, v: LV) loader.LoadError!Value {
    return switch (l.*) {
        .bool => Value.bool_(v.bool),
        .u8 => Value.u8_(v.u8),
        .u16 => Value.u16_(v.u16),
        .u32 => Value.u32_(v.u32),
        .u64 => Value.u64_(v.u64),
        .u128 => Value.u128_(v.u128),
        .u256 => h.u256_(v.u256),
        .address => Value.boxed(.address, try h.box32(v.address)),
        .signer => blk: {
            const c = try h.newContainer(.struct_, 1);
            c.values()[0] = Value.boxed(.address, try h.box32(v.signer));
            break :blk Value.container(c);
        },
        .vector => |e| blk: {
            const k = vecKindOf(e);
            if (v == .bytes) break :blk try bytesFromLayout(h, v.bytes);
            const items = v.vector;
            const c = try h.newContainer(k, items.len);
            if (k.isPrimVec()) {
                primFromLayout(c, items);
            } else for (items, c.values()) |it, *x| {
                x.* = try fromLayoutL(h, e, it);
            }
            break :blk Value.container(c);
        },
        .@"struct" => |sl| blk: {
            const fields = sl.@"0";
            const items = v.@"struct";
            const c = try h.newContainer(.struct_, fields.len);
            c.tag = 0;
            for (fields, items, c.values()) |*fl, it, *x| x.* = try fromLayoutL(h, fl, it);
            break :blk Value.container(c);
        },
        .@"enum" => |el| blk: {
            const tag: u16 = v.variant.tag;
            const fields = el.@"0"[tag];
            const c = try h.newContainer(.variant, fields.len);
            c.tag = tag;
            for (fields, v.variant.fields, c.values()) |*fl, it, *x| x.* = try fromLayoutL(h, fl, it);
            break :blk Value.container(c);
        },
    };
}

/// `types.deserialize` walking a layout: the same VM value from the same BCS bytes for a value
/// of the type the layout was made from (no field types instantiated).
pub fn deserializeL(h: value.Heap, l: *const Layout, r: *loader.Reader, depth: u32) loader.DecodeError!Value {
    if (depth > 1024) return error.TooDeep;
    switch (l.*) {
        .vector => |e| {
            const n = try r.uleb();
            const k = vecKindOf(e);
            if (n > r.bytes.len - r.pos) return error.EndOfInput;
            if (k != .vec) {
                const bytes = try r.take(n * k.width());
                const c = try h.newContainer(k, n);
                if (k == .vec_bool) for (bytes) |b| if (b > 1) return error.BadBool;
                @memcpy(c.bytes(), bytes);
                return Value.container(c);
            }
            const c = try h.newContainer(.vec, n);
            for (c.values()) |*v| v.* = try deserializeL(h, e, r, depth + 1);
            return Value.container(c);
        },
        .@"enum" => |el| {
            const tag = try r.uleb();
            if (tag >= el.@"0".len) return error.BadTag;
            const fields = el.@"0"[tag];
            const c = try h.newContainer(.variant, fields.len);
            c.tag = @intCast(tag);
            for (fields, c.values()) |*fl, *v| v.* = try deserializeL(h, fl, r, depth + 1);
            return Value.container(c);
        },
        .@"struct" => |sl| {
            const fields = sl.@"0";
            const c = try h.newContainer(.struct_, fields.len);
            for (fields, c.values()) |*fl, *v| v.* = try deserializeL(h, fl, r, depth + 1);
            return Value.container(c);
        },
        .bool => return loader.primValue(h, .bool, r),
        .u8 => return loader.primValue(h, .u8, r),
        .u16 => return loader.primValue(h, .u16, r),
        .u32 => return loader.primValue(h, .u32, r),
        .u64 => return loader.primValue(h, .u64, r),
        .u128 => return loader.primValue(h, .u128, r),
        .u256 => return loader.primValue(h, .u256, r),
        .address => return loader.primValue(h, .address, r),
        .signer => return loader.primValue(h, .signer, r),
    }
}

// ---------------------------------------------------------------------------------------------
// Type tags and layouts of type arguments

const IdKind = enum { defining, original };

pub fn typeTag(arena: Allocator, t: *const Type, ids: IdKind) Allocator.Error!*const TypeTag {
    const out = try arena.create(TypeTag);
    out.* = switch (t.*) {
        .bool => .bool,
        .u8 => .u8,
        .u16 => .u16,
        .u32 => .u32,
        .u64 => .u64,
        .u128 => .u128,
        .u256 => .u256,
        .address => .address,
        .signer => .signer,
        .vector => |e| .{ .vector = try typeTag(arena, e, ids) },
        .datatype => |d| blk: {
            const args = try arena.alloc(TypeTag, d.args.len);
            for (d.args, args) |a, *o| o.* = (try typeTag(arena, a, ids)).*;
            const addr = switch (ids) {
                .defining => d.dt.defining_id,
                .original => d.dt.module.pkg.original_id,
            };
            break :blk .{ .@"struct" = .{
                .address = .{ .@"0" = addr },
                .module = .{ .@"0" = d.dt.module.name },
                .name = .{ .@"0" = d.dt.name },
                .type_args = args,
            } };
        },
        .ref, .mut_ref, .param => unreachable,
    };
    return out;
}

/// `TypeSize::from_vm_config_for_value_depth`: the limits `type_to_type_layout` and
/// `type_to_fully_annotated_layout` run under (depth `max_move_value_depth`, nodes
/// `max_type_to_layout_nodes`). Past them Rust's native context gets `None`.
pub const Limits = struct {
    max_depth: u64,
    max_nodes: u64,
    /// exec-history-vm: v0..v2 and v3 before `variant_nodes` (72): the node count is checked
    /// before each node is counted (max + 1 nodes pass), variants do not count, and the depth
    /// limit is VALUE_DEPTH_MAX (128) checked before descending.
    legacy: bool = false,
    /// The limit on each field's type once the arguments are substituted.
    field: FieldRule = .none,

    /// MAX_TYPE_INSTANTIATION_NODES (128) on a substituted field type. Version 5
    /// (`substitute_field_type`) counts the nodes of the realized type, version 4
    /// (`TypeSubst::subst`) also the type parameter each argument replaces. (The depth limit,
    /// 256, cannot trip first.)
    pub const FieldRule = enum(u8) { none, v4, v5 };

    pub const none: Limits = .{ .max_depth = std.math.maxInt(u64), .max_nodes = std.math.maxInt(u64) };
    pub fn of(cfg: interp.ExecConfig) Limits {
        if (cfg.rules.legacy_layout_count) return .{ .max_depth = 128, .max_nodes = cfg.max_type_nodes, .legacy = true };
        const field: FieldRule = if (cfg.rules.execution_version >= 5) .v5 else if (cfg.rules.execution_version == 4) .v4 else .none;
        return .{ .max_depth = cfg.max_value_depth orelse 128, .max_nodes = cfg.max_type_nodes, .field = field };
    }
};

const TypeSize = struct {
    lim: Limits,
    depth: u64 = 0,
    nodes: u64 = 0,
    fn check(z: *const TypeSize) error{Limit}!void {
        if (z.lim.legacy) return; // no checks after a node in the legacy count
        if (z.depth > z.lim.max_depth or z.nodes > z.lim.max_nodes) return error.Limit;
    }
    fn enter(z: *TypeSize) error{Limit}!void {
        if (z.lim.legacy) {
            if (z.nodes > z.lim.max_nodes or z.depth > z.lim.max_depth) return error.Limit;
            z.depth += 1;
            z.nodes += 1;
            return;
        }
        z.depth += 1;
        z.nodes += 1;
        try z.check();
    }
    fn incrNodes(z: *TypeSize) error{Limit}!void {
        if (z.lim.legacy) return; // variants count from variant_nodes
        z.nodes += 1;
        if (z.nodes > z.lim.max_nodes) return error.Limit;
    }
};

const LayoutError = Allocator.Error || error{Limit};

/// `type_to_type_layout` under `lim`; null where Rust's native context gets `None`.
pub fn layoutLimited(arena: Allocator, t: *const Type, lim: Limits) Allocator.Error!?*const Layout {
    var z: TypeSize = .{ .lim = lim };
    return layoutImpl(arena, t, &z) catch |e| switch (e) {
        error.Limit => null,
        error.OutOfMemory => error.OutOfMemory,
    };
}

fn layoutImpl(arena: Allocator, t: *const Type, z: *TypeSize) LayoutError!*const Layout {
    try z.enter();
    const out = try arena.create(Layout);
    out.* = switch (t.*) {
        .bool => .bool,
        .u8 => .u8,
        .u16 => .u16,
        .u32 => .u32,
        .u64 => .u64,
        .u128 => .u128,
        .u256 => .u256,
        .address => .address,
        .signer => .signer,
        .vector => |e| .{ .vector = try layoutImpl(arena, e, z) },
        .datatype => |d| blk: {
            try z.check();
            var fl: FieldLimit = .{ .rule = z.lim.field, .args = d.args };
            if (d.dt.is_enum) {
                const vs = try arena.alloc([]const Layout, d.dt.variants.len);
                for (d.dt.variants, vs) |vd, *o| {
                    try z.incrNodes();
                    const fs = try arena.alloc(Layout, vd.fields.len);
                    for (vd.fields, fs) |fd, *fo| fo.* = (try layoutImpl(arena, try fieldType(arena, d, fd.signature, &fl), z)).*;
                    o.* = fs;
                }
                try z.check();
                const el = try arena.create(types_mod.layout.MoveEnumLayout);
                el.* = .{ .@"0" = vs };
                break :blk .{ .@"enum" = el };
            }
            const fs = try arena.alloc(Layout, d.dt.fields.len);
            for (d.dt.fields, fs) |fd, *fo| fo.* = (try layoutImpl(arena, try fieldType(arena, d, fd.signature, &fl), z)).*;
            try z.check();
            const sl = try arena.create(types_mod.layout.MoveStructLayout);
            sl.* = .{ .@"0" = fs };
            break :blk .{ .@"struct" = sl };
        },
        .ref, .mut_ref, .param => return error.Limit,
    };
    try z.check();
    z.depth -= 1;
    return out;
}

const ALayout = abi.objrt.ALayout;

/// `type_to_fully_annotated_layout` under `lim` (struct tags with defining ids); null where Rust
/// gets `None`.
pub fn annotatedLimited(arena: Allocator, t: *const Type, lim: Limits) Allocator.Error!?*const ALayout {
    var z: TypeSize = .{ .lim = lim };
    const l = annotatedImpl(arena, t, &z) catch |e| switch (e) {
        error.Limit => return null,
        error.OutOfMemory => return error.OutOfMemory,
    };
    const out = try arena.create(ALayout);
    out.* = l;
    return out;
}

fn annotatedImpl(arena: Allocator, t: *const Type, z: *TypeSize) LayoutError!ALayout {
    try z.enter();
    const out: ALayout = switch (t.*) {
        .bool => .bool,
        .u8 => .u8,
        .u16 => .u16,
        .u32 => .u32,
        .u64 => .u64,
        .u128 => .u128,
        .u256 => .u256,
        .address => .address,
        .signer => .signer,
        .vector => |e| blk: {
            const el = try arena.create(ALayout);
            el.* = try annotatedImpl(arena, e, z);
            break :blk .{ .vector = el };
        },
        .datatype => |d| blk: {
            try z.check();
            var fl: FieldLimit = .{ .rule = z.lim.field, .args = d.args };
            const tag = (try typeTag(arena, t, .defining)).@"struct";
            const cm = d.dt.module.cm;
            if (d.dt.is_enum) {
                const vs = try arena.alloc(abi.objrt.AVariant, d.dt.variants.len);
                for (d.dt.variants, vs, 0..) |vd, *o, vi| {
                    try z.incrNodes();
                    const fs = try arena.alloc(abi.objrt.AField, vd.fields.len);
                    for (vd.fields, fs) |fd, *fo| fo.* = .{ .name = .{ .@"0" = cm.identifiers[fd.name] }, .layout = try annotatedImpl(arena, try fieldType(arena, d, fd.signature, &fl), z) };
                    o.* = .{ .key = .{ .name = .{ .@"0" = cm.identifiers[vd.variant_name] }, .tag = @intCast(vi) }, .fields = fs };
                }
                // Rust keys variants by (name, tag) in a BTreeMap: name order.
                std.mem.sort(abi.objrt.AVariant, vs, {}, variantLess);
                try z.check();
                const e = try arena.create(abi.objrt.AEnum);
                e.* = .{ .type_ = tag, .variants = vs };
                break :blk .{ .@"enum" = e };
            }
            const fs = try arena.alloc(abi.objrt.AField, d.dt.fields.len);
            for (d.dt.fields, fs) |fd, *fo| fo.* = .{ .name = .{ .@"0" = cm.identifiers[fd.name] }, .layout = try annotatedImpl(arena, try fieldType(arena, d, fd.signature, &fl), z) };
            try z.check();
            const st = try arena.create(abi.objrt.AStruct);
            st.* = .{ .type_ = tag, .fields = fs };
            break :blk .{ .@"struct" = st };
        },
        .ref, .mut_ref, .param => return error.Limit,
    };
    try z.check();
    z.depth -= 1;
    return out;
}

fn variantLess(_: void, a: abi.objrt.AVariant, b: abi.objrt.AVariant) bool {
    return switch (std.mem.order(u8, a.key.name.@"0", b.key.name.@"0")) {
        .lt => true,
        .gt => false,
        .eq => a.key.tag < b.key.tag,
    };
}

/// `Limits.FieldRule` for the fields of one datatype instantiation. Without arguments a field
/// type is the token the JIT already limited.
const FieldLimit = struct {
    rule: Limits.FieldRule,
    args: []const *const Type,
    sizes: [32]u64 = undefined,
    sized: bool = false,

    const MAX_NODES = 128;

    fn check(l: *FieldLimit, tok: loader.Token) error{Limit}!void {
        if (l.rule == .none or l.args.len == 0) return;
        var nodes: u64 = tok.len;
        for (tok) |n| if (n.tag == .TypeParameter and n.idx < l.args.len) {
            if (!l.sized) {
                for (l.args[0..@min(l.args.len, l.sizes.len)], l.sizes[0..@min(l.args.len, l.sizes.len)]) |a, *o| o.* = typeNodes(a);
                l.sized = true;
            }
            nodes +|= if (n.idx < l.sizes.len) l.sizes[n.idx] else typeNodes(l.args[n.idx]);
            if (l.rule == .v5) nodes -= 1;
        };
        if (nodes > MAX_NODES) return error.Limit;
    }
};

fn typeNodes(t: *const Type) u64 {
    return switch (t.*) {
        .vector, .ref, .mut_ref => |e| 1 +| typeNodes(e),
        .datatype => |d| blk: {
            var n: u64 = 1;
            for (d.args) |a| n +|= typeNodes(a);
            break :blk n;
        },
        else => 1,
    };
}

fn fieldType(arena: Allocator, d: Type.Inst, tok: loader.Token, lim: *FieldLimit) LayoutError!*const Type {
    try lim.check(tok);
    return vm_types.instantiate(arena, d.dt.module, tok, d.args) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Limit,
    };
}


// ---------------------------------------------------------------------------------------------
// Vector natives on VM vectors (move-stdlib vector.rs costs, as src/natives/stdlib.zig charges)

const INDEX_OUT_OF_BOUNDS: u64 = 1;
const VEC_SIZE_LIMIT_REACHED: u64 = 4;

fn gasCtx(ctx: *interp.NativeContext) Allocator.Error!abi.Ctx {
    const host: *Host = @ptrCast(@alignCast(ctx.ext.?));
    return abi.Ctx.init(ctx.scratch(), host.cfg, ctx.gas_budget, &host.tx, &host.rt);
}

fn oog(c: *const abi.Ctx) interp.NativeResult {
    return .{ .cost = c.budget, .outcome = .{ .abort = abi.NFE_OUT_OF_GAS } };
}

fn done(c: *const abi.Ctx, rets: []const Value) interp.NativeResult {
    return .{ .cost = c.used(), .outcome = .{ .ok = rets } };
}

fn abortWith(c: *const abi.Ctx, code: u64) interp.NativeResult {
    return .{ .cost = c.used(), .outcome = .{ .abort = code } };
}

fn vecOf(r: Value) *value.Container {
    return readThrough(r).cont();
}

fn validRange(len: u64, i: u64, j: u64) bool {
    return i <= j and j <= len;
}

/// Moves elements `[from, from+n)` to `to` inside one vector (overlapping ranges).
fn moveElems(c: *value.Container, to: usize, from: usize, n: usize) void {
    const w = c.kind.width();
    const base = c.data;
    std.mem.copyForwards(u8, base[to * w .. (to + n) * w], base[from * w .. (from + n) * w]);
}

fn moveElemsBack(c: *value.Container, to: usize, from: usize, n: usize) void {
    const w = c.kind.width();
    const base = c.data;
    std.mem.copyBackwards(u8, base[to * w .. (to + n) * w], base[from * w .. (from + n) * w]);
}

fn vecReverse(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    if (!c.charge(c.p("vector_reverse_base_cost"))) return oog(&c);
    const v = vecOf(args[0]);
    if (!c.charge(c.p("vector_reverse_per_elem_cost") *| v.len)) return oog(&c);
    const w = v.kind.width();
    var i: usize = 0;
    var j: usize = v.len;
    var tmp: [32]u8 = undefined;
    while (i + 1 < j) : (i += 1) {
        j -= 1;
        const a = v.data[i * w ..][0..w];
        const b = v.data[j * w ..][0..w];
        @memcpy(tmp[0..w], a);
        @memcpy(a, b);
        @memcpy(b, tmp[0..w]);
    }
    return done(&c, &.{});
}

/// `vector::borrow(_mut)` called as a function (`native_borrow`): a reference to the element,
/// out of bounds aborts with INDEX_OUT_OF_BOUNDS (`native_error_to_abort`) after the base charge.
fn vecBorrow(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    if (!c.charge(c.p("vector_borrow_base_cost"))) return oog(&c);
    const idx = args[1].a;
    const v = vecOf(args[0]);
    if (idx >= v.len) return abortWith(&c, INDEX_OUT_OF_BOUNDS);
    const rets = try ctx.scratch().alloc(Value, 1);
    rets[0] = if (v.kind.isPrimVec()) Value.refElem(v, idx) else Value.refSlot(&v.values()[@intCast(idx)]);
    return done(&c, rets);
}

fn vecKeepRange(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    if (!c.charge(c.p("vector_keep_range_base_cost"))) return oog(&c);
    const end = args[2].a;
    const start = args[1].a;
    const v = vecOf(args[0]);
    const len: u64 = v.len;
    var dropped: u64 = 0;
    var moved: u64 = 0;
    if (validRange(len, start, end)) {
        const retained = end - start;
        dropped = len - retained;
        moved = if (start == 0) 0 else retained;
    }
    if (!c.charge(c.p("vector_keep_range_per_dropped_elem_cost") *| dropped)) return oog(&c);
    if (!c.charge(c.p("vector_keep_range_per_moved_elem_cost") *| moved)) return oog(&c);
    if (!validRange(len, start, end)) return abortWith(&c, INDEX_OUT_OF_BOUNDS);
    const h = ctx.heap();
    const s: usize = @intCast(start);
    const e: usize = @intCast(end);
    if (!v.kind.isPrimVec()) {
        for (v.values()[0..s]) |x| h.drop(x);
        for (v.values()[e..]) |x| h.drop(x);
    }
    moveElems(v, 0, s, e - s);
    v.len = @intCast(e - s);
    return done(&c, &.{});
}

fn vecCopyRange(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    if (!c.charge(c.p("vector_copy_range_base_cost"))) return oog(&c);
    const j = args[2].a;
    const i = args[1].a;
    const v = vecOf(args[0]);
    if (c.popt("vector_copy_range_per_abstract_memory_unit_cost")) |per_unit| {
        if (validRange(v.len, i, j)) {
            const size: u64 = if (v.kind.isPrimVec())
                gas.STRUCT_SIZE +| ((j - i) *| v.kind.width())
            else blk: {
                var acc: u64 = gas.STRUCT_SIZE;
                for (v.values()[@intCast(i)..@intCast(j)]) |x| {
                    acc +|= value.size(x, .{ .include_vector_size = true, .traverse_references = false });
                }
                break :blk acc;
            };
            if (!c.charge(per_unit *| size)) return oog(&c);
        }
    }
    if (!validRange(v.len, i, j)) return abortWith(&c, INDEX_OUT_OF_BOUNDS);
    const h = ctx.heap();
    const n: usize = @intCast(j - i);
    const out = try h.newContainer(v.kind, n);
    if (v.kind.isPrimVec()) {
        const w = v.kind.width();
        @memcpy(out.data[0 .. n * w], v.data[@as(usize, @intCast(i)) * w ..][0 .. n * w]);
    } else for (out.values(), v.values()[@intCast(i)..@intCast(j)]) |*o, x| {
        o.* = try h.copy(x);
    }
    const rets = try ctx.scratch().alloc(Value, 1);
    rets[0] = Value.container(out);
    return done(&c, rets);
}

fn vecReplaceRange(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    const h = ctx.heap();
    const other = args[3].cont();
    if (!c.charge(c.p("vector_replace_range_base_cost"))) {
        h.drop(args[3]);
        return oog(&c);
    }
    const j = args[2].a;
    const i = args[1].a;
    const v = vecOf(args[0]);
    const len: u64 = v.len;
    const n_in: u64 = other.len;
    var count: u64 = 0;
    if (validRange(len, i, j)) {
        const tail_moved: u64 = if (n_in == j - i) 0 else len - j;
        count = n_in +| tail_moved;
    }
    if (!c.charge(c.p("vector_replace_range_per_elem_cost") *| count)) {
        h.drop(args[3]);
        return oog(&c);
    }
    if (!validRange(len, i, j)) {
        h.drop(args[3]);
        return abortWith(&c, INDEX_OUT_OF_BOUNDS);
    }
    const new_len = len - (j - i) + n_in;
    if (new_len > c.vector_len_max) {
        h.drop(args[3]);
        return abortWith(&c, VEC_SIZE_LIMIT_REACHED);
    }
    const ii: usize = @intCast(i);
    const jj: usize = @intCast(j);
    const w = v.kind.width();
    // The removed elements move out into a new vector.
    const removed = try h.newContainer(v.kind, jj - ii);
    @memcpy(removed.data[0 .. (jj - ii) * w], v.data[ii * w .. jj * w]);
    try h.ensureCap(v, @intCast(new_len));
    const tail = v.len - jj;
    const at = ii + other.len;
    if (at > jj) moveElemsBack(v, at, jj, tail) else moveElems(v, at, jj, tail);
    @memcpy(v.data[ii * w .. at * w], other.data[0 .. @as(usize, other.len) * w]);
    v.len = @intCast(new_len);
    // `other`'s elements moved into `v`: free only its storage.
    h.freeShell(other);
    const rets = try ctx.scratch().alloc(Value, 1);
    rets[0] = Value.container(removed);
    return done(&c, rets);
}

/// `object::borrow_uid<T: key>(obj: &T): &UID` (`obj.borrow_field(0)`): a reference to the
/// object's first field, on the VM's own value.
fn borrowUid(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    if (!c.charge(c.p("object_borrow_uid_cost_base"))) return oog(&c);
    const obj = readThrough(args[0]);
    if (obj.tag != .container or obj.cont().len == 0) return ctx.fail(.UNKNOWN_INVARIANT_VIOLATION_ERROR, null);
    const rets = try ctx.scratch().alloc(Value, 1);
    rets[0] = Value.refSlot(&obj.cont().values()[0]);
    return done(&c, rets);
}

/// A deep copy of `t` in `a` (instantiated types point at frame-scoped type arguments).
fn cloneType(a: Allocator, t: *const Type) Allocator.Error!*const Type {
    const out = try a.create(Type);
    out.* = switch (t.*) {
        .vector => |e| .{ .vector = try cloneType(a, e) },
        .ref => |e| .{ .ref = try cloneType(a, e) },
        .mut_ref => |e| .{ .mut_ref = try cloneType(a, e) },
        .datatype => |d| blk: {
            const args = try a.alloc(*const Type, d.args.len);
            for (d.args, args) |x, *o| o.* = try cloneType(a, x);
            break :blk .{ .datatype = .{ .dt = d.dt, .args = args } };
        },
        else => t.*,
    };
    return out;
}

// ---------------------------------------------------------------------------------------------
// Hot natives on VM values. Same charges, in the same order, as src/natives (stdlib.zig,
// sui.zig); proven by move-vm-gas/move-vm-trace like every other native path.

fn fastNative(short: u16, module: []const u8, func: []const u8) ?interp.NativeFn {
    const F = struct { s: u16, m: []const u8, f: []const u8, n: interp.NativeFn };
    const table = [_]F{
        .{ .s = 1, .m = "hash", .f = "sha2_256", .n = fastSha2 },
        .{ .s = 1, .m = "hash", .f = "sha3_256", .n = fastSha3 },
        .{ .s = 2, .m = "hash", .f = "blake2b256", .n = fastBlake2b },
        .{ .s = 2, .m = "hash", .f = "keccak256", .n = fastKeccak },
        .{ .s = 1, .m = "bcs", .f = "to_bytes", .n = fastToBytes },
    };
    inline for (table) |e| if (short == e.s and std.mem.eql(u8, module, e.m) and std.mem.eql(u8, func, e.f)) return e.n;
    return null;
}

/// The bytes of a `vector<u8>` or `&vector<u8>` argument.
fn byteArg(v: Value) []const u8 {
    const c = readThrough(v).cont();
    return c.data[0..c.len];
}

/// Drops a by-value argument (references own nothing).
fn dropArg(ctx: *interp.NativeContext, v: Value) void {
    if (!v.isRef()) ctx.heap().drop(v);
}

fn bytesResult(ctx: *interp.NativeContext, b: []const u8) Allocator.Error![]const Value {
    const c = try ctx.heap().newContainer(.vec_u8, b.len);
    @memcpy(c.data[0..b.len], b);
    const rets = try ctx.scratch().alloc(Value, 1);
    rets[0] = Value.container(c);
    return rets;
}

fn hashLegacy(ctx: *interp.NativeContext, args: []Value, comptime H: type, comptime base: []const u8, comptime per_byte: []const u8, comptime min_len: []const u8) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    const data = byteArg(args[0]);
    defer dropArg(ctx, args[0]);
    if (!c.charge(c.p(base) +| c.p(per_byte) *| @max(@as(u64, data.len), c.p(min_len)))) return oog(&c);
    var out: [32]u8 = undefined;
    H.hash(data, &out);
    return done(&c, try bytesResult(ctx, &out));
}

fn fastSha2(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    return hashLegacy(ctx, args, hash.Sha256, "hash_sha2_256_base_cost", "hash_sha2_256_per_byte_cost", "hash_sha2_256_legacy_min_input_len_cost");
}

fn fastSha3(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    return hashLegacy(ctx, args, hash.Sha3_256, "hash_sha3_256_base_cost", "hash_sha3_256_per_byte_cost", "hash_sha3_256_legacy_min_input_len_cost");
}

fn hashBlocks(ctx: *interp.NativeContext, args: []Value, comptime H: type, comptime base: []const u8, comptime per_byte: []const u8, comptime per_block: []const u8, comptime block: usize) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    defer dropArg(ctx, args[0]);
    if (!c.charge(c.p(base))) return oog(&c);
    const m = byteArg(args[0]);
    const nblocks: u64 = @intCast((m.len + block - 1) / block);
    if (!c.charge(c.p(per_byte) *| m.len +| c.p(per_block) *| nblocks)) return oog(&c);
    var out: [32]u8 = undefined;
    H.hash(m, &out);
    return done(&c, try bytesResult(ctx, &out));
}

fn fastBlake2b(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    return hashBlocks(ctx, args, hash.Blake2b256, "hash_blake2b256_cost_base", "hash_blake2b256_data_cost_per_byte", "hash_blake2b256_data_cost_per_block", 128);
}

fn fastKeccak(ctx: *interp.NativeContext, _: ?*const anyopaque, _: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    return hashBlocks(ctx, args, hash.Keccak256, "hash_keccak256_cost_base", "hash_keccak256_data_cost_per_byte", "hash_keccak256_data_cost_per_block", 136);
}

/// `bcs::to_bytes<T>(v: &T)`: serialized straight from the VM value. A type whose layout Rust
/// cannot build (past the layout limits) fails as the generic native does.
fn fastToBytes(ctx: *interp.NativeContext, _: ?*const anyopaque, ty_args: []const *const Type, args: []Value) (error{Vm} || loader.LoadError)!interp.NativeResult {
    var c = try gasCtx(ctx);
    const t = ty_args[0];
    const scratch = ctx.scratch();
    if (!c.chargeLayoutNodes(try typeLayoutNodes(scratch, t, null))) return oog(&c);
    var z: TypeSize = .{ .lim = Limits.of(ctx.session.cfg) };
    layoutFits(scratch, t, &z) catch |e| switch (e) {
        error.Limit => {
            _ = c.charge(c.p("bcs_failure_cost"));
            return abortWith(&c, abi.NFE_BCS_SERIALIZATION_FAILURE);
        },
        error.OutOfMemory => return error.OutOfMemory,
    };
    if (c.popt("bcs_per_input_abstract_unit_cost")) |per_in| {
        const size = value.size(args[0], .{ .include_vector_size = true, .traverse_references = true });
        if (!c.charge(per_in *| size)) return oog(&c);
    }
    var out: std.ArrayList(u8) = .empty;
    try vm_types.serialize(scratch, t, readThrough(args[0]), &out);
    if (!c.charge(c.p("bcs_per_byte_serialized_cost") *| @max(@as(u64, out.items.len), c.p("bcs_legacy_min_output_size_cost")))) return oog(&c);
    return done(&c, try bytesResult(ctx, out.items));
}

/// Expanded runtime layout node count (`VMDispatchTables::type_size_of(ty).layout_size`):
/// primitive = 1, vector/ref = 1 + inner, struct = 1 + sum(fields), enum = 1 + sum(1 + sum(variant_fields)).
/// Computes through datatype signatures using argument counts. The walk visits a datatype once
/// per use, which nested structs multiply without bound: past WALK_VISITS the count comes from
/// the per-datatype linear forms, as in Rust (`forms`: those known already, null: none kept).
fn typeLayoutNodes(arena: Allocator, t: *const Type, forms: ?*NodeForms) Allocator.Error!u64 {
    var w: NodeWalk = .{ .arena = arena };
    return w.ty(t) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.Many => {
            var f: NodeForms = .{ .arena = arena };
            return (forms orelse &f).ty(t);
        },
    };
}

const NodeWalk = struct {
    arena: Allocator,
    left: u32 = WALK_VISITS,

    const WALK_VISITS = 1024;
    const Error = Allocator.Error || error{Many};

    fn ty(w: *NodeWalk, t: *const Type) Error!u64 {
        return switch (t.*) {
            .bool, .u8, .u16, .u32, .u64, .u128, .u256, .address, .signer => 1,
            .vector, .ref, .mut_ref => |e| 1 +| try w.ty(e),
            .datatype => |d| blk: {
                const arg_counts = try w.arena.alloc(u64, d.args.len);
                for (d.args, arg_counts) |a, *o| o.* = try w.ty(a);
                break :blk try w.datatype(d.dt, arg_counts);
            },
            .param => 1,
        };
    }

    fn datatype(w: *NodeWalk, dt: *const loader.Datatype, arg_counts: []const u64) Error!u64 {
        var acc: u64 = 1;
        if (dt.is_enum) {
            for (dt.variants) |vd| {
                acc +|= 1;
                for (vd.fields) |fd| {
                    var i: usize = 0;
                    acc +|= try w.token(dt.module, fd.signature, &i, arg_counts);
                }
            }
        } else {
            for (dt.fields) |fd| {
                var i: usize = 0;
                acc +|= try w.token(dt.module, fd.signature, &i, arg_counts);
            }
        }
        return acc;
    }

    fn token(w: *NodeWalk, m: *loader.Module, tok: loader.Token, i: *usize, arg_counts: []const u64) Error!u64 {
        if (w.left == 0) return error.Many;
        w.left -= 1;
        const n = tok[i.*];
        i.* += 1;
        if (loader.primType(n.tag) != null) return 1;
        return switch (n.tag) {
            .TypeParameter => if (n.idx < arg_counts.len) arg_counts[n.idx] else 1,
            .Vector, .Reference, .MutableReference => 1 +| try w.token(m, tok, i, arg_counts),
            .Datatype, .DatatypeInstantiation => blk: {
                const dt = m.datatype(n.idx) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    else => return 1,
                };
                const sub = try w.arena.alloc(u64, if (n.tag == .Datatype) 0 else n.arity);
                for (sub) |*s| s.* = try w.token(m, tok, i, arg_counts);
                break :blk try w.datatype(dt, sub);
            },
            else => 1,
        };
    }
};

/// type_size_formulae.rs `LinearForm` of `layout_size`, per datatype: `[0]` the constant, `[1 + k]`
/// the coefficient of parameter `k`. `resolve` is `resolve_size_formulas`: dependencies first, on
/// a stack of its own (the datatypes can nest deeper than the thread's stack).
const NodeForms = struct {
    arena: Allocator,
    forms: std.AutoHashMapUnmanaged(*const loader.Datatype, ?[]const u64) = .empty, // null: being resolved

    fn ty(f: *NodeForms, t: *const Type) Allocator.Error!u64 {
        return switch (t.*) {
            .vector, .ref, .mut_ref => |e| 1 +| try f.ty(e),
            .datatype => |d| blk: {
                try f.resolve(d.dt);
                const form = f.forms.get(d.dt).?.?;
                var n = form[0];
                for (d.args, 1..) |a, k| if (k < form.len and form[k] > 0) {
                    n +|= form[k] *| try f.ty(a);
                };
                break :blk n;
            },
            else => 1,
        };
    }

    fn resolve(f: *NodeForms, root: *const loader.Datatype) Allocator.Error!void {
        if (f.forms.contains(root)) return;
        // never leave a datatype half resolved
        errdefer f.forms = .empty;
        var stack: std.ArrayList(*const loader.Datatype) = .empty;
        defer stack.deinit(f.arena);
        try stack.append(f.arena, root);
        while (stack.getLastOrNull()) |dt| {
            const gop = try f.forms.getOrPut(f.arena, dt);
            if (gop.found_existing) {
                _ = stack.pop();
                if (gop.value_ptr.* != null) continue;
                const form = try f.arena.alloc(u64, 1 + @as(usize, dt.n_type_params));
                @memset(form, 0);
                form[0] = 1;
                if (dt.is_enum) {
                    for (dt.variants) |vd| {
                        form[0] +|= 1;
                        for (vd.fields) |fd| _ = try f.add(dt.module, fd.signature, 0, 1, form);
                    }
                } else for (dt.fields) |fd| {
                    _ = try f.add(dt.module, fd.signature, 0, 1, form);
                }
                try f.forms.put(f.arena, dt, form);
                continue;
            }
            gop.value_ptr.* = null;
            if (dt.is_enum) {
                for (dt.variants) |vd| for (vd.fields) |fd| try f.deps(dt.module, fd.signature, &stack);
            } else for (dt.fields) |fd| try f.deps(dt.module, fd.signature, &stack);
        }
    }

    fn deps(f: *NodeForms, m: *loader.Module, tok: loader.Token, stack: *std.ArrayList(*const loader.Datatype)) Allocator.Error!void {
        for (tok) |n| if (n.tag == .Datatype or n.tag == .DatatypeInstantiation) {
            const dt = (try find(m, n.idx)) orelse continue;
            if (!f.forms.contains(dt)) try stack.append(f.arena, dt);
        };
    }

    fn find(m: *loader.Module, h: u16) Allocator.Error!?*const loader.Datatype {
        return m.datatype(h) catch |e| switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            else => null,
        };
    }

    /// Adds `mult` times the node at `tok[i]` to `form`; returns the index after it.
    fn add(f: *NodeForms, m: *loader.Module, tok: loader.Token, i: usize, mult: u64, form: []u64) Allocator.Error!usize {
        const n = tok[i];
        switch (n.tag) {
            .TypeParameter => form[if (1 + @as(usize, n.idx) < form.len) 1 + @as(usize, n.idx) else 0] +|= mult,
            .Vector, .Reference, .MutableReference => {
                form[0] +|= mult;
                return f.add(m, tok, i + 1, mult, form);
            },
            .Datatype, .DatatypeInstantiation => {
                // a datatype that is missing (or holds itself: never loaded) counts one node
                const sub: []const u64 = if (try find(m, n.idx)) |dt| (f.forms.get(dt) orelse null) orelse &.{1} else &.{1};
                form[0] +|= mult *| sub[0];
                var j = i + 1;
                for (0..if (n.tag == .Datatype) 0 else n.arity) |k| j = try f.add(m, tok, j, if (1 + k < sub.len) mult *| sub[1 + k] else 0, form);
                return j;
            },
            else => form[0] +|= mult,
        }
        return i + 1;
    }
};

/// `layoutImpl`'s limit checks without building the layout (field types go to `a`).
fn layoutFits(a: Allocator, t: *const Type, z: *TypeSize) LayoutError!void {
    try z.enter();
    switch (t.*) {
        .vector => |e| try layoutFits(a, e, z),
        .datatype => |d| {
            try z.check();
            var fl: FieldLimit = .{ .rule = z.lim.field, .args = d.args };
            if (d.dt.is_enum) {
                for (d.dt.variants) |vd| {
                    try z.incrNodes();
                    for (vd.fields) |fd| try layoutFits(a, try fieldType(a, d, fd.signature, &fl), z);
                }
            } else for (d.dt.fields) |fd| try layoutFits(a, try fieldType(a, d, fd.signature, &fl), z);
            try z.check();
        },
        .ref, .mut_ref, .param => return error.Limit,
        else => {},
    }
    try z.check();
    z.depth -= 1;
}

// Package and answers from `zui-truth-move-vm arena layouts` (Mysten `runtime_type_layout` and
// `annotated_type_layout` at protocols 147 and 142), layout.jsonl rows of package 1042. Every
// type is `n1<vector^(a-1)<u8>, vector^(b-1)<u8>>`.
test "type layouts: the 128-node limit on substituted field types, versions 4 and 5" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const hex = "a11ceb0b070000050a0100020202120314120526bb0107e10123088402600ae402330c9703cb010de204020ee4040200000001000300000000000000030002000000000009000200000a030403000000000b05000000030a040a0b01020b0102040f0b0003040d0401010b0003050b01020b00030f030e0b0102010d0b01020e0a0403070a0b01020b00030b0003090209010f0a090009010b010209020a01070a0b00030a0b00030509020900090101060a0f030b01020e0b01020b0102090109010a0a09000b010209010b00030209010a090204010a0a0b01020d0b00030b0003030e010b0102040f0b01020d03090e030305020a0e030e0b00030b00030101020b0003020d040a0a0b0003040301026d30026e300164026e31027830027831027832027833027834026e32026e33026e34a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b20002010201010205040901050a0900060900070b00030a0b000303090109010b0003090109010f0b000309010900090008090100010000000c08014a0700000000000000000000000000000000000000000000000000000000000000014a0700000000000000000000000000000000000000000000000000000000000000010801320700000000000000000000000000000001061204000000000000270001010000000608010801061204000000000000270002010000060c0801080132070000000000000000000000000000000108014a07000000000000000000000000000000000000000000000000000000000000000106120400000000000027000000000100";
    const bytes = try a.alloc(u8, hex.len / 2);
    _ = try std.fmt.hexToBytes(bytes, hex);
    var rt = loader.Runtime.init(gpa, .{});
    defer rt.deinit();
    const me: loader.Address = @splat(0xa7);
    const p = try rt.addPackage(.{
        .version_id = me,
        .original_id = me,
        .version = 1,
        .linkage = &.{.{ me, me }},
        .type_origins = &.{ .{ .module = "m0", .name = "n0", .defining = me }, .{ .module = "m0", .name = "n1", .defining = me } },
        .modules = &.{.{ .name = "m0", .bytes = bytes }},
    });
    try std.testing.expect(p.refused == null);
    const l5: Limits = .of(try .fromProtocol(try protocol.get(147, .mainnet)));
    const l4: Limits = .of(try .fromProtocol(try protocol.get(142, .mainnet)));
    for ([_]struct { usize, usize, bool, bool }{
        .{ 1, 1, true, true },
        .{ 56, 1, true, false }, // each argument's parameter node counts in version 4
        .{ 1, 70, false, false },
        .{ 31, 51, false, false },
    }) |c| {
        var tag: std.ArrayList(u8) = .empty;
        try tag.appendSlice(a, &.{7});
        try tag.appendSlice(a, &me);
        try tag.appendSlice(a, "\x02m0\x02n1\x02");
        try tag.appendNTimes(a, 6, c[0] - 1);
        try tag.append(a, 1);
        try tag.appendNTimes(a, 6, c[1] - 1);
        try tag.append(a, 1);
        const t = try vm_types.fromTagBytes(a, &rt, tag.items);
        for ([2]Limits{ l5, l4 }, [2]bool{ c[2], c[3] }) |lim, want| {
            try std.testing.expectEqual(want, (try layoutLimited(a, t, lim)) != null);
            try std.testing.expectEqual(want, (try annotatedLimited(a, t, lim)) != null);
            var z: TypeSize = .{ .lim = lim };
            try std.testing.expectEqual(want, if (layoutFits(a, t, &z)) |_| true else |_| false);
        }
    }
}

// The edges: Rust allows MAX_TYPE_INSTANTIATION_NODES (128) and refuses 129. Version 5
// (`check_syntactic_limits`) sums the realized type, version 4 (`apply_subst` counts the
// parameter, then `clone_impl` every node of its argument) one more per parameter.
test "FieldLimit counts realized nodes in version 5 and the parameters too in version 4" {
    const u: Type = .u8;
    var vs: [126]Type = undefined;
    for (&vs, 0..) |*v, i| v.* = .{ .vector = if (i == 0) &u else &vs[i - 1] };
    // P<T0, T0>
    const tok: loader.Token = &.{ .{ .tag = .DatatypeInstantiation, .arity = 2 }, .{ .tag = .TypeParameter }, .{ .tag = .TypeParameter } };
    // nodes of T0: 2k + 1 realized, 2k + 3 in version 4
    for ([_]struct { usize, bool, bool }{ .{ 62, true, true }, .{ 63, true, false }, .{ 64, false, false } }) |c| {
        const args = [1]*const Type{&vs[c[0] - 2]};
        for ([2]Limits.FieldRule{ .v5, .v4 }, [2]bool{ c[1], c[2] }) |rule, want| {
            var l: FieldLimit = .{ .rule = rule, .args = &args };
            try std.testing.expectEqual(want, if (l.check(tok)) |_| true else |_| false);
        }
        var none: FieldLimit = .{ .rule = .none, .args = &args };
        try none.check(tok);
    }
}

/// Module `m`: `S0 { 32 x u64 }`, `S<i> { 32 x S<i-1> }` up to `S<levels>`, then
/// `struct P<phantom T, phantom U> { bool }` and `enum E<T> { A, B(vector<T>, S0), C(P<T, T>) }`.
fn nestedModule(a: Allocator, levels: usize) ![]const u8 {
    const ff = @import("move_format").file_format;
    const n = levels + 1;
    const idents = try a.alloc([]const u8, n + 6);
    const handles = try a.alloc(ff.DatatypeHandle, n + 2);
    const structs = try a.alloc(ff.StructDefinition, n + 1);
    const all: ff.AbilitySet = .{ .bits = 0x7 };
    for (structs[0..n], 0..) |*s, i| {
        idents[i] = try std.fmt.allocPrint(a, "S{d}", .{i});
        handles[i] = .{ .module = 0, .name = @intCast(i), .abilities = all, .type_parameters = &.{} };
        const tok = try a.dupe(ff.Node, &.{if (i == 0) .{ .tag = .U64 } else .{ .tag = .Datatype, .idx = @intCast(i - 1) }});
        const fields = try a.alloc(ff.FieldDefinition, 32);
        for (fields) |*f| f.* = .{ .name = @intCast(n), .signature = tok };
        s.* = .{ .struct_handle = @intCast(i), .native = false, .fields = fields };
    }
    idents[n..][0..6].* = .{ "f", "m", "E", "B", "P", "C" };
    handles[n] = .{ .module = 0, .name = @intCast(n + 2), .abilities = all, .type_parameters = try a.dupe(ff.DatatypeTyParameter, &.{.{ .constraints = .EMPTY, .is_phantom = false }}) };
    const ph: ff.DatatypeTyParameter = .{ .constraints = .EMPTY, .is_phantom = true };
    handles[n + 1] = .{ .module = 0, .name = @intCast(n + 4), .abilities = all, .type_parameters = try a.dupe(ff.DatatypeTyParameter, &.{ ph, ph }) };
    structs[n] = .{ .struct_handle = @intCast(n + 1), .native = false, .fields = try a.dupe(ff.FieldDefinition, &.{.{ .name = @intCast(n), .signature = try a.dupe(ff.Node, &.{.{ .tag = .Bool }}) }}) };
    const ptt = try a.dupe(ff.Node, &.{ .{ .tag = .DatatypeInstantiation, .arity = 2, .idx = @intCast(n + 1) }, .{ .tag = .TypeParameter }, .{ .tag = .TypeParameter } });
    const cf = try a.dupe(ff.FieldDefinition, &.{.{ .name = @intCast(n), .signature = ptt }});
    const bf = try a.dupe(ff.FieldDefinition, &.{
        .{ .name = @intCast(n), .signature = try a.dupe(ff.Node, &.{ .{ .tag = .Vector }, .{ .tag = .TypeParameter } }) },
        .{ .name = @intCast(n), .signature = try a.dupe(ff.Node, &.{.{ .tag = .Datatype }}) },
    });
    const m: ff.CompiledModule = .{
        .version = 7,
        .module_handles = &.{.{ .address = 0, .name = @intCast(n + 1) }},
        .identifiers = idents,
        .address_identifiers = &.{@as([32]u8, @splat(0xa7))},
        .datatype_handles = handles,
        .struct_defs = structs,
        .enum_defs = &.{.{ .enum_handle = @intCast(n), .variants = &.{ .{ .variant_name = @intCast(n + 1), .fields = &.{} }, .{ .variant_name = @intCast(n + 3), .fields = bf }, .{ .variant_name = @intCast(n + 5), .fields = cf } } }},
    };
    return @import("move_format").serializer.serializeAlloc(a, &m, 7);
}

/// Adds `nestedModule` to `rt` as package 0xa7...a7.
pub fn addNested(a: Allocator, rt: *loader.Runtime, levels: usize) !void {
    const me: loader.Address = @splat(0xa7);
    const origins = try a.alloc(loader.TypeOrigin, levels + 3);
    for (origins, 0..) |*o, i| o.* = .{ .module = "m", .name = if (i > levels) ([_][]const u8{ "E", "P" })[i - levels - 1] else try std.fmt.allocPrint(a, "S{d}", .{i}), .defining = me };
    const p = try rt.addPackage(.{
        .version_id = me,
        .original_id = me,
        .version = 1,
        .linkage = &.{.{ me, me }},
        .type_origins = origins,
        .modules = &.{.{ .name = "m", .bytes = try nestedModule(a, levels) }},
    });
    try std.testing.expect(p.refused == null);
}

// Nested structs multiply the layout (33 * 32^i nodes here, past u64 at S12): Rust counts with
// per-datatype linear forms (type_size_formulae.rs, saturating) and refuses to build past 512.
test "layout nodes and shapes of types far over the layout limit" {
    const gpa = std.testing.allocator;
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var rt = loader.Runtime.init(gpa, .{});
    defer rt.deinit();
    try addNested(a, &rt, 12);
    const me: loader.Address = @splat(0xa7);
    var s: [13]Type = undefined;
    for (&s, 0..) |*t, i| t.* = .{ .datatype = .{ .dt = try rt.datatypeByDefiningId(&me, "m", try std.fmt.allocPrint(a, "S{d}", .{i})), .args = &.{} } };
    const e = try rt.datatypeByDefiningId(&me, "m", "E");
    const e_s0: Type = .{ .datatype = .{ .dt = e, .args = &.{&s[0]} } };
    const v_e: Type = .{ .vector = &e_s0 };
    const e_e: Type = .{ .datatype = .{ .dt = e, .args = &.{&v_e} } };

    // E<T>: 1 + 1 (A) + 1 (B) + 1 (vector) + T + 33 (S0) + 1 (C) + 2 (P)
    for ([_]struct { *const Type, u64 }{
        .{ &s[0], 33 },
        .{ &s[1], 1057 },
        .{ &e_s0, 73 },
        .{ &e_e, 114 },
        .{ &s[2], 33825 },
        .{ &s[11], 1190112520884487201 },
        .{ &s[12], std.math.maxInt(u64) },
    }) |c| {
        try std.testing.expectEqual(c[1], try typeLayoutNodes(a, c[0], null));
        var f: NodeForms = .{ .arena = a };
        try std.testing.expectEqual(c[1], try f.ty(c[0]));
    }

    const l5: Limits = .of(try .fromProtocol(try protocol.get(147, .mainnet)));
    var tc = TyArgCache.init(gpa);
    defer tc.deinit();
    const big = (try tc.get(&s[12], l5)).?;
    try std.testing.expect(big.layout == null and big.annotated == null and big.traversal() == null);
    try std.testing.expect(tc.bytes() < 1 << 20);
    // the datatypes are resolved once for every type argument that holds them
    try std.testing.expectEqual(@as(usize, 13), tc.node_forms.forms.count());
    const v_big: Type = .{ .vector = &s[11] };
    try std.testing.expectEqual(@as(u64, 1190112520884487202), (try tc.get(&v_big, l5)).?.layout_nodes);
    try std.testing.expectEqual(@as(usize, 13), tc.node_forms.forms.count());
    // 128 nodes, the widest key: a vector of P<P<.., S0>, S0>, 63 deep
    const p = try rt.datatypeByDefiningId(&me, "m", "P");
    var nest: [64]Type = undefined;
    for (&nest, 0..) |*t, i| t.* = .{ .datatype = .{ .dt = p, .args = if (i == 0) &.{ &s[0], &s[0] } else try a.dupe(*const Type, &.{ &nest[i - 1], &s[0] }) } };
    const widest: Type = .{ .vector = &nest[62] };
    try std.testing.expectEqual(@as(u64, 128), typeNodes(&widest));
    const before = (try tc.get(&widest, l5)).?;
    try std.testing.expectEqual(before.tag, (try tc.get(&widest, l5)).?.tag);

    // Over the values of a type, its shape is the full layout.
    const s0: LV = .{ .@"struct" = &@as([32]LV, @splat(.{ .u64 = 7 })) };
    const inner: LV = .{ .variant = .{ .tag = 1, .fields = &.{ .{ .vector = &.{ s0, s0 } }, s0 } } };
    const none: LV = .{ .variant = .{ .tag = 0, .fields = &.{} } };
    const outer: LV = .{ .variant = .{ .tag = 1, .fields = &.{ .{ .vector = &.{ .{ .vector = &.{ none, inner } }, .{ .vector = &.{} } } }, s0 } } };
    const full = (try layoutLimited(a, &e_e, .none)).?;
    for ([_]LV{ outer, none }) |v| {
        const shape = try shapeOf(a, &e_e, &.{&v});
        try std.testing.expect(conforms(full, v) and conforms(shape, v));
        for ([2]bool{ true, false }) |headers| {
            const cfg: abi.SizeConfig = .{ .include_vector_size = headers };
            try std.testing.expectEqual(abi.abstractSize(&v, full, cfg), abi.abstractSize(&v, shape, cfg));
        }
        // a value of another type conforms to neither
        for ([_]LV{ s0, .{ .u64 = 1 }, .{ .vector = &.{} }, .{ .variant = .{ .tag = 3, .fields = &.{} } }, .{ .variant = .{ .tag = 2, .fields = &.{} } }, .{ .variant = .{ .tag = 1, .fields = &.{s0} } } }) |w| {
            try std.testing.expect(!conforms(full, w) and !conforms(try shapeOf(a, &e_e, &.{&w}), w));
        }
    }
    // an empty vector of the widest type
    const v12: Type = .{ .vector = &s[12] };
    const empty: LV = .{ .vector = &.{} };
    try std.testing.expectEqual(@as(u64, 2), abi.abstractSize(&empty, try shapeOf(a, &v12, &.{&empty}), .{ .include_vector_size = true }));
}
