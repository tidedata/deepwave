//! sui.rpc.v2 StateService over the live-state indexes: ListOwnedObjects, ListDynamicFields,
//! ListObjects, GetBalance, BatchGetBalances, ListBalances, GetCoinInfo, following sui-rpc-api
//! 1.86.1 (`grpc/v2/state_service/*.rs`) over the `sui-rpc-store` reader (`reader/indexes.rs`):
//! validation order and messages, page sizes (default 50, clamp 1..1000, 512 KiB of rendered
//! items), filters (filter.zig), cursors (cursor.zig), legacy page tokens (BCS of the node's
//! `LegacyPageToken` structs, so tokens are byte-equal and interchangeable with sui-node's), reads
//! pinned to a checkpoint (window.zig), and the dynamic-field and coin-info loading rules.
const std = @import("std");
const builtin = @import("builtin");
const Allocator = std.mem.Allocator;
const bcs = @import("bcs");
const types = @import("types");
const store = @import("store");
const serve = @import("serve");
const index = @import("root.zig");
const cursor = @import("cursor.zig");
const filter = @import("filter.zig");
const moveparse = @import("moveparse.zig");
const h2 = serve.h2;
const proto = serve.proto;
const svc_mod = serve.service;
const Service = svc_mod.Service;
const typestr = serve.typestr;
const render_object = serve.render_object;
const schema = serve.schema;
const typeparse = @import("typeparse.zig");
const dflayout = @import("dflayout.zig");

const max_page_bytes = 512 * 1024;
/// get_balance.rs `MAX_BATCH_REQUESTS`.
const max_batch = 1000;
/// list_objects.rs `CHUNK_SIZE` and mod.rs `DEFAULT_LIST_OBJECTS_TIMEOUT`.
const stream_chunk = 64;
const stream_timeout_ns: i128 = 60 * std.time.ns_per_s;

/// The hook a Service calls for `/sui.rpc.v2.StateService/<method>`.
pub fn hook(ix: *index.Index) svc_mod.StateHook {
    return .{ .ctx = ix, .call = call, .live = live, .check = check };
}

fn live(ctx: *anyopaque) svc_mod.StateHook.Live {
    const ix: *index.Index = @ptrCast(@alignCast(ctx));
    return .{ .ready = ix.ready.load(.acquire), .checkpoint = ix.liveCheckpoint() };
}

const Method = enum { ListOwnedObjects, ListDynamicFields, ListObjects, GetBalance, BatchGetBalances, ListBalances, GetCoinInfo };

fn call(ctx: *anyopaque, svc: *Service, arena: Allocator, method: []const u8, body: []const u8, rs: *h2.ResponseStream) h2.Status {
    const ix: *index.Index = @ptrCast(@alignCast(ctx));
    const which = std.meta.stringToEnum(Method, method) orelse return .unimplemented;
    if (building(ix, rs)) |st| return st;
    var acc: Access = .{ .ix = ix, .st = svc.store };
    defer acc.release();
    const c: Ctx = .{ .svc = svc, .ix = ix, .arena = arena, .acc = &acc, .rs = rs };
    const res = switch (which) {
        .ListOwnedObjects => listOwnedObjects(c, body),
        .ListDynamicFields => listDynamicFields(c, body),
        .ListObjects => listObjects(c, body),
        .GetBalance => getBalance(c, body),
        .BatchGetBalances => batchGetBalances(c, body),
        .ListBalances => listBalances(c, body),
        .GetCoinInfo => getCoinInfo(c, body),
    };
    res catch |e| {
        if (@errorReturnTrace()) |t| if (std.c.getenv("ZUI_INDEX_DEBUG") != null) std.debug.dumpErrorReturnTrace(t);
        return failed(c, e);
    };
    return .ok;
}

/// Refuses a ListObjects request before its stream starts; null: it is valid.
fn check(ctx: *anyopaque, svc: *Service, arena: Allocator, body: []const u8, rs: *h2.ResponseStream) ?h2.Status {
    const ix: *index.Index = @ptrCast(@alignCast(ctx));
    if (building(ix, rs)) |st| return st;
    var acc: Access = .{ .ix = ix, .st = svc.store };
    defer acc.release();
    const c: Ctx = .{ .svc = svc, .ix = ix, .arena = arena, .acc = &acc, .rs = rs };
    _ = parseListObjects(c, body) catch |e| return failed(c, e);
    return null;
}

/// Fast start: the index is still being built from the restored live set.
fn building(ix: *const index.Index, rs: *h2.ResponseStream) ?h2.Status {
    if (ix.ready.load(.acquire)) return null;
    rs.setMessage("rpc indexes are being built");
    return .unavailable;
}

fn failed(c: Ctx, e: anyerror) h2.Status {
    return switch (e) {
        error.Refused => c.acc.refused,
        error.Deadline => {
            c.rs.setMessage("list_objects request deadline exceeded");
            return svc_mod.withDetails(c.arena, c.rs, .deadline_exceeded);
        },
        error.Cancelled => {
            c.rs.setMessage("request cancelled");
            return .cancelled;
        },
        else => svc_mod.fail(c.arena, c.rs, e),
    };
}

const Ctx = struct {
    svc: *Service,
    ix: *index.Index,
    arena: Allocator,
    acc: *Access,
    rs: *h2.ResponseStream,

    fn snap(c: Ctx) *const store.Snapshot {
        return c.acc.snapshot();
    }

    /// `json`/`display` for loaded objects, as sui-node's `render_object_to_proto` in
    /// list_owned_objects.rs and list_dynamic_fields.rs: packages from the request's snapshot,
    /// each value its own `max_json_move_value_size`.
    fn renderCtx(c: Ctx) !*const render_object.Ctx {
        const src = try c.arena.create(svc_mod.ObjSource);
        src.* = .{ .snap = c.snap() };
        return svc_mod.renderCtx(c.svc, c.arena, src);
    }

    fn bad(c: Ctx, field: []const u8, description: []const u8) anyerror {
        return svc_mod.badField(c.arena, c.rs, field, description, .field_invalid);
    }
    fn missing(c: Ctx, field: []const u8, description: []const u8) anyerror {
        return svc_mod.badField(c.arena, c.rs, field, description, .field_missing);
    }
    /// The reply to an error of cursor.zig or filter.zig.
    fn violated(c: Ctx, e: anyerror, v: *const cursor.Violation) anyerror {
        if (e != error.Violation) return e;
        return svc_mod.badField(c.arena, c.rs, v.field, v.description, if (v.missing) .field_missing else .field_invalid);
    }

    /// A reply with an `ErrorInfo` detail.
    fn refuse(c: Ctx, code: h2.Status, reason: []const u8, metadata: []const [2][]const u8, comptime text: []const u8, args: anytype) anyerror {
        const msg = try std.fmt.allocPrint(c.arena, text, args);
        c.acc.refused = svc_mod.refuse(c.arena, c.rs, code, reason, msg, metadata);
        return error.Refused;
    }
    fn notReady(c: Ctx, cause: []const u8, comptime text: []const u8, args: anytype) anyerror {
        return c.refuse(.unavailable, "NOT_READY", &.{.{ "cause", cause }}, text, args);
    }
    /// `below_serving_floor`.
    fn belowFloor(c: Ctx, floor: u64) anyerror {
        return c.refuse(.out_of_range, "BELOW_EARLIEST_AVAILABLE", &.{.{ "lowestAvailableCheckpoint", try std.fmt.allocPrint(c.arena, "{d}", .{floor}) }}, "requested data below earliest available; lowest available checkpoint is {d}", .{floor});
    }
    /// `above_latest_available`.
    fn aboveLatest(c: Ctx, bound: []const u8, requested: u64, hi_exclusive: u64) anyerror {
        const md: []const [2][]const u8 = &.{
            .{ "bound", bound },
            .{ "requestedCheckpoint", try std.fmt.allocPrint(c.arena, "{d}", .{requested}) },
            .{ "firstUnavailableCheckpoint", try std.fmt.allocPrint(c.arena, "{d}", .{hi_exclusive}) },
        };
        const at = if (std.mem.eql(u8, bound, "cursor")) " at checkpoint" else "";
        return c.refuse(.out_of_range, "ABOVE_LATEST_AVAILABLE", md, "requested data above latest available; {s} is{s} {d}, and only checkpoints below {d} are available", .{ bound, at, requested, hi_exclusive });
    }
};

/// One request's view of the index and the store. The index lock is held shared only while index
/// rows are copied into the request arena (`lock`/`unlock` around a few map and iterator steps),
/// never across store reads, layout resolution or rendering, so a checkpoint's `applyChanges`
/// waits at most for a copy. The store snapshot is taken the first time the lock is held: the
/// index only publishes a checkpoint after the store committed it (feed.zig), so the snapshot is
/// at least as new as every row copied under that first lock, and each row's (id, version) reads
/// (sui-node: the rpc-store index trails the object store, `get_object_by_key` reads history).
const Access = struct {
    ix: *index.Index,
    st: *store.Store,
    snap: ?store.Snapshot = null,
    /// The window's hold on a pinned checkpoint.
    slot: ?u8 = null,
    /// The status that goes with error.Refused.
    refused: h2.Status = .internal,

    fn lock(p: *Access) void {
        p.ix.lock.lockShared();
        if (p.snap == null) p.snap = p.st.snapshot();
    }
    fn unlock(p: *Access) void {
        p.ix.lock.unlockShared();
    }
    fn snapshot(p: *Access) *const store.Snapshot {
        if (p.snap == null) {
            p.lock();
            p.unlock();
        }
        return &p.snap.?;
    }
    fn release(p: *Access) void {
        if (p.slot) |s| p.ix.window.unpin(s);
        if (p.snap) |*sn| sn.release();
    }
};

// ============================================================================ pinned reads

/// checkpoint.rs `PinnedStateRead`: the checkpoint a call reads the index at, and who chose it.
const View = struct {
    /// Null: the current state, unpinned.
    at: ?u64 = null,
    source: cursor.Pin = .latest,

    /// `check_object_floor`: refuses a pinned read below the checkpoints whose objects are kept.
    fn checkFloor(v: View, c: Ctx) !void {
        const k = v.at orelse return;
        const floor = objectFloor(c);
        if (k >= floor) return;
        if (v.source == .latest) return c.notReady("pruning_race", "checkpoint {d} fell below the object pruning floor ({d})", .{ k, floor });
        c.acc.lock();
        const lo = if (c.ix.checkpoint) |hi| c.ix.window.lowest(hi) else 0;
        c.acc.unlock();
        return c.belowFloor(@max(lo, floor));
    }

    /// `missing_object_error`: a pinned read never skips a row whose object is gone.
    fn missingObject(v: View, c: Ctx, id: *const [32]u8, version: u64) anyerror {
        try v.checkFloor(c);
        return c.notReady("pruning_race", "indexed object {s} at version {d} is missing for checkpoint {d}", .{ try addrString(c.arena, id), version, v.at.? });
    }
};

/// `object_pruning_floor`: the lowest checkpoint whose live object versions are all still stored.
fn objectFloor(c: Ctx) u64 {
    return svc_mod.lowestOf(c.svc) -| 1;
}

/// `resolve_pinned` (null: an unpinned read). The checkpoint stays readable until the call ends.
fn resolve(c: Ctx, pin: ?cursor.Pin, loads_objects: bool) !View {
    const p = pin orelse return .{};
    const w = &c.ix.window;
    if (!w.enabled()) return c.refuse(.unimplemented, "NOT_SERVED_HERE", &.{.{ "cause", "disabled_by_config" }}, "checkpoint-pinned state reads are disabled on this server", .{});
    const Held = struct { lo: u64, hi: u64, at: ?u64 };
    const held: ?Held = blk: {
        c.acc.lock();
        defer c.acc.unlock();
        const hi = c.ix.checkpoint orelse break :blk null;
        const k = p.checkpoint() orelse hi;
        const ok = w.holds(k, hi);
        if (ok) c.acc.slot = w.pin(k);
        break :blk .{ .lo = w.lowest(hi), .hi = hi, .at = if (ok) k else null };
    };
    const empty = "rpc index is empty";
    const s = held orelse return c.notReady("index_empty", empty, .{});
    if (s.at) |k| {
        const v: View = .{ .at = k, .source = p };
        if (loads_objects) try v.checkFloor(c);
        return v;
    }
    const k = p.checkpoint() orelse return c.notReady("index_empty", empty, .{});
    const lo = if (loads_objects) @max(s.lo, objectFloor(c)) else s.lo;
    if (k < lo) return c.belowFloor(lo);
    if (k > s.hi) return c.aboveLatest(p.bound(), k, s.hi +| 1);
    return notHeld(c, k, s.lo, s.hi);
}

fn notHeld(c: Ctx, k: u64, lo: u64, hi: u64) anyerror {
    return c.notReady("checkpoint_unavailable", "checkpoint {d} is within the retained checkpoint range ({d}..={d}) but is not servable on this replica", .{ k, lo, hi });
}

// ============================================================================ rows and pages

/// Test hook: called for every row the page loops visit, where they read the store (the index
/// lock must be free there).
pub var test_on_row: ?*const fn (ix: *index.Index) void = null;
fn onRow(ix: *index.Index) void {
    if (builtin.is_test) if (test_on_row) |h| h(ix);
}

/// The rows of one listing, copied out of the index under the lock `chunk` at a time. Rows are
/// kept for the whole request, so the repeated render passes of `respond` read the same rows. A
/// refill (only when rows were skipped) resumes after the last row seen.
const Rows = struct {
    c: Ctx,
    prefix: []const u8,
    /// Key suffixes below `prefix`.
    ranges: filter.Ranges,
    back: bool = false,
    at_checkpoint: ?u64 = null,
    chunk: usize,
    /// Balance rows: leave out those that read as zero (reader/balance.rs `balance_iter`).
    nonzero: bool = false,
    rows: std.ArrayList(Row) = .empty,
    last: std.ArrayList(u8) = .empty,
    started: bool = false,
    end: bool = false,

    const Row = struct {
        key: []const u8,
        val: index.lsm.Val,

        fn version(r: *const Row) u64 {
            return r.val.version();
        }
    };
    /// Rows looked at under one hold of the lock, and those passed over in a row before it ends:
    /// an owner that was busy since the checkpoint has a row for every object it had after it.
    const max_seen = 8192;
    const max_gone = 4096;

    fn fill(r: *Rows) !void {
        const a = r.c.arena;
        const left = if (!r.started) r.ranges else if (r.back) try filter.restrict(a, r.ranges, null, r.last.items) else try filter.restrict(a, r.ranges, .{ .key = r.last.items, .inclusive = false }, null);
        try r.rows.ensureUnusedCapacity(a, r.chunk);
        // A scan has a source per undo block and a block buffer per table: one request makes up to
        // a thousand scans (a child lookup per dynamic object field), so they are not kept.
        var scan_arena = std.heap.ArenaAllocator.init(r.c.svc.gpa);
        defer scan_arena.deinit();
        const lost: ?[2]u64 = blk: {
            r.c.acc.lock();
            defer r.c.acc.unlock();
            const ix = r.c.ix;
            if (r.at_checkpoint) |k| {
                const hi = ix.checkpoint orelse break :blk .{ 0, 0 };
                if (!ix.window.readable(k, hi)) break :blk .{ ix.window.lowest(hi), hi };
            }
            var it = try ix.scan(scan_arena.allocator(), r.prefix, left, .{ .at = r.at_checkpoint, .back = r.back, .rest = max_gone });
            var got: usize = 0;
            var seen: usize = 0;
            while (got < r.chunk and seen < max_seen) : (seen += 1) {
                const e = (try it.next()) orelse {
                    r.end = true;
                    return;
                };
                r.started = true;
                r.last.clearRetainingCapacity();
                try r.last.appendSlice(a, e.key);
                if (e.val.empty()) return; // `max_gone`
                if (r.nonzero) {
                    const p = e.val.pair();
                    if (p[0] <= 0 and p[1] <= 0) continue;
                }
                r.rows.appendAssumeCapacity(.{ .key = try a.dupe(u8, e.key), .val = e.val });
                got += 1;
            }
            return;
        };
        return notHeld(r.c, r.at_checkpoint.?, lost.?[0], lost.?[1]);
    }

    fn at(r: *Rows, i: usize) !?Row {
        while (i >= r.rows.items.len) {
            if (r.end) return null;
            try r.fill();
        }
        return r.rows.items[i];
    }
};

/// First output buffer of a page of `n` items of about `per` bytes each (one render pass for
/// typical pages; `respond` doubles it when an item is larger).
fn pageHint(n: usize, per: usize) usize {
    return @min(n * per + 1024, max_page_bytes + (256 << 10));
}

/// Grows the output buffer until `render` fits, then sends it.
fn respond(c: Ctx, hint: usize, ctx: anytype, comptime render: anytype) !void {
    var cap: usize = @max(hint, 4096);
    while (true) : (cap *= 2) {
        const buf = try c.arena.alloc(u8, cap);
        var w = proto.Writer.init(buf);
        render(ctx, &w) catch |e| {
            if (e == error.NoSpace) continue;
            return e;
        };
        return c.rs.message(w.bytesWritten());
    }
}

/// A unary List* reply `{ items = 1, next_page_token = 2, cursors = 3, end = 4 }`. `Item` has
/// `hint` (bytes), `capped` (whether `MAX_PAGE_SIZE_BYTES` ends a page), `write` (one item's
/// body; false: the row is skipped) and `legacy` (the page token that resumes at a row).
fn Page(comptime Item: type) type {
    return struct {
        c: Ctx,
        rows: *Rows,
        paging: *const cursor.Paging,
        scope: *const cursor.Scope,
        view: View,
        loads_objects: bool,
        item: Item,

        fn render(s: @This(), w: *proto.Writer) !void {
            @setEvalBranchQuota(20000);
            const a = s.c.arena;
            var cursors: std.ArrayList([]const u8) = .empty;
            var i: usize = 0;
            var count: usize = 0;
            var size: usize = 0;
            var full = false;
            var last: []const u8 = "";
            while (!full) {
                const e = (try s.rows.at(i)) orelse break;
                i += 1;
                onRow(s.c.ix);
                const save = w.len;
                const mark = try w.begin(1, Item.hint);
                const start = w.len;
                if (!try s.item.write(a, w, &e)) {
                    w.len = save;
                    continue;
                }
                size += w.len - start;
                try w.end(mark);
                count += 1;
                last = e.key;
                if (s.paging.exhausted != null) {
                    const cur = try cursor.encode(a, s.scope, s.view.at.?, e.key);
                    size += cur.len;
                    try cursors.append(a, cur);
                }
                full = count >= s.paging.limit or (Item.capped and size >= max_page_bytes);
            }
            const next = if (full and s.paging.exhausted == null) try s.rows.at(i) else null;
            // pruning that raced with the reads
            if (s.loads_objects) try s.view.checkFloor(s.c);
            if (next) |nx| try w.bytes(2, if (s.view.at) |k| try cursor.encode(a, s.scope, k, last) else try s.item.legacy(a, &nx));
            if (s.paging.exhausted) |why| {
                for (cursors.items) |cur| try w.bytes(3, cur);
                try writeEnd(w, 4, if (full) .item_limit else why);
            }
        }
    };
}

/// `QueryEnd { reason = 1 }`.
fn writeEnd(w: *proto.Writer, field: u32, why: cursor.EndReason) !void {
    const mark = try w.begin(field, 2);
    try w.uint(1, @intFromEnum(why));
    try w.end(mark);
}

/// Answers a unary List* call: resolves the checkpoint, then reads, renders and sends one page.
fn list(c: Ctx, rows: *Rows, paging: *const cursor.Paging, scope: *const cursor.Scope, view: View, loads_objects: bool, item: anytype) !void {
    const Item = @TypeOf(item);
    rows.ranges = try filter.restrict(c.arena, rows.ranges, paging.lower, paging.upper);
    rows.back = paging.descending;
    rows.at_checkpoint = view.at;
    rows.chunk = paging.limit + 1;
    try respond(c, pageHint(paging.limit, Item.hint), Page(Item){ .c = c, .rows = rows, .paging = paging, .scope = scope, .view = view, .loads_objects = loads_objects, .item = item }, Page(Item).render);
}

/// The paging fields every unary List* request has.
const PageFields = struct {
    page_size: ?u64 = null,
    token: ?[]const u8 = null,
    options: ?cursor.RawOptions = null,
    at_checkpoint: ?u64 = null,

    fn addOptions(p: *PageFields, data: []const u8) !void {
        if (p.options == null) p.options = .{};
        try p.options.?.merge(data);
    }

    /// `options` or the legacy fields. `legacy` is the row of a token `legacy_rows` reads.
    fn parse(p: *const PageFields, c: Ctx, scope: *const cursor.Scope, legacy: ?[]const u8) !cursor.Paging {
        var v: cursor.Violation = .{};
        if (p.options) |*o| {
            cursor.rejectLegacy(p.page_size, p.token, &v) catch |e| return c.violated(e, &v);
            return cursor.parseOptions(c.arena, o, p.at_checkpoint, scope, &v) catch |e| return c.violated(e, &v);
        }
        return cursor.parsePage(c.arena, p.page_size, p.token, p.at_checkpoint, legacy, scope, &v) catch |e| return c.violated(e, &v);
    }
    /// The page token, when it can be a legacy one.
    fn legacyToken(p: *const PageFields) ?[]const u8 {
        if (p.options != null) return null;
        const t = p.token orelse return null;
        return if (t.len <= cursor.max_bytes) t else null;
    }
};

fn addrString(arena: Allocator, a: *const [32]u8) ![]const u8 {
    const buf = try arena.alloc(u8, 66);
    var o: typestr.Out = .{ .buf = buf };
    try o.address(a);
    return o.str();
}

/// `to_canonical_string(true)` of a StructTag in BCS form.
fn structTagString(arena: Allocator, ty_bcs: []const u8) ![]const u8 {
    const t = try bcs.decode(types.StructTag, arena, ty_bcs);
    return canonical(arena, .{ .@"struct" = t });
}

fn canonical(arena: Allocator, t: types.TypeTag) ![]const u8 {
    var cap: usize = 256;
    while (true) : (cap *= 4) {
        const buf = try arena.alloc(u8, cap);
        var o: typestr.Out = .{ .buf = buf };
        typestr.typeTag(&o, t) catch continue;
        return o.str();
    }
}

/// sui-sdk-types Display of a TypeTag: like the canonical form but `, ` between type arguments.
fn sdkDisplay(arena: Allocator, t: types.TypeTag) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try sdkInto(arena, &out, t);
    return out.items;
}
fn sdkInto(arena: Allocator, out: *std.ArrayList(u8), t: types.TypeTag) !void {
    switch (t) {
        .vector => |inner| {
            try out.appendSlice(arena, "vector<");
            try sdkInto(arena, out, inner.*);
            try out.append(arena, '>');
        },
        .@"struct" => |s| {
            try out.appendSlice(arena, try addrString(arena, &s.address.@"0"));
            try out.print(arena, "::{s}::{s}", .{ s.module.@"0", s.name.@"0" });
            if (s.type_args.len > 0) {
                try out.append(arena, '<');
                for (s.type_args, 0..) |a, i| {
                    if (i > 0) try out.appendSlice(arena, ", ");
                    try sdkInto(arena, out, a);
                }
                try out.append(arena, '>');
            }
        },
        else => try out.appendSlice(arena, try canonical(arena, t)),
    }
}

// ============================================================================ ListOwnedObjects

/// Whether an `Object` mask asks for what needs packages (`json`, `display`).
fn wantsRender(m: serve.mask.Mask) bool {
    return m.contains("json") or m.contains("display");
}

/// `should_load_object`.
fn loadsObject(m: serve.mask.Mask) bool {
    @setEvalBranchQuota(20000);
    return m.contains("bcs") or m.contains("digest") or m.contains("owner") or m.contains("has_public_transfer") or
        m.contains("contents") or m.contains("previous_transaction") or m.contains("storage_rebate") or m.contains("json") or m.contains("display");
}

const invalid_owner = "invalid owner: Unable to parse Address (must be hex string of length 32)";

const Owner = struct { kind: cursor.OwnerKind, id: ?[32]u8 };

/// `parse_owner`.
fn parseOwner(c: Ctx, kind: ?i32, text: ?[]const u8) !Owner {
    const k: cursor.OwnerKind = switch (kind orelse 1) {
        1 => .address,
        2 => .object,
        3 => .shared,
        4 => .immutable,
        else => return c.bad("owner_kind", "owner_kind must be one of ADDRESS, OBJECT, SHARED, or IMMUTABLE"),
    };
    switch (k) {
        .shared => if (text != null) return c.bad("owner", "owner must be unset when owner_kind is SHARED"),
        .immutable => if (text != null) return c.bad("owner", "owner must be unset when owner_kind is IMMUTABLE"),
        else => return .{ .kind = k, .id = svc_mod.parseObjectId(text orelse return c.missing("owner", "")) orelse return c.bad("owner", invalid_owner) },
    }
    return .{ .kind = k, .id = null };
}

/// The rows of an owner's objects. The owner index holds no shared and no immutable objects
/// (sui-node reads them from its by-owner table too, which has rows of every object).
fn ownedRows(c: Ctx, o: *const Owner, ranges: filter.Ranges) !Rows {
    const kind: index.Kind = switch (o.kind) {
        .address => .address,
        .object => .object,
        else => return notIndexed(c),
    };
    return .{ .c = c, .prefix = try c.arena.dupe(u8, &index.Index.ownedPrefix(kind, &o.id.?)), .ranges = ranges, .chunk = 0 };
}

fn notIndexed(c: Ctx) anyerror {
    return c.refuse(.unimplemented, "NOT_SERVED_HERE", &.{.{ "cause", "disabled_by_config" }}, "listings of shared objects, of immutable objects and of all objects of a type are not indexed on this server", .{});
}

/// One object of a listing: ListOwnedObjects `objects`, ListObjects `object`.
const ObjectItem = struct {
    c: Ctx,
    view: View,
    m: serve.mask.Mask,
    load: bool,
    rctx: ?*const render_object.Ctx,
    owner: ?[32]u8,
    /// `LegacyPageToken.object_type`: bcs(StructTag) of an `object_type` that names a full type.
    legacy_type: ?[]const u8 = null,

    const hint = 256;
    const capped = true;

    fn init(c: Ctx, view: View, m: serve.mask.Mask, owner: ?[32]u8) !ObjectItem {
        return .{ .c = c, .view = view, .m = m, .load = loadsObject(m), .rctx = if (wantsRender(m)) try c.renderCtx() else null, .owner = owner };
    }

    fn write(s: *const ObjectItem, a: Allocator, w: *proto.Writer, e: *const Rows.Row) !bool {
        @setEvalBranchQuota(20000);
        const row = try index.splitOwnerSuffix(e.key);
        if (s.load) {
            const raw = s.c.snap().objectAt(row.id, e.version()) orelse
                return if (s.view.at == null) false else s.view.missingObject(s.c, row.id, e.version());
            try render_object.writeObjectCtx(a, w, s.m, raw, s.rctx);
            return true;
        }
        if (s.m.contains("object_id")) try render_object.addrStr(w, 2, row.id);
        if (s.m.contains("version")) try w.uint(3, e.version());
        if (s.m.contains("object_type")) try w.string(6, try structTagString(a, row.ty_bcs));
        if (s.m.contains("balance")) if (row.balance) |b| try w.uint(101, b);
        return true;
    }

    fn legacy(s: *const ObjectItem, a: Allocator, e: *const Rows.Row) ![]const u8 {
        return encodeOwnedToken(a, &s.owner.?, s.legacy_type, try index.splitOwnerSuffix(e.key), e.version());
    }
};

const object_mask_default = "object_id,version,object_type";

fn listOwnedObjects(c: Ctx, body: []const u8) !void {
    var owner_text: ?[]const u8 = null;
    var owner_kind: ?i32 = null;
    var type_text: ?[]const u8 = null;
    var filter_parts: std.ArrayList([]const u8) = .empty;
    var mask_field: svc_mod.MaskField = .{};
    var pf: PageFields = .{};
    const a = c.arena;
    var r = proto.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => owner_text = try proto.Reader.stringOf(f),
        2 => pf.page_size = try proto.Reader.varintOf(f),
        3 => pf.token = try proto.Reader.bytesOf(f),
        4 => try mask_field.add(a, try proto.Reader.bytesOf(f)),
        5 => type_text = try proto.Reader.stringOf(f),
        6 => try filter_parts.append(a, try proto.Reader.bytesOf(f)),
        7 => try pf.addOptions(try proto.Reader.bytesOf(f)),
        8 => pf.at_checkpoint = try proto.Reader.varintOf(f),
        9 => owner_kind = enumOf(try proto.Reader.varintOf(f)),
        else => {},
    };
    const owner = try parseOwner(c, owner_kind, owner_text);
    const pattern: ?filter.Pattern = if (type_text) |text| try objectType(c, text) else null;
    const ranges = if (pattern) |p| blk: {
        if (filter_parts.items.len > 0) return c.bad("filter", "set at most one of `object_type` and `filter`");
        break :blk try filter.prefixRange(a, p.prefix);
    } else if (filter_parts.items.len > 0) try objectFilter(c, filter_parts.items) else filter.everything;
    var mk = try svc_mod.parseMask(a, c.rs, &mask_field, object_mask_default, comptime schema.index("Object"));

    if (owner.kind != .address and pf.options == null and pf.at_checkpoint == null and pf.token == null)
        return c.bad("owner_kind", "owner_kind other than ADDRESS requires options or at_checkpoint");
    const scope: cursor.Scope = .{ .listing = .owned_objects, .kind = owner.kind, .owner = owner.id, .mismatch = "cursor does not match this ListOwnedObjects owner" };
    const legacy_type: ?[]const u8 = if (pattern) |p| p.tag else null;
    const legacy: ?[]const u8 = blk: {
        if (owner.kind != .address) break :blk null;
        const t = decodeOwnedToken(pf.legacyToken() orelse break :blk null) catch break :blk null;
        const same_type = if (legacy_type) |x| (t.object_type != null and std.mem.eql(u8, x, t.object_type.?)) else t.object_type == null;
        if (!std.mem.eql(u8, &t.owner, &owner.id.?) or !same_type) break :blk null;
        break :blk try index.ownerSuffix(a, t.ty_bcs, t.balance, &t.id);
    };
    const paging = try pf.parse(c, &scope, legacy);
    const view = try resolve(c, paging.pin, true);
    var rows = try ownedRows(c, &owner, ranges);
    var item = try ObjectItem.init(c, view, mk.m(), owner.id);
    item.legacy_type = legacy_type;
    try list(c, &rows, &paging, &scope, view, true, item);
}

/// prost reads an enum as the low 32 bits of its varint.
fn enumOf(v: u64) i32 {
    return @bitCast(@as(u32, @truncate(v)));
}

/// `StructTypePattern::from_str` of `object_type`.
fn objectType(c: Ctx, text: []const u8) !filter.Pattern {
    var p: moveparse.Parser = .{ .arena = c.arena };
    return filter.structPattern(&p, text) catch |e| {
        if (e != error.Invalid) return e;
        return c.bad("object_type", try std.fmt.allocPrint(c.arena, "invalid object_type: {s}", .{try filter.truncateEcho(c.arena, p.err)}));
    };
}

fn objectFilter(c: Ctx, parts: []const []const u8) !filter.Ranges {
    var v: cursor.Violation = .{};
    return filter.objectRanges(c.arena, parts, &v) catch |e| return c.violated(e, &v);
}

const OwnedToken = struct { owner: [32]u8, object_type: ?[]const u8, ty_bcs: []const u8, balance: ?u64, id: [32]u8, version: u64 };

/// LegacyPageToken { owner: Address, object_type: Option<StructTag>, inner: OwnedObjectInfo }.
fn decodeOwnedToken(tb: []const u8) !OwnedToken {
    var r = bcs.Reader.init(tb);
    var t: OwnedToken = undefined;
    t.owner = (try r.bytes(32))[0..32].*;
    switch (try r.int(u8)) {
        0 => t.object_type = null,
        1 => {
            const s = r.pos();
            try bcs.skip(types.StructTag, &r);
            t.object_type = tb[s..r.pos()];
        },
        else => return error.InvalidValue,
    }
    _ = try r.bytes(32); // inner.owner
    const s = r.pos();
    try bcs.skip(types.StructTag, &r);
    t.ty_bcs = tb[s..r.pos()];
    switch (try r.int(u8)) {
        0 => t.balance = null,
        1 => t.balance = try r.int(u64),
        else => return error.InvalidValue,
    }
    t.id = (try r.bytes(32))[0..32].*;
    t.version = try r.int(u64);
    try r.finish();
    return t;
}

fn encodeOwnedToken(arena: Allocator, owner: *const [32]u8, object_type: ?[]const u8, row: index.OwnerRow, version: u64) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(arena, owner);
    if (object_type) |t| {
        try out.append(arena, 1);
        try out.appendSlice(arena, t);
    } else try out.append(arena, 0);
    try out.appendSlice(arena, owner);
    try out.appendSlice(arena, row.ty_bcs);
    if (row.balance) |b| {
        try out.append(arena, 1);
        try out.appendSlice(arena, std.mem.asBytes(&std.mem.nativeToLittle(u64, b)));
    } else try out.append(arena, 0);
    try out.appendSlice(arena, row.id);
    try out.appendSlice(arena, std.mem.asBytes(&std.mem.nativeToLittle(u64, version)));
    return out.items;
}

// ============================================================================ ListObjects

const ObjectsRequest = struct {
    /// Null: every object, by type.
    owner: ?Owner,
    ranges: filter.Ranges,
    mk: svc_mod.Mask,
    scope: cursor.Scope,
    paging: cursor.Paging,
};

/// The part of list_objects.rs that runs before its stream starts.
fn parseListObjects(c: Ctx, body: []const u8) !ObjectsRequest {
    const a = c.arena;
    var owner_text: ?[]const u8 = null;
    var owner_kind: ?i32 = null;
    var filter_parts: std.ArrayList([]const u8) = .empty;
    var mask_field: svc_mod.MaskField = .{};
    var options: cursor.RawOptions = .{};
    var at_checkpoint: ?u64 = null;
    var r = proto.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => try filter_parts.append(a, try proto.Reader.bytesOf(f)),
        2 => try mask_field.add(a, try proto.Reader.bytesOf(f)),
        3 => try options.merge(try proto.Reader.bytesOf(f)),
        4 => at_checkpoint = try proto.Reader.varintOf(f),
        5 => owner_text = try proto.Reader.stringOf(f),
        6 => owner_kind = enumOf(try proto.Reader.varintOf(f)),
        else => {},
    };
    const owner: ?Owner = if (owner_kind == null and owner_text == null) null else try parseOwner(c, owner_kind, owner_text);
    const ranges = if (filter_parts.items.len > 0) try objectFilter(c, filter_parts.items) else filter.everything;
    const mk = try svc_mod.parseMask(a, c.rs, &mask_field, object_mask_default, comptime schema.index("Object"));
    const scope: cursor.Scope = .{
        .listing = .objects,
        .kind = if (owner) |o| o.kind else .none,
        .owner = if (owner) |o| o.id else null,
        .mismatch = if (owner == null) "cursor does not match ListObjects" else "cursor does not match this ListObjects owner",
    };
    var v: cursor.Violation = .{};
    const paging = cursor.parseOptions(a, &options, at_checkpoint, &scope, &v) catch |e| return c.violated(e, &v);
    return .{ .owner = owner, .ranges = ranges, .mk = mk, .scope = scope, .paging = paging };
}

/// `list_objects`: one frame per object, read and checked `stream_chunk` at a time. The last
/// object's frame carries `end` when the limit ends the stream; otherwise a frame of its own does.
fn listObjects(c: Ctx, body: []const u8) !void {
    const deadline = nowNs() + stream_timeout_ns;
    serve.lh_service.setDeadline(c.rs, deadline);
    const q = try parseListObjects(c, body);
    const view = try resolve(c, q.paging.pin, true);
    const owner = q.owner orelse return notIndexed(c);
    var rows = try ownedRows(c, &owner, try filter.restrict(c.arena, q.ranges, q.paging.lower, q.paging.upper));
    rows.back = q.paging.descending;
    rows.at_checkpoint = view.at;
    rows.chunk = @min(stream_chunk, q.paging.limit);
    const item = try ObjectItem.init(c, view, q.mk.m(), owner.id);

    var chunk_state = std.heap.ArenaAllocator.init(c.svc.gpa);
    defer chunk_state.deinit();
    var sent: usize = 0;
    while (sent < q.paging.limit) {
        if (nowNs() > deadline) return error.Deadline;
        if (c.rs.cancelled()) return error.Cancelled;
        _ = chunk_state.reset(.{ .retain_with_limit = 1 << 20 });
        const a = chunk_state.allocator();
        var frames: [stream_chunk][]const u8 = undefined;
        var n: usize = 0;
        while (n < frames.len and sent + n < q.paging.limit) : (n += 1) {
            const e = (try rows.at(sent + n)) orelse break;
            onRow(c.ix);
            frames[n] = try objectFrame(a, &item, &q.scope, view.at.?, &e, sent + n + 1 == q.paging.limit);
        }
        try view.checkFloor(c);
        for (frames[0..n]) |f| try c.rs.message(f);
        sent += n;
        if (n == 0) {
            var buf: [32]u8 = undefined;
            var w = proto.Writer.init(&buf);
            try writeEnd(&w, 3, q.paging.exhausted.?);
            return c.rs.message(w.bytesWritten());
        }
    }
}

/// `ListObjectsResponse { object = 1, cursor = 2, end = 3 }`.
fn objectFrame(a: Allocator, item: *const ObjectItem, scope: *const cursor.Scope, checkpoint: u64, e: *const Rows.Row, limit_reached: bool) ![]const u8 {
    const cur = try cursor.encode(a, scope, checkpoint, e.key);
    var cap: usize = 4096;
    while (true) {
        var w = proto.Writer.init(try a.alloc(u8, cap));
        const body = struct {
            fn f(w2: *proto.Writer, a2: Allocator, it: *const ObjectItem, row: *const Rows.Row, cb: []const u8, last: bool) !void {
                const mark = try w2.begin(1, ObjectItem.hint);
                if (!try it.write(a2, w2, row)) return error.Internal;
                try w2.end(mark);
                try w2.bytes(2, cb);
                if (last) try writeEnd(w2, 3, .item_limit);
            }
        }.f;
        body(&w, a, item, e, cur, limit_reached) catch |err| {
            if (err != error.NoSpace) return err;
            cap = w.retryCap() orelse return error.Internal;
            continue;
        };
        return w.bytesWritten();
    }
}

fn nowNs() i128 {
    return serve.lh_service.nowNs();
}

// ============================================================================ ListDynamicFields

const FieldItem = struct {
    c: Ctx,
    view: View,
    m: serve.mask.Mask,
    parent: [32]u8,
    sess: *dflayout.Session,

    const hint = 512;
    const capped = true;

    fn write(s: *const FieldItem, _: Allocator, w: *proto.Writer, e: *const Rows.Row) !bool {
        const row = try index.splitOwnerSuffix(e.key);
        return dflayout.writeField(s.sess, w, s.m, &s.parent, row.id, if (s.view.at == null) null else e.version());
    }

    /// LegacyPageToken { parent: Address, field_id: Address, object_type: StructTag }
    fn legacy(s: *const FieldItem, a: Allocator, e: *const Rows.Row) ![]const u8 {
        const row = try index.splitOwnerSuffix(e.key);
        return std.mem.concat(a, u8, &.{ &s.parent, row.id, row.ty_bcs });
    }
};

/// What dflayout.zig reads for a pinned listing: objects by version, and the child of a dynamic
/// object field as the owner index held it at the checkpoint.
const PinnedFields = struct {
    c: Ctx,
    view: View,

    fn object(ctx: *const anyopaque, id: *const [32]u8, version: u64) anyerror![]const u8 {
        const p: *const PinnedFields = @ptrCast(@alignCast(ctx));
        return p.c.snap().objectAt(id, version) orelse p.view.missingObject(p.c, id, version);
    }

    fn child(ctx: *const anyopaque, field_id: *const [32]u8, id: *const [32]u8) anyerror!dflayout.Child {
        const p: *const PinnedFields = @ptrCast(@alignCast(ctx));
        const c = p.c;
        const owner: Owner = .{ .kind = .object, .id = field_id.* };
        var rows = try ownedRows(c, &owner, filter.everything);
        rows.at_checkpoint = p.view.at;
        rows.chunk = 8;
        var i: usize = 0;
        while (try rows.at(i)) |e| : (i += 1) {
            const row = try index.splitOwnerSuffix(e.key);
            if (std.mem.eql(u8, row.id, id)) return .{ .version = e.version(), .type_bcs = row.ty_bcs };
        }
        c.rs.setMessage(try std.fmt.allocPrint(c.arena, "missing dynamic object field child {s} under field {s} at checkpoint {d}", .{ try addrString(c.arena, id), try addrString(c.arena, field_id), p.view.at.? }));
        return error.Internal;
    }

    fn reads(p: *const PinnedFields) dflayout.Pinned {
        return .{ .ctx = p, .object = object, .child = child };
    }
};

fn listDynamicFields(c: Ctx, body: []const u8) !void {
    var parent_text: ?[]const u8 = null;
    var filter_parts: std.ArrayList([]const u8) = .empty;
    var mask_field: svc_mod.MaskField = .{};
    var pf: PageFields = .{};
    const a = c.arena;
    var r = proto.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => parent_text = try proto.Reader.stringOf(f),
        2 => pf.page_size = try proto.Reader.varintOf(f),
        3 => pf.token = try proto.Reader.bytesOf(f),
        4 => try mask_field.add(a, try proto.Reader.bytesOf(f)),
        5 => try filter_parts.append(a, try proto.Reader.bytesOf(f)),
        6 => try pf.addOptions(try proto.Reader.bytesOf(f)),
        7 => pf.at_checkpoint = try proto.Reader.varintOf(f),
        else => {},
    };
    const parent = svc_mod.parseObjectId(parent_text orelse return c.missing("parent", "")) orelse return c.bad("parent", invalid_owner);
    var v: cursor.Violation = .{};
    const ranges = if (filter_parts.items.len > 0) filter.fieldRanges(a, filter_parts.items, &v) catch |e| return c.violated(e, &v) else filter.everything;
    var mk = try svc_mod.parseMask(a, c.rs, &mask_field, "parent,field_id", comptime schema.index("DynamicField"));
    const m = mk.m();
    const scope: cursor.Scope = .{ .listing = .dynamic_fields, .kind = .none, .owner = parent, .mismatch = "cursor does not match this ListDynamicFields parent" };
    const legacy: ?[]const u8 = if (pf.legacyToken()) |t| try legacyFieldRow(a, t, &parent) else null;
    const paging = try pf.parse(c, &scope, legacy);
    const view = try resolve(c, paging.pin, true);
    var rows = try ownedRows(c, &.{ .kind = .object, .id = parent }, ranges);
    var sess = dflayout.Session.init(a, c.snap());
    const pinned: PinnedFields = .{ .c = c, .view = view };
    if (view.at != null) sess.pinned = pinned.reads();
    if (m.subtree("field_object")) |sub| if (wantsRender(sub)) {
        sess.render = try c.renderCtx();
    };
    if (sess.render == null) if (m.subtree("child_object")) |sub| if (wantsRender(sub)) {
        sess.render = try c.renderCtx();
    };
    try list(c, &rows, &paging, &scope, view, true, FieldItem{ .c = c, .view = view, .m = m, .parent = parent, .sess = &sess });
}

/// The owner-index suffix a legacy token of `parent`'s fields names.
fn legacyFieldRow(a: Allocator, token: []const u8, parent: *const [32]u8) !?[]const u8 {
    var r = bcs.Reader.init(token);
    const owner = r.bytes(32) catch return null;
    const id = r.bytes(32) catch return null;
    bcs.skip(types.StructTag, &r) catch return null;
    r.finish() catch return null;
    if (!std.mem.eql(u8, owner, parent)) return null;
    return try index.ownerSuffix(a, token[64..], null, id[0..32]);
}

// ============================================================================ balances

/// `render_balance`.
fn writeBalance(w: *proto.Writer, field: u32, coin_type: []const u8, b: index.Bal) !void {
    const mark = try w.begin(field, coin_type.len + 40);
    try writeBalanceBody(w, coin_type, b);
    try w.end(mark);
}
fn writeBalanceBody(w: *proto.Writer, coin_type: []const u8, b: index.Bal) !void {
    const coin: u64 = @intCast(std.math.clamp(b.coin, 0, std.math.maxInt(u64)));
    const addr: u64 = @intCast(std.math.clamp(b.address, 0, std.math.maxInt(u64)));
    try w.string(1, coin_type);
    try w.uint(3, coin +| addr);
    if (addr != 0) try w.uint(4, addr);
    if (coin != 0) try w.uint(5, coin);
}

const BalanceRequest = struct {
    owner: [32]u8,
    coin_type: []const u8,
    /// bcs(TypeTag).
    key: []const u8,
    at_checkpoint: ?u64,
    bal: index.Bal = .{},
};

/// `parse_balance_request`; `at` is the item of a batch.
fn parseBalanceRequest(c: Ctx, body: []const u8, at: ?usize) !BalanceRequest {
    const a = c.arena;
    var owner_text: ?[]const u8 = null;
    var type_text: ?[]const u8 = null;
    var at_checkpoint: ?u64 = null;
    var r = proto.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => owner_text = try proto.Reader.stringOf(f),
        2 => type_text = try proto.Reader.stringOf(f),
        3 => at_checkpoint = try proto.Reader.varintOf(f),
        else => {},
    };
    const Name = struct {
        fn of(a2: Allocator, name: []const u8, i: ?usize) ![]const u8 {
            return if (i) |n| std.fmt.allocPrint(a2, "requests[{d}].{s}", .{ n, name }) else name;
        }
    };
    const otext = owner_text orelse return c.missing(try Name.of(a, "owner", at), "missing owner");
    const owner = svc_mod.parseObjectId(otext) orelse return c.bad(try Name.of(a, "owner", at), invalid_owner);
    const tt = type_text orelse return c.missing(try Name.of(a, "coin_type", at), "missing coin_type");
    const st = typeparse.structTag(a, tt) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return c.bad(try Name.of(a, "coin_type", at), try std.fmt.allocPrint(a, "invalid coin_type: unable to parse type \"{s}\"", .{tt})),
    };
    const tag: types.TypeTag = .{ .@"struct" = st };
    return .{ .owner = owner, .coin_type = try canonical(a, tag), .key = try bcs.encodeAlloc(types.TypeTag, a, &tag), .at_checkpoint = at_checkpoint };
}

/// Reads the balances of `qs`, `batch_hold` items under one hold of the lock: a checkpoint's
/// `applyChanges` does not wait for a thousand lookups. Items of one checkpoint are of one state
/// however often the lock goes; `get_balance` reads each other item from the current index.
fn readBalances(c: Ctx, qs: []BalanceRequest) !void {
    // a lookup's sources and block buffers, not kept for the next one
    var scan_arena = std.heap.ArenaAllocator.init(c.svc.gpa);
    defer scan_arena.deinit();
    var rest = qs;
    while (rest.len > 0) {
        const part = rest[0..@min(rest.len, batch_hold)];
        rest = rest[part.len..];
        const lost: ?[3]u64 = blk: {
            c.acc.lock();
            defer c.acc.unlock();
            for (part) |*q| {
                if (q.at_checkpoint) |k| {
                    const hi = c.ix.checkpoint orelse 0;
                    if (!c.ix.window.readable(k, hi)) break :blk .{ k, c.ix.window.lowest(hi), hi };
                }
                _ = scan_arena.reset(.retain_capacity);
                q.bal = try c.ix.balanceAt(scan_arena.allocator(), &q.owner, q.key, q.at_checkpoint);
            }
            break :blk null;
        };
        if (lost) |x| return notHeld(c, x[0], x[1], x[2]);
        onRow(c.ix);
    }
}
const batch_hold = 32;

fn getBalance(c: Ctx, body: []const u8) !void {
    var q = [1]BalanceRequest{try parseBalanceRequest(c, body, null)};
    if (q[0].at_checkpoint) |k| _ = try resolve(c, .{ .at_checkpoint = k }, false);
    try readBalances(c, &q);
    try respond(c, 256, &q[0], struct {
        fn render(b: *const BalanceRequest, w: *proto.Writer) !void {
            try writeBalance(w, 1, b.coin_type, b.bal);
        }
    }.render);
}

/// `batch_get_balances`: every item is parsed, then every checkpoint resolved, before any read.
fn batchGetBalances(c: Ctx, body: []const u8) !void {
    const a = c.arena;
    var bodies: std.ArrayList([]const u8) = .empty;
    var r = proto.Reader.init(body);
    while (try r.next()) |f| if (f.number == 1) try bodies.append(a, try proto.Reader.bytesOf(f));
    if (bodies.items.len > max_batch) return c.bad("requests", std.fmt.comptimePrint("number of batch requests exceeds limit of {d}", .{max_batch}));
    const qs = try a.alloc(BalanceRequest, bodies.items.len);
    for (qs, bodies.items, 0..) |*q, b, i| q.* = try parseBalanceRequest(c, b, i);
    var lowest: ?u64 = null;
    for (qs, 0..) |*q, i| {
        const k = q.at_checkpoint orelse continue;
        const seen = for (qs[0..i]) |*p| {
            if (p.at_checkpoint == k) break true;
        } else false;
        if (seen) continue;
        _ = try resolve(c, .{ .at_checkpoint = k }, false);
        if (c.acc.slot) |s| c.ix.window.unpin(s);
        c.acc.slot = null;
        lowest = @min(lowest orelse k, k);
    }
    // the lowest checkpoint's hold keeps the others
    if (lowest) |k| {
        c.acc.lock();
        defer c.acc.unlock();
        c.acc.slot = c.ix.window.pin(k);
    }
    try readBalances(c, qs);
    try respond(c, pageHint(qs.len, 160), @as([]const BalanceRequest, qs), struct {
        fn render(bs: []const BalanceRequest, w: *proto.Writer) !void {
            for (bs) |*b| try writeBalance(w, 1, b.coin_type, b.bal);
        }
    }.render);
}

const BalanceItem = struct {
    owner: [32]u8,

    const hint = 160;
    const capped = false;

    fn write(_: *const BalanceItem, a: Allocator, w: *proto.Writer, e: *const Rows.Row) !bool {
        const p = e.val.pair();
        try writeBalanceBody(w, try canonical(a, try bcs.decode(types.TypeTag, a, e.key)), .{ .coin = p[0], .address = p[1] });
        return true;
    }

    /// LegacyPageToken { owner: Address, coin_type: StructTag }
    fn legacy(s: *const BalanceItem, a: Allocator, e: *const Rows.Row) ![]const u8 {
        return std.mem.concat(a, u8, &.{ &s.owner, e.key[1..] });
    }
};

fn listBalances(c: Ctx, body: []const u8) !void {
    const a = c.arena;
    var owner_text: ?[]const u8 = null;
    var pf: PageFields = .{};
    var r = proto.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => owner_text = try proto.Reader.stringOf(f),
        2 => pf.page_size = try proto.Reader.varintOf(f),
        3 => pf.token = try proto.Reader.bytesOf(f),
        4 => try pf.addOptions(try proto.Reader.bytesOf(f)),
        5 => pf.at_checkpoint = try proto.Reader.varintOf(f),
        else => {},
    };
    const owner = svc_mod.parseObjectId(owner_text orelse return c.missing("owner", "missing owner")) orelse return c.bad("owner", invalid_owner);
    const scope: cursor.Scope = .{ .listing = .balances, .kind = .none, .owner = owner, .mismatch = "cursor does not match this ListBalances owner" };
    const legacy: ?[]const u8 = blk: {
        const t = pf.legacyToken() orelse break :blk null;
        var tr = bcs.Reader.init(t);
        const o = tr.bytes(32) catch break :blk null;
        bcs.skip(types.StructTag, &tr) catch break :blk null;
        tr.finish() catch break :blk null;
        if (!std.mem.eql(u8, o, &owner)) break :blk null;
        break :blk try std.mem.concat(a, u8, &.{ &.{struct_tag}, t[32..] });
    };
    const paging = try pf.parse(c, &scope, legacy);
    const view = try resolve(c, paging.pin, false);
    // coin types that are not structs are not listed (`balance_iter`)
    var rows: Rows = .{ .c = c, .prefix = try a.dupe(u8, &index.Index.balancePrefix(&owner)), .ranges = try filter.prefixRange(a, &.{struct_tag}), .chunk = 0, .nonzero = true };
    try list(c, &rows, &paging, &scope, view, false, BalanceItem{ .owner = owner });
}

/// `TypeTag::Struct` in BCS.
const struct_tag = 7;

// ============================================================================ GetCoinInfo

const sui_framework: [32]u8 = blk: {
    var x: [32]u8 = @splat(0);
    x[31] = 2;
    break :blk x;
};
const coin_registry_id: [32]u8 = blk: {
    var x: [32]u8 = @splat(0);
    x[31] = 0xc;
    break :blk x;
};
const total_supply_mist: u64 = 10_000_000_000 * 1_000_000_000;

fn isGas(st: types.StructTag) bool {
    return std.mem.eql(u8, &st.address.@"0", &sui_framework) and std.mem.eql(u8, st.module.@"0", "sui") and std.mem.eql(u8, st.name.@"0", "SUI") and st.type_args.len == 0;
}

fn ident(s: []const u8) types.Identifier {
    return .{ .@"0" = s };
}

/// `Currency::derive_object_id`: derive_dynamic_field_id(0xc, DerivedObjectKey<CurrencyKey<T>>, bcs(CurrencyKey(false))).
pub fn currencyId(arena: Allocator, coin: types.TypeTag) ![32]u8 {
    const key: types.TypeTag = .{ .@"struct" = .{ .address = .{ .@"0" = sui_framework }, .module = ident("coin_registry"), .name = ident("CurrencyKey"), .type_args = try arena.dupe(types.TypeTag, &.{coin}) } };
    const wrapper: types.TypeTag = .{ .@"struct" = .{ .address = .{ .@"0" = sui_framework }, .module = ident("derived_object"), .name = ident("DerivedObjectKey"), .type_args = try arena.dupe(types.TypeTag, &.{key}) } };
    return dflayout.dynamicFieldId(arena, &coin_registry_id, wrapper, &.{0});
}

const CoinIds = struct { metadata: ?[32]u8, treasury: ?[32]u8, regulated: ?[32]u8 };

const CoinState = struct {
    metadata: ?[]const u8 = null, // rendered CoinMetadata body
    treasury: ?[]const u8 = null, // rendered CoinTreasury body
    regulated: ?[]const u8 = null, // rendered RegulatedCoinMetadata body
};

fn getCoinInfo(c: Ctx, body: []const u8) !void {
    var type_text: []const u8 = "";
    var r = proto.Reader.init(body);
    while (try r.next()) |f| switch (f.number) {
        1 => type_text = try proto.Reader.stringOf(f),
        else => {},
    };
    const a = c.arena;
    const st = typeparse.structTag(a, type_text) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => {
            c.rs.setMessage(try std.fmt.allocPrint(a, "invalid coin_type: unable to parse type \"{s}\"", .{type_text}));
            return error.Reported;
        },
    };
    const tag: types.TypeTag = .{ .@"struct" = st };
    const tb = try bcs.encodeAlloc(types.TypeTag, a, &tag);
    const shown = try sdkDisplay(a, tag);
    var cs: CoinState = .{};
    // The three wrapper ids (the index's only part in GetCoinInfo), read under the lock at once.
    var ids: CoinIds = undefined;
    {
        c.acc.lock();
        defer c.acc.unlock();
        ids = .{ .metadata = try c.ix.coinObject(a, .metadata, tb), .treasury = try c.ix.coinObject(a, .treasury, tb), .regulated = try c.ix.coinObject(a, .regulated, tb) };
    }
    const found = (try fromRegistry(c, st, tag, &ids, &cs)) or (try fromIndex(c, st, &ids, &cs));
    if (!found) {
        c.rs.setMessage(try std.fmt.allocPrint(a, "Coin type {s} not found", .{shown}));
        return error.NotFound;
    }
    const W = struct {
        shown: []const u8,
        cs: CoinState,
        fn render(s: @This(), w: *proto.Writer) !void {
            try w.string(1, s.shown);
            if (s.cs.metadata) |m| try w.bytes(2, m);
            if (s.cs.treasury) |m| try w.bytes(3, m);
            if (s.cs.regulated) |m| try w.bytes(4, m);
        }
    };
    try respond(c, 1024, W{ .shown = shown, .cs = cs }, W.render);
}

fn sdkAddr(arena: Allocator, a: *const [32]u8) ![]const u8 {
    return addrString(arena, a);
}

/// A small proto message built in the arena.
const Msg = struct {
    w: proto.Writer,
    fn init(arena: Allocator, cap: usize) !Msg {
        return .{ .w = proto.Writer.init(try arena.alloc(u8, cap + 128)) };
    }
    fn done(m: *Msg) []const u8 {
        return m.w.bytesWritten();
    }
};

fn regulatedState(arena: Allocator, state: u64) ![]const u8 {
    var m = try Msg.init(arena, 8);
    try m.w.uint(6, state);
    return m.done();
}

fn fromRegistry(c: Ctx, st: types.StructTag, tag: types.TypeTag, ids: *const CoinIds, cs: *CoinState) !bool {
    const a = c.arena;
    const cid = try currencyId(a, tag);
    const obj = c.snap().liveObject(&cid) orelse return false;
    const o = bcs.decode(types.Object, a, obj.bytes) catch return error.Internal;
    const mo = switch (o.data) {
        .Move => |x| x,
        .Package => return error.Internal,
    };
    // Currency<T> { id, decimals, name, symbol, description, icon_url, supply: Option<SupplyState>,
    //   regulated: RegulatedState, treasury_cap_id: Option<ID>, metadata_cap_id: MetadataCapState, extra_fields }
    var r = bcs.Reader.init(mo.contents);
    const cur = parseCurrency(&r) catch {
        c.rs.setMessage(try std.fmt.allocPrint(a, "Failed to deserialize Currency for coin type {s}: unexpected end of input", .{try canonical(a, tag)}));
        return error.Internal;
    };
    {
        var m = try Msg.init(a, 512 + cur.name.len + cur.symbol.len + cur.description.len + cur.icon_url.len);
        try m.w.string(1, try sdkAddr(a, &cur.id));
        try m.w.uint(2, cur.decimals);
        try m.w.string(3, cur.name);
        try m.w.string(4, cur.symbol);
        try m.w.string(5, cur.description);
        try m.w.string(6, cur.icon_url);
        switch (cur.meta_cap) {
            0 => {
                try m.w.string(7, try sdkAddr(a, &cur.meta_cap_id));
                try m.w.uint(8, 1);
            },
            1 => try m.w.uint(8, 2),
            else => try m.w.uint(8, 3),
        }
        cs.metadata = m.done();
    }
    if (isGas(st)) {
        cs.treasury = try suiTreasury(a);
    } else switch (cur.supply) {
        0, 1 => {
            var m = try Msg.init(a, 96);
            if (cur.treasury_cap_id) |tid| try m.w.string(1, try sdkAddr(a, &tid));
            try m.w.uint(2, cur.supply_value);
            try m.w.uint(3, if (cur.supply == 0) 1 else 2);
            cs.treasury = m.done();
        },
        else => {
            const tid = cur.treasury_cap_id orelse ids.treasury;
            if (tid) |t| cs.treasury = try treasuryInfo(c, &t);
        },
    }
    if (cur.regulated != 2) {
        var m = try Msg.init(a, 128);
        if (cur.regulated == 0) {
            try m.w.string(3, try sdkAddr(a, &cur.deny_cap));
            if (cur.allow_global_pause) |p| try m.w.uint(4, @intFromBool(p));
            try m.w.uint(5, cur.variant);
            try m.w.uint(6, 1);
        } else try m.w.uint(6, 2);
        cs.regulated = m.done();
    } else {
        // Unknown in the registry: the legacy RegulatedCoinMetadata decides
        if (ids.regulated) |rid| {
            cs.regulated = (try legacyRegulated(c, &rid, tag)) orelse try regulatedState(a, 2);
        } else cs.regulated = try regulatedState(a, 2);
    }
    return true;
}

fn suiTreasury(arena: Allocator) ![]const u8 {
    var m = try Msg.init(arena, 32);
    try m.w.uint(2, total_supply_mist);
    try m.w.uint(3, 1);
    return m.done();
}

const Currency = struct {
    id: [32]u8,
    decimals: u8,
    name: []const u8,
    symbol: []const u8,
    description: []const u8,
    icon_url: []const u8,
    supply: u8 = 3, // 0 Fixed, 1 BurnOnly, 2 Unknown, 3 None
    supply_value: u64 = 0,
    regulated: u8,
    deny_cap: [32]u8 = @splat(0),
    allow_global_pause: ?bool = null,
    variant: u8 = 0,
    treasury_cap_id: ?[32]u8,
    meta_cap: u8,
    meta_cap_id: [32]u8 = @splat(0),
};

fn str(r: *bcs.Reader) ![]const u8 {
    return bcs.readStr(r);
}

fn parseCurrency(r: *bcs.Reader) !Currency {
    var cur: Currency = undefined;
    cur.id = (try r.bytes(32))[0..32].*;
    cur.decimals = try r.int(u8);
    cur.name = try str(r);
    cur.symbol = try str(r);
    cur.description = try str(r);
    cur.icon_url = try str(r);
    cur.supply = 3;
    cur.supply_value = 0;
    switch (try r.int(u8)) {
        0 => {},
        1 => {
            cur.supply = @intCast(try r.length());
            switch (cur.supply) {
                0, 1 => cur.supply_value = try r.int(u64),
                2 => {},
                else => return error.InvalidValue,
            }
        },
        else => return error.InvalidValue,
    }
    cur.regulated = @intCast(try r.length());
    cur.allow_global_pause = null;
    cur.variant = 0;
    cur.deny_cap = @splat(0);
    switch (cur.regulated) {
        0 => {
            cur.deny_cap = (try r.bytes(32))[0..32].*;
            switch (try r.int(u8)) {
                0 => {},
                1 => cur.allow_global_pause = (try r.int(u8)) != 0,
                else => return error.InvalidValue,
            }
            cur.variant = try r.int(u8);
        },
        1, 2 => {},
        else => return error.InvalidValue,
    }
    cur.treasury_cap_id = switch (try r.int(u8)) {
        0 => null,
        1 => (try r.bytes(32))[0..32].*,
        else => return error.InvalidValue,
    };
    cur.meta_cap = @intCast(try r.length());
    cur.meta_cap_id = @splat(0);
    switch (cur.meta_cap) {
        0 => cur.meta_cap_id = (try r.bytes(32))[0..32].*,
        1, 2 => {},
        else => return error.InvalidValue,
    }
    // extra_fields: VecMap<String, ExtraField { type_: String, value: vector<u8> }>
    const n = try r.length();
    for (0..n) |_| {
        _ = try str(r);
        _ = try str(r);
        _ = try r.bytes(try r.length());
    }
    try r.finish();
    return cur;
}

/// `get_treasury_cap_info`: TreasuryCap<T> { id, total_supply: Supply { value } } with the
/// supply state from its owner (immutable or owned by 0x0: Fixed; else Unknown).
fn treasuryInfo(c: Ctx, id: *const [32]u8) !?[]const u8 {
    const a = c.arena;
    const obj = c.snap().liveObject(id) orelse return null;
    const o = bcs.decode(types.Object, a, obj.bytes) catch return null;
    const mo = switch (o.data) {
        .Move => |x| x,
        .Package => return null,
    };
    const ty = try index.objectStructTag(a, mo.type_);
    if (!(std.mem.eql(u8, &ty.address.@"0", &sui_framework) and std.mem.eql(u8, ty.module.@"0", "coin") and std.mem.eql(u8, ty.name.@"0", "TreasuryCap"))) return null;
    if (mo.contents.len != 40) return null;
    const zero: [32]u8 = @splat(0);
    const fixed = switch (o.owner) {
        .Immutable => true,
        .AddressOwner => |x| std.mem.eql(u8, &x.@"0", &zero),
        .ConsensusAddressOwner => |x| std.mem.eql(u8, &x.owner.@"0", &zero),
        else => false,
    };
    var m = try Msg.init(a, 96);
    try m.w.string(1, try sdkAddr(a, mo.contents[0..32]));
    try m.w.uint(2, std.mem.readInt(u64, mo.contents[32..40], .little));
    try m.w.uint(3, if (fixed) 1 else 0);
    return m.done();
}

/// RegulatedCoinMetadata<T> { id, coin_metadata_object: ID, deny_cap_object: ID }. Null when the
/// object is missing; INTERNAL when it does not read as one.
fn legacyRegulated(c: Ctx, id: *const [32]u8, tag: types.TypeTag) !?[]const u8 {
    const a = c.arena;
    const obj = c.snap().liveObject(id) orelse return null;
    const o = bcs.decode(types.Object, a, obj.bytes) catch return error.Internal;
    const mo = switch (o.data) {
        .Move => |x| x,
        .Package => return error.Internal,
    };
    if (mo.contents.len != 96) {
        c.rs.setMessage(try std.fmt.allocPrint(a, "Unable to read object {s} for coin type {s} as RegulatedCoinMetadata", .{ try addrString(a, id), try canonical(a, tag) }));
        return error.Internal;
    }
    var m = try Msg.init(a, 256);
    try m.w.string(1, try sdkAddr(a, mo.contents[0..32]));
    try m.w.string(2, try sdkAddr(a, mo.contents[32..64]));
    try m.w.string(3, try sdkAddr(a, mo.contents[64..96]));
    try m.w.uint(6, 1);
    return m.done();
}

fn fromIndex(c: Ctx, st: types.StructTag, ids: *const CoinIds, cs: *CoinState) !bool {
    const a = c.arena;
    const meta_id = ids.metadata;
    const treas_id = ids.treasury;
    const reg_id = ids.regulated;
    if (meta_id == null and treas_id == null and reg_id == null) return false;
    const tag: types.TypeTag = .{ .@"struct" = st };
    if (meta_id) |mid| if (c.snap().liveObject(&mid)) |obj| {
        // CoinMetadata<T> { id, decimals: u8, name, symbol, description: String, icon_url: Option<Url> }
        const o = bcs.decode(types.Object, a, obj.bytes) catch return error.Internal;
        const contents = switch (o.data) {
            .Move => |x| x.contents,
            .Package => return error.Internal,
        };
        var r = bcs.Reader.init(contents);
        const parsed = parseMetadata(&r) catch {
            c.rs.setMessage(try std.fmt.allocPrint(a, "Unable to read object {s} for coin type {s} as CoinMetadata", .{ try addrString(a, &mid), try canonical(a, tag) }));
            return error.Internal;
        };
        var m = try Msg.init(a, 512 + contents.len);
        try m.w.string(1, try sdkAddr(a, contents[0..32]));
        try m.w.uint(2, parsed.decimals);
        try m.w.string(3, parsed.name);
        try m.w.string(4, parsed.symbol);
        try m.w.string(5, parsed.description);
        if (parsed.icon_url) |u| try m.w.string(6, u);
        cs.metadata = m.done();
    };
    if (treas_id) |t| {
        cs.treasury = try treasuryInfo(c, &t);
    } else if (isGas(st)) cs.treasury = try suiTreasury(a);
    if (reg_id) |rid| {
        cs.regulated = try legacyRegulated(c, &rid, tag);
    } else cs.regulated = try regulatedState(a, 2);
    return true;
}

fn parseMetadata(r: *bcs.Reader) !struct { decimals: u8, name: []const u8, symbol: []const u8, description: []const u8, icon_url: ?[]const u8 } {
    _ = try r.bytes(32);
    const d = try r.int(u8);
    const n = try str(r);
    const s = try str(r);
    const desc = try str(r);
    const icon: ?[]const u8 = switch (try r.int(u8)) {
        0 => null,
        1 => try str(r),
        else => return error.InvalidValue,
    };
    try r.finish();
    return .{ .decimals = d, .name = n, .symbol = s, .description = desc, .icon_url = icon };
}
