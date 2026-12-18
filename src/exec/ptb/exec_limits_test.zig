//! Vectors from sui-node 1.86.1's executor (tools/truth/exec-limits), each at
//! protocol 142 (execution version 4) and 145 (execution version 5), `reserve/..` also at 137:
//! - `siglimit/..`: a call whose instantiated parameter or return type passes 128 nodes;
//! - `layout/..`: written objects at and past `max_type_to_layout_nodes`;
//! - `reserve/..`: coin-reservation inputs in the address-balance conservation budget;
//! - `uids/..`: DevInspect<true>, the dynamic fields of a UID inside a pure value.
//! They run over the corpus's system packages (`$ZUI_CORPUS`); without it the test is skipped.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const protocol = @import("protocol");
const objects = @import("../objects.zig");
const packages = @import("../packages.zig");
const replay = @import("../replay.zig");
const ptb = @import("root.zig");
const harness = @import("harness");
const deny_order = @import("deny_order_vectors.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;

pub const exec_vectors = @embedFile("../testdata/exec_limits.jsonl.zst");
const inspect_vectors = @embedFile("../testdata/devinspect_uids.jsonl");

const Line = struct {
    name: []const u8,
    pv: u64,
    epoch: u64,
    rgp: u64,
    start_ms: u64,
    tx: []const u8,
    objects: []const []const u8,
    latest: []const []const u8,
    effects: []const u8,
    events: ?[]const u8,
    written: []const []const u8,
    loaded: []const struct { id: []const u8, version: u64 },
    /// DevInspect: the BCS return values of each command.
    returns: ?[]const []const []const u8 = null,
};

/// One version per object id: the inputs, then the children.
const Store = struct {
    objs: std.AutoHashMapUnmanaged(Id, []const u8) = .empty,

    fn at(ctx: *const anyopaque, id: *const Id) ?struct { []const u8, u64 } {
        const s: *const Store = @ptrCast(@alignCast(ctx));
        const raw = s.objs.get(id.*) orelse return null;
        return .{ raw, (objects.ObjectView.parse(raw) catch return null).version };
    }
    fn get(ctx: *const anyopaque, id: *const Id, version: u64) ?[]const u8 {
        const o = at(ctx, id) orelse return null;
        return if (o[1] == version) o[0] else null;
    }
    /// The deny-list state: the store has none.
    fn latest(ctx: *const anyopaque, id: *const Id) ?[]const u8 {
        return (at(ctx, id) orelse return null)[0];
    }
    fn sharedLatest(ctx: *const anyopaque, id: *const Id) ?u64 {
        return (at(ctx, id) orelse return null)[1];
    }
    fn childAtMost(ctx: *const anyopaque, id: *const Id, upper: u64) ?[]const u8 {
        const o = at(ctx, id) orelse return null;
        return if (o[1] <= upper) o[0] else null;
    }
    fn addressBalance(_: *const anyopaque, _: *const Id, _: *const types.TypeTag) ?u128 {
        return null;
    }
    const vtable: ptb.PreState.VTable = .{ .shared_latest = sharedLatest, .child_at_most = childAtMost, .address_balance = addressBalance };
};

fn check(a: Allocator, v: *const Line, system: *const packages.Store, pkg_arena: Allocator, inspect: bool) !bool {
    const unhex = deny_order.unhex;
    var store: Store = .{};
    const pkgs = try pkg_arena.create(packages.Store);
    pkgs.* = .{ .system = system.system, .loaded = true };
    for ([_][]const []const u8{ v.objects, v.latest }) |list| for (list) |h| {
        const raw = try unhex(pkg_arena, h);
        const view = try objects.ObjectView.parse(raw);
        if (view.is_package) try pkgs.user.put(pkg_arena, view.id, raw) else try store.objs.put(a, view.id, raw);
    };
    const tx = try unhex(a, v.tx);
    const td = try bcs.decode(types.TransactionData, a, tx);
    const want = try unhex(a, v.effects);
    const fx = try bcs.decode(types.TransactionEffects, a, want);
    var loaded: std.ArrayList(ptb.Ref) = .empty;
    for (v.loaded) |l| try loaded.append(a, .{ .id = (try unhex(a, l.id))[0..32].*, .version = l.version });
    const env: ptb.Env = .{ .gpa = std.heap.page_allocator, .cfg = try protocol.get(v.pv, .mainnet), .pv = v.pv, .epoch = v.epoch, .epoch_start_ms = v.start_ms, .rgp = v.rgp, .pkgs = pkgs, .authoritative_packages = true };
    const out = switch (try ptb.execute(a, env, tx, &td.V1, .{
        .objs = .{ .ctx = &store, .get = Store.get, .latest = if (inspect) null else Store.latest },
        .effects = if (inspect) null else &fx.V2,
        .unchanged_loaded = if (inspect) null else loaded.items,
        .state = if (inspect) .{ .ctx = &store, .vtable = &Store.vtable } else null,
        .track_results = inspect,
        .skip_all_checks = inspect,
    })) {
        .done => |o| o,
        .unsupported => |why| {
            std.debug.print("exec limits: {s}: unsupported: {s}\n", .{ v.name, why });
            return false;
        },
    };
    var ok = true;
    if (!std.mem.eql(u8, want, out.effects)) {
        std.debug.print("exec limits: {s}: effects differ: {s}\n", .{ v.name, replay.effectsDiff(a, out.effects, want) });
        ok = false;
    }
    if (inspect) {
        const got = out.command_results;
        var same = (got != null) == (v.returns != null);
        if (same) if (v.returns) |w| {
            same = w.len == got.?.len;
            if (same) for (w, got.?) |wr, *gr| {
                same = same and wr.len == gr.returns.len;
                if (same) for (wr, gr.returns) |h, *g| {
                    same = same and std.mem.eql(u8, try unhex(a, h), g.bytes);
                };
            };
        };
        if (!same) {
            std.debug.print("exec limits: {s}: command results differ\n", .{v.name});
            ok = false;
        }
    }
    if (v.written.len != out.written.len) {
        std.debug.print("exec limits: {s}: {d} written objects, Rust {d}\n", .{ v.name, out.written.len, v.written.len });
        ok = false;
    }
    return ok;
}

test "execution limits, reservation budgets and DevInspect UIDs, against Rust's effects" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var dit = std.mem.tokenizeScalar(u8, deny_order.text, '\n');
    const d = try std.json.parseFromSliceLeaky(deny_order.Line, arena, dit.next().?, .{});
    const system = (try deny_order.corpusSystemPackages(arena, std.testing.io, d.system)) orelse return error.SkipZigTest;
    defer ptb.pkgs.releaseThreadCaches();
    var n: usize = 0;
    var bad: usize = 0;
    const limits = try harness.decompressZstd(arena, exec_vectors, 1 << 26);
    for ([_][]const u8{ limits, inspect_vectors }, [_]bool{ false, true }) |text, inspect| {
        var it = std.mem.tokenizeScalar(u8, text, '\n');
        while (it.next()) |line| {
            var a: std.heap.ArenaAllocator = .init(std.testing.allocator);
            defer a.deinit();
            const v = try std.json.parseFromSliceLeaky(Line, a.allocator(), line, .{});
            try std.testing.expectEqual(d.epoch, v.epoch);
            n += 1;
            const same = check(a.allocator(), &v, &system, arena, inspect) catch |e| blk: {
                std.debug.print("exec limits: {s}: {t}\n", .{ v.name, e });
                break :blk false;
            };
            if (!same) bad += 1;
        }
    }
    try std.testing.expect(n > 60);
    try std.testing.expectEqual(@as(usize, 0), bad);
}
