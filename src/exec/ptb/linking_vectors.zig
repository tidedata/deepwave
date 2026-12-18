//! Tests over `../testdata/linking.jsonl.zst`, made by Mysten's executor at mainnet-v1.86.1
//! (tools/truth/linking) at protocol 142, 145 and 147: transactions whose packages do or do not
//! link together (missing or older dependencies, module cycles), as calls, object types, publishes
//! and upgrades.
//!
//! The packages and objects are synthetic and the system packages come from the embedded
//! framework snapshot 146, so the vectors need no corpus.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const protocol = @import("protocol");
const harness = @import("harness");
const natives = @import("natives");
const objects = @import("../objects.zig");
const packages = @import("../packages.zig");
const classify = @import("../classify.zig");
const coin_ptb = @import("../coin_ptb.zig");
const replay = @import("../replay.zig");
const ptb = @import("root.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;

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
};

const Store = struct {
    objs: std.AutoHashMapUnmanaged(objects.Key, []const u8) = .empty,

    fn get(p: *const anyopaque, id: *const Id, version: u64) ?[]const u8 {
        const s: *const Store = @ptrCast(@alignCast(p));
        return s.objs.get(.{ .id = id.*, .version = version });
    }
    /// The executor's store had no deny list.
    fn latest(_: *const anyopaque, _: *const Id) ?[]const u8 {
        return null;
    }
};

fn unhex(a: Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

fn fail(comptime fmt: []const u8, args: anytype) error{TestUnexpectedResult} {
    std.debug.print(fmt ++ "\n", args);
    return error.TestUnexpectedResult;
}

/// Runs the vectors of one protocol version twice, the second time with every linkage already
/// resolved and checked by the thread's package cache. Returns how many ran.
fn run(pv: u64) !usize {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const text = try harness.decompressZstd(arena, @embedFile("../testdata/linking.jsonl.zst"), 1 << 28);
    const marker: Id = @splat(0);
    var pkgs: packages.Store = .{ .loaded = true };
    for (natives.framework.snapshot(try natives.framework.load(arena), 146).?.packages) |*p| {
        const gop = try pkgs.system.getOrPut(arena, p.id);
        gop.value_ptr.* = .empty;
        try gop.value_ptr.append(arena, .{ .epoch = 0, .raw = try natives.framework.packageObjectBcs(arena, p, 1, &marker) });
    }
    // the thread's package caches name `pkgs` by address: none may outlive it
    defer ptb.pkgs.releaseThreadCaches();
    var scratch: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer scratch.deinit();
    var n: usize = 0;
    var bad: usize = 0;
    for (0..2) |_| {
        n = 0;
        var it = std.mem.tokenizeScalar(u8, text, '\n');
        while (it.next()) |l| {
            _ = scratch.reset(.retain_capacity);
            const v = try std.json.parseFromSliceLeaky(Line, scratch.allocator(), l, .{});
            if (v.pv != pv) continue;
            n += 1;
            checkOne(scratch.allocator(), arena, &v, &pkgs) catch |e| switch (e) {
                error.TestUnexpectedResult => bad += 1,
                else => return e,
            };
        }
    }
    if (bad != 0) return fail("{d} of {d} runs differ", .{ bad, 2 * n });
    return n;
}

fn checkOne(a: Allocator, arena: Allocator, v: *const Line, pkgs: *packages.Store) !void {
    const cfg = try protocol.get(v.pv, .mainnet);
    const tx_raw = try unhex(a, v.tx);
    const td = try bcs.decode(types.TransactionData, a, tx_raw);
    const data = &td.V1;
    var store: Store = .{};
    for (v.objects) |h| {
        const raw = try unhex(a, h);
        const ov = try objects.ObjectView.parse(raw);
        if (!ov.is_package) {
            try store.objs.put(a, ov.key(), raw);
        } else if (!pkgs.user.contains(ov.id)) try pkgs.user.put(arena, ov.id, try arena.dupe(u8, raw));
    }
    const lookup: coin_ptb.ObjectLookup = .{ .ctx = &store, .get = Store.get, .latest = Store.latest };
    const want_fx = try unhex(a, v.effects);
    const fx = try bcs.decode(types.TransactionEffects, a, want_fx);
    const env: ptb.Env = .{ .gpa = std.testing.allocator, .cfg = cfg, .pv = v.pv, .epoch = v.epoch, .epoch_start_ms = v.start_ms, .rgp = v.rgp, .pkgs = pkgs, .authoritative_packages = true };
    const out = switch (try ptb.execute(a, env, tx_raw, data, .{ .objs = lookup, .effects = &fx.V2, .unchanged_loaded = &.{} })) {
        .unsupported => |why| return fail("{s}: unsupported: {s}", .{ v.name, why }),
        .done => |o| o,
    };
    if (!std.mem.eql(u8, want_fx, out.effects)) return fail("{s}: effects differ from Rust: {s}", .{ v.name, replay.effectsDiff(a, out.effects, want_fx) });
    if (out.written.len != v.written.len) return fail("{s}: {d} written objects, Rust {d}", .{ v.name, out.written.len, v.written.len });
    for (v.written) |h| {
        const want = try unhex(a, h);
        const k = try objects.keyOf(want);
        const got = for (out.written) |w| {
            if (std.mem.eql(u8, &w.id, &k.id)) break w.bytes;
        } else return fail("{s}: written object missing", .{v.name});
        try std.testing.expectEqualSlices(u8, want, got);
    }
    if (classify.classify(&data.kind) != .ptb_coin_transfer) return;
    // the coin executor agrees, or leaves the transaction to the Move-call executor
    switch (try coin_ptb.execute(a, cfg, v.epoch, v.rgp, tx_raw, data, lookup)) {
        .done => |o| if (!std.mem.eql(u8, want_fx, o.effects)) return fail("{s}: coin executor: {s}", .{ v.name, replay.effectsDiff(a, o.effects, want_fx) }),
        .unsupported => |why| if (!std.mem.eql(u8, why, "object types of more than one package") and
            !std.mem.eql(u8, why, "object input other than a SUI coin under coin regulation")) return fail("{s}: coin executor: {s}", .{ v.name, why }),
    }
}

test "linking: Mysten's executor, execution version 4" {
    try std.testing.expectEqual(@as(usize, 36), try run(142));
}

test "linking: Mysten's executor, execution version 5 at protocol 145" {
    try std.testing.expectEqual(@as(usize, 53), try run(145));
}

test "linking: Mysten's executor, execution version 5 at protocol 147" {
    try std.testing.expectEqual(@as(usize, 53), try run(147));
}
