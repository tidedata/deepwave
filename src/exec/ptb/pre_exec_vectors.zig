//! Test support: the vectors of `../testdata/pre_exec.jsonl.zst`, made by Mysten's executor and
//! signing checks at mainnet-v1.86.1 (tools/truth/pre-exec) at protocol 145, 146 and 147:
//!
//! - the pre-execution charge: a mutable system object input (146), an early error (147), the
//!   publish charge next to them, at budgets around the charge;
//! - calls into a package whose functions instantiate types (tools/truth/move-vm/synth/ti): the
//!   type limits and the type instantiation charge (147) seen in whole effects.
//!
//! The objects are synthetic and the system packages come from the embedded framework snapshot
//! 146, so the vectors need no corpus. Each line also carries what signing said (`signing`),
//! which rpc-exec's tests check.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const protocol = @import("protocol");
const harness = @import("harness");
const natives = @import("natives");
const objects = @import("../objects.zig");
const packages = @import("../packages.zig");
const coin_ptb = @import("../coin_ptb.zig");
const replay = @import("../replay.zig");
const ptb = @import("root.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;

const compressed = @embedFile("../testdata/pre_exec.jsonl.zst");
const framework_version = 146;

pub const Line = struct {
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
    signing: ?[]const u8,
    early: ?[]const u8 = null,
};

pub fn lines(a: Allocator) ![]const Line {
    const text = try harness.decompressZstd(a, compressed, 1 << 28);
    var out: std.ArrayList(Line) = .empty;
    var it = std.mem.tokenizeScalar(u8, text, '\n');
    while (it.next()) |l| try out.append(a, try std.json.parseFromSliceLeaky(Line, a, l, .{}));
    return out.items;
}

pub fn unhex(a: Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

/// The packages the executor had: `Object::new_system_package(modules, 1, deps, genesis marker)`.
pub fn systemPackages(a: Allocator) !packages.Store {
    const marker: Id = @splat(0);
    var s: packages.Store = .{ .loaded = true };
    const v = natives.framework.snapshot(try natives.framework.load(a), framework_version).?;
    for (v.packages) |*p| {
        const gop = try s.system.getOrPut(a, p.id);
        gop.value_ptr.* = .empty;
        try gop.value_ptr.append(a, .{ .epoch = 0, .raw = try natives.framework.packageObjectBcs(a, p, 1, &marker) });
    }
    return s;
}

const Store = struct {
    objs: std.AutoHashMapUnmanaged(objects.Key, []const u8) = .empty,

    fn get(p: *const anyopaque, id: *const Id, version: u64) ?[]const u8 {
        const s: *const Store = @ptrCast(@alignCast(p));
        return s.objs.get(.{ .id = id.*, .version = version });
    }
    fn lookup(s: *const Store) coin_ptb.ObjectLookup {
        return .{ .ctx = s, .get = get };
    }
};

fn fail(comptime fmt: []const u8, args: anytype) error{TestUnexpectedResult} {
    std.debug.print(fmt ++ "\n", args);
    return error.TestUnexpectedResult;
}

/// Runs every vector whose name (after the version) starts with `prefix` through the Move-call
/// executor: effects, events and written objects byte for byte. Returns how many ran.
pub fn run(gpa: Allocator, prefix: []const u8) !usize {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const all = try lines(arena);
    var pkgs = try systemPackages(arena);
    // the thread's package caches name `pkgs` by address: none may outlive it
    defer ptb.pkgs.releaseThreadCaches();
    var scratch: std.heap.ArenaAllocator = .init(gpa);
    defer scratch.deinit();
    var n: usize = 0;
    var bad: usize = 0;
    for (all) |*v| {
        const short = v.name[std.mem.indexOfScalar(u8, v.name, '/').? + 1 ..];
        if (!std.mem.startsWith(u8, short, prefix)) continue;
        _ = scratch.reset(.retain_capacity);
        checkOne(scratch.allocator(), arena, v, &pkgs) catch |e| switch (e) {
            error.TestUnexpectedResult => bad += 1,
            else => return e,
        };
        n += 1;
    }
    if (bad != 0) return fail("{d} of {d} vectors differ", .{ bad, n });
    return n;
}

fn checkOne(a: Allocator, arena: Allocator, v: *const Line, pkgs: *packages.Store) !void {
    const cfg = try protocol.get(v.pv, .mainnet);
    const tx_raw = try unhex(a, v.tx);
    const td = try bcs.decode(types.TransactionData, a, tx_raw);
    const data = &td.V1;
    var store: Store = .{};
    for (v.objects) |h| {
        const raw = try unhex(arena, h);
        const ov = try objects.ObjectView.parse(raw);
        if (ov.is_package) try pkgs.user.put(arena, ov.id, raw) else try store.objs.put(a, ov.key(), raw);
    }
    var loaded: std.ArrayList(ptb.Ref) = .empty;
    for (v.loaded) |l| try loaded.append(a, .{ .id = (try unhex(a, l.id))[0..32].*, .version = l.version });
    const want_fx = try unhex(a, v.effects);
    const fx = try bcs.decode(types.TransactionEffects, a, want_fx);
    const env: ptb.Env = .{ .gpa = std.heap.page_allocator, .cfg = cfg, .pv = v.pv, .epoch = v.epoch, .epoch_start_ms = v.start_ms, .rgp = v.rgp, .pkgs = pkgs, .authoritative_packages = true };
    const out = switch (try ptb.execute(a, env, tx_raw, data, .{ .objs = store.lookup(), .effects = &fx.V2, .unchanged_loaded = loaded.items, .certificate_denied = v.early != null })) {
        .unsupported => |why| return fail("{s}: unsupported: {s}", .{ v.name, why }),
        .done => |o| o,
    };
    if (!std.mem.eql(u8, want_fx, out.effects)) return fail("{s}: effects differ from Rust: {s}", .{ v.name, replay.effectsDiff(a, out.effects, want_fx) });
    if ((v.events == null) != (out.events == null)) return fail("{s}: events: zui {}, Rust {}", .{ v.name, out.events != null, v.events != null });
    if (v.events) |h| try std.testing.expectEqualSlices(u8, try unhex(a, h), out.events.?);
    if (out.written.len != v.written.len) return fail("{s}: {d} written objects, Rust {d}", .{ v.name, out.written.len, v.written.len });
    for (v.written) |h| {
        const want = try unhex(a, h);
        const k = try objects.keyOf(want);
        const got = for (out.written) |w| {
            if (std.mem.eql(u8, &w.id, &k.id)) break w.bytes;
        } else return fail("{s}: written object missing", .{v.name});
        try std.testing.expectEqualSlices(u8, want, got);
    }
}

test "pre-execution charge: Mysten's executor, mutable system object inputs" {
    try std.testing.expectEqual(@as(usize, 3 * 18), try run(std.testing.allocator, "mutable/"));
    try std.testing.expectEqual(@as(usize, 3), try run(std.testing.allocator, "read/"));
}

test "pre-execution charge: Mysten's executor, early errors and publishes" {
    try std.testing.expectEqual(@as(usize, 3 * 10), try run(std.testing.allocator, "early/"));
    try std.testing.expectEqual(@as(usize, 3 * 2), try run(std.testing.allocator, "publish/"));
}

test "type limits and the type instantiation charge: Mysten's executor" {
    try std.testing.expectEqual(@as(usize, 3 * 30), try run(std.testing.allocator, "ti/"));
}

test "the coin executor hands a transaction that owes a pre-execution charge to the Move-call executor" {
    var arena_state: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var n: usize = 0;
    for (try lines(a)) |*v| {
        if (!std.mem.endsWith(u8, v.name, "/mutable/unused")) continue;
        n += 1;
        const tx_raw = try unhex(a, v.tx);
        const td = try bcs.decode(types.TransactionData, a, tx_raw);
        var store: Store = .{};
        for (v.objects) |h| {
            const raw = try unhex(a, h);
            try store.objs.put(a, (try objects.ObjectView.parse(raw)).key(), raw);
        }
        const want_fx = try unhex(a, v.effects);
        var objs = store.lookup();
        objs.assigned = try @import("../inputs.zig").assignedFromEffects(a, &td.V1, want_fx);
        switch (try coin_ptb.execute(a, try protocol.get(v.pv, .mainnet), v.epoch, v.rgp, tx_raw, &td.V1, objs)) {
            .done => |o| {
                try std.testing.expectEqual(@as(u64, 145), v.pv);
                try std.testing.expectEqualSlices(u8, want_fx, o.effects);
            },
            .unsupported => |why| {
                try std.testing.expect(v.pv > 145);
                try std.testing.expectEqualStrings("pre-execution charge", why);
            },
        }
    }
    try std.testing.expectEqual(@as(usize, 3), n);
}
