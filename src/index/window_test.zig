//! The undo window (window.zig) against recorded states: every checkpoint the window serves reads
//! exactly as the index read when it was the tip.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const index = @import("root.zig");
const lsm = @import("lsm.zig");
const window = @import("window.zig");
const filter = index.filter;

const testing = std.testing;
const Allocator = std.mem.Allocator;

fn addr(n: u8) [32]u8 {
    var a: [32]u8 = @splat(0);
    a[31] = n;
    return a;
}

const Obj = struct { raw: []const u8, id: [32]u8 };

/// BCS(Object) of a `Coin<SUI>`, an accumulator field (`kind` 2: an address balance) or a coin
/// held by an object (1).
fn object(a: Allocator, kind: u8, id: [32]u8, version: u64, owner: [32]u8, value: u64) !Obj {
    const c = try a.alloc(u8, if (kind == 2) 80 else 40);
    @memcpy(c[0..32], &id);
    if (kind == 2) {
        @memcpy(c[32..64], &owner);
        std.mem.writeInt(u128, c[64..80], value, .little);
    } else std.mem.writeInt(u64, c[32..40], value, .little);
    const o: types.Object = .{
        .data = .{ .Move = .{
            .type_ = .{ .@"0" = if (kind == 2) .SuiBalanceAccumulatorField else .GasCoin },
            .has_public_transfer = kind != 2,
            .version = .{ .@"0" = version },
            .contents = c,
        } },
        .owner = switch (kind) {
            0 => .{ .AddressOwner = .{ .@"0" = owner } },
            1 => .{ .ObjectOwner = .{ .@"0" = owner } },
            else => .{ .ObjectOwner = .{ .@"0" = index.accumulator_root } },
        },
        .previous_transaction = .{ .@"0" = .{ .@"0" = @splat(7) } },
        .storage_rebate = 0,
    };
    return .{ .raw = try bcs.encodeAlloc(types.Object, a, &o), .id = id };
}

const Row = struct { key: []const u8, val: lsm.Val };

/// The rows under `prefix` in `ranges` at `at`; balance rows that sum to zero are left out (one
/// may or may not be there).
fn rowsAt(a: Allocator, ix: *index.Index, prefix: []const u8, ranges: filter.Ranges, at: ?u64, back: bool) ![]const Row {
    var out: std.ArrayList(Row) = .empty;
    var it = try ix.scan(a, prefix, ranges, .{ .at = at, .back = back });
    while (try it.next()) |e| {
        if (e.val.zeroSum()) continue;
        try out.append(a, .{ .key = try a.dupe(u8, e.key), .val = e.val });
    }
    return out.items;
}

fn expectRows(want: []const Row, got: []const Row, back: bool) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, 0..) |w, i| {
        const g = got[if (back) got.len - 1 - i else i];
        try testing.expectEqualSlices(u8, w.key, g.key);
        if (w.val.isDelta()) try testing.expectEqual(w.val.pair(), g.val.pair()) else try testing.expectEqual(w.val.version(), g.val.version());
    }
}

/// Random checkpoints over a few owners, and the state after each.
const Sim = struct {
    arena: std.heap.ArenaAllocator,
    ix: *index.Index,
    r: std.Random,
    live: std.ArrayList(Obj) = .empty,
    seq: u64 = 0,
    next_id: u32 = 1,
    /// Rows of the owner and balance tables at each checkpoint.
    states: std.ArrayList([2][]const Row) = .empty,

    const owner_prefix = [1]u8{@intFromEnum(index.Table.owner)};
    const balance_prefix = [1]u8{@intFromEnum(index.Table.balance)};

    fn fresh(s: *Sim, version: u64) !Obj {
        var id: [32]u8 = @splat(0xee);
        std.mem.writeInt(u32, id[0..4], s.next_id, .big);
        s.next_id += 1;
        return object(s.arena.allocator(), s.r.uintLessThan(u8, 3), id, version, addr(s.r.uintLessThan(u8, 4)), s.r.uintLessThan(u64, 4));
    }

    fn step(s: *Sim, n: usize) !void {
        const a = s.arena.allocator();
        s.seq += 1;
        var changes: std.ArrayList(index.Index.Change) = .empty;
        for (0..n) |_| {
            const version = s.seq * 1000 + changes.items.len;
            if (s.live.items.len == 0 or s.r.uintLessThan(u8, 4) == 0) {
                const o = try s.fresh(version);
                try changes.append(a, .{ .old = null, .new = o.raw });
                try s.live.append(a, o);
                continue;
            }
            const i = s.r.uintLessThan(usize, s.live.items.len);
            const old = s.live.items[i];
            if (s.r.uintLessThan(u8, 4) == 0) {
                try changes.append(a, .{ .old = old.raw, .new = null });
                _ = s.live.swapRemove(i);
                continue;
            }
            // the same object again (often several times in one checkpoint), often back at values
            // it had before
            const o = try object(a, s.r.uintLessThan(u8, 3), old.id, version, addr(s.r.uintLessThan(u8, 4)), s.r.uintLessThan(u64, 4));
            try changes.append(a, .{ .old = old.raw, .new = o.raw });
            s.live.items[i] = o;
        }
        try s.ix.applyChanges(s.seq, changes.items);
        try s.record();
    }

    fn record(s: *Sim) !void {
        const a = s.arena.allocator();
        try s.states.append(a, .{
            try rowsAt(a, s.ix, &owner_prefix, filter.everything, null, false),
            try rowsAt(a, s.ix, &balance_prefix, filter.everything, null, false),
        });
    }

    /// The checkpoints the window holds read as recorded, forward and backward: the ends and a
    /// random sample.
    fn verify(s: *Sim) !void {
        const gpa = testing.allocator;
        const lo = s.ix.window.held_lo.?;
        var k = lo;
        while (k <= s.seq) : (k += 1) {
            if (k > lo + 1 and k < s.seq and s.seq - lo > 30 and s.r.uintLessThan(u64, s.seq - lo) >= 30) continue;
            var tmp = std.heap.ArenaAllocator.init(gpa);
            defer tmp.deinit();
            const a = tmp.allocator();
            try testing.expect(s.ix.window.readable(k, s.seq));
            const want = s.states.items[k];
            for ([_]bool{ false, true }) |back| {
                try expectRows(want[0], try rowsAt(a, s.ix, &owner_prefix, filter.everything, k, back), back);
                try expectRows(want[1], try rowsAt(a, s.ix, &balance_prefix, filter.everything, k, back), back);
            }
            // a few ranges with gaps between them, cut at rows and between rows
            if (want[0].len >= 6) {
                const w = want[0];
                var cuts: [6]usize = undefined;
                for (&cuts) |*c| c.* = s.r.uintLessThan(usize, w.len);
                std.mem.sort(usize, &cuts, {}, std.sort.asc(usize));
                var rs: std.ArrayList(filter.Range) = .empty;
                for (0..3) |i| {
                    const x, const y = .{ cuts[2 * i], cuts[2 * i + 1] };
                    if (x == y or (i > 0 and cuts[2 * i - 1] == x)) continue;
                    const cut_key = if (i == 1) try std.mem.concat(a, u8, &.{ w[y].key, &.{0} }) else w[y].key;
                    try rs.append(a, .{ .start = w[x].key, .end = if (i == 2 and s.r.boolean()) null else cut_key });
                }
                var sel: std.ArrayList(Row) = .empty;
                for (w) |row| if (filter.contains(rs.items, row.key)) try sel.append(a, row);
                for ([_]bool{ false, true }) |back| try expectRows(sel.items, try rowsAt(a, s.ix, &owner_prefix, rs.items, k, back), back);
            }
        }
        try testing.expect(!s.ix.window.readable(s.seq + 1, s.seq));
        if (s.ix.window.held_lo.? > 0) try testing.expect(!s.ix.window.readable(s.ix.window.held_lo.? - 1, s.seq));
    }
};

fn run(ix: *index.Index, seed: u64, steps: usize, cfg: window.Config) !void {
    var prng = std.Random.DefaultPrng.init(seed);
    var s: Sim = .{ .arena = .init(testing.allocator), .ix = ix, .r = prng.random() };
    defer s.arena.deinit();
    ix.setCheckpoint(0);
    ix.retain(cfg);
    try s.record();
    for (0..steps) |i| {
        try s.step(s.r.uintLessThan(usize, 14));
        // on disk: what the background thread does
        if (ix.db.io != null) try ix.db.settle(&ix.lock);
        if (i % 23 == 0 or i + 1 == steps) try s.verify();
        // the configured count, rounded up to whole blocks
        const w = &ix.window;
        try testing.expect(s.seq - w.held_lo.? < cfg.checkpoints + window.block_span);
        try testing.expect(w.lowest(s.seq) <= @max(w.held_lo.?, s.seq -| (cfg.checkpoints - 1)));
        for (w.blocks.items, 0..) |b, j| {
            try testing.expect(b.hi - b.lo + 1 <= window.block_span);
            if (j > 0) try testing.expectEqual(w.blocks.items[j - 1].hi + 1, b.lo);
        }
        if (w.blocks.items.len > 0) {
            try testing.expectEqual(w.held_lo.? + 1, w.blocks.items[0].lo);
            try testing.expectEqual(s.seq, w.blocks.items[w.blocks.items.len - 1].hi);
        }
    }
}

test "window: every held checkpoint reads as it did at the tip (in memory)" {
    for ([_]u64{ 1, 2, 3 }, [_]u64{ 10, 100, 1000 }) |seed, n| {
        var ix = try index.Index.init(testing.allocator);
        defer ix.deinit();
        try run(&ix, seed, 260, .{ .checkpoints = n });
    }
}

test "window: every held checkpoint reads as it did at the tip (over tables on disk)" {
    const gpa = testing.allocator;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir = try std.fmt.allocPrint(gpa, ".zig-cache/tmp/{s}/ix", .{tmp.sub_path});
    defer gpa.free(dir);
    const ix = try index.Index.open(gpa, testing.io, dir, .{ .mem_bytes = 6 << 10, .max_checkpoints = 5, .ratio = 2, .max_runs = 6, .sync = .none });
    defer {
        ix.deinit();
        gpa.destroy(ix);
    }
    try run(ix, 4, 300, .{ .checkpoints = 150 });
    try testing.expect(ix.db.stats.flushes > 3);
}

test "window: memory bound, gaps, pins" {
    const gpa = testing.allocator;
    var ix = try index.Index.init(gpa);
    defer ix.deinit();
    var prng = std.Random.DefaultPrng.init(9);
    var s: Sim = .{ .arena = .init(gpa), .ix = &ix, .r = prng.random() };
    defer s.arena.deinit();
    const w = &ix.window;
    // off: nothing is kept
    ix.setCheckpoint(0);
    try s.record();
    try s.step(5);
    try testing.expect(!w.enabled() and !w.readable(s.seq, s.seq) and w.blocks.items.len == 0);

    // the memory bound drops the oldest checkpoints, and they count as below the window
    ix.retain(.{ .checkpoints = 5000, .max_bytes = 64 << 10 });
    for (0..400) |_| try s.step(10);
    try testing.expect(w.bytes <= 64 << 10);
    try testing.expect(w.dropped_below > 1 and w.dropped_below == w.held_lo.?);
    try testing.expectEqual(w.held_lo.?, w.lowest(s.seq));
    try s.verify();

    // a pinned checkpoint stays through both bounds, and goes once it is let go
    const k = w.held_lo.?;
    const slot = w.pin(k).?;
    for (0..16) |_| try s.step(10);
    try testing.expect(w.bytes > 64 << 10);
    try testing.expectEqual(k, w.held_lo.?);
    try s.verify();
    w.unpin(slot);
    try s.step(1);
    try testing.expect(w.held_lo.? > k and w.bytes <= 64 << 10);

    // readers that pin the oldest checkpoint one after the other hold at most twice the bound
    const again = w.held_lo.?;
    const held = w.pin(again).?;
    for (0..1000) |_| {
        try s.step(10);
        try testing.expect(w.bytes <= 2 * (64 << 10) + 1);
    }
    try testing.expect(w.held_lo.? > again and !w.readable(again, s.seq));
    try s.verify();
    w.unpin(held);
    try s.step(1);
    try testing.expect(w.bytes <= 64 << 10);

    // a checkpoint that does not follow: only the new state is held; what was held before is not
    // below the window, it is not servable here
    s.seq += 3;
    while (s.states.items.len < s.seq + 1) try s.record();
    try s.step(4);
    try testing.expectEqual(s.seq, w.held_lo.?);
    try testing.expectEqual(@as(usize, 0), w.blocks.items.len);
    try testing.expect(!w.readable(s.seq - 1, s.seq) and w.lowest(s.seq) == 0);
    try s.step(4);
    try s.verify();
}
