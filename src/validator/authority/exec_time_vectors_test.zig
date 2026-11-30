//! ExecutionTimeObserver vectors (testdata/exec_time_obs.jsonl) from Mysten's own code:
//! `zui-truth-exec exec-time-obs` (tools/truth/exec/src/exec_time) compiles sui-core 1.83.1's
//! execution_time_estimator.rs and drives `ExecutionTimeObserver` under tokio's paused clock:
//! clock advances, `update_indebted_objects`, and `record_local_observations_timing` over PTBs
//! with shared inputs of every mutability and commands of every kind (Publish skipped, variable
//! length commands divided by their length), timings that stop at an abort, outnumber the
//! commands or are all zero. Variants: utilization threshold, diff threshold (0, 0.1, 0.5),
//! min interval, gas-price weighting on (windows 20 and 3) and off, target utilization, tiny
//! LRU caches, and a rate-limit burst (rate 1/s, burst 3: governor's clock is real time, so
//! that case checks the burst count only). Each record's shared observation (generation
//! relative to the first, keys, durations in ns) must come out of exec_time_observer.zig
//! identically under the same scripted clock. The file is identical at 1.84.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const obs = @import("exec_time_observer.zig");
const congestion = @import("congestion.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const text = @embedFile("testdata/exec_time_obs.jsonl");

const Scripted = struct {
    now: u64 = 1_000_000_000_000,
    fn read(ctx: ?*anyopaque) u64 {
        const s: *Scripted = @ptrCast(@alignCast(ctx.?));
        return s.now;
    }
};

fn unhex(a: Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

fn int(v: std.json.Value) u64 {
    return @intCast(v.integer);
}

fn float(v: std.json.Value) f64 {
    return switch (v) {
        .float => |f| f,
        .integer => |i| @floatFromInt(i),
        else => unreachable,
    };
}

test "ExecutionTimeObserver: Mysten 1.83.1 vectors" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var scenarios: usize = 0;
    var records: usize = 0;
    var shared: usize = 0;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        const v = (try std.json.parseFromSliceLeaky(std.json.Value, a, line, .{})).object;
        const name = v.get("name").?.string;
        const c = v.get("cfg").?.object;
        const cfg: obs.Config = .{
            .observation_cache_size = @intCast(int(c.get("obs_cache").?)),
            .object_utilization_cache_size = @intCast(int(c.get("util_cache").?)),
            .observation_sharing_object_utilization_threshold_ns = int(c.get("threshold_ns").?),
            .observation_sharing_diff_threshold = float(c.get("diff").?),
            .observation_sharing_min_interval_ns = int(c.get("min_interval_ns").?),
            .observation_sharing_rate_limit = @intCast(int(c.get("rate").?)),
            .observation_sharing_burst_limit = @intCast(int(c.get("burst").?)),
            .enable_gas_price_weighting = c.get("gas_weighting").?.bool,
            .weighted_moving_average_window_size = @intCast(int(c.get("window").?)),
        };
        var clock: Scripted = .{};
        var o = obs.Observer.init(testing.allocator, cfg, int(c.get("target_utilization").?), .{ .ctx = &clock, .now = Scripted.read }, 0);
        defer o.deinit();
        scenarios += 1;

        for (v.get("ops").?.array.items, 0..) |opv, step| {
            const op = opv.object;
            if (op.get("advance_ns")) |d| {
                clock.now += int(d);
                continue;
            }
            if (op.get("debts")) |ds| {
                const ids = try a.alloc(obs.Id, ds.array.items.len);
                for (ds.array.items, ids) |h, *id| _ = try std.fmt.hexToBytes(id, h.string);
                try o.updateIndebted(ids);
                continue;
            }
            const pt = try bcs.decode(types.ProgrammableTransaction, a, try unhex(a, op.get("ptb").?.string));
            const tv = op.get("timings").?.array.items;
            const timings = try a.alloc(obs.Timing, tv.len);
            for (tv, timings) |t, *x| x.* = .{ .ns = int(t.array.items[0]), .abort = t.array.items[1].bool };
            const got = try o.record(a, &pt, timings, int(op.get("total_ns").?), int(op.get("gas_price").?));
            records += 1;
            const want = op.get("shared").?;
            if (want == .null) {
                if (got != null) {
                    std.debug.print("{s} op {d}: zui shared {d} estimates, Mysten nothing\n", .{ name, step, got.?.estimates.len });
                    return error.TestUnexpectedResult;
                }
                continue;
            }
            shared += 1;
            const g = got orelse {
                std.debug.print("{s} op {d}: Mysten shared, zui nothing\n", .{ name, step });
                return error.TestUnexpectedResult;
            };
            const w = want.object;
            try testing.expectEqual(int(w.get("gen").?), g.generation);
            const we = w.get("estimates").?.array.items;
            testing.expectEqual(we.len, g.estimates.len) catch |e| {
                std.debug.print("{s} op {d}: estimate count\n", .{ name, step });
                return e;
            };
            for (we, g.estimates) |pair, ge| {
                const key = try congestion.keyFromBytes(a, ge.key);
                const kb = try bcs.encodeAlloc(types.ExecutionTimeObservationKey, a, &key);
                try testing.expectEqualSlices(u8, try unhex(a, pair.array.items[0].string), kb);
                testing.expectEqual(int(pair.array.items[1]), ge.ns) catch |e| {
                    std.debug.print("{s} op {d}: duration\n", .{ name, step });
                    return e;
                };
            }
        }
    }
    // the vectors are generated on a test machine (tools/truth/exec README, exec-time-obs)
    if (scenarios == 0) return error.SkipZigTest;
    try testing.expect(records > 0 and shared > 0);
    std.debug.print("exec time observer vectors: {d} scenarios, {d} records, {d} shared, 0 mismatches\n", .{ scenarios, records, shared });
}

test "ExecutionTimeObserver: shares utilization and indebted adjustments, skips Publish" {
    const a = testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(a);
    defer arena_state.deinit();
    const ar = arena_state.allocator();
    var clock: Scripted = .{};
    var o = obs.Observer.init(a, .{ .observation_sharing_object_utilization_threshold_ns = 0 }, 50, .{ .ctx = &clock, .now = Scripted.read }, 7);
    defer o.deinit();

    var obj: types.ObjectID = .{ .@"0" = .{ .@"0" = @splat(0) } };
    obj.@"0".@"0"[31] = 1;
    const inputs = [_]types.CallArg{.{ .Object = .{ .SharedObject = .{ .id = obj, .initial_shared_version = .{ .@"0" = 1 }, .mutability = .Mutable } } }};
    const split: types.Command = .{ .SplitCoins = .{ .GasCoin, &.{ .{ .Input = 0 }, .{ .Input = 0 } } } };
    const publish: types.Command = .{ .Publish = .{ &.{}, &.{} } };
    const pt: types.ProgrammableTransaction = .{ .inputs = &inputs, .commands = &.{ split, publish } };

    // first sample: shared (nothing shared yet); the 1 ms overhead goes by measured share, all
    // of it to the split (Publish measured 0 and is never shared), then / (2 amounts + 1)
    const r1 = (try o.record(ar, &pt, &.{ .{ .ns = 3_000_000 }, .{ .ns = 0 } }, 4_000_000, 1000)).?;
    try testing.expectEqual(@as(u64, 7), r1.generation);
    try testing.expectEqual(@as(usize, 1), r1.estimates.len);
    try testing.expectEqual(@as(u64, 4_000_000 / 3), r1.estimates[0].ns);
    // within the min interval: nothing
    try testing.expect((try o.record(ar, &pt, &.{ .{ .ns = 9_000_000 }, .{ .ns = 0 } }, 9_000_000, 1000)) == null);
    // after it, an upward change over 10% is shared
    clock.now += 5 * std.time.ns_per_s;
    const r3 = (try o.record(ar, &pt, &.{ .{ .ns = 9_000_000 }, .{ .ns = 0 } }, 9_000_000, 1000)).?;
    try testing.expectEqual(@as(u64, 8), r3.generation);
    try testing.expectEqual(@as(u64, (4_000_000 / 3 + 9_000_000 / 3 + 9_000_000 / 3) / 3), r3.estimates[0].ns);
}
