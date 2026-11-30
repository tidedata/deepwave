//! The exec store pruner: sui-core `authority_store_pruner.rs` (RocksDB build) over the exec
//! store (run/exec_store.zig) and the checkpoint store, driven by `authority-store-pruning-config`.
//!
//!   - objects (`num-epochs-to-retain`, u64 max: off): every tick, the checkpoints above the
//!     objects watermark and below the highest executed one (built and certified here), whose
//!     epoch is at least `num-epochs-to-retain` behind, in batches of `max-checkpoints-in-batch`
//!     checkpoints or `max-transactions-in-batch` effects: each effects' `modified_at_versions`
//!     give a range delete per object (lowest to highest overwritten version) and, unless
//!     `killswitch-tombstone-pruning`, each tombstone deletes every version up to it. A
//!     validator runs the aggressive pruner: a retention between 0 and u64 max is reset to 0, as
//!     sui-node does. The newest version of a live object is never an overwritten version, so
//!     reads of live state, execution and checkpoint building are unaffected.
//!   - checkpoints (`num-epochs-to-retain-for-checkpoints`, below 2 rounds up to 2; absent:
//!     off): the transactions, effects and events of checkpoints that many epochs back, never
//!     above the objects watermark (unless objects pruning is off), smoothed over the epoch when
//!     `smooth`. The watermark is StateSync's `lowest_available_checkpoint - 1`; a pruned
//!     checkpoint's contents are None to peers. StateSync serves transactions and effects only,
//!     so objects pruning changes nothing it serves.
//!
//! Timing as sui-node: the first tick after `pruning-run-delay-seconds` (default one hour), then
//! every min(epoch duration / 2, 10 s). Checkpoint 0 is never pruned (the loop starts above the
//! watermark, 0 when none). Not modelled: the per-epoch database pruning
//! (`num-latest-epoch-dbs-to-retain`, deepwave keeps no per-epoch databases besides consensus's own
//! retention). RocksDB compaction, which gives pruned bytes back to the disk while sui-node runs:
//! after each tick the exec store rewrites its log once a quarter of it is pruned (`reclaim`).
const std = @import("std");
const types = @import("types");
const bcs = @import("bcs");
const keys = @import("../keys/root.zig");
const exec_store = @import("exec_store.zig");
const ckpt_store = @import("ckpt_store.zig");
const state_sync = @import("state_sync.zig");

const Allocator = std.mem.Allocator;
const Atomic = std.atomic.Value;
const Id = [32]u8;
const ExecStore = exec_store.ExecStore;
const CkptStore = ckpt_store.CkptStore;
const Config = keys.config.Pruning;
const log = std.log.scoped(.authority_store_pruner);

pub const min_tick_ms: u64 = 10 * 1000;

/// `pruning_tick_duration_ms`.
pub fn tickMs(epoch_duration_ms: u64) u64 {
    return @min(epoch_duration_ms / 2, min_tick_ms);
}

/// `smoothed_max_eligible_checkpoint_number`.
pub fn smoothed(ck: *CkptStore, max_eligible: u64, pruned: u64, epoch: u64, epoch_duration_ms: u64, retain: u64) u64 {
    if (epoch < retain) return 0;
    const last = ck.epochLastBuilt(epoch - retain) orelse 0;
    const m = @min(max_eligible, last);
    if (m == 0) return 0;
    const tick = tickMs(epoch_duration_ms);
    const intervals: u64 = if (tick == 0) 1 else epoch_duration_ms / tick;
    const delta: u64 = if (intervals == 0) 1 else (m -| pruned) / intervals;
    return pruned + delta;
}

/// What one batch of effects deletes (`prune_objects_and_indexes`): per object the range of its
/// overwritten versions, and with `tombstones` everything up to each tombstone.
pub fn rangesOf(a: Allocator, effects: []const []const u8, tombstones: bool) ![]ExecStore.PruneRange {
    var live: std.AutoArrayHashMapUnmanaged(Id, [2]u64) = .empty;
    var out: std.ArrayList(ExecStore.PruneRange) = .empty;
    for (effects) |raw| {
        const fx = bcs.decode(types.TransactionEffects, a, raw) catch continue;
        const v2 = switch (fx) {
            .V2 => |v| v,
            .V1 => continue,
        };
        const lamport = v2.lamport_version.@"0";
        for (v2.changed_objects) |c| {
            const id = c[0].@"0".@"0";
            switch (c[1].input_state) {
                .Exist => |e| {
                    const ver = e[0][0].@"0";
                    const gop = try live.getOrPut(a, id);
                    if (!gop.found_existing) gop.value_ptr.* = .{ ver, ver } else {
                        gop.value_ptr[0] = @min(gop.value_ptr[0], ver);
                        gop.value_ptr[1] = @max(gop.value_ptr[1], ver);
                    }
                },
                .NotExist => {},
            }
            if (!tombstones or c[1].output_state != .NotExist) continue;
            // all_tombstones: deleted, unwrapped_then_deleted, wrapped
            const tomb = switch (c[1].input_state) {
                .Exist => c[1].id_operation == .Deleted or c[1].id_operation == .None,
                .NotExist => c[1].id_operation == .Deleted,
            };
            if (tomb) try out.append(a, .{ .id = id, .lo = 0, .hi = lamport });
        }
    }
    var it = live.iterator();
    while (it.next()) |e| try out.append(a, .{ .id = e.key_ptr.*, .lo = e.value_ptr[0], .hi = e.value_ptr[1] });
    return out.items;
}

pub const Mode = enum { objects, checkpoints };

pub const Pruner = struct {
    gpa: Allocator,
    exec: *ExecStore,
    ckpt: *CkptStore,
    cfg: Config,
    epoch_duration_ms: u64,
    stop_flag: Atomic(bool) = .init(false),
    thread: ?std.Thread = null,

    /// `AuthorityStorePruner::new` for a validator: the retention reset, then the loop.
    pub fn start(p: *Pruner) void {
        if (p.cfg.num_epochs_to_retain > 0 and p.cfg.num_epochs_to_retain < std.math.maxInt(u64)) {
            log.warn("Using objects pruner with num_epochs_to_retain = {d} can lead to performance issues", .{p.cfg.num_epochs_to_retain});
            log.warn("Resetting to aggressive pruner.", .{});
            p.cfg.num_epochs_to_retain = 0;
        }
        log.debug("Starting object pruning service with num_epochs_to_retain={d}", .{p.cfg.num_epochs_to_retain});
        p.thread = std.Thread.spawn(.{}, run, .{p}) catch |e| blk: {
            log.err("pruner not started: {s}", .{@errorName(e)});
            break :blk null;
        };
    }

    pub fn stop(p: *Pruner) void {
        p.stop_flag.store(true, .release);
        if (p.thread) |t| t.join();
        p.thread = null;
    }

    fn objectsOn(p: *const Pruner) bool {
        return p.cfg.num_epochs_to_retain != std.math.maxInt(u64);
    }
    fn checkpointsOn(p: *const Pruner) bool {
        const n = p.cfg.checkpointsRetention() orelse return false;
        return n != std.math.maxInt(u64) and n != 0;
    }

    /// Sleeps `ms`, waking for a stop; false when stopped.
    fn sleep(p: *Pruner, ms: u64) bool {
        var left = ms;
        while (left > 0) {
            if (p.stop_flag.load(.acquire)) return false;
            const step: u64 = @min(left, 100);
            var ts: std.c.timespec = .{ .sec = 0, .nsec = @intCast(step * std.time.ns_per_ms) };
            _ = std.c.nanosleep(&ts, &ts);
            left -= step;
        }
        return !p.stop_flag.load(.acquire);
    }

    fn run(p: *Pruner) void {
        const delay_ms = (p.cfg.pruning_run_delay_seconds orelse 60 * 60) * 1000;
        const tick = @max(tickMs(p.epoch_duration_ms), 100);
        if (!p.sleep(delay_ms)) return;
        while (true) {
            if (p.objectsOn()) p.prune(.objects) catch |e| log.err("Failed to prune objects: {s}", .{@errorName(e)});
            if (p.checkpointsOn()) p.prune(.checkpoints) catch |e| log.err("Failed to prune checkpoints: {s}", .{@errorName(e)});
            if (p.exec.reclaim()) |r| {
                if (r) |sz| log.info("exec store compacted {d} -> {d} bytes", .{ sz[0], sz[1] });
            } else |e| log.err("Failed to compact the exec store: {s}", .{@errorName(e)});
            if (!p.sleep(tick)) return;
        }
    }

    /// The highest executed checkpoint (built and certified here) and its epoch.
    fn highestExecuted(p: *Pruner, a: Allocator) !?struct { seq: u64, epoch: u64 } {
        const built = p.ckpt.lastBuiltSeq() orelse return null;
        const cert = p.ckpt.highestCertified() orelse return null;
        const seq = @min(built, cert);
        const b = (try p.ckpt.builtCopy(a, seq)) orelse return null;
        if (b.summary.len < 8) return error.Corrupt;
        return .{ .seq = seq, .epoch = std.mem.readInt(u64, b.summary[0..8], .little) };
    }

    /// `prune_objects_for_eligible_epochs` / `prune_checkpoints_for_eligible_epochs`.
    pub fn prune(p: *Pruner, mode: Mode) !void {
        var arena_state = std.heap.ArenaAllocator.init(p.gpa);
        defer arena_state.deinit();
        const a = arena_state.allocator();
        const hx = (try p.highestExecuted(a)) orelse return;
        var max_eligible = hx.seq;
        var retain: u64 = undefined;
        var from: u64 = undefined;
        switch (mode) {
            .objects => {
                retain = p.cfg.num_epochs_to_retain;
                from = p.exec.highestPrunedObjects();
                if (p.cfg.smooth and retain > 0) max_eligible = smoothed(p.ckpt, max_eligible, from, hx.epoch, p.epoch_duration_ms, retain);
            },
            .checkpoints => {
                retain = p.cfg.checkpointsRetention().?;
                from = p.exec.highestPrunedTxs() orelse 0;
                if (p.cfg.num_epochs_to_retain != std.math.maxInt(u64)) max_eligible = @min(max_eligible, p.exec.highestPrunedObjects());
                if (p.cfg.smooth) max_eligible = smoothed(p.ckpt, max_eligible, from, hx.epoch, p.epoch_duration_ms, retain);
            },
        }
        try p.pruneRange(a, mode, retain, from, max_eligible, hx.epoch);
    }

    /// `prune_for_eligible_epochs`.
    fn pruneRange(p: *Pruner, a: Allocator, mode: Mode, retain: u64, from: u64, max_eligible: u64, current_epoch: u64) !void {
        var seq = from;
        var ckpts: usize = 0;
        var effects: std.ArrayList([]const u8) = .empty;
        var txs: std.ArrayList(Id) = .empty;
        while (true) {
            if (p.stop_flag.load(.acquire)) return;
            const next = seq + 1;
            if (p.ckpt.certifiedBytes(next) == null) break;
            const b = (try p.ckpt.builtCopy(a, next)) orelse return error.MissingContents;
            if (b.summary.len < 8) return error.Corrupt;
            const epoch = std.mem.readInt(u64, b.summary[0..8], .little);
            if (current_epoch < epoch +| retain or next >= max_eligible) break;
            seq = next;
            const layout = state_sync.parseContents(a, b.contents) catch return error.Corrupt;
            log.info("scheduling pruning for checkpoint {d}", .{seq});
            ckpts += 1;
            for (layout.items) |it| {
                try txs.append(a, it.tx);
                if (p.exec.effects(&it.tx)) |fx| try effects.append(a, fx);
            }
            if (effects.items.len >= p.cfg.max_transactions_in_batch or ckpts >= p.cfg.max_checkpoints_in_batch) {
                try p.flush(a, mode, seq, effects.items, txs.items);
                ckpts = 0;
                effects.clearRetainingCapacity();
                txs.clearRetainingCapacity();
            }
        }
        if (ckpts > 0) try p.flush(a, mode, seq, effects.items, txs.items);
    }

    fn flush(p: *Pruner, a: Allocator, mode: Mode, seq: u64, effects: []const []const u8, txs: []const Id) !void {
        switch (mode) {
            .objects => {
                const ranges = try rangesOf(a, effects, !p.cfg.killswitch_tombstone_pruning);
                const n = try p.exec.pruneObjects(seq, ranges);
                log.debug("pruned {d} object versions up to checkpoint {d}", .{ n, seq });
            },
            .checkpoints => try p.exec.pruneTxs(seq, txs),
        }
    }
};

test "pruner: tick and smoothing as sui-core's" {
    try std.testing.expectEqual(@as(u64, 10_000), tickMs(86_400_000));
    try std.testing.expectEqual(@as(u64, 5_000), tickMs(10_000));
}

test "exec store pruning: range deletes, tombstones, watermarks, durable and compacted at open" {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pb: [std.fs.max_path_bytes]u8 = undefined;
    const db = pb[0..try tmp.dir.realPath(io, &pb)];
    const id1: Id = @splat(1);
    const id2: Id = @splat(2);
    const owner: Id = @splat(9);
    const d1: Id = @splat(0xd1);
    const d2: Id = @splat(0xd2);
    const d3: Id = @splat(0xd3);
    {
        var s = try ExecStore.open(gpa, io, db);
        defer s.close();
        try s.commitTx(&.{ .digest = d1, .td_bcs = "td1", .effects_bcs = "fx1", .written = &.{ try exec_store.testObject(a, id1, 1, owner), try exec_store.testObject(a, id2, 1, owner) } });
        try s.commitTx(&.{ .digest = d2, .td_bcs = "td2", .effects_bcs = "fx2", .written = &.{try exec_store.testObject(a, id1, 5, owner)}, .removed = &.{.{ .id = id2, .version = 5, .kind = .deleted }} });
        try s.commitTx(&.{ .digest = d3, .td_bcs = "td3", .effects_bcs = "fx3", .written = &.{try exec_store.testObject(a, id1, 9, owner)} });
        // d2 overwrote id1@1 and deleted id2 at 5: the overwritten version and the tombstone go
        try std.testing.expectEqual(@as(usize, 3), try s.pruneObjects(4, &.{ .{ .id = id1, .lo = 1, .hi = 1 }, .{ .id = id2, .lo = 0, .hi = 5 } }));
        try std.testing.expect(s.objectAt(&id1, 1) == null);
        try std.testing.expect(s.objectAt(&id1, 5) != null);
        try std.testing.expect(s.latestVersion(&id2) == null);
        try std.testing.expectEqual(@as(u64, 9), s.latestVersion(&id1).?.version);
        try s.pruneTxs(3, &.{d1});
        try std.testing.expect(s.executed(&d1) == null);
        try std.testing.expectEqual(@as(?u64, 3), s.highestPrunedTxs());
        try std.testing.expectEqual(@as(u64, 4), s.highestPrunedObjects());
        // a quarter or more of the log is dead: the disk comes back without a reopen, reads
        // and later writes are unaffected, and the file holds no prune record
        const before = s.end;
        const sz = (try s.reclaim()).?;
        try std.testing.expectEqual(before, sz[0]);
        try std.testing.expect(sz[1] < sz[0]);
        try std.testing.expectEqual(@as(u64, 0), s.dead_bytes);
        try std.testing.expect((try s.reclaim()) == null);
        const st = try tmp.dir.statFile(io, "validator/exec/exec.log", .{});
        try std.testing.expectEqual(sz[1], st.size);
        try std.testing.expect(s.objectAt(&id1, 5) != null);
        try std.testing.expectEqualStrings("fx2", s.effects(&d2).?);
        try s.commitTx(&.{ .digest = @splat(0xd4), .td_bcs = "td4", .effects_bcs = "fx4", .written = &.{try exec_store.testObject(a, id1, 11, owner)} });
        try std.testing.expect(sz[1] < s.end);
        // a prune record left in the log: the next open replays it and compacts there
        _ = try s.pruneObjects(4, &.{});
    }
    // reopen: the prune replays, the log is compacted, the result is the same
    var s = try ExecStore.open(gpa, io, db);
    defer s.close();
    try std.testing.expectEqual(@as(u64, 0), s.replayed_prunes);
    try std.testing.expect(s.objectAt(&id1, 1) == null);
    try std.testing.expect(s.objectAt(&id1, 5) != null);
    try std.testing.expect(s.objectAt(&id1, 9) != null);
    try std.testing.expect(s.latestVersion(&id2) == null);
    try std.testing.expect(s.executed(&d1) == null);
    try std.testing.expectEqualStrings("fx2", s.effects(&d2).?);
    try std.testing.expectEqual(@as(?u64, 3), s.highestPrunedTxs());
    try std.testing.expectEqual(@as(u64, 4), s.highestPrunedObjects());
    // and opens again the same (the compacted log has no prune records left to replay)
    var s2 = try ExecStore.open(gpa, io, db);
    defer s2.close();
    try std.testing.expectEqual(@as(usize, 3), s2.txCount());
    try std.testing.expectEqualStrings("fx4", s2.effects(&@as(Id, @splat(0xd4))).?);
    try std.testing.expect(s2.objectAt(&id1, 5) != null);
}
