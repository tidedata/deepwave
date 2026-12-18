//! `CheckpointQueue` (sui-core `consensus_handler.rs`, 1.83.1, `split_checkpoints_in_consensus_handler`):
//! the consensus handler's accumulator of checkpoint roots. The handler turns every consensus
//! commit into one or more *chunks* of at most `max_transactions_per_checkpoint` schedulables
//! (`chunkSizes`), pushes each chunk here, and the queue decides when the buffered roots become a
//! PendingCheckpoint:
//!
//!   - before a chunk is added: if the buffer is non-empty and would exceed `max_tx`, the buffer
//!     is flushed first (a forced flush),
//!   - after a commit: `flush(timestamp, force)`, which only flushes once
//!     `min_checkpoint_interval_ms` elapsed since the last flushed checkpoint (the end of an epoch
//!     forces it, and so does a queue that stayed non-empty for
//!     `checkpoint_queue_max_undrained_ms` of commit time, protocol 146),
//!   - a flush drains every buffered root into ONE PendingCheckpoint whose timestamp, height,
//!     commit ref and rejected-transactions digest are those of the last buffered root, and
//!     whose sequence number is the next one.
//!
//! The execution scheduler side of `push_chunk` (sending schedulables for execution) is the
//! handler's (val-authority). Roots are copied into the queue; the PendingCheckpoint a flush
//! returns is allocated in the arena the caller passes.
const std = @import("std");
const types = @import("types");
const iface = @import("../iface.zig");

pub const Error = error{OutOfMemory};

/// The run of commits that ended with a non-empty queue (`undrained_flush_ms`, `undrained_since`).
/// Every commit carrying randomness, or overflowing `max_tx`, keeps the queue non-empty; Sui's
/// consensus output persists only up to commits that drain it, so a long run forces a flush.
pub const UndrainedRun = struct {
    /// Null: no limit (before protocol 146), and no run is kept.
    limit_ms: ?u64 = null,
    since: ?u64 = null,

    /// `undrained_run_expired`.
    pub fn expired(u: UndrainedRun, commit_ts: u64) bool {
        const limit = u.limit_ms orelse return false;
        const since = u.since orelse return false;
        return commit_ts -| since >= limit;
    }

    /// The end of `push_commit`.
    pub fn endCommit(u: *UndrainedRun, commit_ts: u64, drained: bool) void {
        if (u.limit_ms == null) return;
        if (drained) u.since = null else if (u.since == null) u.since = commit_ts;
    }
};

/// What one `pushCommit` did (`CommitCheckpoints`).
pub const CommitCheckpoints = struct {
    checkpoints: []const iface.PendingCheckpoint,
    drained: bool,
    forced_drain: bool,
};

const Queued = struct {
    roots: iface.CheckpointRoots,
    timestamp_ms: u64,
    commit: @FieldType(iface.PendingCheckpointInfo, "consensus_commit_ref"),
    rejected: types.Digest,
};

pub const Queue = struct {
    gpa: std.mem.Allocator,
    last_built_timestamp: u64,
    pending: std.ArrayList(Queued) = .empty,
    height: u64,
    pending_tx_count: usize = 0,
    current_seq: u64,
    max_tx: usize,
    min_interval_ms: u64,
    undrained: UndrainedRun = .{},

    /// `last_built_timestamp`/`height`/`next_seq` resume from the last pending checkpoint written.
    pub fn init(gpa: std.mem.Allocator, last_built_timestamp: u64, height: u64, next_seq: u64, max_tx: usize, min_interval_ms: u64) Queue {
        return .{ .gpa = gpa, .last_built_timestamp = last_built_timestamp, .height = height, .current_seq = next_seq, .max_tx = max_tx, .min_interval_ms = min_interval_ms };
    }

    pub fn deinit(q: *Queue) void {
        for (q.pending.items) |*p| freeRoots(q.gpa, p.roots);
        q.pending.deinit(q.gpa);
    }

    pub fn isEmpty(q: *const Queue) bool {
        return q.pending.items.len == 0;
    }

    /// `next_height`: the height of the next chunk.
    pub fn nextHeight(q: *Queue) u64 {
        q.height += 1;
        return q.height;
    }

    /// The sequence number of the last assigned checkpoint (`checkpoint_seq`).
    pub fn lastAssignedSeq(q: *const Queue) ?u64 {
        return if (q.current_seq == 0) null else q.current_seq - 1;
    }

    /// `push_chunk`: returns the checkpoint flushed because the chunk would overflow `max_tx`.
    pub fn pushChunk(
        q: *Queue,
        arena: std.mem.Allocator,
        chunk_roots: iface.CheckpointRoots,
        timestamp_ms: u64,
        commit: @FieldType(iface.PendingCheckpointInfo, "consensus_commit_ref"),
        rejected: types.Digest,
    ) Error!?iface.PendingCheckpoint {
        const user_tx_count = chunk_roots.tx_roots.len;
        var flushed: ?iface.PendingCheckpoint = null;
        if (q.pending_tx_count > 0 and q.pending_tx_count + user_tx_count > q.max_tx) {
            flushed = try q.flushForced(arena);
        }
        const copy = try copyRoots(q.gpa, chunk_roots);
        errdefer freeRoots(q.gpa, copy);
        try q.pending.append(q.gpa, .{ .roots = copy, .timestamp_ms = timestamp_ms, .commit = commit, .rejected = rejected });
        q.pending_tx_count += user_tx_count;
        return flushed;
    }

    /// `push_commit`: the commit's chunks, a flush, then its randomness chunks, which go into a
    /// later checkpoint unless the flush is forced (the final round, or an expired undrained run).
    pub fn pushCommit(
        q: *Queue,
        arena: std.mem.Allocator,
        chunks: []const iface.CheckpointRoots,
        randomness_chunks: []const iface.CheckpointRoots,
        timestamp_ms: u64,
        commit: @FieldType(iface.PendingCheckpointInfo, "consensus_commit_ref"),
        rejected: types.Digest,
        final_round: bool,
    ) Error!CommitCheckpoints {
        var out: std.ArrayList(iface.PendingCheckpoint) = .empty;
        for (chunks) |c| if (try q.pushChunk(arena, c, timestamp_ms, commit, rejected)) |p| try out.append(arena, p);
        const forced_drain = q.undrained.expired(timestamp_ms);
        const force = final_round or forced_drain;
        if (try q.flush(arena, timestamp_ms, force)) |p| try out.append(arena, p);
        for (randomness_chunks) |c| if (try q.pushChunk(arena, c, timestamp_ms, commit, rejected)) |p| try out.append(arena, p);
        if (force) if (try q.flush(arena, timestamp_ms, true)) |p| try out.append(arena, p);
        q.undrained.endCommit(timestamp_ms, q.isEmpty());
        return .{ .checkpoints = out.items, .drained = q.isEmpty(), .forced_drain = forced_drain };
    }

    /// `flush`: honours `min_checkpoint_interval_ms` unless `force`.
    pub fn flush(q: *Queue, arena: std.mem.Allocator, current_timestamp_ms: u64, force: bool) Error!?iface.PendingCheckpoint {
        if (!force and current_timestamp_ms < q.last_built_timestamp +| q.min_interval_ms) return null;
        return q.flushForced(arena);
    }

    fn flushForced(q: *Queue, arena: std.mem.Allocator) Error!?iface.PendingCheckpoint {
        if (q.pending.items.len == 0) return null;
        const n = q.pending.items.len;
        const out_roots = try arena.alloc(iface.CheckpointRoots, n);
        for (q.pending.items, out_roots) |*p, *r| r.* = try copyRoots(arena, p.roots);
        const last = q.pending.items[n - 1];
        const out: iface.PendingCheckpoint = .{
            .roots = out_roots,
            .details = .{
                .timestamp_ms = last.timestamp_ms,
                .last_of_epoch = false,
                .checkpoint_height = last.roots.height,
                .consensus_commit_ref = last.commit,
                .rejected_transactions_digest = last.rejected,
                .checkpoint_seq = q.current_seq,
            },
        };
        q.last_built_timestamp = last.timestamp_ms;
        q.pending_tx_count = 0;
        q.current_seq += 1;
        for (q.pending.items) |*p| freeRoots(q.gpa, p.roots);
        q.pending.clearRetainingCapacity();
        return out;
    }
};

/// Sizes of the chunks `schedulables.chunks(max)` yields: full chunks then the remainder
/// (none for no schedulables). The caller allocates the heights with `Queue.nextHeight`.
pub fn chunkSizes(arena: std.mem.Allocator, n_schedulables: usize, max_per_chunk: usize) Error![]usize {
    if (n_schedulables == 0 or max_per_chunk == 0) return &.{};
    const n = (n_schedulables + max_per_chunk - 1) / max_per_chunk;
    const out = try arena.alloc(usize, n);
    for (out, 0..) |*s, i| s.* = @min(max_per_chunk, n_schedulables - i * max_per_chunk);
    return out;
}

fn copyRoots(a: std.mem.Allocator, r: iface.CheckpointRoots) Error!iface.CheckpointRoots {
    return .{ .tx_roots = try a.dupe(iface.TransactionKey, r.tx_roots), .settlement_root = r.settlement_root, .height = r.height };
}

fn freeRoots(a: std.mem.Allocator, r: iface.CheckpointRoots) void {
    a.free(r.tx_roots);
}

// ---------------------------------------------------------------- tests (the queue tests of consensus_handler.rs)

const testing = std.testing;

fn mkRoots(a: std.mem.Allocator, n: usize, height: u64) !iface.CheckpointRoots {
    const keys = try a.alloc(iface.TransactionKey, n);
    for (keys, 0..) |*k, i| k.* = .{ .digest = .{ .@"0" = .{ .@"0" = @splat(@intCast(i)) } } };
    return .{ .tx_roots = keys, .settlement_root = null, .height = height };
}

fn commitRef(i: u32) @FieldType(iface.PendingCheckpointInfo, "consensus_commit_ref") {
    return .{ .index = i, .digest = std.mem.zeroes(@FieldType(@FieldType(iface.PendingCheckpointInfo, "consensus_commit_ref"), "digest")) };
}

const zero_digest: types.Digest = .{ .@"0" = @splat(0) };

test "flush drains all roots into one checkpoint" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var q = Queue.init(testing.allocator, 0, 0, 0, 1000, 0);
    defer q.deinit();
    try testing.expect((try q.pushChunk(a, try mkRoots(a, 5, 1), 1000, commitRef(1), zero_digest)) == null);
    try testing.expect((try q.pushChunk(a, try mkRoots(a, 3, 2), 1000, commitRef(1), zero_digest)) == null);
    const p = (try q.flush(a, 1000, true)).?;
    try testing.expect(q.isEmpty());
    try testing.expectEqual(@as(usize, 2), p.roots.len);
    try testing.expectEqual(@as(u64, 0), p.details.checkpoint_seq);
    try testing.expectEqual(@as(u64, 2), p.details.checkpoint_height);
    try testing.expectEqual(@as(?u64, 0), q.lastAssignedSeq());
}

test "flush respects the minimum checkpoint interval" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var q = Queue.init(testing.allocator, 1000, 0, 0, 1000, 200);
    defer q.deinit();
    _ = try q.pushChunk(a, try mkRoots(a, 5, 1), 1000, commitRef(1), zero_digest);
    try testing.expect((try q.flush(a, 1199, false)) == null);
    try testing.expectEqual(@as(usize, 1), q.pending.items.len);
    try testing.expect((try q.flush(a, 1200, false)) != null);
    try testing.expect(q.isEmpty());
}

test "a chunk that would exceed max_tx flushes the buffer first" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var q = Queue.init(testing.allocator, 1000, 0, 0, 10, 0);
    defer q.deinit();
    _ = try q.pushChunk(a, try mkRoots(a, 6, 1), 1000, commitRef(1), zero_digest);
    const flushed = try q.pushChunk(a, try mkRoots(a, 6, 2), 1000, commitRef(2), zero_digest);
    try testing.expect(flushed != null);
    try testing.expectEqual(@as(usize, 1), q.pending.items.len);
    try testing.expectEqual(@as(u64, 1), q.current_seq);
}

test "chunk sizes" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try testing.expectEqualSlices(usize, &.{ 10, 10, 5 }, try chunkSizes(a, 25, 10));
    try testing.expectEqualSlices(usize, &.{3}, try chunkSizes(a, 3, 10));
    try testing.expectEqual(@as(usize, 0), (try chunkSizes(a, 0, 10)).len);
}

// ---- push_commit (1.86.1)

const CommitResult = struct {
    /// The root heights of each emitted checkpoint.
    checkpoints: []const []const u64,
    n_regular: usize,
    first_height: u64,
    drained: bool,
    forced_drain: bool,

    fn isRandomness(r: CommitResult, height: u64) bool {
        return height >= r.first_height + r.n_regular;
    }
};

/// `new_for_testing`: the limit is 1000 ms, raised to the checkpoint interval.
fn testQueue(last_built: u64, height: u64, seq: u64, max_tx: usize, interval: u64) Queue {
    var q = Queue.init(testing.allocator, last_built, height, seq, max_tx, interval);
    q.undrained.limit_ms = @max(1000, interval);
    return q;
}

/// `run_commit_with`: one regular chunk per entry of `regular`, one randomness chunk per entry of
/// `randomness`.
fn runCommit(a: std.mem.Allocator, q: *Queue, commit: u32, ts: u64, regular: []const usize, randomness: []const usize, final_round: bool) !CommitResult {
    const first = q.height + 1;
    const r1 = try a.alloc(iface.CheckpointRoots, regular.len);
    for (regular, r1) |n, *r| r.* = try mkRoots(a, n, q.nextHeight());
    const r2 = try a.alloc(iface.CheckpointRoots, randomness.len);
    for (randomness, r2) |n, *r| r.* = try mkRoots(a, n, q.nextHeight());
    const res = try q.pushCommit(a, r1, r2, ts, commitRef(commit), zero_digest, final_round);
    const heights = try a.alloc([]const u64, res.checkpoints.len);
    for (res.checkpoints, heights) |c, *h| {
        const hs = try a.alloc(u64, c.roots.len);
        for (c.roots, hs) |r, *x| x.* = r.height;
        h.* = hs;
    }
    return .{ .checkpoints = heights, .n_regular = regular.len, .first_height = first, .drained = res.drained, .forced_drain = res.forced_drain };
}

/// `undrained_runs`: the longest run of undrained commits over 60 commits, and the last run.
fn undrainedRuns(with_limit: bool, spacing: u64, max_tx: usize, regular: []const usize, randomness: []const usize) !struct { u32, u32 } {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var q = testQueue(0, 0, 0, max_tx, 200);
    defer q.deinit();
    if (!with_limit) q.undrained.limit_ms = null;
    var run: u32 = 0;
    var longest: u32 = 0;
    for (1..61) |i| {
        const r = try runCommit(arena_state.allocator(), &q, @intCast(i), 1000 + i * spacing, regular, randomness, false);
        run = if (r.drained) 0 else run + 1;
        longest = @max(longest, run);
    }
    return .{ longest, run };
}

test "the queue drains under sustained load" {
    // test_queue_drains_under_sustained_load
    try testing.expectEqual(@as(u32, 10), (try undrainedRuns(true, 100, 10, &.{ 10, 5 }, &.{}))[0]);
    try testing.expectEqual(@as(u32, 60), (try undrainedRuns(false, 100, 10, &.{ 10, 5 }, &.{}))[1]);
}

test "the queue drains when every commit has randomness" {
    // test_queue_drains_when_every_commit_has_randomness
    try testing.expectEqual(@as(u32, 2), (try undrainedRuns(true, 500, 1000, &.{3}, &.{1}))[0]);
    try testing.expectEqual(@as(u32, 4), (try undrainedRuns(true, 300, 1000, &.{3}, &.{1}))[0]);
    try testing.expectEqual(@as(u32, 60), (try undrainedRuns(false, 500, 1000, &.{3}, &.{1}))[1]);
}

test "a forced flush keeps randomness in its own checkpoint" {
    // test_forced_flush_keeps_randomness_separate
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var q = testQueue(0, 0, 0, 10, 200);
    defer q.deinit();
    var forced: usize = 0;
    for (1..61) |i| {
        const r = try runCommit(arena_state.allocator(), &q, @intCast(i), 1000 + i * 100, &.{ 10, 5 }, &.{1}, false);
        if (!r.forced_drain) continue;
        forced += 1;
        try testing.expect(r.drained);
        for (r.checkpoints) |c| {
            var has_randomness = false;
            var has_regular = false;
            for (c) |h| if (h >= r.first_height) {
                if (r.isRandomness(h)) has_randomness = true else has_regular = true;
            };
            try testing.expect(!(has_randomness and has_regular));
        }
    }
    try testing.expect(forced >= 5);
}

test "the final round flushes randomness separately" {
    // test_final_round_flushes_randomness_separately
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var q = testQueue(1000, 0, 0, 1000, 200);
    defer q.deinit();
    const r = try runCommit(arena_state.allocator(), &q, 1, 1000, &.{2}, &.{1}, true);
    try testing.expectEqual(@as(usize, 2), r.checkpoints.len);
    try testing.expectEqualSlices(u64, &.{1}, r.checkpoints[0]);
    try testing.expectEqualSlices(u64, &.{2}, r.checkpoints[1]);
    try testing.expect(r.drained and !r.forced_drain);
}

test "the forced flush waits for a longer checkpoint interval" {
    // test_forced_flush_waits_for_longer_interval
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var q = testQueue(0, 0, 0, 1000, 1500);
    defer q.deinit();
    for ([_]bool{ false, false, false, true, false, false }, 1..) |want, i| {
        const r = try runCommit(arena_state.allocator(), &q, @intCast(i), 1000 + i * 500, &.{}, &.{1}, false);
        try testing.expectEqual(want, r.forced_drain);
    }
}

test "a queue rebuilt at a drained commit forms the same checkpoints" {
    // test_queue_rebuilt_at_drained_commit_matches
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var original = testQueue(0, 0, 0, 1000, 200);
    defer original.deinit();
    var commit: u32 = 0;
    var drained: usize = 0;
    while (drained < 3) {
        commit += 1;
        try testing.expect(commit <= 20);
        const r = try runCommit(a, &original, commit, 1000 + @as(u64, commit) * 500, &.{3}, &.{1}, false);
        drained += @intFromBool(r.drained);
    }
    var rebuilt = testQueue(original.last_built_timestamp, original.height, original.current_seq, 1000, 200);
    defer rebuilt.deinit();
    drained = 0;
    for (0..30) |_| {
        commit += 1;
        const ts = 1000 + @as(u64, commit) * 500;
        const want = try runCommit(a, &original, commit, ts, &.{3}, &.{1}, false);
        const got = try runCommit(a, &rebuilt, commit, ts, &.{3}, &.{1}, false);
        try testing.expectEqualDeep(want, got);
        drained += @intFromBool(want.drained);
    }
    try testing.expect(drained >= 5);
}
