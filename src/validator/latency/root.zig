//! val-fast-finality: the under-200 ms finality work
//! (docs/VALIDATOR-DESIGN.md 10). Everything here is
//! measurement or OFF by default; nothing signs with a validator key.
//!   - tracer/hist/report: per-stage latency budget (iface.Stage and consensus Tracer), fixed
//!     bucket histograms, budget table, dump file. `deepwave-validator budget`.
//!   - fastpath: the Mysticeti fast-path finalization rule of 1.83.1 (vote tracker, direct
//!     finalize) plus a passive observer of DAG-certificate lead over commit.
//!   - preconfirm: signed "it is going in" notices at commit time, zui-only, behind a flag.
//!   - routes: DoubleZero / colocation alternate consensus addresses, as config.
//!   - Shadow: checkpoint-level shadowing of another validator (a Mysten one beside deepwave): compare
//!     what each built at a sequence number and, on a difference, produce the section of sui-core's
//!     `checkpoint_fork_dump.txt` (checkpoints/fork_dump.zig) for it.
const std = @import("std");
const iface = @import("../iface.zig");
const types = @import("types");
const fork_dump = @import("../checkpoints/fork_dump.zig");

pub const hist = @import("hist.zig");
pub const tracer = @import("tracer.zig");
pub const report = @import("report.zig");
pub const sim = @import("sim.zig");
pub const cli = @import("cli.zig");
pub const fastpath = @import("fastpath.zig");
pub const preconfirm = @import("preconfirm.zig");
pub const routes = @import("routes.zig");

pub const Error = error{ OutOfMemory, Malformed };

pub const Flags = struct {
    /// Collect the stage budget (StageTracer, Observer).
    trace: bool = false,
    shadow: bool = false,
    /// Emit signed preconfirmation notices to subscribers (zui-only, not Sui protocol).
    preconfirmations: bool = false,
    /// Reserved: an active early-execution path. 1.83.1 has none to follow, so enabling it is
    /// refused (fastpath.Observer.refuseExperimental).
    experimental_fast_path: bool = false,
};

pub const StageTracer = tracer.StageTracer;

/// Wires the flagged parts together for one validator process. With every flag off, `init`
/// allocates nothing and `tracer()` hands back the null tracers (one branch per mark site).
pub const Latency = struct {
    flags: Flags,
    stage: ?*StageTracer = null,
    hub: ?*preconfirm.Hub = null,
    notifier: ?preconfirm.Notifier = null,

    pub const Config = struct {
        flags: Flags = .{},
        /// In-flight timelines the tracer tracks.
        trace_capacity: usize = 1 << 14,
        /// Ed25519 seed of the preconfirmation notice key (never a validator key); required with
        /// flags.preconfirmations.
        notice_seed: ?[32]u8 = null,
        epoch: u64 = 0,
    };

    pub fn init(gpa: std.mem.Allocator, cfg: Config) !Latency {
        try fastpath.Observer.refuseExperimental(cfg.flags.experimental_fast_path);
        var l: Latency = .{ .flags = cfg.flags };
        errdefer l.deinit(gpa);
        if (cfg.flags.trace) l.stage = try StageTracer.create(gpa, cfg.trace_capacity);
        if (cfg.flags.preconfirmations) {
            const seed = cfg.notice_seed orelse return error.NoticeKeyRequired;
            const hub = try gpa.create(preconfirm.Hub);
            hub.* = preconfirm.Hub.init(gpa);
            l.hub = hub;
            const kp = try preconfirm.Ed25519.KeyPair.generateDeterministic(seed);
            l.notifier = .{ .hub = hub, .key = kp, .epoch = .init(cfg.epoch) };
        }
        return l;
    }

    pub fn deinit(l: *Latency, gpa: std.mem.Allocator) void {
        if (l.stage) |s| s.destroy();
        if (l.hub) |h| {
            h.deinit();
            gpa.destroy(h);
        }
        l.* = .{ .flags = .{} };
    }

    /// The ZBUD1 dump of the running budget, for the process's periodic timer to write to the
    /// dump file (`deepwave-validator budget <file>` prints it). Empty when tracing is off.
    pub fn encodeDump(l: *const Latency, out: *std.ArrayList(u8), gpa: std.mem.Allocator) !void {
        if (l.stage) |s| try report.encode(out, gpa, &s.budget);
    }

    /// Epoch change: notices carry the new epoch from now on.
    pub fn setEpoch(l: *Latency, epoch: u64) void {
        if (l.notifier) |*n| n.setEpoch(epoch);
    }

    pub fn validatorTracer(l: *const Latency) iface.Tracer {
        return if (l.stage) |s| s.validatorTracer() else .{};
    }
    pub fn consensusTracer(l: *const Latency) @import("consensus").iface.Tracer {
        return if (l.stage) |s| s.consensusTracer() else .{};
    }
};

/// Compares the checkpoint this validator built with another validator's at the same sequence
/// number, as `diagnose_split_brain` does with each disagreeing faction.
pub const Shadow = struct {
    /// This validator's AuthorityName.
    local_name: [96]u8,

    /// Null when both summaries have the same digest; otherwise the dump section for `other`
    /// (sequence number, both names and digests, summary, contents, transactions and effects
    /// diffs), byte for byte what sui-core writes for it.
    pub fn compare(self: *const Shadow, arena: std.mem.Allocator, local: fork_dump.Checkpoint, other: *const fork_dump.Other) Error!?[]const u8 {
        const mine = types.digest.checkpointSummaryDigest(local.summary);
        if (std.mem.eql(u8, &mine, &other.digest)) return null;
        var out: std.Io.Writer.Allocating = .init(arena);
        fork_dump.writeSection(arena, &out.writer, &self.local_name, local, other) catch |e| return switch (e) {
            error.Malformed => error.Malformed,
            else => error.OutOfMemory,
        };
        return out.written();
    }
};

test {
    std.testing.refAllDecls(@This());
    _ = hist;
    _ = tracer;
    _ = report;
    _ = sim;
    _ = fastpath;
    _ = preconfirm;
    _ = routes;
}

test "Latency: all flags off allocates nothing and yields null tracers" {
    var l = try Latency.init(std.testing.allocator, .{});
    defer l.deinit(std.testing.allocator);
    try std.testing.expect(l.validatorTracer().vtable == null);
    try std.testing.expect(l.consensusTracer().vtable == null);
    try std.testing.expectError(error.ExperimentalRefused, Latency.init(std.testing.allocator, .{ .flags = .{ .experimental_fast_path = true } }));
    try std.testing.expectError(error.NoticeKeyRequired, Latency.init(std.testing.allocator, .{ .flags = .{ .preconfirmations = true } }));
}

test "Shadow.compare: null on the same digest, the fork dump section on a different one" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const bcs = @import("bcs");
    var s: types.CheckpointSummary = .{
        .epoch = 2,
        .sequence_number = 40,
        .network_total_transactions = 3,
        .content_digest = .{ .@"0" = .{ .@"0" = @splat(9) } },
        .previous_digest = null,
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 0, .storageCost = 0, .storageRebate = 0, .nonRefundableStorageFee = 0 },
        .timestamp_ms = 1,
        .checkpoint_commitments = &.{},
        .end_of_epoch_data = null,
        .version_specific_data = &.{},
    };
    const c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{}, .user_signatures = &.{} } };
    const cb = try bcs.encodeAlloc(types.CheckpointContents, a, &c);
    const mine = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    s.timestamp_ms = 2;
    const theirs = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    const sh: Shadow = .{ .local_name = @splat(0xaa) };
    const local: fork_dump.Checkpoint = .{ .summary = mine, .contents = cb };
    const same: fork_dump.Other = .{ .name = @splat(0xbb), .digest = types.digest.checkpointSummaryDigest(mine), .checkpoint = local };
    try std.testing.expect((try sh.compare(a, local, &same)) == null);
    const other: fork_dump.Other = .{ .name = @splat(0xbb), .digest = types.digest.checkpointSummaryDigest(theirs), .checkpoint = .{ .summary = theirs, .contents = cb } };
    const text = (try sh.compare(a, local, &other)).?;
    try std.testing.expect(std.mem.startsWith(u8, text, "Checkpoint: 40\nLocal validator (original): k#aaaaaaaa.., digest: CheckpointDigest("));
    try std.testing.expect(std.mem.indexOf(u8, text, "timestamp_ms: 1,") != null and std.mem.indexOf(u8, text, "timestamp_ms: 2,") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "Contents Diff: \n--- original\n+++ modified\n\n\nTransactions Diff: ") != null);
    const bad: fork_dump.Other = .{ .name = @splat(0xbb), .digest = @splat(0), .checkpoint = .{ .summary = "x", .contents = cb } };
    try std.testing.expectError(error.Malformed, sh.compare(a, local, &bad));
}

test "Latency: trace and preconfirmations on" {
    var l = try Latency.init(std.testing.allocator, .{ .flags = .{ .trace = true, .preconfirmations = true }, .notice_seed = @as([32]u8, @splat(1)), .trace_capacity = 64 });
    defer l.deinit(std.testing.allocator);
    try std.testing.expect(l.validatorTracer().vtable != null);
    try std.testing.expect(l.notifier != null);
}
