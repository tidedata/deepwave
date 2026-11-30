//! sui-core `execution_scheduler/overload_tracker.rs` and the execution-side overload signals of
//! `AuthorityMetrics` (`execution_queueing_latency`, `execution_rate_tracker`): what
//! `check_system_overload` and the overload monitor read about the execution queue.
//!
//!   - every transaction from enqueue to its end (executed or dropped) counts in `inflight`
//!     (`num_pending_certificates`: pending plus executing);
//!   - each exclusively accessed shared input (`FullObjectID`: id and initial shared version)
//!     keeps the pending transactions on it with their enqueue time, so the queue length and the
//!     oldest one's age can be checked per object;
//!   - the latency from ready to execution start (`LatencyObserver`, average of the last 128
//!     samples) and the execution rate (`RateTracker`, 10 s window of 100 ms bins).
//!
//! Written by the handler thread (exec bridge), read by the submit and vote threads.
const std = @import("std");
const Spin = @import("sync.zig").Spin;

const Allocator = std.mem.Allocator;
const Atomic = std.atomic.Value;
pub const Id = [32]u8;

/// `FullObjectID::Consensus` of a shared input.
pub const ObjKey = struct { id: Id, isv: u64 };

pub const ObjectQueue = struct { object_id: Id, queue_len: usize, oldest_age_ms: ?u64 };

const Pending = struct { digest: Id, at_ms: u64 };

pub fn monoMs() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

pub fn monoNs() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// sui-core metrics.rs `LatencyObserver`: once 128 samples arrived, the average (ms, integer) of
/// the last 128; the value stays until the next report. Null before the first full window.
pub const LatencyObserver = struct {
    pub const window = 128;
    samples: [window]u64 = @splat(0),
    n: usize = 0,
    next: usize = 0,
    sum_ns: u64 = 0,
    latency_ms: ?u64 = null,

    pub fn report(o: *LatencyObserver, ns: u64) void {
        if (o.n == window) o.sum_ns -= o.samples[o.next] else o.n += 1;
        o.samples[o.next] = ns;
        o.sum_ns += ns;
        o.next = (o.next + 1) % window;
        if (o.n == window) o.latency_ms = o.sum_ns / std.time.ns_per_ms / window;
    }
};

/// sui-core metrics.rs `RateTracker` over a 10 s window of 100 ms bins counted from its start:
/// events in the window (current bin included) per second of window.
pub const RateTracker = struct {
    pub const bin_ms = 100;
    pub const bins = 100; // 10 s
    counts: [bins]u64 = @splat(0),
    start_ms: ?u64 = null,
    global: u64 = 0,

    fn binOf(r: *RateTracker, now_ms: u64) u64 {
        const s = r.start_ms orelse blk: {
            r.start_ms = now_ms;
            break :blk now_ms;
        };
        return (now_ms -| s) / bin_ms;
    }

    fn update(r: *RateTracker, cur: u64) void {
        if (r.global >= cur) return;
        var b = r.global + 1;
        // zeroing more than one lap clears the same bins again
        if (cur - r.global > bins) b = cur - bins + 1;
        while (b <= cur) : (b += 1) r.counts[@intCast(b % bins)] = 0;
        r.global = cur;
    }

    pub fn record(r: *RateTracker, now_ms: u64) void {
        const cur = r.binOf(now_ms);
        r.update(cur);
        if (cur + bins <= r.global) return;
        r.counts[@intCast(cur % bins)] += 1;
    }

    pub fn rate(r: *RateTracker, now_ms: u64) f64 {
        r.update(r.binOf(now_ms));
        var total: u64 = 0;
        for (r.counts) |c| total += c;
        return @as(f64, @floatFromInt(total)) / (bins * bin_ms / 1000.0);
    }
};

pub const Tracker = struct {
    gpa: Allocator,
    lock: Spin = .{},
    inflight: Atomic(usize) = .init(0),
    objects: std.AutoHashMapUnmanaged(ObjKey, std.ArrayList(Pending)) = .empty,
    latency: LatencyObserver = .{},
    exec_rate: RateTracker = .{},

    pub fn init(gpa: Allocator) Tracker {
        return .{ .gpa = gpa };
    }

    pub fn deinit(t: *Tracker) void {
        var it = t.objects.valueIterator();
        while (it.next()) |l| l.deinit(t.gpa);
        t.objects.deinit(t.gpa);
    }

    /// `add_pending_certificate` (and the pending gauge): a transaction entered the scheduler.
    pub fn add(t: *Tracker, digest: ?*const Id, exclusive: []const ObjKey, now_ms: u64) void {
        _ = t.inflight.fetchAdd(1, .monotonic);
        const d = digest orelse return;
        if (exclusive.len == 0) return;
        t.lock.lock();
        defer t.lock.unlock();
        for (exclusive) |k| {
            const gop = t.objects.getOrPut(t.gpa, k) catch return;
            if (!gop.found_existing) gop.value_ptr.* = .empty;
            const l = gop.value_ptr;
            for (l.items) |p| {
                if (std.mem.eql(u8, &p.digest, d)) break;
            } else l.append(t.gpa, .{ .digest = d.*, .at_ms = now_ms }) catch {};
        }
    }

    /// `remove_pending_certificate`: the transaction executed or left the scheduler.
    pub fn remove(t: *Tracker, digest: ?*const Id, exclusive: []const ObjKey) void {
        _ = t.inflight.fetchSub(1, .monotonic);
        const d = digest orelse return;
        if (exclusive.len == 0) return;
        t.lock.lock();
        defer t.lock.unlock();
        for (exclusive) |k| {
            const l = t.objects.getPtr(k) orelse continue;
            for (l.items, 0..) |p, i| if (std.mem.eql(u8, &p.digest, d)) {
                _ = l.orderedRemove(i);
                break;
            };
            if (l.items.len == 0) {
                l.deinit(t.gpa);
                _ = t.objects.remove(k);
            }
        }
    }

    /// execution_driver: an item started executing `wait_ns` after it became ready.
    pub fn executed(t: *Tracker, wait_ns: u64, now_ms: u64) void {
        t.lock.lock();
        defer t.lock.unlock();
        t.latency.report(wait_ns);
        t.exec_rate.record(now_ms);
    }

    /// `objects_queue_len_and_age` of a transaction's exclusively accessed shared inputs.
    pub fn objectQueues(t: *Tracker, arena: Allocator, exclusive: []const ObjKey, now_ms: u64) Allocator.Error![]ObjectQueue {
        const out = try arena.alloc(ObjectQueue, exclusive.len);
        t.lock.lock();
        defer t.lock.unlock();
        for (exclusive, out) |k, *o| {
            const l = t.objects.getPtr(k);
            const len = if (l) |x| x.items.len else 0;
            o.* = .{
                .object_id = k.id,
                .queue_len = len,
                .oldest_age_ms = if (len > 0) now_ms -| l.?.items[0].at_ms else null,
            };
        }
        return out;
    }

    /// The monitor's signals: queueing latency (ms, 0 before the first full window: Rust's
    /// `unwrap_or_default`) and the execution rate.
    pub fn signals(t: *Tracker, now_ms: u64) struct { queueing_latency_ms: u64, execution_rate: f64 } {
        t.lock.lock();
        defer t.lock.unlock();
        return .{ .queueing_latency_ms = t.latency.latency_ms orelse 0, .execution_rate = t.exec_rate.rate(now_ms) };
    }
};

test "tracker: inflight, per-object queue length and oldest age" {
    var t = Tracker.init(std.testing.allocator);
    defer t.deinit();
    const o1: ObjKey = .{ .id = @splat(1), .isv = 3 };
    const o2: ObjKey = .{ .id = @splat(2), .isv = 1 };
    const d1: Id = @splat(0xa1);
    const d2: Id = @splat(0xa2);
    t.add(&d1, &.{o1}, 1000);
    t.add(&d2, &.{ o1, o2 }, 1500);
    t.add(&d2, &.{ o1, o2 }, 1600); // a digest is queued once per object
    t.add(null, &.{}, 1600);
    try std.testing.expectEqual(@as(usize, 4), t.inflight.load(.monotonic));
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const q = try t.objectQueues(ar.allocator(), &.{ o1, o2, .{ .id = @splat(9), .isv = 1 } }, 2000);
    try std.testing.expectEqual(@as(usize, 2), q[0].queue_len);
    try std.testing.expectEqual(@as(?u64, 1000), q[0].oldest_age_ms);
    try std.testing.expectEqual(@as(usize, 1), q[1].queue_len);
    try std.testing.expectEqual(@as(?u64, 500), q[1].oldest_age_ms);
    try std.testing.expectEqual(@as(usize, 0), q[2].queue_len);
    try std.testing.expectEqual(@as(?u64, null), q[2].oldest_age_ms);
    t.remove(&d1, &.{o1});
    const q2 = try t.objectQueues(ar.allocator(), &.{o1}, 2000);
    try std.testing.expectEqual(@as(usize, 1), q2[0].queue_len);
    try std.testing.expectEqual(@as(?u64, 500), q2[0].oldest_age_ms);
    t.remove(&d2, &.{ o1, o2 });
    t.remove(&d2, &.{ o1, o2 });
    t.remove(null, &.{});
    try std.testing.expectEqual(@as(usize, 0), t.inflight.load(.monotonic));
    try std.testing.expectEqual(@as(u32, 0), t.objects.count());
}

test "latency observer averages the last 128 samples; rate tracker as sui-core's" {
    const ms = std.time.ns_per_ms;
    var o: LatencyObserver = .{};
    for (0..127) |_| o.report(10 * ms);
    try std.testing.expectEqual(@as(?u64, null), o.latency_ms);
    o.report(10 * ms);
    try std.testing.expectEqual(@as(?u64, 10), o.latency_ms);
    for (0..64) |_| o.report(30 * ms);
    try std.testing.expectEqual(@as(?u64, 20), o.latency_ms);

    // test_rate_tracker_basic (1 s window there; 10 s here): 3 events -> 0.3/s
    var r: RateTracker = .{};
    try std.testing.expectEqual(@as(f64, 0), r.rate(0));
    r.record(0);
    r.record(0);
    r.record(0);
    try std.testing.expectEqual(@as(f64, 0.3), r.rate(0));
    // 100 per second for 10 s fills the window
    var t: u64 = 10;
    while (t < 10_000) : (t += 10) r.record(t);
    const got = r.rate(9_999);
    try std.testing.expect(got > 99.0 and got < 101.0);
    try std.testing.expectEqual(@as(f64, 0), r.rate(60_000));
}
