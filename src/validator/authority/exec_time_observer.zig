//! The producer side of execution-time congestion control: sui-core
//! `authority/execution_time_estimator.rs` `ExecutionTimeObserver` (mainnet-v1.83.1, identical at
//! 1.84). A committee member measures how long each PTB command takes to execute locally, keeps a
//! moving average per `ExecutionTimeObservationKey`, and shares the average through consensus
//! (`ExecutionTimeObservation`) when
//!   - a mutable shared input is over its utilization target (excess execution time above
//!     `observation_sharing_object_utilization_threshold`) and the average went up by more than
//!     `observation_sharing_diff_threshold` since it was last shared, or
//!   - the transaction touches an object the consensus handler carries debt for and the
//!     average went down by more than that threshold,
//! never more often than `observation_sharing_min_interval` per key, and under a global
//! GCRA rate limit (`governor`, `observation_sharing_rate_limit` per second with
//! `observation_sharing_burst_limit`). Each shared message carries a generation number that
//! starts at the wall clock in microseconds and grows by one per message.
//!
//! Inputs, as in sui-core: every executed certificate of a PTB with shared inputs whose effects
//! are not cancelled for congestion (`record_local_execution_time`: the per-command timings of
//! the executor, the total execution time, the gas price), and after every consensus commit the
//! ids of the objects both congestion trackers carry debt for (`update_indebted_objects`).
//! Active only when the protocol's congestion mode is ExecutionTimeEstimate (sui-node spawns it
//! on validators only).
//!
//! Durations are integer nanoseconds (Rust's `Duration`); the float steps (`mul_f64`, `div_f64`)
//! go through `as_secs_f64` and `from_secs_f64` exactly as Rust computes them. The clock is
//! injectable (tests replay tokio's paused clock).
const std = @import("std");
const types = @import("types");
const congestion = @import("congestion.zig");

const Allocator = std.mem.Allocator;
pub const Id = [32]u8;

/// `SMA_LOCAL_OBSERVATION_WINDOW_SIZE`.
pub const sma_window: usize = 20;

/// sui-config `ExecutionTimeObserverConfig` (defaults of its accessors).
pub const Config = struct {
    observation_cache_size: usize = 10_000,
    object_utilization_cache_size: usize = 50_000,
    observation_sharing_object_utilization_threshold_ns: u64 = 500 * std.time.ns_per_ms,
    observation_sharing_diff_threshold: f64 = 0.1,
    observation_sharing_min_interval_ns: u64 = 5 * std.time.ns_per_s,
    observation_sharing_rate_limit: u32 = 10,
    observation_sharing_burst_limit: u32 = 100,
    enable_gas_price_weighting: bool = false,
    weighted_moving_average_window_size: usize = 20,
};

/// Monotonic nanoseconds (tokio `Instant`; the rate limiter's `MonotonicClock`).
pub const Clock = struct {
    ctx: ?*anyopaque = null,
    now: *const fn (ctx: ?*anyopaque) u64 = monotonicNs,

    pub fn read(c: Clock) u64 {
        return c.now(c.ctx);
    }
};

pub fn monotonicNs(_: ?*anyopaque) u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// sui-types `ExecutionTiming`: Success(duration) or Abort(duration).
pub const Timing = struct {
    ns: u64,
    abort: bool = false,
};

/// One shared estimate: the key's canonical bytes (congestion.keyOfCommand) and the average.
pub const Estimate = struct {
    key: []const u8,
    ns: u64,
};

/// What `share_observations` sends (`ExecutionTimeObservation::new(name, generation, to_share)`).
pub const Observation = struct {
    generation: u64,
    estimates: []const Estimate,
};

// ---------------------------------------------------------------- Rust Duration float steps

/// `Duration::as_secs_f64`: `secs as f64 + nanos as f64 / 1e9`.
pub fn secsF64(ns: u64) f64 {
    const secs: f64 = @floatFromInt(ns / std.time.ns_per_s);
    const nanos: f64 = @floatFromInt(ns % std.time.ns_per_s);
    return secs + nanos / 1e9;
}

/// `Duration::from_secs_f64` (core time.rs `try_from_secs!`): the float's exact value in
/// nanoseconds, rounded to nearest with ties to even. Negative, NaN and overflow panic in Rust;
/// here they give 0 (negative, NaN) or saturate.
pub fn fromSecsF64(x: f64) u64 {
    if (!(x > 0)) return 0;
    if (std.math.isInf(x)) return std.math.maxInt(u64);
    const bits: u64 = @bitCast(x);
    const mant_mask: u64 = (1 << 52) - 1;
    const mant: u128 = (bits & mant_mask) | (mant_mask + 1);
    const exp: i32 = @as(i32, @intCast((bits >> 52) & 0x7ff)) - 1023;
    if (exp < -31) return 0;
    const prod: u128 = mant * std.time.ns_per_s;
    if (exp >= 52) {
        const sh: u32 = @intCast(exp - 52);
        if (sh >= 12) return std.math.maxInt(u64); // >= 2^64 seconds
        const secs: u128 = mant << @intCast(sh);
        return std.math.cast(u64, secs * std.time.ns_per_s) orelse std.math.maxInt(u64);
    }
    const sh: u7 = @intCast(52 - exp);
    var q = prod >> sh;
    const rem = prod & ((@as(u128, 1) << sh) - 1);
    const half = @as(u128, 1) << (sh - 1);
    if (rem > half or (rem == half and q & 1 == 1)) q += 1;
    return std.math.cast(u64, q) orelse std.math.maxInt(u64);
}

/// `Duration::mul_f64`: `from_secs_f64(rhs * self.as_secs_f64())`.
pub fn mulF64(ns: u64, rhs: f64) u64 {
    return fromSecsF64(rhs * secsF64(ns));
}

/// `Duration::div_f64`: `from_secs_f64(self.as_secs_f64() / rhs)`.
pub fn divF64(ns: u64, rhs: f64) u64 {
    return fromSecsF64(secsF64(ns) / rhs);
}

/// `command_length`: variable-length commands count their inputs plus one.
pub fn commandLength(c: *const types.Command) usize {
    return switch (c.*) {
        .MoveCall, .Publish, .Upgrade => 1,
        .TransferObjects => |t| t.@"0".len + 1,
        .SplitCoins => |s| s.@"1".len + 1,
        .MergeCoins => |m| m.@"1".len + 1,
        .MakeMoveVec => |m| m.@"1".len + 1,
    };
}

// ---------------------------------------------------------------- moving averages

/// simple_moving_average `SingleSumSMA<Duration, u32, 20>` (from_zero): the sum of the last
/// `sma_window` samples divided by their count (`Duration / u32`, floor).
pub const Sma = struct {
    ring: [sma_window]u64 = @splat(0),
    len: usize = 0,
    head: usize = 0,
    sum: u64 = 0,

    pub fn add(s: *Sma, ns: u64) void {
        s.sum +%= ns;
        if (s.len == sma_window) {
            s.sum -%= s.ring[s.head];
            s.ring[s.head] = ns;
            s.head = (s.head + 1) % sma_window;
        } else {
            s.ring[(s.head + s.len) % sma_window] = ns;
            s.len += 1;
        }
    }

    pub fn average(s: *const Sma) u64 {
        if (s.len == 0) return s.sum;
        return s.sum / s.len;
    }
};

/// sui-core `weighted_moving_average.rs` `WeightedMovingAverage` (values in microseconds,
/// weights the gas prices): low-weight samples do not evict higher-weight ones.
pub const Wma = struct {
    pub const Sample = struct { value: u64, weight: u64, insertion_total: u64 };
    queue: std.ArrayList(Sample) = .empty,
    total_weight: u64 = 0,
    max_size: usize,
    default: u64,

    pub fn deinit(w: *Wma, gpa: Allocator) void {
        w.queue.deinit(gpa);
    }

    fn full(w: *const Wma) bool {
        return w.queue.items.len >= w.max_size;
    }

    fn tryEvictOldest(w: *Wma) bool {
        if (w.queue.items.len == 0) return false;
        const old = w.queue.items[0];
        if (w.total_weight -% old.insertion_total >= old.weight *% @as(u64, @intCast(w.max_size))) {
            _ = w.queue.orderedRemove(0);
            return true;
        }
        return false;
    }

    pub fn add(w: *Wma, gpa: Allocator, value: u64, weight: u64) Allocator.Error!void {
        w.total_weight +%= weight;
        const s: Sample = .{ .value = value, .weight = weight, .insertion_total = w.total_weight };
        while (w.full() and w.tryEvictOldest()) {}
        if (w.full()) {
            for (w.queue.items, 0..) |q, i| if (q.weight < s.weight) {
                _ = w.queue.orderedRemove(i);
                try w.queue.append(gpa, s);
                break;
            };
        } else try w.queue.append(gpa, s);
    }

    pub fn average(w: *const Wma) u64 {
        if (w.queue.items.len == 0) return w.default;
        var sum: u64 = 0;
        var tw: u64 = 0;
        for (w.queue.items) |s| {
            sum +%= s.value *% s.weight;
            tw +%= s.weight;
        }
        return if (tw == 0) 0 else sum / tw;
    }
};

/// `LocalObservations`.
pub const Local = struct {
    sma: Sma = .{},
    wma: Wma,
    last_shared: ?struct { ns: u64, at: u64 } = null,

    fn init(cfg: *const Config) Local {
        return .{ .wma = .{ .max_size = cfg.weighted_moving_average_window_size, .default = 0 } };
    }

    fn deinit(l: *Local, gpa: Allocator) void {
        l.wma.deinit(gpa);
    }

    fn addSample(l: *Local, gpa: Allocator, ns: u64, gas_price: u64) Allocator.Error!void {
        l.sma.add(ns);
        try l.wma.add(gpa, ns / std.time.ns_per_us, gas_price);
    }

    fn average(l: *const Local, cfg: *const Config) u64 {
        return if (cfg.enable_gas_price_weighting) l.wma.average() *| std.time.ns_per_us else l.sma.average();
    }

    /// `diff_exceeds_threshold`: positive thresholds want an upward change, negative ones a
    /// downward change, never within `min_interval` of the last share.
    fn diffExceeds(l: *const Local, new_avg: u64, threshold: f64, min_interval: u64, now: u64) bool {
        const ls = l.last_shared orelse return true;
        if (now -| ls.at < min_interval) return false;
        if (threshold >= 0.0) {
            if (new_avg < ls.ns) return false;
            return new_avg - ls.ns > mulF64(ls.ns, threshold);
        }
        if (ls.ns < new_avg) return false;
        return ls.ns - new_avg > mulF64(ls.ns, -threshold);
    }
};

/// `ObjectUtilization`.
pub const Utilization = struct {
    excess_ns: u64 = 0,
    last_measured: ?u64 = null,
    was_overutilized: bool = false,
};

// ---------------------------------------------------------------- LRU (lru crate LruCache)

/// `LruCache::get_or_insert_mut` over byte-string keys: a hit becomes most recent; a miss on a
/// full cache evicts the least recently used entry.
pub fn Lru(comptime V: type) type {
    return struct {
        const Self = @This();
        const nil = std.math.maxInt(u32);
        const Node = struct { key: []u8, val: V, prev: u32 = nil, next: u32 = nil };

        nodes: std.ArrayList(Node) = .empty,
        map: std.StringHashMapUnmanaged(u32) = .empty,
        head: u32 = nil,
        tail: u32 = nil,
        cap: usize,

        pub fn deinit(s: *Self, gpa: Allocator, comptime freeVal: ?fn (*V, Allocator) void) void {
            for (s.nodes.items) |*n| {
                if (freeVal) |f| f(&n.val, gpa);
                gpa.free(n.key);
            }
            s.nodes.deinit(gpa);
            s.map.deinit(gpa);
        }

        pub fn len(s: *const Self) usize {
            return s.nodes.items.len;
        }

        fn unlink(s: *Self, i: u32) void {
            const n = &s.nodes.items[i];
            if (n.prev != nil) s.nodes.items[n.prev].next = n.next else s.head = n.next;
            if (n.next != nil) s.nodes.items[n.next].prev = n.prev else s.tail = n.prev;
            n.prev = nil;
            n.next = nil;
        }

        fn pushFront(s: *Self, i: u32) void {
            const n = &s.nodes.items[i];
            n.prev = nil;
            n.next = s.head;
            if (s.head != nil) s.nodes.items[s.head].prev = i;
            s.head = i;
            if (s.tail == nil) s.tail = i;
        }

        /// The entry of `key`, inserted as `init` when absent. `evicted` gets the value that
        /// made room (to free it), if any.
        pub fn getOrInsert(s: *Self, gpa: Allocator, key: []const u8, init: V, evicted: ?*?V) Allocator.Error!*V {
            if (s.map.get(key)) |i| {
                s.unlink(i);
                s.pushFront(i);
                return &s.nodes.items[i].val;
            }
            const owned = try gpa.dupe(u8, key);
            errdefer gpa.free(owned);
            try s.map.ensureUnusedCapacity(gpa, 1);
            var i: u32 = undefined;
            if (s.cap != 0 and s.nodes.items.len >= s.cap) {
                i = s.tail;
                s.unlink(i);
                const n = &s.nodes.items[i];
                _ = s.map.remove(n.key);
                gpa.free(n.key);
                if (evicted) |e| e.* = n.val;
                n.* = .{ .key = owned, .val = init };
            } else {
                i = @intCast(s.nodes.items.len);
                try s.nodes.append(gpa, .{ .key = owned, .val = init });
            }
            s.map.putAssumeCapacity(owned, i);
            s.pushFront(i);
            return &s.nodes.items[i].val;
        }
    };
}

// ---------------------------------------------------------------- rate limiter

/// `governor` GCRA (`RateLimiter::direct`, `Quota::per_second(rate).allow_burst(burst)`):
/// up to `burst` cells at once, one more every `1 s / rate`.
pub const Gcra = struct {
    t: u64,
    tau: u64,
    start: u64,
    /// Theoretical arrival time relative to `start` (0: no state yet).
    tat: u64 = 0,

    pub fn init(rate: u32, burst: u32, start: u64) Gcra {
        const t = std.time.ns_per_s / @as(u64, @max(rate, 1));
        return .{ .t = t, .tau = t * @max(burst, 1), .start = start };
    }

    pub fn check(g: *Gcra, now: u64) bool {
        const t0 = now -| g.start;
        const tat = if (g.tat == 0) t0 + g.t else g.tat;
        const earliest = tat -| g.tau;
        if (t0 < earliest) return false;
        g.tat = @max(tat, t0) + g.t;
        return true;
    }
};

// ---------------------------------------------------------------- the observer

pub const Stats = struct {
    shared_messages: u64 = 0,
    shared_estimates: u64 = 0,
    dropped_rate_limit: u64 = 0,
};

pub const Observer = struct {
    gpa: Allocator,
    cfg: Config,
    /// `ExecutionTimeEstimateParams::target_utilization` (percent).
    target_utilization: u64,
    clock: Clock,
    local: Lru(Local),
    util: Lru(Utilization),
    /// Sorted, deduplicated (`update_indebted_objects`).
    indebted: std.ArrayList(Id) = .empty,
    limiter: Gcra,
    next_generation: u64,
    stats: Stats = .{},

    /// `spawn`: `generation` is the wall clock in microseconds.
    pub fn init(gpa: Allocator, cfg: Config, target_utilization: u64, clock: Clock, generation: u64) Observer {
        return .{
            .gpa = gpa,
            .cfg = cfg,
            .target_utilization = target_utilization,
            .clock = clock,
            .local = .{ .cap = cfg.observation_cache_size },
            .util = .{ .cap = cfg.object_utilization_cache_size },
            .limiter = Gcra.init(cfg.observation_sharing_rate_limit, cfg.observation_sharing_burst_limit, clock.read()),
            .next_generation = generation,
        };
    }

    pub fn deinit(o: *Observer) void {
        o.local.deinit(o.gpa, Local.deinit);
        o.util.deinit(o.gpa, null);
        o.indebted.deinit(o.gpa);
    }

    /// `update_indebted_objects`.
    pub fn updateIndebted(o: *Observer, ids: []const Id) Allocator.Error!void {
        o.indebted.clearRetainingCapacity();
        try o.indebted.appendSlice(o.gpa, ids);
        std.mem.sort(Id, o.indebted.items, {}, lessId);
        var n: usize = 0;
        for (o.indebted.items) |id| {
            if (n != 0 and std.mem.eql(u8, &o.indebted.items[n - 1], &id)) continue;
            o.indebted.items[n] = id;
            n += 1;
        }
        o.indebted.shrinkRetainingCapacity(n);
    }

    fn isIndebted(o: *const Observer, id: *const Id) bool {
        return std.sort.binarySearch(Id, o.indebted.items, id, struct {
            fn f(k: *const Id, x: Id) std.math.Order {
                return std.mem.order(u8, k, &x);
            }
        }.f) != null;
    }

    /// `record_local_observations_timing` followed by `share_observations`: the observation to
    /// send, or null (nothing to share, or the rate limit dropped it). `arena` owns the result.
    pub fn record(o: *Observer, arena: Allocator, pt: *const types.ProgrammableTransaction, timings_in: []const Timing, total_ns: u64, gas_price: u64) Allocator.Error!?Observation {
        const timings = if (timings_in.len > pt.commands.len) timings_in[timings_in.len - pt.commands.len ..] else timings_in;
        const now = o.clock.read();
        const threshold = o.cfg.observation_sharing_object_utilization_threshold_ns;

        // per mutable (exclusively accessed) shared input: accumulate the excess execution time
        var uses_indebted = false;
        var max_excess: u64 = 0;
        const util_factor = @as(f64, @floatFromInt(o.target_utilization)) / 100.0;
        for (pt.inputs) |*in| {
            const so = switch (in.*) {
                .Object => |oa| switch (oa) {
                    .SharedObject => |s| s,
                    else => continue,
                },
                else => continue,
            };
            if (so.mutability != .Mutable) continue;
            const id = so.id.@"0".@"0";
            if (!uses_indebted and o.isIndebted(&id)) uses_indebted = true;
            const u = try o.util.getOrInsert(o.gpa, &id, .{}, null);
            u.excess_ns +|= total_ns;
            u.excess_ns = if (u.last_measured) |lm| u.excess_ns -| mulF64(now -| lm, util_factor) else 0;
            u.last_measured = now;
            if (u.excess_ns > threshold) u.was_overutilized = true;
            max_excess = @max(max_excess, u.excess_ns);
        }

        var total_cmd: u64 = 0;
        for (timings) |t| total_cmd +|= t.ns;
        const extra = total_ns -| total_cmd;

        var to_share: std.ArrayList(Estimate) = .empty;
        for (timings, 0..) |t, i| {
            const cmd = &pt.commands[i];
            if (cmd.* == .Publish) continue;
            var d = t.ns;
            const factor: f64 = if (total_cmd > 0)
                secsF64(d) / secsF64(total_cmd)
            else
                1.0 / @as(f64, @floatFromInt(pt.commands.len));
            d +|= mulF64(extra, factor);
            d = divF64(d, @floatFromInt(commandLength(cmd)));

            const key = try congestion.keyOfCommand(arena, cmd);
            var evicted: ?Local = null;
            const lo = try o.local.getOrInsert(o.gpa, key, Local.init(&o.cfg), &evicted);
            if (evicted) |*ev| ev.deinit(o.gpa);
            try lo.addSample(o.gpa, d, gas_price);

            const avg = lo.average(&o.cfg);
            var send = false;
            const diff = o.cfg.observation_sharing_diff_threshold;
            const min_iv = o.cfg.observation_sharing_min_interval_ns;
            if (max_excess >= threshold and lo.diffExceeds(avg, diff, min_iv, now)) send = true;
            if (uses_indebted and lo.diffExceeds(avg, -diff, min_iv, now)) send = true;
            if (send) {
                try to_share.append(arena, .{ .key = key, .ns = avg });
                lo.last_shared = .{ .ns = avg, .at = now };
            }
        }
        return o.share(to_share.items);
    }

    /// `share_observations`: the global rate limit, then the next generation.
    fn share(o: *Observer, to_share: []const Estimate) ?Observation {
        if (to_share.len == 0) return null;
        if (!o.limiter.check(o.clock.read())) {
            o.stats.dropped_rate_limit += to_share.len;
            return null;
        }
        const g = o.next_generation;
        o.next_generation += 1;
        o.stats.shared_messages += 1;
        o.stats.shared_estimates += to_share.len;
        return .{ .generation = g, .estimates = to_share };
    }
};

fn lessId(_: void, a: Id, b: Id) bool {
    return std.mem.order(u8, &a, &b) == .lt;
}

/// `AuthorityPerEpochStore::record_local_execution_time`'s filter: a PTB with a shared input
/// (any mutability). The caller also skips effects cancelled for congestion.
pub fn wantsRecord(kind: *const types.TransactionKind) ?*const types.ProgrammableTransaction {
    const pt = switch (kind.*) {
        .ProgrammableTransaction => |*p| p,
        else => return null,
    };
    for (pt.inputs) |*in| switch (in.*) {
        .Object => |oa| if (oa == .SharedObject) return pt,
        else => {},
    };
    return null;
}

// ---------------------------------------------------------------- the validator's service

const Spin = @import("sync.zig").Spin;
const iface = @import("../iface.zig");
const messages = @import("../messages.zig");
const bcs = @import("bcs");

/// The observer as the validator runs it: fed by the executor threads (`recordExecution`) and
/// the handler thread (`objectDebts`), sharing through the consensus adapter (best effort, as
/// `submit_best_effort`: a failed submission is dropped; the next share supersedes it).
pub const Service = struct {
    lock: Spin = .{},
    obs: Observer,
    authority: [96]u8,
    submit: iface.ConsensusSubmit,
    submit_failed: u64 = 0,

    pub fn deinit(s: *Service) void {
        s.obs.deinit();
    }

    /// After a certified transaction executed (effects not cancelled for congestion).
    pub fn recordExecution(s: *Service, kind: *const types.TransactionKind, timings: []const Timing, total_ns: u64, gas_price: u64) void {
        const pt = wantsRecord(kind) orelse return;
        var arena_state = std.heap.ArenaAllocator.init(s.obs.gpa);
        defer arena_state.deinit();
        const arena = arena_state.allocator();
        const body = blk: {
            s.lock.lock();
            defer s.lock.unlock();
            const ob = (s.obs.record(arena, pt, timings, total_ns, gas_price) catch return) orelse return;
            break :blk encode(arena, &s.authority, &ob) catch return;
        };
        s.submit.submit(&.{body}, .system) catch {
            s.submit_failed += 1;
        };
    }

    /// The handler's per-commit accumulated debts of both congestion trackers.
    pub fn objectDebts(s: *Service, ids: []const Id) void {
        s.lock.lock();
        defer s.lock.unlock();
        s.obs.updateIndebted(ids) catch {};
    }
};

/// BCS ConsensusTransaction of `ConsensusTransaction::new_execution_time_observation`. The
/// tracking id (Rust: DefaultHasher of the observation) only labels the message; any value
/// is valid, here a hash of the authority and generation.
pub fn encode(arena: Allocator, authority: *const [96]u8, ob: *const Observation) ![]u8 {
    const Pair = @typeInfo(@FieldType(messages.ExecutionTimeObservation, "estimates")).pointer.child;
    const est = try arena.alloc(Pair, ob.estimates.len);
    for (ob.estimates, est) |e, *p| p.* = .{
        try congestion.keyFromBytes(arena, e.key),
        .{ .secs = e.ns / std.time.ns_per_s, .nanos = @intCast(e.ns % std.time.ns_per_s) },
    };
    var h = std.hash.Wyhash.init(ob.generation);
    h.update(authority);
    var tracking: [8]u8 = undefined;
    std.mem.writeInt(u64, &tracking, h.final(), .little);
    const tx: messages.ConsensusTransaction = .{ .tracking_id = tracking, .kind = .{ .ExecutionTimeObservation = .{
        .authority = .{ .@"0" = authority.* },
        .generation = ob.generation,
        .estimates = est,
    } } };
    return bcs.encodeAlloc(messages.ConsensusTransaction, arena, &tx);
}

// ---------------------------------------------------------------- tests

test "from_secs_f64 rounds to nearest, ties to even" {
    try std.testing.expectEqual(@as(u64, 0), fromSecsF64(0.0));
    try std.testing.expectEqual(@as(u64, 1), fromSecsF64(0.999e-9));
    try std.testing.expectEqual(@as(u64, 976_562), fromSecsF64(@as(f32, @bitCast(@as(u32, 0x3A80_0000)))));
    try std.testing.expectEqual(@as(u64, 2_929_688), fromSecsF64(@as(f32, @bitCast(@as(u32, 0x3B40_0000)))));
    try std.testing.expectEqual(@as(u64, 2_700_000_000), fromSecsF64(2.7));
    try std.testing.expectEqual(@as(u64, 30_000_000_000), fromSecsF64(30.0));
    try std.testing.expectEqual(@as(u64, 5_000_000), mulF64(50 * std.time.ns_per_ms, 0.1));
    try std.testing.expectEqual(@as(u64, 333_333), divF64(std.time.ns_per_ms, 3.0));
}

test "gcra allows the burst at once, then one per interval" {
    var g = Gcra.init(10, 3, 1_000);
    try std.testing.expect(g.check(1_000));
    try std.testing.expect(g.check(1_000));
    try std.testing.expect(g.check(1_000));
    try std.testing.expect(!g.check(1_000));
    try std.testing.expect(!g.check(1_000 + 99 * std.time.ns_per_ms));
    try std.testing.expect(g.check(1_000 + 100 * std.time.ns_per_ms));
    try std.testing.expect(!g.check(1_000 + 100 * std.time.ns_per_ms));
}

test "sma window and weighted moving average eviction" {
    var s: Sma = .{};
    for (1..26) |i| s.add(i * 10);
    // last 20 samples: 60..250
    try std.testing.expectEqual(@as(u64, (60 + 250) * 20 / 2 / 20), s.average());

    var w: Wma = .{ .max_size = 2, .default = 7 };
    defer w.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u64, 7), w.average());
    try w.add(std.testing.allocator, 100, 10);
    try w.add(std.testing.allocator, 200, 10);
    // full; the oldest (weight 10) needs 20 weight since insertion: a weight-1 sample neither
    // evicts nor replaces it
    try w.add(std.testing.allocator, 1000, 1);
    try std.testing.expectEqual(@as(u64, 150), w.average());
    // 41 - 10 >= 10 * 2: the oldest is old enough to go, the new one joins
    try w.add(std.testing.allocator, 400, 20);
    try std.testing.expectEqual(@as(u64, (200 * 10 + 400 * 20) / 30), w.average());
}

test "lru evicts the least recently used" {
    const gpa = std.testing.allocator;
    var l: Lru(u32) = .{ .cap = 2 };
    defer l.deinit(gpa, null);
    _ = try l.getOrInsert(gpa, "a", 1, null);
    _ = try l.getOrInsert(gpa, "b", 2, null);
    _ = try l.getOrInsert(gpa, "a", 9, null); // a most recent
    var ev: ?u32 = null;
    _ = try l.getOrInsert(gpa, "c", 3, &ev);
    try std.testing.expectEqual(@as(?u32, 2), ev);
    try std.testing.expectEqual(@as(u32, 1), (try l.getOrInsert(gpa, "a", 0, null)).*);
    try std.testing.expectEqual(@as(usize, 2), l.len());
}
