//! `PriorityAdmissionQueue` (sui-core admission_queue.rs, identical in 1.83.1 and 1.84): the
//! bounded user lane of the consensus transaction pool, ordered by gas price.
//!
//!   - entries pop highest gas price first, FIFO within one price;
//!   - at capacity a new entry evicts the oldest entry of the lowest price only when its own price
//!     is strictly higher (the evicted submitter gets TransactionRejectedDueToOutbiddingDuringCongestion
//!     with the new entry's price); otherwise the new entry is refused with the lowest price;
//!   - a duplicate (an entry sharing a consensus transaction key with a queued one) is still
//!     admitted, reported as not newly inserted (the RPC layer tallies the request as spam);
//!   - `popBatchWhile` visits entries in pop order and includes, excludes, skips (stays queued)
//!     or stops at each; `reinsertFront` puts a popped entry back at the head of its price.
//!
//! `E` is any struct with a `gas_price: u64` field and a `keys: []const [32]u8` field (its
//! consensus transaction keys).
const std = @import("std");

const Allocator = std.mem.Allocator;

pub const PopAction = enum { include, exclude, skip, stop };

pub fn Outcome(comptime E: type) type {
    return union(enum) {
        /// `newly_inserted` false: a queued entry shared one of its keys. `evicted`: the
        /// entry displaced to make room (its submitter is told the new entry's gas price).
        inserted: struct { newly_inserted: bool, evicted: ?E, gas_price: u64 },
        /// Full and not outbidding: the entry comes back with the queue's lowest gas price.
        rejected: struct { entry: E, min_gas_price: u64 },
    };
}

pub fn PriorityAdmissionQueue(comptime E: type) type {
    return struct {
        const Self = @This();

        /// One gas price's entries: `items[head..]` in FIFO order.
        const Level = struct {
            items: std.ArrayList(E) = .empty,
            head: usize = 0,

            fn len(l: *const Level) usize {
                return l.items.items.len - l.head;
            }
            fn slice(l: *Level) []E {
                return l.items.items[l.head..];
            }
            fn compact(l: *Level) void {
                if (l.head == 0) return;
                const live = l.items.items[l.head..];
                std.mem.copyForwards(E, l.items.items[0..live.len], live);
                l.items.shrinkRetainingCapacity(live.len);
                l.head = 0;
            }
        };

        gpa: Allocator,
        capacity: usize,
        /// Distinct gas prices present, ascending.
        prices: std.ArrayList(u64) = .empty,
        levels: std.AutoHashMapUnmanaged(u64, Level) = .empty,
        /// Queue entries per consensus transaction key (duplicate detection).
        queued_keys: std.AutoHashMapUnmanaged([32]u8, u32) = .empty,
        total_len: usize = 0,
        /// `admission_queue_evictions`, `_rejections`, `_duplicate_inserts`.
        evictions: u64 = 0,
        rejections: u64 = 0,
        duplicate_inserts: u64 = 0,

        pub fn init(gpa: Allocator, capacity: usize) Self {
            return .{ .gpa = gpa, .capacity = capacity };
        }

        /// Frees the queue's own storage; entries still queued are not released (drain first).
        pub fn deinit(q: *Self) void {
            var it = q.levels.valueIterator();
            while (it.next()) |l| l.items.deinit(q.gpa);
            q.levels.deinit(q.gpa);
            q.prices.deinit(q.gpa);
            q.queued_keys.deinit(q.gpa);
        }

        pub fn len(q: *const Self) usize {
            return q.total_len;
        }

        pub fn isEmpty(q: *const Self) bool {
            return q.total_len == 0;
        }

        pub fn minGasPrice(q: *const Self) ?u64 {
            return if (q.prices.items.len == 0) null else q.prices.items[0];
        }

        /// `try_insert`. Allocation failure leaves the queue unchanged.
        pub fn tryInsert(q: *Self, entry: E) Allocator.Error!Outcome(E) {
            var newly = true;
            for (entry.keys) |k| if (q.queued_keys.contains(k)) {
                newly = false;
                break;
            };
            if (!newly) q.duplicate_inserts += 1;
            const gp = entry.gas_price;
            if (q.total_len < q.capacity) {
                try q.pushEntry(entry, false);
                return .{ .inserted = .{ .newly_inserted = newly, .evicted = null, .gas_price = gp } };
            }
            const min = q.minGasPrice().?;
            if (gp > min) {
                // make room for the new entry first, so a failed push can put the evicted one back
                try q.reserveFor(entry);
                const evicted = q.evictLowest();
                q.pushEntry(entry, false) catch unreachable;
                q.evictions += 1;
                return .{ .inserted = .{ .newly_inserted = newly, .evicted = evicted, .gas_price = gp } };
            }
            q.rejections += 1;
            return .{ .rejected = .{ .entry = entry, .min_gas_price = min } };
        }

        /// `pop_batch_while`: entries in pop order (highest price first, FIFO within a price)
        /// until `action` says stop or the queue is exhausted; skipped entries and the one that
        /// stopped stay queued in order. `ctx.action(*E) PopAction`.
        pub fn popBatchWhile(q: *Self, included: *std.ArrayList(E), excluded: *std.ArrayList(E), ctx: anytype) Allocator.Error!void {
            var stopped = false;
            var pi: usize = q.prices.items.len;
            while (pi > 0 and !stopped) {
                pi -= 1;
                const price = q.prices.items[pi];
                const lvl = q.levels.getPtr(price).?;
                var keep: usize = lvl.head; // write cursor over the level (retained entries)
                var i: usize = lvl.head;
                const end = lvl.items.items.len;
                while (i < end) : (i += 1) {
                    var e = lvl.items.items[i];
                    const act: PopAction = if (stopped) .skip else ctx.action(&e);
                    switch (act) {
                        .stop => {
                            stopped = true;
                            lvl.items.items[keep] = e;
                            keep += 1;
                        },
                        .skip => {
                            lvl.items.items[keep] = e;
                            keep += 1;
                        },
                        .include, .exclude => {
                            const list = if (act == .include) included else excluded;
                            list.append(q.gpa, e) catch |err| {
                                // keep it queued and stop: nothing is lost
                                lvl.items.items[keep] = e;
                                keep += 1;
                                var j = i + 1;
                                while (j < end) : (j += 1) {
                                    lvl.items.items[keep] = lvl.items.items[j];
                                    keep += 1;
                                }
                                lvl.items.shrinkRetainingCapacity(keep);
                                q.dropEmptyLevel(pi);
                                return err;
                            };
                            q.total_len -= 1;
                            q.removeKeys(&e);
                        },
                    }
                }
                lvl.items.shrinkRetainingCapacity(keep);
                q.dropEmptyLevel(pi);
            }
        }

        /// `pop_batch`: up to `count` entries, highest gas price first.
        pub fn popBatch(q: *Self, out: *std.ArrayList(E), count: usize) Allocator.Error!void {
            var excluded: std.ArrayList(E) = .empty;
            defer excluded.deinit(q.gpa);
            var c = struct {
                left: usize,
                pub fn action(s: *@This(), _: *E) PopAction {
                    if (s.left == 0) return .stop;
                    s.left -= 1;
                    return .include;
                }
            }{ .left = count };
            try q.popBatchWhile(out, &excluded, &c);
        }

        /// `reinsert_front`: a popped entry back at the head of its price (dropped proposal).
        pub fn reinsertFront(q: *Self, entry: E) Allocator.Error!void {
            try q.pushEntry(entry, true);
        }

        /// Ensures `pushEntry(entry, false)` cannot fail.
        fn reserveFor(q: *Self, entry: E) Allocator.Error!void {
            try q.queued_keys.ensureUnusedCapacity(q.gpa, @intCast(entry.keys.len));
            try q.prices.ensureUnusedCapacity(q.gpa, 1);
            try q.levels.ensureUnusedCapacity(q.gpa, 1);
            if (q.levels.getPtr(entry.gas_price)) |l| try l.items.ensureUnusedCapacity(q.gpa, 1);
        }

        fn pushEntry(q: *Self, entry: E, front: bool) Allocator.Error!void {
            try q.reserveFor(entry);
            const gop = q.levels.getOrPutAssumeCapacity(entry.gas_price);
            if (!gop.found_existing) {
                gop.value_ptr.* = .{};
                const at = std.sort.lowerBound(u64, q.prices.items, entry.gas_price, orderU64);
                q.prices.insertAssumeCapacity(at, entry.gas_price);
            }
            const lvl = gop.value_ptr;
            if (front) {
                if (lvl.head > 0) {
                    lvl.head -= 1;
                    lvl.items.items[lvl.head] = entry;
                } else {
                    lvl.items.insert(q.gpa, 0, entry) catch |e| {
                        if (!gop.found_existing) q.dropLevel(entry.gas_price);
                        return e;
                    };
                }
            } else {
                if (lvl.head > 0 and lvl.head * 2 >= lvl.items.items.len) lvl.compact();
                lvl.items.append(q.gpa, entry) catch |e| {
                    if (!gop.found_existing) q.dropLevel(entry.gas_price);
                    return e;
                };
            }
            for (entry.keys) |k| {
                const kg = q.queued_keys.getOrPutAssumeCapacity(k);
                kg.value_ptr.* = if (kg.found_existing) kg.value_ptr.* + 1 else 1;
            }
            q.total_len += 1;
        }

        fn evictLowest(q: *Self) E {
            const price = q.prices.items[0];
            const lvl = q.levels.getPtr(price).?;
            const e = lvl.items.items[lvl.head];
            lvl.head += 1;
            if (lvl.len() == 0) {
                lvl.items.deinit(q.gpa);
                _ = q.levels.remove(price);
                _ = q.prices.orderedRemove(0);
            }
            q.removeKeys(&e);
            q.total_len -= 1;
            return e;
        }

        fn removeKeys(q: *Self, e: *const E) void {
            for (e.keys) |k| {
                const v = q.queued_keys.getPtr(k) orelse continue;
                v.* -= 1;
                if (v.* == 0) _ = q.queued_keys.remove(k);
            }
        }

        fn dropEmptyLevel(q: *Self, price_index: usize) void {
            const price = q.prices.items[price_index];
            const lvl = q.levels.getPtr(price).?;
            if (lvl.items.items.len > lvl.head) return;
            lvl.items.deinit(q.gpa);
            _ = q.levels.remove(price);
            _ = q.prices.orderedRemove(price_index);
        }

        fn dropLevel(q: *Self, price: u64) void {
            if (q.levels.fetchRemove(price)) |kv| {
                var l = kv.value;
                l.items.deinit(q.gpa);
            }
            const at = std.sort.lowerBound(u64, q.prices.items, price, orderU64);
            if (at < q.prices.items.len and q.prices.items[at] == price) _ = q.prices.orderedRemove(at);
        }
    };
}

fn orderU64(a: u64, b: u64) std.math.Order {
    return std.math.order(a, b);
}

// ---------------------------------------------------------------- tests (admission_queue.rs)

const T = struct { gas_price: u64, keys: []const [32]u8 = &.{}, id: u32 = 0 };
const Q = PriorityAdmissionQueue(T);

fn buildQueue(capacity: usize, prices: []const u64) !Q {
    var q = Q.init(std.testing.allocator, capacity);
    for (prices) |p| _ = (try q.tryInsert(.{ .gas_price = p })).inserted;
    return q;
}

fn expectPrices(want: []const u64, got: []const T) !void {
    try std.testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| try std.testing.expectEqual(w, g.gas_price);
}

fn popAll(q: *Q) !std.ArrayList(T) {
    var out: std.ArrayList(T) = .empty;
    try q.popBatch(&out, q.len());
    return out;
}

const Fn = struct {
    f: *const fn (*@This(), *T) PopAction,
    seen_200: bool = false,
    pub fn action(s: *@This(), e: *T) PopAction {
        return s.f(s, e);
    }
};

test "try_insert_notify_matches_insert" {
    var q = Q.init(std.testing.allocator, 1);
    defer q.deinit();
    try std.testing.expect((try q.tryInsert(.{ .gas_price = 100, .id = 1 })).inserted.newly_inserted);
    const o = try q.tryInsert(.{ .gas_price = 200 });
    // the evicted entry carries the price that outbid it ("minimum gas price required: 200")
    try std.testing.expectEqual(@as(u32, 1), o.inserted.evicted.?.id);
    try std.testing.expectEqual(@as(u64, 200), o.inserted.gas_price);
    const r = try q.tryInsert(.{ .gas_price = 50 });
    try std.testing.expectEqual(@as(u64, 200), r.rejected.min_gas_price);
    try std.testing.expectEqual(@as(usize, 1), q.len());
}

test "test_insert_within_capacity" {
    var q = try buildQueue(3, &.{ 100, 200, 50 });
    defer q.deinit();
    try std.testing.expectEqual(@as(usize, 3), q.len());
}

test "test_pop_batch_while_partitions_and_stops" {
    const a = std.testing.allocator;
    var q = try buildQueue(10, &.{ 100, 200, 200, 50, 75 });
    defer q.deinit();
    var inc: std.ArrayList(T) = .empty;
    defer inc.deinit(a);
    var exc: std.ArrayList(T) = .empty;
    defer exc.deinit(a);
    var f: Fn = .{ .f = struct {
        fn f(_: *Fn, e: *T) PopAction {
            if (e.gas_price < 80) return .stop;
            if (e.gas_price < 150) return .exclude;
            return .include;
        }
    }.f };
    try q.popBatchWhile(&inc, &exc, &f);
    try expectPrices(&.{ 200, 200 }, inc.items);
    try expectPrices(&.{100}, exc.items);
    // the entry that stopped iteration stays queued, as does everything behind it
    try std.testing.expectEqual(@as(usize, 2), q.len());
    try std.testing.expectEqual(@as(?u64, 50), q.minGasPrice());
    var rest = try popAll(&q);
    defer rest.deinit(a);
    try std.testing.expectEqual(@as(usize, 2), rest.items.len);
    try std.testing.expect(q.isEmpty());
}

test "test_pop_batch_while_skips_and_retains" {
    const a = std.testing.allocator;
    var q = try buildQueue(10, &.{ 100, 200, 200, 50, 75 });
    defer q.deinit();
    var inc: std.ArrayList(T) = .empty;
    defer inc.deinit(a);
    var exc: std.ArrayList(T) = .empty;
    defer exc.deinit(a);
    var f: Fn = .{ .f = struct {
        fn f(s: *Fn, e: *T) PopAction {
            if (e.gas_price == 200 and !s.seen_200) {
                s.seen_200 = true;
                return .skip;
            }
            if (e.gas_price == 100) return .skip;
            if (e.gas_price == 75) return .exclude;
            return .include;
        }
    }.f };
    try q.popBatchWhile(&inc, &exc, &f);
    try expectPrices(&.{ 200, 50 }, inc.items);
    try expectPrices(&.{75}, exc.items);
    try std.testing.expectEqual(@as(usize, 2), q.len());
    var rest = try popAll(&q);
    defer rest.deinit(a);
    try expectPrices(&.{ 200, 100 }, rest.items);
    try std.testing.expect(q.isEmpty());
}

test "test_pop_batch_while_skip_then_stop" {
    const a = std.testing.allocator;
    var q = try buildQueue(10, &.{ 300, 200, 100 });
    defer q.deinit();
    var inc: std.ArrayList(T) = .empty;
    defer inc.deinit(a);
    var exc: std.ArrayList(T) = .empty;
    defer exc.deinit(a);
    var f: Fn = .{ .f = struct {
        fn f(_: *Fn, e: *T) PopAction {
            return switch (e.gas_price) {
                300 => .skip,
                200 => .include,
                else => .stop,
            };
        }
    }.f };
    try q.popBatchWhile(&inc, &exc, &f);
    try expectPrices(&.{200}, inc.items);
    try std.testing.expectEqual(@as(usize, 0), exc.items.len);
    try std.testing.expectEqual(@as(usize, 2), q.len());
    try std.testing.expectEqual(@as(?u64, 100), q.minGasPrice());
    var rest = try popAll(&q);
    defer rest.deinit(a);
    try expectPrices(&.{ 300, 100 }, rest.items);
    try std.testing.expect(q.isEmpty());
}

test "test_pop_batch_while_fully_skipped_level_retained" {
    const a = std.testing.allocator;
    var q = try buildQueue(10, &.{ 200, 200 });
    defer q.deinit();
    var inc: std.ArrayList(T) = .empty;
    defer inc.deinit(a);
    var exc: std.ArrayList(T) = .empty;
    defer exc.deinit(a);
    var f: Fn = .{ .f = struct {
        fn f(_: *Fn, _: *T) PopAction {
            return .skip;
        }
    }.f };
    try q.popBatchWhile(&inc, &exc, &f);
    try std.testing.expectEqual(@as(usize, 0), inc.items.len + exc.items.len);
    try std.testing.expectEqual(@as(usize, 2), q.len());
    try std.testing.expectEqual(@as(?u64, 200), q.minGasPrice());
    var rest = try popAll(&q);
    defer rest.deinit(a);
    try expectPrices(&.{ 200, 200 }, rest.items);
    try std.testing.expect(q.isEmpty());
}

test "test_eviction_when_full" {
    var q = Q.init(std.testing.allocator, 2);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 100, .id = 1 });
    _ = try q.tryInsert(.{ .gas_price = 200, .id = 2 });
    try std.testing.expectEqual(@as(usize, 2), q.len());
    const o = try q.tryInsert(.{ .gas_price = 300, .id = 3 });
    try std.testing.expectEqual(@as(usize, 2), q.len());
    // the evicted entry's caller is told it was outbid
    try std.testing.expectEqual(@as(u32, 1), o.inserted.evicted.?.id);
}

test "test_rejection_when_full_and_low_price" {
    var q = Q.init(std.testing.allocator, 2);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 100 });
    _ = try q.tryInsert(.{ .gas_price = 200 });
    const r = try q.tryInsert(.{ .gas_price = 50, .id = 3 });
    try std.testing.expectEqual(@as(u64, 100), r.rejected.min_gas_price);
    try std.testing.expectEqual(@as(u32, 3), r.rejected.entry.id);
    try std.testing.expectEqual(@as(usize, 2), q.len());
}

test "test_pop_batch" {
    const a = std.testing.allocator;
    var q = try buildQueue(5, &.{ 100, 300, 200 });
    defer q.deinit();
    var b: std.ArrayList(T) = .empty;
    defer b.deinit(a);
    try q.popBatch(&b, 2);
    try std.testing.expectEqual(@as(usize, 2), b.items.len);
    try std.testing.expectEqual(@as(usize, 1), q.len());
}

test "test_min_gas_price" {
    var q = try buildQueue(5, &.{ 200, 100, 300 });
    defer q.deinit();
    try std.testing.expectEqual(@as(?u64, 100), q.minGasPrice());
}

test "test_gasless_tx_evicted_first" {
    var q = Q.init(std.testing.allocator, 2);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 0, .id = 1 });
    _ = try q.tryInsert(.{ .gas_price = 1000 });
    const o = try q.tryInsert(.{ .gas_price = 2000 });
    try std.testing.expectEqual(@as(u32, 1), o.inserted.evicted.?.id);
    try std.testing.expectEqual(@as(?u64, 1000), q.minGasPrice());
}

test "test_pop_batch_returns_highest_gas_price_first" {
    const a = std.testing.allocator;
    var q = try buildQueue(5, &.{ 100, 500, 200, 400, 300 });
    defer q.deinit();
    var b: std.ArrayList(T) = .empty;
    defer b.deinit(a);
    try q.popBatch(&b, 5);
    try expectPrices(&.{ 500, 400, 300, 200, 100 }, b.items);
}

test "test_equal_gas_price_rejected_when_full" {
    var q = Q.init(std.testing.allocator, 1);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 100 });
    const r = try q.tryInsert(.{ .gas_price = 100 });
    try std.testing.expectEqual(@as(u64, 100), r.rejected.min_gas_price);
}

const dup_key: [32]u8 = @splat(0xe0);

test "test_duplicate_transaction_admitted_and_flagged" {
    var q = Q.init(std.testing.allocator, 10);
    defer q.deinit();
    try std.testing.expect((try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
    try std.testing.expectEqual(@as(usize, 1), q.len());
    // the same transaction again: admitted, flagged as not fresh
    try std.testing.expect(!(try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
    try std.testing.expectEqual(@as(usize, 2), q.len());
}

test "test_duplicate_key_counter_decrements_on_pop" {
    const a = std.testing.allocator;
    var q = Q.init(a, 10);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} });
    try std.testing.expect(!(try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
    var b: std.ArrayList(T) = .empty;
    defer b.deinit(a);
    try q.popBatch(&b, 1);
    try std.testing.expectEqual(@as(usize, 1), b.items.len);
    try std.testing.expect(!(try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
    try std.testing.expectEqual(@as(usize, 2), q.len());
    b.clearRetainingCapacity();
    try q.popBatch(&b, q.len());
    try std.testing.expect(q.isEmpty());
    try std.testing.expect((try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
}

test "test_duplicate_key_counter_decrements_on_evict" {
    var q = Q.init(std.testing.allocator, 2);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} });
    _ = try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} });
    try std.testing.expectEqual(@as(usize, 2), q.len());
    _ = try q.tryInsert(.{ .gas_price = 200 });
    try std.testing.expectEqual(@as(usize, 2), q.len());
    _ = try q.tryInsert(.{ .gas_price = 300 });
    try std.testing.expect((try q.tryInsert(.{ .gas_price = 500, .keys = &.{dup_key} })).inserted.newly_inserted);
}

test "test_duplicate_key_counter_restored_on_reinsert_front" {
    const a = std.testing.allocator;
    var q = Q.init(a, 10);
    defer q.deinit();
    _ = try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} });
    var b: std.ArrayList(T) = .empty;
    defer b.deinit(a);
    try q.popBatch(&b, 1);
    try q.reinsertFront(b.pop().?);
    try std.testing.expectEqual(@as(usize, 1), q.len());
    try std.testing.expect(!(try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
    try q.popBatch(&b, q.len());
    try std.testing.expect(q.isEmpty());
    try std.testing.expect((try q.tryInsert(.{ .gas_price = 100, .keys = &.{dup_key} })).inserted.newly_inserted);
}

test "reinsert_front keeps FIFO head after pops (head offset reuse)" {
    const a = std.testing.allocator;
    var q = Q.init(a, 10);
    defer q.deinit();
    for (0..4) |i| _ = try q.tryInsert(.{ .gas_price = 7, .id = @intCast(i) });
    var b: std.ArrayList(T) = .empty;
    defer b.deinit(a);
    try q.popBatch(&b, 2);
    try q.reinsertFront(b.items[1]);
    try q.reinsertFront(b.items[0]);
    b.clearRetainingCapacity();
    try q.popBatch(&b, 4);
    for (b.items, 0..) |e, i| try std.testing.expectEqual(@as(u32, @intCast(i)), e.id);
}
