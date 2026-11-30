//! Gasless admission rate limit (docs/PARITY.md G35): sui-core gasless_rate_limiter.rs,
//! mainnet-v1.83.1. `gasless_max_tps` (protocol config; 50 on testnet/devnet from 121, 300
//! everywhere from 122) caps gasless transactions two ways, both checked in SubmitTransaction
//! after the overload checks (authority_server.rs `handle_submit_transaction_inner`):
//!
//! - `Counter` (`ConsensusGaslessCounter`): the gasless user transactions sequenced in the
//!   current one-second window of commit time, fed by the consensus handler on every commit
//!   (`process_gasless_transactions`, after filtering and deduplication);
//! - `Limiter` (`GaslessRateLimiter` with its `FixedWindowCounter`): this validator's own
//!   admissions in a one-second window of local monotonic time.
//!
//! A transaction is admitted only while both are under the limit; otherwise it is rejected with
//! `ValidatorOverloadedRetryAfter { retry_after_secs: 1 }`. Both live as long as the validator
//! (AuthorityState / ValidatorService), across epochs.
const std = @import("std");
const types = @import("types");
const protocol = @import("protocol");
const Spin = @import("sync.zig").Spin;

/// `TransactionData::is_gasless_transaction`: address-balance gas (no payment objects, a
/// programmable transaction) at gas price 0. No protocol flag.
pub fn isGasless(td: *const types.TransactionDataV1) bool {
    return td.gas_data.payment.len == 0 and td.kind == .ProgrammableTransaction and td.gas_data.price == 0;
}

/// `ConsensusGaslessCounter`.
pub const Counter = struct {
    lock: Spin = .{},
    window_second: u64 = 0,
    count: u64 = 0,

    /// `record_commit`: a later second starts a new window with this commit's count; the same
    /// second adds to it; an earlier one (commit timestamps are clamped, never earlier in
    /// practice) is ignored.
    pub fn recordCommit(c: *Counter, commit_timestamp_ms: u64, gasless_count: u64) void {
        const second = commit_timestamp_ms / 1000;
        c.lock.lock();
        defer c.lock.unlock();
        if (second > c.window_second) {
            c.window_second = second;
            c.count = gasless_count;
        } else if (second == c.window_second) {
            c.count += gasless_count;
        }
    }

    pub fn currentCount(c: *Counter) u64 {
        c.lock.lock();
        defer c.lock.unlock();
        return c.count;
    }
};

/// `GaslessRateLimiter`.
pub const Limiter = struct {
    counter: *Counter,
    lock: Spin = .{},
    count: u64 = 0,
    window_start_ns: u64,
    /// Monotonic clock in ns (`Instant::now`).
    now_ns: *const fn () u64,

    pub fn init(counter: *Counter, now_ns: *const fn () u64) Limiter {
        return .{ .counter = counter, .window_start_ns = now_ns(), .now_ns = now_ns };
    }

    /// `try_acquire`: unlimited without `gasless_max_tps`; the consensus window first, then the
    /// local window (`elapsed().as_secs() >= 1` resets it).
    pub fn tryAcquire(l: *Limiter, cfg: *const protocol.ProtocolConfig) bool {
        const max_tps = cfg.gasless_max_tps orelse return true;
        if (l.counter.currentCount() >= max_tps) return false;
        l.lock.lock();
        defer l.lock.unlock();
        const now = l.now_ns();
        if (now -| l.window_start_ns >= std.time.ns_per_s) {
            l.count = 0;
            l.window_start_ns = now;
        }
        if (l.count < max_tps) {
            l.count += 1;
            return true;
        }
        return false;
    }
};

// Mysten's own unit tests of gasless_rate_limiter.rs, case for case.
const testing = std.testing;

var fake_now: u64 = 0;
fn fakeNow() u64 {
    return fake_now;
}

fn cfgWith(max_tps: ?u64) protocol.ProtocolConfig {
    var c: protocol.ProtocolConfig = .{};
    c.gasless_max_tps = max_tps;
    return c;
}

test "gasless limiter: unset is unlimited" {
    var counter: Counter = .{};
    var l = Limiter.init(&counter, fakeNow);
    const c = cfgWith(null);
    for (0..100) |_| try testing.expect(l.tryAcquire(&c));
}

test "gasless limiter: local window caps a burst and resets after a second" {
    fake_now = 10 * std.time.ns_per_s;
    var counter: Counter = .{};
    var l = Limiter.init(&counter, fakeNow);
    const c = cfgWith(5);
    for (0..5) |_| try testing.expect(l.tryAcquire(&c));
    try testing.expect(!l.tryAcquire(&c));
    fake_now += std.time.ns_per_s - 1;
    try testing.expect(!l.tryAcquire(&c));
    fake_now += 1;
    for (0..5) |_| try testing.expect(l.tryAcquire(&c));
    try testing.expect(!l.tryAcquire(&c));
}

test "gasless limiter: the consensus window rejects at the limit" {
    fake_now = 0;
    var counter: Counter = .{};
    var l = Limiter.init(&counter, fakeNow);
    const c = cfgWith(10);
    counter.recordCommit(5_000, 10);
    try testing.expect(!l.tryAcquire(&c));
    // a commit in a later second starts a new window
    counter.recordCommit(6_000, 3);
    try testing.expectEqual(@as(u64, 3), counter.currentCount());
    try testing.expect(l.tryAcquire(&c));
    // the same second accumulates; an earlier one is ignored
    counter.recordCommit(6_999, 7);
    try testing.expectEqual(@as(u64, 10), counter.currentCount());
    counter.recordCommit(5_500, 100);
    try testing.expectEqual(@as(u64, 10), counter.currentCount());
    try testing.expect(!l.tryAcquire(&c));
    // a later commit with no gasless transactions resets the window to zero
    counter.recordCommit(7_000, 0);
    try testing.expect(l.tryAcquire(&c));
}

test "gasless predicate: address-balance gas at price 0 on a programmable transaction" {
    var td: types.TransactionDataV1 = undefined;
    td.kind = .{ .ProgrammableTransaction = .{ .inputs = &.{}, .commands = &.{} } };
    td.gas_data = .{ .payment = &.{}, .owner = .{ .@"0" = @splat(1) }, .price = 0, .budget = 0 };
    try testing.expect(isGasless(&td));
    td.gas_data.price = 1;
    try testing.expect(!isGasless(&td));
}
