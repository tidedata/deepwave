//! The consensus adapter and transaction pool (consensus_adapter.rs, mysticeti_adapter.rs,
//! consensus_transaction_pool.rs; 1.83.1 and 1.84 run the pool by default): the queue between
//! everything that wants a ConsensusTransaction in this validator's next block and the consensus
//! core's proposal, which pulls from it. Implements `iface.ConsensusSubmit` (producers: the
//! checkpoint builder, randomness, JWK, epoch), `submitUser` (the submit path) and
//! `consensus.iface.TransactionSource` (consumer: the core's `tryPropose`).
//!
//! Rules:
//!   - pings first (no block space), then the system lane FIFO, then the user lane in gas-price
//!     order (`take`): user transactions never delay system ones, system messages are never shed;
//!   - the user lane is a `PriorityAdmissionQueue` of `max_pending_user` entries (a soft bundle
//!     is one entry, proposed whole or not at all): when full, a higher gas price evicts the oldest
//!     lowest-priced entry (its submitter: TransactionRejectedDueToOutbiddingDuringCongestion with
//!     the new price), otherwise the new entry is refused with the lowest price; a duplicate is
//!     admitted and reported as not newly inserted;
//!   - user bytes handed to proposals are rate limited by a token bucket (`UserByteBudget`);
//!   - a user entry whose consensus keys were all seen sequenced while it was queued is excluded at
//!     the next proposal (TransactionProcessing, "processed via consensus (processed message)");
//!   - a transaction larger than `consensus_max_transaction_size_bytes` is refused;
//!   - `next` honours `consensus_max_num_transactions_in_block` and
//!     `consensus_max_transactions_in_block_bytes` (the `out` length and `max_bytes`);
//!   - a proposal that is never acked puts its entries back at the front (user bytes refunded);
//!   - user entries resolve their tickets with the position at `ack` and are forgotten (a client
//!     retries an expired position); system messages stay tracked until the handler reports them
//!     sequenced (`onSequenced`), and `resubmitOlderThan`, GC (`committed`) and `reopenForEpoch`
//!     put proposed-but-unsequenced ones back in the queue;
//!   - `closeForEpochEnd` closes the user lane: queued entries fail with
//!     ValidatorHaltedAtEpochEnd and new ones get `error.EpochEnding`; system ones still go.
const std = @import("std");
const consensus = @import("consensus");
const hash = @import("hash");
const iface = @import("../iface.zig");
const aq = @import("admission_queue.zig");

const Allocator = std.mem.Allocator;
pub const Priority = iface.ConsensusSubmit.Priority;

/// A short critical-section lock (no I/O inside).
pub const Spin = @import("sync.zig").Spin;

pub const Limits = struct {
    max_tx_bytes: usize = 262144,
    /// The user lane's capacity in entries (a soft bundle is one): `consensus-transaction-pool`
    /// `max-pending-transactions`, else consensus-config `max-pending-transactions` (20000).
    max_pending_user: usize = 20_000,
    /// `max_user_bytes_per_second` (null: `rate-limit-user-bytes: false`). sui-node's default is
    /// two maximum-size blocks per second.
    max_user_bytes_per_second: ?u64 = null,
    /// `max_transactions_in_block_bytes`: the byte budget holds max(one second, one block).
    max_block_bytes: u64 = 512 * 1024,
};

const Entry = struct {
    data: []u8,
    key: [32]u8,
    /// Bundle id: entries with the same non-zero id move together (0 = none).
    bundle: u64,
    priority: Priority,
    /// Non-zero: the submitter waits for this transaction's consensus position.
    ticket: u64 = 0,
    /// The consensus transaction key of a user transaction (digest keyed), when known.
    ckey: ?[32]u8 = null,
    /// The user transaction's digest (TransactionProcessing errors name it).
    digest: ?[32]u8 = null,
    /// The user entry's gas price (its priority in the user lane).
    gas_price: u64 = 0,
    /// Sequenced elsewhere while in flight to the core: do not track or resubmit after the ack.
    dead: bool = false,
    /// Index in the proposed block (set by `next`).
    index: u16 = 0,
};

/// One user-lane entry (`PoolEntry`): a transaction, or a soft bundle's transactions.
const UserGroup = struct {
    gas_price: u64,
    /// The members' consensus keys (duplicate detection).
    keys: []const [32]u8,
    entries: []Entry,
    bytes: usize,
};

pub const Position = struct { block: consensus.types.BlockRef, index: u16 };

/// What a ticket resolved to other than a position: how the pool's user path fails a
/// submission (`PendingAck::resolve_error`).
pub const TicketFailure = union(enum) {
    /// Evicted by a higher gas price (TransactionRejectedDueToOutbiddingDuringCongestion).
    outbid: u64,
    /// Processed elsewhere before proposal (TransactionProcessing { digest, status }).
    processing: [32]u8,
    /// The user lane closed at epoch end (ValidatorHaltedAtEpochEnd).
    halted,
};

/// `ProcessedMethod::ConsensusMessageProcessed.method_name()` in `processing_error`.
pub const processed_status = "processed via consensus (processed message)";

pub const Outcome = union(enum) {
    /// `newly_inserted` false: a queued entry shared one of its consensus keys (admitted, and
    /// the request counts as spam).
    inserted: bool,
    /// Full and not outbidding: TransactionRejectedDueToOutbiddingDuringCongestion { min_gas_price }.
    outbid: u64,
};

const Proposed = struct { entry: Entry, block: consensus.types.BlockRef, at_tick: u64 };

pub const Stats = struct {
    submitted: u64 = 0,
    shed: u64 = 0,
    proposed: u64 = 0,
    sequenced: u64 = 0,
    resubmitted: u64 = 0,
    evicted: u64 = 0,
    duplicate_inserts: u64 = 0,
    excluded_processed: u64 = 0,
};

/// `UserByteBudget`: a token bucket over the user entries' bytes handed to proposals.
const ByteBudget = struct {
    bytes_per_second: u64,
    capacity: u64,
    tokens: f64,
    last_ns: u64,

    fn init(bytes_per_second: u64, max_block_bytes: u64, now: u64) ByteBudget {
        const cap = @max(bytes_per_second, max_block_bytes);
        return .{ .bytes_per_second = bytes_per_second, .capacity = cap, .tokens = @floatFromInt(cap), .last_ns = now };
    }
    fn available(b: *ByteBudget, now: u64) usize {
        const elapsed = @as(f64, @floatFromInt(now -| b.last_ns)) / 1e9;
        b.tokens = @min(b.tokens + elapsed * @as(f64, @floatFromInt(b.bytes_per_second)), @as(f64, @floatFromInt(b.capacity)));
        b.last_ns = @max(b.last_ns, now);
        return @intFromFloat(b.tokens);
    }
    fn consume(b: *ByteBudget, bytes: usize) void {
        b.tokens = @max(b.tokens - @as(f64, @floatFromInt(bytes)), 0);
    }
    fn refund(b: *ByteBudget, bytes: usize) void {
        b.tokens = @min(b.tokens + @as(f64, @floatFromInt(bytes)), @as(f64, @floatFromInt(b.capacity)));
    }
};

fn monoNs() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

pub const Adapter = struct {
    gpa: Allocator,
    limits: Limits,
    lock: Spin = .{},
    system: std.ArrayList(Entry) = .empty,
    /// The user lane (`PriorityAdmissionQueue<PoolEntry>`): highest gas price first.
    user: aq.PriorityAdmissionQueue(UserGroup),
    budget: ?ByteBudget = null,
    /// User bytes the last `next` charged to the budget (refunded when it is never acked).
    handed_user_bytes: usize = 0,
    /// Given to the core by `next`, not yet acked.
    handed: std.ArrayList(Entry) = .empty,
    /// System messages proposed, not yet seen sequenced, by the raw hash of the entry bytes.
    /// User transactions are not tracked after their position is known (the pool resolves the
    /// submitter and forgets them; a client retries an expired position).
    proposed: std.AutoHashMapUnmanaged([32]u8, Proposed) = .empty,
    /// Consensus keys sequenced while their user entry was still queued: the entry is excluded
    /// at the next proposal (`all_processed`) and its submitter told TransactionProcessing.
    processed_ckeys: std.AutoHashMapUnmanaged([32]u8, void) = .empty,
    next_bundle: u64 = 1,
    next_ticket: u64 = 1,
    positions: std.AutoHashMapUnmanaged(u64, Position) = .empty,
    failures: std.AutoHashMapUnmanaged(u64, TicketFailure) = .empty,
    position_order: std.ArrayList(u64) = .empty,
    position_cap: usize = 1 << 16,
    tick: u64 = 0,
    closed_for_users: bool = false,
    stats: Stats = .{},
    /// Own blocks consensus reported committed (`committed`), until they fall far below the GC
    /// round: their transactions are sequenced and must not be resubmitted as garbage collected.
    committed_own: std.AutoHashMapUnmanaged(consensus.types.BlockRef, void) = .empty,
    /// Ping tickets (`submitPing`) waiting for the next proposal, and those handed to the
    /// proposal `next` built (acked with that block at `PING_TRANSACTION_INDEX`).
    pings: std.ArrayList(u64) = .empty,
    handed_pings: std.ArrayList(u64) = .empty,
    now_ns: *const fn () u64 = monoNs,

    pub fn init(gpa: Allocator, limits: Limits) Adapter {
        var a: Adapter = .{ .gpa = gpa, .limits = limits, .user = .init(gpa, limits.max_pending_user) };
        if (limits.max_user_bytes_per_second) |bps| a.budget = ByteBudget.init(bps, limits.max_block_bytes, monoNs());
        return a;
    }

    pub fn deinit(a: *Adapter) void {
        for ([_]*std.ArrayList(Entry){ &a.system, &a.handed }) |l| {
            for (l.items) |e| a.gpa.free(e.data);
            l.deinit(a.gpa);
        }
        var rest: std.ArrayList(UserGroup) = .empty;
        a.user.popBatch(&rest, a.user.len()) catch {};
        for (rest.items) |g| a.freeGroup(g);
        rest.deinit(a.gpa);
        a.user.deinit();
        var pit = a.proposed.valueIterator();
        while (pit.next()) |p| a.gpa.free(p.entry.data);
        a.proposed.deinit(a.gpa);
        a.processed_ckeys.deinit(a.gpa);
        a.positions.deinit(a.gpa);
        a.failures.deinit(a.gpa);
        a.position_order.deinit(a.gpa);
        a.committed_own.deinit(a.gpa);
        a.pings.deinit(a.gpa);
        a.handed_pings.deinit(a.gpa);
    }

    fn freeGroup(a: *Adapter, g: UserGroup) void {
        for (g.entries) |e| a.gpa.free(e.data);
        a.gpa.free(g.entries);
        a.gpa.free(g.keys);
    }

    /// User-lane entries queued (a soft bundle counts once).
    pub fn pendingUser(a: *Adapter) usize {
        a.lock.lock();
        defer a.lock.unlock();
        return a.user.len();
    }

    /// `num_inflight_transactions`: submitted and not yet seen sequenced (queued, handed to a
    /// proposal, or proposed).
    pub fn inflight(a: *Adapter) u64 {
        a.lock.lock();
        defer a.lock.unlock();
        return a.system.items.len + a.user.len() + a.handed.items.len + a.proposed.count();
    }

    /// The user lane closes (`UserLane::close`): queued user entries resolve with
    /// ValidatorHaltedAtEpochEnd, new ones are refused until `reopenForEpoch`.
    pub fn closeForEpochEnd(a: *Adapter) void {
        a.lock.lock();
        defer a.lock.unlock();
        a.closed_for_users = true;
        var rest: std.ArrayList(UserGroup) = .empty;
        defer rest.deinit(a.gpa);
        a.user.popBatch(&rest, a.user.len()) catch {};
        for (rest.items) |g| {
            for (g.entries) |e| if (e.ticket != 0) a.recordFailureLocked(e.ticket, .halted);
            a.freeGroup(g);
        }
        a.processed_ckeys.clearRetainingCapacity();
    }

    // ---- ConsensusSubmit

    pub fn submit(a: *Adapter, txs: []const []const u8, priority: Priority) iface.ConsensusSubmit.Error!void {
        if (priority != .system) {
            // only tests submit users this way: one entry per transaction (a bundle as one), price 0
            if (priority == .soft_bundle) {
                _ = try a.submitUser(txs, 0, null, null, null);
                return;
            }
            for (txs) |t| switch (try a.submitUser(&.{t}, 0, null, null, null)) {
                .inserted => {},
                .outbid => return error.Overloaded,
            };
            return;
        }
        return a.submitSystem(txs);
    }

    fn submitSystem(a: *Adapter, txs: []const []const u8) iface.ConsensusSubmit.Error!void {
        if (txs.len == 0) return;
        for (txs) |t| if (t.len > a.limits.max_tx_bytes) return error.Overloaded;
        a.lock.lock();
        defer a.lock.unlock();
        const start = a.system.items.len;
        errdefer {
            for (a.system.items[start..]) |e| a.gpa.free(e.data);
            a.system.shrinkRetainingCapacity(start);
        }
        for (txs) |t| {
            const data = a.gpa.dupe(u8, t) catch return error.Overloaded;
            a.system.append(a.gpa, .{ .data = data, .key = hash.blake2b256(&.{t}), .bundle = 0, .priority = .system }) catch {
                a.gpa.free(data);
                return error.Overloaded;
            };
        }
        a.stats.submitted += txs.len;
    }

    /// `ConsensusTransactionPool::try_insert` of one user entry: `txs` is one transaction or a
    /// soft bundle's members, `gas_price` its priority (a bundle's lowest price). With `tickets`
    /// each transaction gets a ticket that `ticketOutcome` resolves (a position once a proposal
    /// carried it, or the failure). Refused after `closeForEpochEnd` (`error.EpochEnding`).
    pub fn submitUser(a: *Adapter, txs: []const []const u8, gas_price: u64, tickets: ?[]u64, ckeys: ?[]const [32]u8, digests: ?[]const [32]u8) iface.ConsensusSubmit.Error!Outcome {
        if (txs.len == 0) return .{ .inserted = true };
        for (txs) |t| if (t.len > a.limits.max_tx_bytes) return error.Overloaded;
        const entries = a.gpa.alloc(Entry, txs.len) catch return error.Overloaded;
        var made: usize = 0;
        errdefer {
            for (entries[0..made]) |e| a.gpa.free(e.data);
            a.gpa.free(entries);
        }
        const keys = a.gpa.alloc([32]u8, if (ckeys) |ks| ks.len else 0) catch return error.Overloaded;
        errdefer a.gpa.free(keys);
        if (ckeys) |ks| @memcpy(keys, ks);
        a.lock.lock();
        defer a.lock.unlock();
        if (a.closed_for_users) return error.EpochEnding;
        const bundle: u64 = if (txs.len > 1) blk: {
            defer a.next_bundle += 1;
            break :blk a.next_bundle;
        } else 0;
        var bytes: usize = 0;
        for (txs, 0..) |t, i| {
            entries[i] = .{
                .data = a.gpa.dupe(u8, t) catch return error.Overloaded,
                .key = hash.blake2b256(&.{t}),
                .bundle = bundle,
                .priority = if (txs.len > 1) .soft_bundle else .user,
                .ckey = if (ckeys) |ks| ks[i] else null,
                .digest = if (digests) |ds| ds[i] else null,
                .gas_price = gas_price,
            };
            made += 1;
            bytes += t.len;
        }
        const outcome = a.user.tryInsert(.{ .gas_price = gas_price, .keys = keys, .entries = entries, .bytes = bytes }) catch return error.Overloaded;
        switch (outcome) {
            .rejected => |r| {
                a.stats.shed += txs.len;
                a.freeGroup(r.entry);
                return .{ .outbid = r.min_gas_price };
            },
            .inserted => |ins| {
                if (ins.evicted) |ev| {
                    a.stats.evicted += 1;
                    for (ev.entries) |e| if (e.ticket != 0) a.recordFailureLocked(e.ticket, .{ .outbid = ins.gas_price });
                    a.freeGroup(ev);
                }
                if (!ins.newly_inserted) a.stats.duplicate_inserts += 1;
                if (tickets) |ts| for (entries, ts) |*e, *t| {
                    e.ticket = a.next_ticket;
                    t.* = a.next_ticket;
                    a.next_ticket += 1;
                };
                a.stats.submitted += txs.len;
                return .{ .inserted = ins.newly_inserted };
            },
        }
    }

    /// A ping (`submit_and_wait_inner` with no transactions, consensus core's empty
    /// TransactionsGuard): no payload, it takes no block space and waits for this validator's
    /// next proposal, whose `ack` resolves the ticket to that block at `PING_TRANSACTION_INDEX`.
    /// The submit path checks the reconfiguration state first (Rust: under the reconfig lock);
    /// a ping is never shed by the user queue limits.
    pub fn submitPing(a: *Adapter) iface.ConsensusSubmit.Error!u64 {
        a.lock.lock();
        defer a.lock.unlock();
        const ticket = a.next_ticket;
        a.pings.append(a.gpa, ticket) catch return error.Overloaded;
        a.next_ticket += 1;
        return ticket;
    }

    fn vtSubmit(ctx: *anyopaque, txs: []const []const u8, priority: Priority) iface.ConsensusSubmit.Error!void {
        const a: *Adapter = @ptrCast(@alignCast(ctx));
        return a.submit(txs, priority);
    }
    const submit_vt: iface.ConsensusSubmit.VTable = .{ .submit = vtSubmit };

    pub fn submitter(a: *Adapter) iface.ConsensusSubmit {
        return .{ .ctx = a, .vtable = &submit_vt };
    }

    // ---- TransactionSource

    /// A proposal that never happened (`next` twice without an `ack`, a dropped
    /// TakenTransactionsGuard): system entries back at the front in order, user entries back at
    /// the head of their gas price (`reinsert_front`), their bytes refunded to the budget.
    fn returnHandedLocked(a: *Adapter) void {
        var sys: usize = 0;
        // user groups, in reverse so that each reinsert_front restores the original order
        var i: usize = a.handed.items.len;
        while (i > 0) {
            const e_last = a.handed.items[i - 1];
            if (e_last.priority == .system) {
                i -= 1;
                continue;
            }
            var j = i - 1;
            if (e_last.bundle != 0) {
                while (j > 0 and a.handed.items[j - 1].bundle == e_last.bundle and a.handed.items[j - 1].priority != .system) j -= 1;
            }
            const members = a.handed.items[j..i];
            a.requeueUserFrontLocked(members);
            i = j;
        }
        for (a.handed.items) |e| {
            if (e.priority != .system) continue;
            if (e.dead) {
                a.gpa.free(e.data);
                continue;
            }
            a.system.insert(a.gpa, sys, e) catch {
                a.gpa.free(e.data);
                continue;
            };
            sys += 1;
        }
        a.handed.clearRetainingCapacity();
        if (a.budget) |*b| b.refund(a.handed_user_bytes);
        a.handed_user_bytes = 0;
        if (a.handed_pings.items.len != 0) {
            a.pings.insertSlice(a.gpa, 0, a.handed_pings.items) catch {};
            a.handed_pings.clearRetainingCapacity();
        }
    }

    fn requeueUserFrontLocked(a: *Adapter, members: []const Entry) void {
        var live: usize = 0;
        for (members) |e| live += @intFromBool(!e.dead);
        if (live == 0) {
            for (members) |e| a.gpa.free(e.data);
            return;
        }
        const entries = a.gpa.alloc(Entry, members.len) catch return a.dropMembers(members);
        var nk: usize = 0;
        for (members) |e| nk += @intFromBool(e.ckey != null);
        const keys = a.gpa.alloc([32]u8, nk) catch {
            a.gpa.free(entries);
            return a.dropMembers(members);
        };
        var bytes: usize = 0;
        var k: usize = 0;
        for (members, entries) |e, *o| {
            o.* = e;
            bytes += e.data.len;
            if (e.ckey) |ck| {
                keys[k] = ck;
                k += 1;
            }
        }
        a.user.reinsertFront(.{ .gas_price = members[0].gas_price, .keys = keys, .entries = entries, .bytes = bytes }) catch {
            a.gpa.free(entries);
            a.gpa.free(keys);
            a.dropMembers(members);
        };
    }

    fn dropMembers(a: *Adapter, members: []const Entry) void {
        for (members) |e| a.gpa.free(e.data);
    }

    pub fn next(a: *Adapter, out: []consensus.types.Transaction, max_bytes: u64) usize {
        a.lock.lock();
        defer a.lock.unlock();
        if (a.handed.items.len != 0 or a.handed_pings.items.len != 0) a.returnHandedLocked();
        // pings ride along with every proposal: no bytes, no slot (transaction.rs `next`)
        if (a.pings.items.len != 0) {
            if (a.handed_pings.appendSlice(a.gpa, a.pings.items)) |_| a.pings.clearRetainingCapacity() else |_| {}
        }
        var n: usize = 0;
        var bytes: u64 = 0;
        var limit_reached = false;
        // system lane, FIFO
        while (a.system.items.len != 0) {
            const e = a.system.items[0];
            if (bytes + e.data.len > max_bytes or n + 1 > out.len) {
                limit_reached = true;
                break;
            }
            a.handed.ensureUnusedCapacity(a.gpa, 1) catch {
                limit_reached = true;
                break;
            };
            var en = a.system.orderedRemove(0);
            en.index = @intCast(n);
            out[n] = .{ .data = en.data };
            n += 1;
            bytes += en.data.len;
            a.handed.appendAssumeCapacity(en);
        }
        if (limit_reached or a.closed_for_users or a.user.isEmpty()) return n;
        // user lane: highest gas price first (`pop_batch_while`), within the byte budget
        const system_bytes = bytes;
        const now = a.now_ns();
        const user_max_bytes: u64 = if (a.budget) |*b| @min(max_bytes, system_bytes +| b.available(now)) else max_bytes;
        var included: std.ArrayList(UserGroup) = .empty;
        defer included.deinit(a.gpa);
        var excluded: std.ArrayList(UserGroup) = .empty;
        defer excluded.deinit(a.gpa);
        var take = struct {
            a: *Adapter,
            count: usize,
            bytes: u64,
            max_count: usize,
            max_bytes: u64,
            pub fn action(t: *@This(), g: *UserGroup) aq.PopAction {
                // already processed (every member's key seen in consensus): excluded, no budget
                if (g.keys.len != 0) {
                    var all = true;
                    for (g.keys) |k| if (!t.a.processed_ckeys.contains(k)) {
                        all = false;
                        break;
                    };
                    if (all) return .exclude;
                }
                if (t.bytes + g.bytes > t.max_bytes) return .stop;
                if (t.count + g.entries.len > t.max_count) return .stop;
                t.count += g.entries.len;
                t.bytes += g.bytes;
                return .include;
            }
        }{ .a = a, .count = n, .bytes = bytes, .max_count = out.len, .max_bytes = user_max_bytes };
        a.handed.ensureUnusedCapacity(a.gpa, out.len - n) catch return n;
        a.user.popBatchWhile(&included, &excluded, &take) catch {};
        for (excluded.items) |g| {
            a.stats.excluded_processed += 1;
            const d = firstDigest(g);
            for (g.entries) |e| if (e.ticket != 0) a.recordFailureLocked(e.ticket, .{ .processing = d });
            for (g.keys) |k| _ = a.processed_ckeys.remove(k);
            a.freeGroup(g);
        }
        var user_bytes: usize = 0;
        for (included.items) |g| {
            for (g.entries) |e| {
                var en = e;
                en.index = @intCast(n);
                out[n] = .{ .data = en.data };
                n += 1;
                a.handed.appendAssumeCapacity(en);
            }
            user_bytes += g.bytes;
            for (g.keys) |k| _ = a.processed_ckeys.remove(k);
            a.gpa.free(g.entries);
            a.gpa.free(g.keys);
        }
        if (a.budget) |*b| b.consume(user_bytes);
        a.handed_user_bytes = user_bytes;
        return n;
    }

    fn firstDigest(g: UserGroup) [32]u8 {
        for (g.entries) |e| if (e.digest) |d| return d;
        return @splat(0);
    }

    pub fn ack(a: *Adapter, block: consensus.types.BlockRef) void {
        a.lock.lock();
        defer a.lock.unlock();
        for (a.handed_pings.items) |t| a.recordPositionLocked(t, .{ .block = block, .index = consensus.types.PING_TRANSACTION_INDEX });
        a.handed_pings.clearRetainingCapacity();
        for (a.handed.items) |e| {
            if (e.ticket != 0) a.recordPositionLocked(e.ticket, .{ .block = block, .index = e.index });
            if (e.dead or e.priority != .system) a.gpa.free(e.data) else a.trackProposedLocked(e, block);
            a.stats.proposed += 1;
        }
        a.handed.clearRetainingCapacity();
        a.handed_user_bytes = 0;
    }

    fn trackProposedLocked(a: *Adapter, e: Entry, block: consensus.types.BlockRef) void {
        const gop = a.proposed.getOrPut(a.gpa, e.key) catch {
            a.gpa.free(e.data);
            return;
        };
        if (gop.found_existing) {
            // identical bytes already tracked: keep one copy
            a.gpa.free(e.data);
            return;
        }
        gop.value_ptr.* = .{ .entry = e, .block = block, .at_tick = a.tick };
    }

    fn trimTicketsLocked(a: *Adapter) void {
        while (a.positions.count() + a.failures.count() >= a.position_cap and a.position_order.items.len > 0) {
            const old = a.position_order.orderedRemove(0);
            _ = a.positions.remove(old);
            _ = a.failures.remove(old);
        }
    }

    fn recordPositionLocked(a: *Adapter, ticket: u64, p: Position) void {
        a.trimTicketsLocked();
        a.positions.put(a.gpa, ticket, p) catch return;
        a.position_order.append(a.gpa, ticket) catch {};
    }

    fn recordFailureLocked(a: *Adapter, ticket: u64, f: TicketFailure) void {
        a.trimTicketsLocked();
        a.failures.put(a.gpa, ticket, f) catch return;
        a.position_order.append(a.gpa, ticket) catch {};
    }

    /// The consensus position of a ticketed transaction, once proposed.
    pub fn positionOf(a: *Adapter, ticket: u64) ?Position {
        a.lock.lock();
        defer a.lock.unlock();
        return a.positions.get(ticket);
    }

    /// A ticket's fate: its position once a proposal carried it, or how it failed (null: still
    /// queued).
    pub fn ticketOutcome(a: *Adapter, ticket: u64) ?union(enum) { position: Position, failed: TicketFailure } {
        a.lock.lock();
        defer a.lock.unlock();
        if (a.positions.get(ticket)) |p| return .{ .position = p };
        if (a.failures.get(ticket)) |f| return .{ .failed = f };
        return null;
    }

    fn vtNext(ctx: *anyopaque, out: []consensus.types.Transaction, max_bytes: u64) usize {
        const a: *Adapter = @ptrCast(@alignCast(ctx));
        return a.next(out, max_bytes);
    }
    fn vtAck(ctx: *anyopaque, block: consensus.types.BlockRef) void {
        const a: *Adapter = @ptrCast(@alignCast(ctx));
        a.ack(block);
    }
    fn vtCommitted(ctx: *anyopaque, own: []const consensus.types.BlockRef, gc_round: consensus.types.Round) void {
        const a: *Adapter = @ptrCast(@alignCast(ctx));
        _ = a.committed(own, gc_round);
    }
    const source_vt: consensus.iface.TransactionSource.VTable = .{ .next = vtNext, .ack = vtAck, .committed = vtCommitted };

    /// `notify_own_blocks_status`: system messages of our blocks that consensus committed stay
    /// tracked until the handler sequences them; those of our blocks at or below `gc_round` that
    /// were never committed are garbage collected and go back in the queue at once (Rust's
    /// `BlockStatus::GarbageCollected` resubmission), instead of waiting for the age timeout.
    /// Returns how many were requeued.
    pub fn committed(a: *Adapter, own: []const consensus.types.BlockRef, gc_round: consensus.types.Round) usize {
        a.lock.lock();
        defer a.lock.unlock();
        for (own) |r| a.committed_own.put(a.gpa, r, {}) catch {};
        // forget committed refs long below the GC round (their transactions were sequenced)
        const keep_from = gc_round -| 4 * 60;
        var stale: std.ArrayList(consensus.types.BlockRef) = .empty;
        defer stale.deinit(a.gpa);
        var cit = a.committed_own.keyIterator();
        while (cit.next()) |r| if (r.round < keep_from) stale.append(a.gpa, r.*) catch break;
        for (stale.items) |r| _ = a.committed_own.remove(r);
        // proposed in a block that GC dropped uncommitted
        var due: std.ArrayList([32]u8) = .empty;
        defer due.deinit(a.gpa);
        var it = a.proposed.iterator();
        while (it.next()) |kv| {
            const b = kv.value_ptr.block;
            if (b.round <= gc_round and !a.committed_own.contains(b)) due.append(a.gpa, kv.key_ptr.*) catch break;
        }
        return a.requeueKeysLocked(due.items);
    }

    pub fn source(a: *Adapter) consensus.iface.TransactionSource {
        return .{ .ctx = a, .vtable = &source_vt };
    }

    // ---- tracking after proposal

    fn dropProposedLocked(a: *Adapter, raw: *const [32]u8) void {
        if (a.proposed.fetchRemove(raw.*)) |kv| {
            a.gpa.free(kv.value.entry.data);
            a.stats.sequenced += 1;
        }
    }

    /// The handler saw the consensus transaction whose raw bytes hash to `key` (sequenced,
    /// duplicate, dropped or rejected: any appearance ends our tracking of that exact copy).
    pub fn onSequenced(a: *Adapter, key: *const [32]u8) void {
        a.lock.lock();
        defer a.lock.unlock();
        a.dropProposedLocked(key);
    }

    /// The handler saw a user transaction with this consensus key (any copy, ours or another
    /// validator's): a queued entry of ours is excluded at the next proposal once all its keys
    /// were seen (its submitter gets TransactionProcessing); a copy between `next` and `ack`
    /// is not tracked afterwards.
    pub fn onConsensusKey(a: *Adapter, ckey: *const [32]u8) void {
        a.lock.lock();
        defer a.lock.unlock();
        if (a.user.queued_keys.contains(ckey.*)) a.processed_ckeys.put(a.gpa, ckey.*, {}) catch {};
        for (a.handed.items) |*e| if (e.ckey) |k| if (std.mem.eql(u8, &k, ckey)) {
            e.dead = true;
        };
    }

    pub fn advanceTick(a: *Adapter) void {
        a.lock.lock();
        defer a.lock.unlock();
        a.tick += 1;
    }

    /// Re-queues system messages proposed and still unsequenced after `age` ticks (a block that
    /// never committed). Returns how many.
    pub fn resubmitOlderThan(a: *Adapter, age: u64) usize {
        a.lock.lock();
        defer a.lock.unlock();
        return a.requeueLocked(age);
    }

    /// Epoch change: system messages proposed but unsequenced are submitted again to the new
    /// epoch's consensus, and the user lane opens again.
    pub fn reopenForEpoch(a: *Adapter) usize {
        a.lock.lock();
        defer a.lock.unlock();
        a.closed_for_users = false;
        return a.requeueLocked(0);
    }

    fn requeueLocked(a: *Adapter, age: u64) usize {
        var due: std.ArrayList([32]u8) = .empty;
        defer due.deinit(a.gpa);
        var it = a.proposed.iterator();
        while (it.next()) |kv| if (a.tick -| kv.value_ptr.at_tick >= age) due.append(a.gpa, kv.key_ptr.*) catch break;
        return a.requeueKeysLocked(due.items);
    }

    fn requeueKeysLocked(a: *Adapter, keys: []const [32]u8) usize {
        var n: usize = 0;
        for (keys) |k| {
            const p = a.proposed.fetchRemove(k).?.value;
            a.system.append(a.gpa, p.entry) catch {
                a.gpa.free(p.entry.data);
                continue;
            };
            a.stats.resubmitted += 1;
            n += 1;
        }
        return n;
    }
};

// ------------------------------------------------------------------------ tests

fn userTicket(a: *Adapter, data: []const u8, price: u64, ck: ?[32]u8) !u64 {
    var t: [1]u64 = undefined;
    const arr: [1][32]u8 = .{ck orelse @splat(0)};
    const keys: ?[]const [32]u8 = if (ck != null) &arr else null;
    try std.testing.expect((try a.submitUser(&.{data}, price, &t, keys, null)) == .inserted);
    return t[0];
}

test "system first, then users; a soft bundle is one entry, whole or not at all" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{ .max_pending_user = 4 });
    defer a.deinit();
    try a.submit(&.{"user-1"}, .user);
    try a.submit(&.{"sys-1"}, .system);
    try a.submit(&.{ "bundle-a", "bundle-b" }, .soft_bundle);
    try std.testing.expectEqual(@as(usize, 2), a.pendingUser());
    var out: [8]consensus.types.Transaction = undefined;
    // room for 2 only: sys-1 then user-1; the bundle (2) does not fit after those
    const n = a.next(out[0..2], 1 << 20);
    try std.testing.expectEqual(@as(usize, 2), n);
    try std.testing.expectEqualStrings("sys-1", out[0].data);
    try std.testing.expectEqualStrings("user-1", out[1].data);
    a.ack(.{ .round = 1, .author = 0, .digest = @splat(0) });
    // now the bundle goes whole
    const m = a.next(out[0..8], 1 << 20);
    try std.testing.expectEqual(@as(usize, 2), m);
    try std.testing.expectEqualStrings("bundle-a", out[0].data);
    try std.testing.expectEqualStrings("bundle-b", out[1].data);
    a.ack(.{ .round = 2, .author = 0, .digest = @splat(0) });
    // only the system message stays tracked after its proposal
    try std.testing.expectEqual(@as(usize, 1), a.proposed.count());
}

test "user lane: highest gas price first, FIFO within a price (take_respects_priority)" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    _ = try userTicket(&a, "p100-a", 100, null);
    _ = try userTicket(&a, "p500", 500, null);
    _ = try userTicket(&a, "p100-b", 100, null);
    _ = try userTicket(&a, "p300", 300, null);
    try a.submit(&.{"sys"}, .system);
    var out: [8]consensus.types.Transaction = undefined;
    try std.testing.expectEqual(@as(usize, 5), a.next(&out, 1 << 20));
    const want = [_][]const u8{ "sys", "p500", "p300", "p100-a", "p100-b" };
    for (want, out[0..5]) |w, o| try std.testing.expectEqualStrings(w, o.data);
}

test "full user lane: outbid refused, higher price evicts the oldest lowest (ticket fails with the new price)" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{ .max_pending_user = 2 });
    defer a.deinit();
    const t1 = try userTicket(&a, "a", 100, null);
    _ = try userTicket(&a, "b", 200, null);
    var t: [1]u64 = undefined;
    // equal to the lowest: refused with it
    try std.testing.expectEqual(Outcome{ .outbid = 100 }, try a.submitUser(&.{"c"}, 100, &t, null, null));
    try std.testing.expectEqual(@as(u64, 1), a.stats.shed);
    // higher: "a" is evicted and its submitter told the price that outbid it
    try std.testing.expectEqual(Outcome{ .inserted = true }, try a.submitUser(&.{"d"}, 300, &t, null, null));
    try std.testing.expectEqual(TicketFailure{ .outbid = 300 }, a.ticketOutcome(t1).?.failed);
    try std.testing.expectEqual(@as(usize, 2), a.pendingUser());
    // through the ConsensusSubmit interface a refusal is Overloaded
    try std.testing.expectError(error.Overloaded, a.submit(&.{"e"}, .user));
}

test "duplicate consensus key: admitted, not newly inserted" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    const ck: [32]u8 = @splat(7);
    var t: [1]u64 = undefined;
    try std.testing.expectEqual(Outcome{ .inserted = true }, try a.submitUser(&.{"x"}, 10, &t, &.{ck}, null));
    try std.testing.expectEqual(Outcome{ .inserted = false }, try a.submitUser(&.{"x"}, 10, &t, &.{ck}, null));
    try std.testing.expectEqual(@as(usize, 2), a.pendingUser());
    try std.testing.expectEqual(@as(u64, 1), a.stats.duplicate_inserts);
}

test "epoch end: queued users fail halted, new ones refused, system still goes" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    const t1 = try userTicket(&a, "a", 1, null);
    a.closeForEpochEnd();
    try std.testing.expectEqual(TicketFailure.halted, a.ticketOutcome(t1).?.failed);
    try std.testing.expectEqual(@as(usize, 0), a.pendingUser());
    try std.testing.expectError(error.EpochEnding, a.submit(&.{"d"}, .user));
    try a.submit(&.{"sys2"}, .system);
    _ = a.reopenForEpoch();
    _ = try userTicket(&a, "b", 1, null);
}

test "unacked proposal returns its entries in order; system resubmission by age" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    _ = try userTicket(&a, "x", 5, null);
    _ = try userTicket(&a, "y", 5, null);
    try a.submit(&.{"s"}, .system);
    var out: [4]consensus.types.Transaction = undefined;
    try std.testing.expectEqual(@as(usize, 3), a.next(&out, 100));
    // no ack: next again gets them back, same order (dropped_ack_preserves_front_order)
    try std.testing.expectEqual(@as(usize, 3), a.next(&out, 100));
    try std.testing.expectEqualStrings("s", out[0].data);
    try std.testing.expectEqualStrings("x", out[1].data);
    try std.testing.expectEqualStrings("y", out[2].data);
    a.ack(.{ .round = 3, .author = 1, .digest = @splat(1) });
    try std.testing.expectEqual(@as(usize, 0), a.next(&out, 100));
    a.advanceTick();
    a.advanceTick();
    // the system message comes back; users are not resubmitted
    try std.testing.expectEqual(@as(usize, 1), a.resubmitOlderThan(2));
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 100));
    a.ack(.{ .round = 4, .author = 1, .digest = @splat(1) });
    const key = hash.blake2b256(&.{"s"});
    a.onSequenced(&key);
    try std.testing.expectEqual(@as(usize, 0), a.proposed.count());
}

test "user byte budget: refills at its rate up to capacity, a dropped proposal refunds" {
    const gpa = std.testing.allocator;
    const Clock = struct {
        var now: u64 = 0;
        fn f() u64 {
            return now;
        }
    };
    Clock.now = 0;
    var a = Adapter.init(gpa, .{ .max_user_bytes_per_second = 10, .max_block_bytes = 10 });
    defer a.deinit();
    a.now_ns = Clock.f;
    a.budget.?.last_ns = 0;
    _ = try userTicket(&a, "aaaaaaaa", 1, null); // 8 bytes
    _ = try userTicket(&a, "bbbbbbbb", 1, null); // 8 bytes
    try a.submit(&.{"system-bytes-not-limited"}, .system);
    var out: [8]consensus.types.Transaction = undefined;
    // capacity 10: system (24 bytes, not limited) plus one user entry
    try std.testing.expectEqual(@as(usize, 2), a.next(&out, 1 << 20));
    // a proposal that never happened refunds the user bytes: the same take again
    try std.testing.expectEqual(@as(usize, 2), a.next(&out, 1 << 20));
    a.ack(.{ .round = 1, .author = 0, .digest = @splat(0) });
    // 2 tokens left: nothing more until 0.6 s of refill
    try std.testing.expectEqual(@as(usize, 0), a.next(&out, 1 << 20));
    Clock.now = 600 * std.time.ns_per_ms;
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 1 << 20));
    a.ack(.{ .round = 2, .author = 0, .digest = @splat(0) });
}

test "tickets resolve to block position after ack" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    var t: [2]u64 = undefined;
    _ = try a.submitUser(&.{ "p", "q" }, 0, &t, null, null);
    try std.testing.expect(a.positionOf(t[0]) == null);
    var out: [4]consensus.types.Transaction = undefined;
    try std.testing.expectEqual(@as(usize, 2), a.next(&out, 100));
    const b: consensus.types.BlockRef = .{ .round = 7, .author = 2, .digest = @splat(9) };
    a.ack(b);
    const p0 = a.positionOf(t[0]).?;
    const p1 = a.positionOf(t[1]).?;
    try std.testing.expectEqual(@as(u16, 0), p0.index);
    try std.testing.expectEqual(@as(u16, 1), p1.index);
    try std.testing.expectEqual(@as(u32, 7), p1.block.round);
    try std.testing.expectEqual(@as(u16, 1), a.ticketOutcome(t[1]).?.position.index);
}

test "a ping takes no slot and resolves to the next proposed block at PING_TRANSACTION_INDEX" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    const p = try a.submitPing();
    const t0 = try userTicket(&a, "u", 0, null);
    var out: [4]consensus.types.Transaction = undefined;
    // a proposal that never happened returns the ping too
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 100));
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 100));
    const b: consensus.types.BlockRef = .{ .round = 3, .author = 1, .digest = @splat(4) };
    a.ack(b);
    const pp = a.positionOf(p).?;
    try std.testing.expectEqual(consensus.types.PING_TRANSACTION_INDEX, pp.index);
    try std.testing.expectEqual(@as(u32, 3), pp.block.round);
    try std.testing.expectEqual(@as(u16, 0), a.positionOf(t0).?.index);
    // an empty proposal carries a ping as well
    const q = try a.submitPing();
    try std.testing.expectEqual(@as(usize, 0), a.next(&out, 100));
    a.ack(.{ .round = 4, .author = 1, .digest = @splat(5) });
    try std.testing.expectEqual(@as(u32, 4), a.positionOf(q).?.block.round);
    try std.testing.expectEqual(@as(u64, 0), a.inflight());
}

test "a user entry sequenced elsewhere while queued is excluded with TransactionProcessing" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    const ck1: [32]u8 = @splat(1);
    const ck2: [32]u8 = @splat(2);
    const d2: [32]u8 = @splat(0xd2);
    const t1 = try userTicket(&a, "u1", 1, ck1);
    var t: [1]u64 = undefined;
    _ = try a.submitUser(&.{"u2"}, 1, &t, &.{ck2}, &.{d2});
    // u2 sequenced by another validator while still queued
    a.onConsensusKey(&ck2);
    var out: [4]consensus.types.Transaction = undefined;
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 100));
    try std.testing.expectEqualStrings("u1", out[0].data);
    try std.testing.expectEqual(TicketFailure{ .processing = d2 }, a.ticketOutcome(t[0]).?.failed);
    try std.testing.expectEqual(@as(usize, 0), a.processed_ckeys.count());
    a.ack(.{ .round = 1, .author = 0, .digest = @splat(0) });
    try std.testing.expect(a.ticketOutcome(t1).? == .position);
    try std.testing.expectEqual(@as(usize, 0), a.proposed.count());
}

test "committed: own blocks GC'd uncommitted are requeued at once, committed ones are not" {
    const gpa = std.testing.allocator;
    var a = Adapter.init(gpa, .{});
    defer a.deinit();
    var out: [4]consensus.types.Transaction = undefined;
    try a.submit(&.{"in-committed-block"}, .system);
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 1 << 20));
    const b1: consensus.types.BlockRef = .{ .round = 5, .author = 0, .digest = @splat(1) };
    a.ack(b1);
    try a.submit(&.{"in-dropped-block"}, .system);
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 1 << 20));
    const b2: consensus.types.BlockRef = .{ .round = 6, .author = 0, .digest = @splat(2) };
    a.ack(b2);
    // b1 committed; GC at round 4: nothing is due yet
    try std.testing.expectEqual(@as(usize, 0), a.committed(&.{b1}, 4));
    // GC passes round 6: b2 was never committed, its message goes back; b1's stays tracked
    try std.testing.expectEqual(@as(usize, 1), a.committed(&.{}, 6));
    try std.testing.expectEqual(@as(usize, 1), a.next(&out, 1 << 20));
    try std.testing.expectEqualStrings("in-dropped-block", out[0].data);
    try std.testing.expectEqual(@as(usize, 1), a.proposed.count());
    // through the consensus interface
    const src = a.source();
    src.committed(&.{}, 7);
}
