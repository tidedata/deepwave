//! The validator's SubmitTransaction and WaitForEffects logic (authority_server.rs
//! `handle_submit_transaction_inner`, `wait_for_effects_response`, mainnet-v1.83.1), typed: the
//! `sui.validator.Validator` gRPC server (val-epoch-api-keys, src/validator/api) decodes the
//! prost messages, calls `Submit.handle` / `WaitForEffects.poll`, and encodes the answers with
//! `rpc_exec.driver.wire`.
//!
//! SubmitTransaction, per transaction in request order:
//!   1. decode `Transaction`, `validity_check` (and the size it returns), the proposer allowed
//!      check for this validator, duplicate digests (an error for a soft bundle), soft bundle
//!      members share one gas price and one allowed-proposer set;
//!   2. overload checks: system (`Rejected`); the transaction pool replaces the consensus check;
//!   3. signature verification (address aliases on: with the current alias state);
//!   4. already executed: `Executed{effects_digest}` (effects against what was signed);
//!      executed in the last epoch: rejected (TransactionAlreadyExecuted);
//!   5. consensus message already processed: owned-object lock conflict -> rejected, otherwise
//!      revalidate and answer TransactionProcessing;
//!   6. in-flight and recently submitted suppression (`InflightTransactionsGuard`,
//!      TransactionSubmitted): the request holds its digests until it ends, then they stay
//!      "recently submitted" for `recent-submission-dedup-window-ms` (1 s);
//!   7. `handle_vote_transaction`: reconfig halt, deny checks, inputs live at the claimed ref;
//!   8. claims (immutable input ids, address aliases V2) and the ConsensusTransaction
//!      `UserTransactionV2`, inserted in the pool's admission queue (a soft bundle as one entry,
//!      each other transaction as its own); a ticket stands for the consensus position. A full
//!      queue the gas price does not outbid fails the whole request
//!      (TransactionRejectedDueToOutbiddingDuringCongestion); a duplicate of a queued entry is
//!      admitted and flags the request (`duplicate_at_admission`, spam weight one).
//! A ping request carries no transaction and returns the position of the next block.
//!
//! WaitForEffects: effects first (executed -> `Executed`), then the consensus position's fate
//! (rejected or dropped -> `Rejected` with the cached vote reason, expired -> `Expired`), a
//! position too far ahead is an error, finalized keeps waiting for effects. A ping answers when
//! its position is finalized.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const protocol = @import("protocol");
const sig = @import("sig");
const hash = @import("hash");
const consensus = @import("consensus");
const messages = @import("../messages.zig");
const iface = @import("../iface.zig");
const tx_mod = @import("tx.zig");
const checker = @import("checker.zig");
const env_mod = @import("env.zig");
const state_mod = @import("state.zig");
const status_mod = @import("status.zig");
const adapter_mod = @import("adapter.zig");
const exec_bridge = @import("exec_bridge.zig");
const tx_validator = @import("tx_validator.zig");
const handler_mod = @import("handler.zig");
const preverify = @import("preverify.zig");
const gasless_mod = @import("gasless.zig");

const Allocator = std.mem.Allocator;
pub const Id = tx_mod.Id;

pub const SubmitType = enum(i32) { default = 0, ping = 1, soft_bundle = 2 };

pub const Request = struct {
    submit_type: SubmitType = .default,
    /// BCS(Transaction) each.
    transactions: []const []const u8,
    /// The digests this request holds in the in-flight set (`InflightTransactionsGuard::acquired`,
    /// allocated in the request's arena) when the caller keeps them past `handle`: until it has
    /// waited for the positions and across the ValidatorHaltedAtEpochEnd retry, then ends them
    /// with `Dedup.release`. Null: `handle` ends them itself.
    guard: ?*Guard = null,
};

pub const Guard = std.ArrayList(Id);

/// The in-flight set and the recently submitted cache shared by all requests
/// (`ValidatorService::inflight_transactions` and `recently_submitted`). Its maps use the
/// process allocator: a request can end it after the epoch that filled it is gone.
pub const Dedup = struct {
    const gpa = std.heap.smp_allocator;
    lock: adapter_mod.Spin = .{},
    inflight: std.AutoHashMapUnmanaged(Id, void) = .empty,
    /// Digest -> when its request ended (ms).
    recent: std.AutoHashMapUnmanaged(Id, u64) = .empty,
    /// `recent_submission_dedup_window_ms` (1000).
    window_ms: u64 = 1_000,

    pub fn deinit(d: *Dedup) void {
        d.inflight.deinit(gpa);
        d.recent.deinit(gpa);
    }

    /// `max_capacity`: window seconds x 50_000.
    fn capacity(d: *const Dedup) usize {
        return @max(1, (d.window_ms + 999) / 1000) * 50_000;
    }

    pub const Acquire = enum { acquired, by_this_request, by_another_request, recently_processed };

    /// `InflightTransactionsGuard::try_acquire`.
    pub fn tryAcquire(d: *Dedup, arena: Allocator, g: *Guard, digest: Id, now: u64) Allocator.Error!Acquire {
        for (g.items) |x| if (std.mem.eql(u8, &x, &digest)) return .by_this_request;
        d.lock.lock();
        defer d.lock.unlock();
        if (d.recent.get(digest)) |at| if (now -| at < d.window_ms) return .recently_processed;
        const gop = try d.inflight.getOrPut(gpa, digest);
        if (gop.found_existing) return .by_another_request;
        g.append(arena, digest) catch |e| {
            _ = d.inflight.remove(digest);
            return e;
        };
        return .acquired;
    }

    /// `Drop for InflightTransactionsGuard`: the acquired digests become recently submitted.
    pub fn release(d: *Dedup, g: *Guard, now: u64) void {
        if (g.items.len == 0) return;
        d.lock.lock();
        defer d.lock.unlock();
        if (d.recent.count() + g.items.len > d.capacity()) d.pruneLocked(now);
        for (g.items) |x| {
            _ = d.inflight.remove(x);
            if (d.recent.count() < d.capacity()) d.recent.put(gpa, x, now) catch {};
        }
        g.clearRetainingCapacity();
    }

    fn pruneLocked(d: *Dedup, now: u64) void {
        var dead: std.ArrayList(Id) = .empty;
        defer dead.deinit(gpa);
        var it = d.recent.iterator();
        while (it.next()) |kv| if (now -| kv.value_ptr.* >= d.window_ms) dead.append(gpa, kv.key_ptr.*) catch break;
        for (dead.items) |k| _ = d.recent.remove(k);
    }
};

pub const Result = union(enum) {
    /// Handed to consensus: the ticket resolves to a consensus position (`Adapter.positionOf`).
    submitted: u64,
    executed: struct { effects_digest: Id },
    rejected: []const u8,
    /// A rejection with its own SuiErrorKind (not GenericAuthorityError text), e.g. the gasless
    /// rate limit's `ValidatorOverloadedRetryAfter`, which clients retry on.
    rejected_kind: SuiErrorKind,
};

/// An overload hook's answer: a reason text (wrapped as GenericAuthorityError) or a typed error.
pub const Rejection = union(enum) { text: []const u8, kind: SuiErrorKind };

pub const Response = struct {
    results: []const Result,
    /// A transaction duplicated an entry already in the admission queue (`duplicate_at_admission`).
    duplicate_at_admission: bool = false,
};

/// `BadRequest` is `SuiErrorKind::InvalidRequest` (the request's shape: ping with transactions,
/// no transaction, too many); `InvalidRequest` carries other per-request failures with their own text.
pub const RequestError = error{ InvalidRequest, BadRequest, TransactionDeserialization, ValidatorHalted, OutOfMemory };

/// Errors that fail the whole request (a gRPC error) are returned with their SuiError text here
/// (`sui`: a typed SuiError instead of the kind's).
pub const Failure = struct { kind: RequestError, message: []const u8, sui: ?SuiErrorKind = null };

pub const Hooks = struct {
    ctx: ?*anyopaque = null,
    /// `get_executed_effects(digest)`: the effects digest when executed.
    executed_effects: ?*const fn (ctx: *anyopaque, digest: *const Id) ?Id = null,
    executed_in_last_epoch: ?*const fn (ctx: *anyopaque, digest: *const Id) bool = null,
    /// `check_system_overload` of one transaction: the rejection when overloaded.
    system_overload: ?*const fn (ctx: *anyopaque, arena: Allocator, u: *const tx_mod.UserTx) ?Rejection = null,
};

pub const Submit = struct {
    gpa: Allocator,
    params: env_mod.Params,
    cfg: *const protocol.ProtocolConfig,
    check_env: *const checker.Env,
    state: *state_mod.EpochState,
    epoch_ctl: env_mod.EpochControl,
    adapter: *adapter_mod.Adapter,
    own_index: ?u32,
    own_name: iface.AuthorityName,
    hooks: Hooks = .{},
    /// The in-flight set and recently submitted cache, shared across epochs when the runtime
    /// owns it; null: this Submit's own.
    dedup: ?*Dedup = null,
    own_dedup: Dedup = .{},
    /// Wall clock in ms; required, there is no usable default.
    now_ms: *const fn () u64,
    stats: struct { submitted: u64 = 0, rejected: u64 = 0, executed: u64 = 0, suppressed: u64 = 0 } = .{},
    /// Signature pre-verification of a request's transactions (preverify.zig; zui-only, the
    /// results do not change).
    preverify: preverify.Config = .{},
    preverify_stats: preverify.Stats = .{},
    /// Latency marks (tx_received / tx_submitted).
    tracer: iface.Tracer = .{},
    /// `GaslessRateLimiter` (gasless.zig), owned by the runtime across epochs; null admits all.
    gasless: ?*gasless_mod.Limiter = null,

    pub fn deinit(s: *Submit) void {
        s.own_dedup.deinit();
    }

    fn dd(s: *Submit) *Dedup {
        return s.dedup orelse &s.own_dedup;
    }

    /// Ends a request's guard kept past `handle` (`Request.guard`) when this Submit owns the set.
    pub fn release(s: *Submit, g: *Guard) void {
        s.dd().release(g, s.now_ms());
    }

    fn reject(arena: Allocator, comptime fmt: []const u8, args: anytype) Allocator.Error!Result {
        return .{ .rejected = try std.fmt.allocPrint(arena, fmt, args) };
    }

    /// Handles one request. Whole-request failures come back as `error.Failed` with `failure`
    /// set; per-transaction outcomes are in the response.
    pub fn handle(s: *Submit, arena: Allocator, req: Request, failure: *Failure) error{ Failed, OutOfMemory }!Response {
        var own_guard: Guard = .empty;
        const guard = req.guard orelse &own_guard;
        defer if (req.guard == null) s.release(&own_guard);
        const p = s.params;
        // `!epoch_store.is_validator()`: a node outside the committee cannot sequence anything
        if (s.own_index == null) return fail(failure, error.ValidatorHalted, "Validator halted at epoch end");
        const is_ping = req.submit_type == .ping;
        if (is_ping) {
            if (req.transactions.len != 0) return fail(failure, error.BadRequest, try std.fmt.allocPrint(arena, "Ping request cannot contain {d} transactions", .{req.transactions.len}));
            return s.ping(arena, failure);
        }
        if (req.transactions.len == 0) return fail(failure, error.BadRequest, "At least one transaction needs to be submitted");
        const is_bundle = req.submit_type == .soft_bundle;
        const max_n: u64 = if (is_bundle) s.cfg.max_soft_bundle_size orelse 5 else protocol.derived.maxNumTransactionsInBlock(s.cfg);
        if (req.transactions.len > max_n) return fail(failure, error.BadRequest, try std.fmt.allocPrint(arena, "Too many transactions in request: {d} vs {d}", .{ req.transactions.len, max_n }));

        const results = try arena.alloc(?Result, req.transactions.len);
        @memset(results, null);
        var to_submit: std.ArrayList([]const u8) = .empty;
        var to_submit_idx: std.ArrayList(usize) = .empty;
        var seen: std.AutoHashMapUnmanaged(Id, void) = .empty;
        var bundle_price: ?u64 = null;
        var to_submit_digest: std.ArrayList(Id) = .empty;
        var to_submit_ckey: std.ArrayList([32]u8) = .empty;
        var to_submit_price: std.ArrayList(u64) = .empty;

        // signature pre-verification (decode, validity, then the signatures of the transactions
        // the loop below can reach the signature step for), across the pool's lanes
        var pre: ?preverify.Batch = null;
        defer if (pre) |*b| b.deinit();
        if (s.preverify.active(req.transactions.len)) {
            pre = try preverify.Batch.initRaw(s.gpa, arena, &s.preverify, s.check_env, req.transactions);
            pre.?.stats = &s.preverify_stats;
            pre.?.decode();
            try s.markNeeded(arena, pre.?.slots, is_bundle);
            try pre.?.verify(arena);
        }

        for (req.transactions, 0..) |raw, idx| {
            const slot: ?*const preverify.Slot = if (pre) |*b| &b.slots[idx] else null;
            const t = if (slot != null and slot.?.t != null) slot.?.t.? else bcs.decode(messages.Transaction, arena, raw) catch |e| return fail(failure, error.TransactionDeserialization, try std.fmt.allocPrint(arena, "Failed to deserialize transaction at index {d}: {s}", .{ idx, sui_error.bcsErrorText(e) }));
            // decoded as a UserTx with no claims (claims are added below)
            const pt: messages.PlainTransactionWithClaims = .{ .tx = t, .claims = &.{} };
            var u_local: tx_mod.UserTx = undefined;
            const u: *const tx_mod.UserTx = if (slot != null and slot.?.u != null) &slot.?.u.? else blk: {
                u_local = tx_mod.fromDecoded(arena, raw, pt) catch return fail(failure, error.TransactionDeserialization, "Invalid transaction");
                break :blk &u_local;
            };
            const validity = if (slot != null and slot.?.validity != null) slot.?.validity.? else checker.checkValidity(arena, s.check_env, u);
            if (validity catch return error.OutOfMemory) |f| return fail(failure, error.InvalidRequest, try arena.dupe(u8, f.message));
            // this validator must be allowed to propose it
            if (p.allowed_proposers and u.restrictsProposers(p.epoch)) {
                const own = s.own_index orelse return fail(failure, error.InvalidRequest, "this node is not a member of the current committee");
                if (!u.isAllowedProposer(own, p.epoch)) return fail(failure, error.InvalidRequest, try std.fmt.allocPrint(arena, "Proposer {d} is not allowed to propose this transaction", .{own}));
            }
            s.tracer.markNow(.tx_received, &u.digest);
            const gop = try seen.getOrPut(arena, u.digest);
            if (gop.found_existing) {
                const msg = try std.fmt.allocPrint(arena, "Repeated transaction {s}", .{checkerHex(&u.digest)});
                if (is_bundle) return fail(failure, error.InvalidRequest, msg);
                results[idx] = .{ .rejected = msg };
                continue;
            }
            if (is_bundle) {
                if (bundle_price) |exp| {
                    if (u.gas_price != exp) return fail(failure, error.InvalidRequest, try std.fmt.allocPrint(arena, "Gas price mismatch in soft bundle: expected {d}, got {d}", .{ exp, u.gas_price }));
                } else bundle_price = u.gas_price;
            }

            // overload
            if (s.hooks.system_overload) |f| if (f(s.hooks.ctx.?, arena, u)) |why| {
                results[idx] = switch (why) {
                    .text => |txt| .{ .rejected = txt },
                    .kind => |k| .{ .rejected_kind = k },
                };
                continue;
            };
            // gasless admission (`gasless_limiter.try_acquire`), after the overload checks and
            // before signature verification
            if (s.gasless) |gl| if (gasless_mod.isGasless(u.data()) and !gl.tryAcquire(s.cfg)) {
                results[idx] = .{ .rejected_kind = .{ .ValidatorOverloadedRetryAfter = .{ .retry_after_secs = 1 } } };
                continue;
            };

            // signatures
            const sr_pre = if (slot != null and slot.?.sig != null) slot.?.sig.? else checker.verifySignatures(arena, s.check_env, u, &.{});
            const sr = sr_pre catch return error.OutOfMemory;
            const derived = switch (sr) {
                .fail => |f| return fail(failure, error.InvalidRequest, try arena.dupe(u8, f.message)),
                .ok => |d| d,
            };

            // already executed
            if (s.hooks.executed_effects) |f| if (f(s.hooks.ctx.?, &u.digest)) |ed| {
                results[idx] = .{ .executed = .{ .effects_digest = ed } };
                s.stats.executed += 1;
                continue;
            };
            if (s.hooks.executed_in_last_epoch) |f| if (f(s.hooks.ctx.?, &u.digest)) {
                // UserInputError::TransactionAlreadyExecuted
                results[idx] = try reject(arena, "Transaction {s} was already executed", .{try @import("rpc_exec").checks.b58(arena, &u.digest)});
                continue;
            };

            // consensus message already processed
            var key_buf: [33]u8 = undefined;
            key_buf[0] = 0;
            key_buf[1..33].* = u.digest;
            const key = hash.blake2b256(&.{&key_buf});
            if (s.state.isProcessed(&key)) {
                const refs = try u.refsToLock(arena);
                var conflict = false;
                for (refs) |r| if (s.state.lockHolder(r)) |holder| if (!std.mem.eql(u8, &holder, &u.digest)) {
                    conflict = true;
                };
                if (conflict) {
                    results[idx] = .{ .rejected = "Object is locked by another transaction" };
                    s.stats.rejected += 1;
                    continue;
                }
                results[idx] = try reject(arena, "Transaction {s} is being processed: consensus message processed", .{checkerHex(&u.digest)});
                continue;
            }

            // in-flight and recently submitted suppression (`inflight_guard.try_acquire`)
            switch (try s.dd().tryAcquire(arena, guard, u.digest, s.now_ms())) {
                .acquired, .by_this_request => {},
                .by_another_request, .recently_processed => {
                    s.stats.suppressed += 1;
                    results[idx] = .{ .rejected_kind = .{ .TransactionSubmitted = .{ .digest = txDigest(u.digest) } } };
                    continue;
                },
            }

            // handle_vote_transaction
            if (!s.epoch_ctl.reconfigState().shouldAcceptUserCerts()) return fail(failure, error.ValidatorHalted, "Validator halted at epoch end");
            if (checker.checkInputs(arena, s.check_env, u, .{ .validity = false }) catch return error.OutOfMemory) |f| {
                results[idx] = .{ .rejected = f.message };
                s.stats.rejected += 1;
                continue;
            }

            // claims
            var claims: std.ArrayList(messages.TransactionClaim) = .empty;
            const imm = try s.immutableInputIds(arena, u);
            if (imm.len != 0) try claims.append(arena, .{ .ImmutableInputObjects = imm });
            if (s.cfg.feature_flags.address_aliases) {
                const al = try arena.alloc(struct { u8, ?types.SequenceNumber }, derived.len);
                for (derived, al) |d, *o| o.* = .{ d.sig_index, if (d.alias_version) |v| handler_mod.seqn(v) else null };
                try claims.append(arena, .{ .AddressAliasesV2 = al });
            }
            const ct: messages.ConsensusTransaction = .{
                .tracking_id = trackingId(&u.digest, &s.own_name),
                .kind = .{ .UserTransactionV2 = .{ .tx = t, .claims = claims.items } },
            };
            const bytes = try bcs.encodeAlloc(messages.ConsensusTransaction, arena, &ct);
            try to_submit.append(arena, bytes);
            try to_submit_idx.append(arena, idx);
            try to_submit_digest.append(arena, u.digest);
            try to_submit_ckey.append(arena, key);
            try to_submit_price.append(arena, u.gas_price);
        }

        // `submit_and_get_positions`, pull mode: a soft bundle is one admission-queue entry,
        // every other transaction its own; an entry the queue refuses fails the request
        var duplicate_at_admission = false;
        if (to_submit.items.len != 0) {
            const tickets = try arena.alloc(u64, to_submit.items.len);
            const group: usize = if (is_bundle) to_submit.items.len else 1;
            var at: usize = 0;
            while (at < to_submit.items.len) : (at += group) {
                const end = at + group;
                const outcome = s.adapter.submitUser(to_submit.items[at..end], to_submit_price.items[at], tickets[at..end], to_submit_ckey.items[at..end], to_submit_digest.items[at..end]) catch |e| switch (e) {
                    error.EpochEnding => return fail(failure, error.ValidatorHalted, "Validator halted at epoch end"),
                    error.Overloaded, error.Unimplemented => return fail(failure, error.InvalidRequest, "consensus unavailable"),
                };
                switch (outcome) {
                    .outbid => |min| {
                        failure.* = .{ .kind = error.InvalidRequest, .message = "", .sui = .{ .TransactionRejectedDueToOutbiddingDuringCongestion = .{ .min_gas_price = min } } };
                        return error.Failed;
                    },
                    .inserted => |newly| if (!newly) {
                        duplicate_at_admission = true;
                    },
                }
                for (to_submit_idx.items[at..end], tickets[at..end], to_submit_digest.items[at..end]) |i, tk, dg| {
                    s.tracer.markNow(.tx_submitted, &dg);
                    results[i] = .{ .submitted = tk };
                    s.stats.submitted += 1;
                }
            }
        }
        const out = try arena.alloc(Result, results.len);
        for (results, out) |r, *o| o.* = r orelse .{ .rejected = "no result" };
        return .{ .results = out, .duplicate_at_admission = duplicate_at_admission };
    }

    /// A ping (SubmitTxType::Ping, no transactions): `submit_and_get_positions` with an empty
    /// group, Direct mode (never queued behind user work): refused at epoch end like any
    /// submission (reconfig lock), otherwise one `Submitted` whose ticket resolves to this
    /// validator's next proposed block at `PING_TRANSACTION_INDEX`; the commit handler marks
    /// that position Finalized when the block is committed (`ConsensusPosition::ping`).
    fn ping(s: *Submit, arena: Allocator, failure: *Failure) error{ Failed, OutOfMemory }!Response {
        if (!s.epoch_ctl.reconfigState().shouldAcceptUserCerts()) return fail(failure, error.ValidatorHalted, "Validator halted at epoch end");
        const ticket = s.adapter.submitPing() catch return fail(failure, error.ValidatorHalted, "Validator halted at epoch end");
        const r = try arena.alloc(Result, 1);
        r[0] = .{ .submitted = ticket };
        return .{ .results = r };
    }

    /// Which transactions the serial loop of `handle` can reach the signature step for, from
    /// the stage's decode and validity results: none after the first request-level failure
    /// (decode, validity, proposer, soft-bundle gas price or duplicate), none for a repeated
    /// digest. Only saves work: a slot left unmarked is verified by the loop itself if reached.
    fn markNeeded(s: *Submit, arena: Allocator, slots: []preverify.Slot, is_bundle: bool) Allocator.Error!void {
        const p = s.params;
        var seen: std.AutoHashMapUnmanaged(Id, void) = .empty;
        var bundle_price: ?u64 = null;
        for (slots) |*sl| {
            if (!sl.validityOk()) return;
            const u = &sl.u.?;
            if (p.allowed_proposers and u.restrictsProposers(p.epoch)) {
                const own = s.own_index orelse return;
                if (!u.isAllowedProposer(own, p.epoch)) return;
            }
            if ((try seen.getOrPut(arena, u.digest)).found_existing) {
                if (is_bundle) return;
                continue;
            }
            if (is_bundle) {
                if (bundle_price) |exp| {
                    if (u.gas_price != exp) return;
                } else bundle_price = u.gas_price;
            }
            sl.need_sig = true;
        }
    }

    fn fail(failure: *Failure, kind: RequestError, msg: []const u8) error{Failed} {
        failure.* = .{ .kind = kind, .message = msg };
        return error.Failed;
    }

    /// `collect_immutable_object_ids`: owned inputs that are immutable in the store.
    fn immutableInputIds(s: *Submit, arena: Allocator, u: *const tx_mod.UserTx) Allocator.Error![]const types.ObjectID {
        var out: std.ArrayList(types.ObjectID) = .empty;
        const exec = @import("exec");
        for (u.owned) |o| {
            const live = s.check_env.state.latest(&o.id) orelse continue;
            const v = exec.objects.ObjectView.parse(live) catch continue;
            const owner = bcs.decode(types.Owner, arena, live[v.owner_at..v.prev_tx_at]) catch continue;
            if (owner == .Immutable) try out.append(arena, handler_mod.oid(o.id));
        }
        return out.items;
    }
};

fn trackingId(digest: *const Id, name: *const iface.AuthorityName) [8]u8 {
    const h = hash.blake2b256(&.{ digest, &name.@"0" });
    return h[0..8].*;
}

fn txDigest(d: Id) sui_error.TxDigest {
    return .{ .@"0" = .{ .@"0" = d } };
}

fn checkerHex(id: *const Id) []const u8 {
    const S = struct {
        threadlocal var buf: [66]u8 = undefined;
    };
    S.buf[0] = '0';
    S.buf[1] = 'x';
    S.buf[2..66].* = std.fmt.bytesToHex(id.*, .lower);
    return &S.buf;
}

const sui_error = @import("rpc_exec").driver.sui_error;
pub const SuiErrorKind = sui_error.SuiErrorKind;

/// The `SuiError` a whole-request failure is answered with (`Status::from(SuiError)`).
pub fn failureError(f: Failure) SuiErrorKind {
    if (f.sui) |k| return k;
    return switch (f.kind) {
        error.ValidatorHalted => .ValidatorHaltedAtEpochEnd,
        error.BadRequest => .{ .InvalidRequest = .{ .@"0" = f.message } },
        error.TransactionDeserialization => .{ .TransactionDeserializationError = .{ .@"error" = .{ .@"0" = f.message } } },
        else => .{ .GenericAuthorityError = .{ .@"error" = .{ .@"0" = f.message } } },
    };
}

/// `ExecutedData::default()` as `RawExecutedData`: what a finalized ping answers with
/// `include_details` (ping_response: `Some(Box::new(ExecutedData::default()))`), the BCS of
/// `TransactionEffects::default()` (V2, all zero) and no events or objects.
pub fn pingDetailsEffects(arena: Allocator) Allocator.Error![]const u8 {
    const fx: types.TransactionEffects = .{ .V2 = .{
        .status = .Success,
        .executed_epoch = 0,
        .gas_used = .{ .computationCost = 0, .storageCost = 0, .storageRebate = 0, .nonRefundableStorageFee = 0 },
        .transaction_digest = .{ .@"0" = .{ .@"0" = @splat(0) } },
        .gas_object_index = null,
        .events_digest = null,
        .dependencies = &.{},
        .lamport_version = .{ .@"0" = 0 },
        .changed_objects = &.{},
        .unchanged_consensus_objects = &.{},
        .aux_data_digest = null,
    } };
    return bcs.encodeAlloc(types.TransactionEffects, arena, &fx);
}

/// The BCS ConsensusPosition of a `submitted` ticket once a proposal carried it (null before).
pub fn positionBytes(arena: Allocator, epoch: u64, adapter: *adapter_mod.Adapter, ticket: u64) Allocator.Error!?[]const u8 {
    const pos = adapter.positionOf(ticket) orelse return null;
    const buf = try arena.create([50]u8);
    return encodePosition(buf, epoch, pos);
}

/// BCS of `ConsensusPosition { epoch, block: BlockRef { round, author, digest }, index }`.
pub fn encodePosition(buf: *[8 + 4 + 4 + 32 + 2]u8, epoch: u64, p: adapter_mod.Position) []const u8 {
    std.mem.writeInt(u64, buf[0..8], epoch, .little);
    std.mem.writeInt(u32, buf[8..12], p.block.round, .little);
    std.mem.writeInt(u32, buf[12..16], p.block.author, .little);
    buf[16..48].* = p.block.digest;
    std.mem.writeInt(u16, buf[48..50], p.index, .little);
    return buf[0..50];
}

pub fn decodePosition(b: []const u8) ?struct { epoch: u64, pos: status_mod.Position } {
    if (b.len != 50) return null;
    return .{
        .epoch = std.mem.readInt(u64, b[0..8], .little),
        .pos = .{
            .round = std.mem.readInt(u32, b[8..12], .little),
            .author = std.mem.readInt(u32, b[12..16], .little),
            .digest = b[16..48].*,
            .index = std.mem.readInt(u16, b[48..50], .little),
        },
    };
}

// ------------------------------------------------------------------------ WaitForEffects

pub const WaitRequest = struct {
    digest: ?Id = null,
    /// BCS ConsensusPosition.
    consensus_position: ?[]const u8 = null,
    include_details: bool = false,
    ping: bool = false,
};

pub const WaitResponse = union(enum) {
    executed: struct { effects_digest: Id, include_details: bool },
    /// The cached reject vote reason, when this validator cast a reject vote.
    rejected: ?[]const u8,
    expired: struct { epoch: u64, round: ?u32 },
};

pub const Poll = union(enum) {
    ready: WaitResponse,
    /// Neither executed nor decided yet: poll again when something changes.
    pending,
    /// Whole-request errors.
    invalid: []const u8,
    lagging: struct { round: u32, last_committed_round: u64 },
};

pub const WaitForEffects = struct {
    epoch: u64,
    statuses: *status_mod.StatusCache,
    exec: *exec_bridge.Bridge,
    reasons: ?*tx_validator.ReasonCache = null,
    hooks: Hooks = .{},

    /// One non-blocking evaluation of `wait_for_effects_response`. The server loops with a 20 s
    /// deadline (10 s for pings), re-polling when the handler commits or execution advances.
    pub fn poll(w: *const WaitForEffects, arena: Allocator, req: WaitRequest) Poll {
        if (req.ping) return w.pollPing(arena, req);
        const digest = req.digest orelse return .{ .invalid = "Transaction digest is required for wait for effects requests" };
        // effects first (notify_read_executed_effects wins the select when both are ready)
        if (w.exec.effectsDigest(&digest)) |ed| return .{ .ready = .{ .executed = .{ .effects_digest = ed, .include_details = req.include_details } } };
        if (w.hooks.executed_effects) |f| if (f(w.hooks.ctx.?, &digest)) |ed| return .{ .ready = .{ .executed = .{ .effects_digest = ed, .include_details = req.include_details } } };
        const pos_bytes = req.consensus_position orelse return .pending;
        const dp = decodePosition(pos_bytes) orelse return .{ .invalid = "invalid consensus position" };
        if (w.statuses.tooAhead(dp.pos)) return .{ .lagging = .{ .round = dp.pos.round, .last_committed_round = w.statuses.lastCommitted() } };
        return switch (w.statuses.poll(dp.pos)) {
            .status => |st| switch (st) {
                .rejected, .dropped => .{ .ready = .{ .rejected = w.reasonFor(arena, dp.pos) } },
                .finalized => .pending,
            },
            .expired => |r| .{ .ready = .{ .expired = .{ .epoch = w.epoch, .round = @intCast(@min(r, std.math.maxInt(u32))) } } },
            .pending => .pending,
        };
    }

    fn pollPing(w: *const WaitForEffects, arena: Allocator, req: WaitRequest) Poll {
        const pos_bytes = req.consensus_position orelse return .{ .invalid = "Consensus position is required for Ping requests" };
        const dp = decodePosition(pos_bytes) orelse return .{ .invalid = "invalid consensus position" };
        if (w.statuses.tooAhead(dp.pos)) return .{ .lagging = .{ .round = dp.pos.round, .last_committed_round = w.statuses.lastCommitted() } };
        return switch (w.statuses.poll(dp.pos)) {
            .status => |st| switch (st) {
                .rejected, .dropped => .{ .ready = .{ .rejected = w.reasonFor(arena, dp.pos) } },
                .finalized => .{ .ready = .{ .executed = .{ .effects_digest = @splat(0), .include_details = req.include_details } } },
            },
            .expired => |r| .{ .ready = .{ .expired = .{ .epoch = w.epoch, .round = @intCast(@min(r, std.math.maxInt(u32))) } } },
            .pending => .pending,
        };
    }

    fn reasonFor(w: *const WaitForEffects, arena: Allocator, p: status_mod.Position) ?[]const u8 {
        const rc = w.reasons orelse return null;
        return rc.get(arena, .{ .round = p.round, .author = p.author, .digest = p.digest, .index = p.index });
    }
};

// ------------------------------------------------------------------------ tests

test "position encoding round trip" {
    var buf: [50]u8 = undefined;
    const b: consensus.types.BlockRef = .{ .round = 12, .author = 3, .digest = @splat(7) };
    const enc = encodePosition(&buf, 9, .{ .block = b, .index = 4 });
    const dec = decodePosition(enc).?;
    try std.testing.expectEqual(@as(u64, 9), dec.epoch);
    try std.testing.expectEqual(@as(u16, 4), dec.pos.index);
    try std.testing.expectEqual(@as(u32, 12), dec.pos.round);
}

test "wait for effects: executed wins, rejected carries reason, ping finalized" {
    const gpa = std.testing.allocator;
    var statuses: status_mod.StatusCache = .{ .gpa = gpa };
    defer statuses.deinit();
    var reasons: tx_validator.ReasonCache = .{ .gpa = gpa };
    defer reasons.deinit();
    var mem: exec_bridge.MemRunner = .{ .gpa = gpa };
    defer mem.deinit();
    var bridge = exec_bridge.Bridge.init(gpa, mem.runner());
    defer bridge.deinit();
    const w: WaitForEffects = .{ .epoch = 5, .statuses = &statuses, .exec = &bridge, .reasons = &reasons };

    const pos: status_mod.Position = .{ .round = 10, .author = 1, .digest = @splat(2), .index = 3 };
    var pb: [50]u8 = undefined;
    const pos_bytes = encodePosition(&pb, 5, .{ .block = .{ .round = 10, .author = 1, .digest = @splat(2) }, .index = 3 });
    const digest: Id = @splat(9);

    // nothing yet
    try std.testing.expect(w.poll(gpa, .{ .digest = digest, .consensus_position = pos_bytes }) == .pending);
    // missing digest
    try std.testing.expect(w.poll(gpa, .{}) == .invalid);
    // rejected with a reason
    try statuses.set(pos, .rejected);
    try reasons.set(.{ .round = 10, .author = 1, .digest = @splat(2), .index = 3 }, "bad input");
    const r = w.poll(gpa, .{ .digest = digest, .consensus_position = pos_bytes });
    defer gpa.free(r.ready.rejected.?);
    try std.testing.expectEqualStrings("bad input", r.ready.rejected.?);
    // finalized keeps waiting for effects, ping answers
    try statuses.set(.{ .round = 10, .author = 1, .digest = @splat(2), .index = 4 }, .finalized);
    var pb2: [50]u8 = undefined;
    const pos2 = encodePosition(&pb2, 5, .{ .block = .{ .round = 10, .author = 1, .digest = @splat(2) }, .index = 4 });
    try std.testing.expect(w.poll(gpa, .{ .digest = digest, .consensus_position = pos2 }) == .pending);
    const pg = w.poll(gpa, .{ .ping = true, .consensus_position = pos2 });
    try std.testing.expect(pg.ready == .executed);
    // executed effects win
    try bridge.markDone(digest, @splat(1));
    const ex = w.poll(gpa, .{ .digest = digest, .consensus_position = pos_bytes });
    try std.testing.expect(ex.ready == .executed);
}

test "status expiry follows the previous committed round" {
    const gpa = std.testing.allocator;
    var statuses: status_mod.StatusCache = .{ .gpa = gpa };
    defer statuses.deinit();
    const p: status_mod.Position = .{ .round = 1, .author = 0, .digest = @splat(0), .index = 0 };
    statuses.updateLastCommitted(1);
    try std.testing.expect(statuses.poll(p) == .pending);
    statuses.updateLastCommitted(500);
    // the horizon is the previous round (1): 1 + 400 > 1, still pending
    try std.testing.expect(statuses.poll(p) == .pending);
    statuses.updateLastCommitted(501);
    // horizon 500: 1 + 400 <= 500: expired
    try std.testing.expect(statuses.poll(p) == .expired);
}

// authority_server.rs `inflight_guard_tests` (1.83.1 and 1.84), window 10 s.

test "inflight guard: concurrent acquire rejects another request, idempotent for its owner" {
    var d: Dedup = .{ .window_ms = 10_000 };
    defer d.deinit();
    const arena = std.testing.allocator;
    var g1: Guard = .empty;
    defer g1.deinit(arena);
    var g2: Guard = .empty;
    defer g2.deinit(arena);
    const digest: Id = @splat(0x5a);
    try std.testing.expectEqual(Dedup.Acquire.acquired, try d.tryAcquire(arena, &g1, digest, 0));
    try std.testing.expectEqual(@as(usize, 1), d.inflight.count());
    try std.testing.expectEqual(Dedup.Acquire.by_another_request, try d.tryAcquire(arena, &g2, digest, 0));
    // the owning handler re-acquiring (epoch-end retry) is not a duplicate
    try std.testing.expectEqual(Dedup.Acquire.by_this_request, try d.tryAcquire(arena, &g1, digest, 0));
}

test "inflight guard: drop demotes into recently processed" {
    var d: Dedup = .{ .window_ms = 10_000 };
    defer d.deinit();
    const arena = std.testing.allocator;
    const digest: Id = @splat(0xa5);
    {
        var g: Guard = .empty;
        defer g.deinit(arena);
        try std.testing.expectEqual(Dedup.Acquire.acquired, try d.tryAcquire(arena, &g, digest, 100));
        try std.testing.expectEqual(@as(usize, 1), d.inflight.count());
        d.release(&g, 200);
    }
    try std.testing.expectEqual(@as(usize, 0), d.inflight.count());
    var g_after: Guard = .empty;
    defer g_after.deinit(arena);
    try std.testing.expectEqual(Dedup.Acquire.recently_processed, try d.tryAcquire(arena, &g_after, digest, 5_000));
    // the TTL ends the suppression
    try std.testing.expectEqual(Dedup.Acquire.acquired, try d.tryAcquire(arena, &g_after, digest, 10_200));
}
