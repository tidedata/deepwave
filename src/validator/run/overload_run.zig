//! Overload protection of the running validator: sui-core `overload_monitor.rs` (the monitor task
//! that updates `AuthorityOverloadInfo` every `overload-monitor-interval`) and
//! `AuthorityState::check_system_overload` as the submit and vote hooks (api/overload.zig holds the
//! math, authority/overload_tracker.zig the execution queue it reads).
//!
//! Signals as 1.84 feeds them: the execution queueing latency and execution rate come from the exec
//! bridge; the transaction ready rate is 0, because production sui-core never records
//! `txn_ready_rate_tracker` (only its tests do), so authority load shedding never turns on and the
//! monitor clears the overload state on every tick, as Mysten's does. The execution queue checks
//! (`TooManyTransactionsPendingExecution`, per-object queue length and age) are live. Cache
//! backpressure (`ValidatorOverloadedRetryAfter { 10 }`) never fires: deepwave's exec store commits each
//! transaction as it executes, there is no write-back cache with pending commits.
const std = @import("std");
const runtime = @import("runtime.zig");
const api = @import("../api/root.zig");
const authority = @import("../authority/root.zig");

const Runtime = runtime.Runtime;
const Epoch = runtime.Epoch;
const overload = api.overload;
const tracker = authority.overload_tracker;
const tx_mod = authority.usertx;
const SuiErrorKind = overload.SuiErrorKind;
const Allocator = std.mem.Allocator;
const Atomic = std.atomic.Value;
const log = std.log.scoped(.overload);

fn wallSecs() u64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(.REALTIME, &ts);
    return @intCast(ts.sec);
}

fn sleepMs(ms: u64) void {
    var ts: std.c.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * std.time.ns_per_ms) };
    _ = std.c.nanosleep(&ts, &ts);
}

pub const Monitor = struct {
    info: overload.Info = .{},
    cfg: ?*const overload.Config = null,
    rt: *Runtime = undefined,
    stop_flag: Atomic(bool) = .init(false),
    thread: ?std.Thread = null,

    pub fn start(m: *Monitor, rt: *Runtime, cfg: *const overload.Config) void {
        m.rt = rt;
        m.cfg = cfg;
        m.thread = std.Thread.spawn(.{}, loop, .{m}) catch |e| blk: {
            log.err("overload monitor not started: {s}", .{@errorName(e)});
            break :blk null;
        };
    }

    pub fn stop(m: *Monitor) void {
        m.stop_flag.store(true, .release);
        if (m.thread) |t| t.join();
        m.thread = null;
    }

    /// `overload_monitor`: check, then sleep the interval.
    fn loop(m: *Monitor) void {
        log.info("Starting system overload monitor.", .{});
        const cfg = m.cfg.?;
        while (!m.stop_flag.load(.acquire)) {
            m.check(cfg);
            var slept: u64 = 0;
            while (slept < cfg.overload_monitor_interval_ms and !m.stop_flag.load(.acquire)) : (slept += 100) sleepMs(@min(100, cfg.overload_monitor_interval_ms - slept));
        }
        log.info("Shut down system overload monitor.", .{});
    }

    /// `check_authority_overload`.
    fn check(m: *Monitor, cfg: *const overload.Config) void {
        const e = m.rt.pin() orelse return;
        defer Runtime.unpin(e);
        const sig = e.auth.bridge.overload.signals(tracker.monoMs());
        const ready_rate: f64 = 0; // never recorded in production sui-core 1.84
        log.debug("Check authority overload signal, queueing latency {d}ms, ready rate {d}, execution rate {d}.", .{ sig.queueing_latency_ms, ready_rate, sig.execution_rate });
        const v = overload.tick(&m.info, cfg, sig.queueing_latency_ms, ready_rate, sig.execution_rate);
        m.rt.metrics.gauge("authority_overload_status").set(@intFromBool(v.overload));
        m.rt.metrics.gauge("authority_load_shedding_percentage").set(@intCast(v.percentage));
    }
};

/// `check_system_overload(tx, check_system_overload_at_signing)` of one transaction.
pub fn checkSystemOverload(e: *Epoch, arena: Allocator, u: *const tx_mod.UserTx) ?SuiErrorKind {
    const m = &e.rt.overload;
    const cfg = m.cfg orelse return null;
    const tr = &e.auth.bridge.overload;
    var excl: std.ArrayList(tracker.ObjKey) = .empty;
    for (u.shared) |s| if (s.exclusive()) excl.append(arena, .{ .id = s.id, .isv = s.isv }) catch return null;
    const qs = tr.objectQueues(arena, excl.items, tracker.monoMs()) catch return null;
    const oq = arena.alloc(overload.ObjectQueue, qs.len) catch return null;
    for (qs, oq) |q, *o| o.* = .{ .object_id = q.object_id, .queue_len = q.queue_len, .oldest_age_ms = q.oldest_age_ms };
    const k = overload.checkSystemOverload(cfg, &m.info, .{
        .inflight_execution = tr.inflight.load(.monotonic),
        .object_queues = oq,
    }, &u.digest, wallSecs()) orelse return null;
    if (k == .TooManyTransactionsPendingOnObject or k == .TooOldTransactionPendingOnObject) {
        const t = k.text(arena) catch "";
        log.info("Overload detected: {s}", .{t});
    }
    return k;
}

/// submit.zig `Hooks.system_overload` (ctx: the epoch): the typed error, as Mysten's
/// `SubmitTxResult::Rejected { error }`.
pub fn submitHook(ctx: *anyopaque, arena: Allocator, u: *const tx_mod.UserTx) ?authority.submit.Rejection {
    const e: *Epoch = @ptrCast(@alignCast(ctx));
    const k = checkSystemOverload(e, arena, u) orelse return null;
    return .{ .kind = k };
}

/// tx_validator `Hooks.overloaded` (ctx: the epoch): the vote's reject reason, the error's Display.
pub fn voteHook(ctx: *anyopaque, arena: Allocator, u: *const tx_mod.UserTx) ?[]const u8 {
    const e: *Epoch = @ptrCast(@alignCast(ctx));
    const k = checkSystemOverload(e, arena, u) orelse return null;
    return k.text(arena) catch "Validator is overloaded";
}
