//! The admin port's view of the running validator (admin.zig `Backend` over runtime.zig).
//!
//! Calls that touch handler-owned state (the reconfig state, the congestion estimator) are queued
//! on the epoch and run by its handler thread between two steps (`drain`); the others read
//! thread-safe parts (the epoch store's capabilities, the randomness network's lock, the deny
//! manager's lock) directly.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const runtime = @import("runtime.zig");
const admin = @import("admin.zig");
const keys = @import("../keys/root.zig");
const messages = @import("../messages.zig");
const epoch_mod = @import("../epoch/root.zig");
const randomness = @import("../randomness/root.zig");

const Runtime = runtime.Runtime;
const Epoch = runtime.Epoch;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const Atomic = std.atomic.Value;
const log = std.log.scoped(.admin);

fn sleepMs(ms: u64) void {
    var ts: std.c.timespec = .{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * std.time.ns_per_ms) };
    _ = std.c.nanosleep(&ts, &ts);
}

// ------------------------------------------------------------------ handler-thread calls

pub const Call = struct {
    run: *const fn (c: *Call, e: *Epoch) void,
    /// 0 queued, 1 taken by the handler, 2 done.
    state: Atomic(u8) = .init(0),
};

/// One queued call per epoch (the admin server serves one connection at a time).
pub const Calls = struct {
    m: std.atomic.Mutex = .unlocked,
    pending: ?*Call = null,

    fn lock(q: *Calls) void {
        while (!q.m.tryLock()) std.atomic.spinLoopHint();
    }
};

/// Handler thread, between steps: runs the queued call, if any.
pub fn drain(e: *Epoch) void {
    const q = &e.admin_calls;
    if (@atomicLoad(?*Call, &q.pending, .acquire) == null) return;
    q.lock();
    const c = q.pending orelse {
        q.m.unlock();
        return;
    };
    q.pending = null;
    c.state.store(1, .release);
    q.m.unlock();
    c.run(c, e);
    c.state.store(2, .release);
}

/// Queues `c` on `e` and waits for the handler. False when the epoch stopped first.
fn runOnHandler(e: *Epoch, c: *Call) bool {
    const q = &e.admin_calls;
    q.lock();
    if (q.pending != null) {
        q.m.unlock();
        return false;
    }
    @atomicStore(?*Call, &q.pending, c, .release);
    q.m.unlock();
    while (true) {
        if (c.state.load(.acquire) == 2) return true;
        if (e.stop.load(.acquire)) {
            q.lock();
            if (q.pending == c) {
                q.pending = null;
                q.m.unlock();
                return false;
            }
            q.m.unlock();
            // taken: the handler finishes it before it looks at `stop` again
        }
        sleepMs(1);
    }
}

// ------------------------------------------------------------------ state

/// The admin port and the operator overrides it sets (process-wide, in `Runtime.op`).
pub const State = struct {
    server: ?*admin.Server = null,
    rt: *Runtime = undefined,
    cfg: *const keys.config.ValidatorConfig = undefined,
    /// `override_protocol_upgrade_buffer_stake` of the epoch store: (epoch, bps), persisted in
    /// `<db>/validator/buffer-stake-override` so it survives a restart within the epoch.
    bs_lock: std.atomic.Mutex = .unlocked,
    bs: ?struct { epoch: u64, bps: u64 } = null,

    fn bsPath(s: *State, buf: []u8) []const u8 {
        return std.fmt.bufPrint(buf, "{s}/validator/buffer-stake-override", .{s.rt.db}) catch "";
    }

    fn lockBs(s: *State) void {
        while (!s.bs_lock.tryLock()) std.atomic.spinLoopHint();
    }

    /// Starts the admin server on 127.0.0.1:`admin-interface-port` (sui-node: before the node).
    pub fn start(s: *State, rt: *Runtime, cfg: *const keys.config.ValidatorConfig) void {
        s.rt = rt;
        s.cfg = cfg;
        s.loadOverride();
        s.server = admin.Server.start(rt.gpa, rt.io, cfg.admin_interface_port, .{ .ctx = s, .vt = &vt }) catch |e| {
            std.debug.print("deepwave-validator run: admin interface on 127.0.0.1:{d}: {s} (continuing without it)\n", .{ cfg.admin_interface_port, @errorName(e) });
            return;
        };
        std.debug.print("deepwave-validator run: admin interface on 127.0.0.1:{d}\n", .{s.server.?.port()});
    }

    pub fn stop(s: *State) void {
        if (s.server) |sv| sv.stop();
        s.server = null;
    }

    /// `get_effective_buffer_stake_bps`: the override of `epoch`, else null (the protocol's).
    pub fn bufferStakeBps(s: *State, epoch: u64) ?u64 {
        s.lockBs();
        defer s.bs_lock.unlock();
        const o = s.bs orelse return null;
        if (o.epoch != epoch) return null;
        log.warn("using overridden buffer stake value of {d}", .{o.bps});
        return o.bps;
    }

    fn loadOverride(s: *State) void {
        var pb: [4096]u8 = undefined;
        var buf: [64]u8 = undefined;
        const text = std.Io.Dir.cwd().readFile(s.rt.io, s.bsPath(&pb), &buf) catch return;
        var it = std.mem.tokenizeAny(u8, text, " \n");
        const ep = std.fmt.parseInt(u64, it.next() orelse return, 10) catch return;
        const bps = std.fmt.parseInt(u64, it.next() orelse return, 10) catch return;
        s.bs = .{ .epoch = ep, .bps = bps };
    }

    fn storeOverride(s: *State, epoch: u64, bps: ?u64) ?[]const u8 {
        var pb: [4096]u8 = undefined;
        const path = s.bsPath(&pb);
        const dir = std.Io.Dir.cwd();
        if (bps) |b| {
            var tb: [64]u8 = undefined;
            const text = std.fmt.bufPrint(&tb, "{d} {d}\n", .{ epoch, b }) catch unreachable;
            dir.writeFile(s.rt.io, .{ .sub_path = path, .data = text }) catch |e| return @errorName(e);
        } else {
            dir.deleteFile(s.rt.io, path) catch |e| switch (e) {
                error.FileNotFound => {},
                else => return @errorName(e),
            };
        }
        s.lockBs();
        defer s.bs_lock.unlock();
        s.bs = if (bps) |b| .{ .epoch = epoch, .bps = b } else null;
        return null;
    }
};

fn stateOf(ctx: *anyopaque) *State {
    return @ptrCast(@alignCast(ctx));
}

// ------------------------------------------------------------------ backend

const vt: admin.Backend.VTable = .{
    .capabilities = capabilities,
    .node_config = nodeConfig,
    .buffer_stake = bufferStake,
    .close_epoch = closeEpoch,
    .partial_sigs = partialSigs,
    .inject_partial = injectPartial,
    .inject_full = injectFull,
    .tx_cost = txCost,
    .cost_estimates = costEstimates,
    .deny_submit = denySubmit,
    .deny_dump = denyDump,
};

/// `get_capabilities_v2` of the epoch store (none between epochs: `unwrap_or_default`).
fn capabilities(ctx: *anyopaque, arena: Allocator) anyerror![]const messages.AuthorityCapabilitiesV2 {
    const rt = stateOf(ctx).rt;
    const e = rt.pin() orelse return &.{};
    defer Runtime.unpin(e);
    return e.es.capabilitiesCopy(arena);
}

fn nodeConfig(ctx: *anyopaque, w: *Writer) anyerror!void {
    try w.writeAll("ValidatorConfig ");
    try debugValue(w, stateOf(ctx).cfg.*, 0);
    try w.writeByte('\n');
}

fn bufferStake(ctx: *anyopaque, expected: u64, bps: ?u64) admin.EpochAnswer {
    const s = stateOf(ctx);
    const e = s.rt.pin() orelse return .{ .err = "Validator is halted at epoch end" };
    const actual = e.epoch;
    Runtime.unpin(e);
    if (actual != expected) return .{ .wrong_epoch = actual };
    if (bps) |b| log.warn("storing buffer_stake_for_protocol_upgrade_bps override {d} (epoch {d})", .{ b, actual }) else log.warn("clearing buffer_stake_for_protocol_upgrade_bps override (epoch {d})", .{actual});
    if (s.storeOverride(actual, bps)) |t| return .{ .err = t };
    return .ok;
}

/// consensus_adapter `close_epoch`: RejectUserCerts (only from AcceptAllCerts; again is a no-op),
/// then EndOfPublish while the state says to send it.
fn closeEpoch(ctx: *anyopaque, expected: u64) admin.EpochAnswer {
    const s = stateOf(ctx);
    const e = s.rt.pin() orelse return .{ .err = "Node is not a validator" };
    defer Runtime.unpin(e);
    if (e.epoch != expected) return .{ .wrong_epoch = e.epoch };
    const C = struct {
        call: Call = .{ .run = run },
        fn run(c: *Call, ep: *Epoch) void {
            _ = c;
            const reconfig = epoch_mod.reconfig;
            if (ep.es.reconfig != reconfig.ReconfigState.accept_all_certs) return;
            ep.es.reconfig.closeUserCerts();
            ep.control.dirty = true;
            log.info("close_epoch (current epoch = {d})", .{ep.epoch});
            if (!ep.es.shouldSendEndOfPublish() or ep.own_index == null) return;
            var ar = std.heap.ArenaAllocator.init(ep.gpa);
            defer ar.deinit();
            var tracking: [8]u8 = undefined;
            ep.rt.io.random(&tracking);
            const body = epoch_mod.announce.encodeEndOfPublish(ar.allocator(), tracking, ep.rt.own_name) catch |err| {
                log.warn("Error when sending end of publish message: {s}", .{@errorName(err)});
                return;
            };
            ep.auth.consensusSubmit().submit(&.{body}, .system) catch |err| {
                log.warn("Error when sending end of publish message: {s}", .{@errorName(err)});
                return;
            };
            log.info("epoch {d}: Sending EndOfPublish message to consensus", .{ep.epoch});
        }
    };
    var c: C = .{};
    if (!runOnHandler(e, &c.call)) return .{ .err = "Validator is halted at epoch end" };
    return .ok;
}

fn partialSigs(ctx: *anyopaque, arena: Allocator, round: u64) anyerror![]const u8 {
    const rn = stateOf(ctx).rt.randnet orelse return &.{};
    return rn.adminPartials(arena, round);
}

fn injectPartial(ctx: *anyopaque, arena: Allocator, name: *const [96]u8, round: u64, raw: []const u8) ?[]const u8 {
    const unknown = std.fmt.allocPrint(arena, "unknown AuthorityName k#{x}", .{name}) catch "unknown AuthorityName";
    const rn = stateOf(ctx).rt.randnet orelse return unknown;
    const idx = rn.indexOfName(name) orelse return unknown;
    // bcs::from_bytes::<Vec<RandomnessPartialSignature>> (framing checked by the route)
    var r = randomness.wire.Reader.init(raw);
    const n = r.uleb() catch return "unexpected end of input";
    const sigs = arena.alloc(randomness.tbls.PartialSignature, n) catch return "out of memory";
    for (sigs) |*p| p.* = randomness.tbls.PartialSignature.decode(&r) catch return "Invalid value was given to the function";
    rn.adminInjectPartial(idx, round, sigs) catch |e| return @errorName(e);
    return null;
}

fn injectFull(ctx: *anyopaque, arena: Allocator, round: u64, raw: *const [48]u8) ?[]const u8 {
    _ = arena;
    const rn = stateOf(ctx).rt.randnet orelse return "called admin_inject_full_signature before DKG completed";
    const sig = randomness.group.g1FromBytes(raw) orelse return "Invalid value was given to the function";
    rn.adminInjectFull(round, sig) catch |e| return switch (e) {
        error.BeforeDkg => "called admin_inject_full_signature before DKG completed",
        error.InvalidSignature => "invalid full signature: InvalidSignature",
        else => @errorName(e),
    };
    return null;
}

/// `get_estimated_tx_cost`: the transaction must be stored (deepwave: executed); 1.84 always has an
/// estimate (the estimator's `get_estimate`, µs).
fn txCost(ctx: *anyopaque, digest: *const [32]u8) admin.TxCost {
    const rt = stateOf(ctx).rt;
    const td_bcs = rt.exec.txData(digest) orelse return .not_found;
    const e = rt.pin() orelse return .no_estimate;
    defer Runtime.unpin(e);
    const C = struct {
        call: Call = .{ .run = run },
        td_bcs: []const u8,
        out: ?u64 = null,
        fn run(c: *Call, ep: *Epoch) void {
            const self: *@This() = @fieldParentPtr("call", c);
            var ar = std.heap.ArenaAllocator.init(ep.gpa);
            defer ar.deinit();
            const td = bcs.decode(types.TransactionData, ar.allocator(), self.td_bcs) catch return;
            const v1 = switch (td) {
                .V1 => |*x| x,
            };
            const ns = ep.auth.handler.d.estimator.getEstimateNs(ar.allocator(), v1) catch return;
            self.out = ns / 1000;
        }
    };
    var c: C = .{ .td_bcs = td_bcs };
    if (!runOnHandler(e, &c.call)) return .no_estimate;
    return if (c.out) |us| .{ .micros = us } else .no_estimate;
}

/// `get_consensus_tx_cost_estimates` (Rust `{:#?}` of the estimator's observations): deepwave prints
/// its estimator as StoredExecutionTimeObservations entries in the same Debug style.
fn costEstimates(ctx: *anyopaque, arena: Allocator, w: *Writer) anyerror!void {
    const rt = stateOf(ctx).rt;
    const e = rt.pin() orelse return w.writeAll("[]");
    defer Runtime.unpin(e);
    const C = struct {
        call: Call = .{ .run = run },
        arena: Allocator,
        out: ?types.StoredExecutionTimeObservations = null,
        fn run(c: *Call, ep: *Epoch) void {
            const self: *@This() = @fieldParentPtr("call", c);
            const names = self.arena.alloc([96]u8, ep.names.len) catch return;
            for (ep.names, names) |n, *o| o.* = n.@"0";
            self.out = ep.auth.handler.d.estimator.storedObservations(self.arena, names) catch null;
        }
    };
    var c: C = .{ .arena = arena };
    if (!runOnHandler(e, &c.call) or c.out == null) return w.writeAll("[]");
    switch (c.out.?) {
        .V1 => |l| try debugValue(w, l, 0),
    }
}

fn denySubmit(ctx: *anyopaque, withdraw: bool) admin.DenyAnswer {
    const rt = stateOf(ctx).rt;
    const e = rt.pin() orelse return .no_adapter;
    defer Runtime.unpin(e);
    if (!e.cfg.feature_flags.share_transaction_deny_config_in_consensus) return .flag_off;
    const dm = rt.deny orelse return .no_adapter;
    var tracking: [8]u8 = undefined;
    rt.io.random(&tracking);
    const g = dm.submitBroadcast(if (withdraw) null else &dm.opts.local.rules, e.auth.consensusSubmit(), tracking) catch |err| return .{ .err = @errorName(err) };
    return .{ .generation = g };
}

fn denyDump(ctx: *anyopaque, arena: Allocator, w: *Writer) anyerror!void {
    const dm = stateOf(ctx).rt.deny orelse return w.writeAll("{}\n");
    try dm.writeDump(arena, w);
}

// ------------------------------------------------------------------ `{:#?}`-style printer

/// Rust pretty Debug look for deepwave's own values: structs as `{ field: value, }` blocks, strings
/// quoted, byte arrays as 0x hex, key material masked.
pub fn debugValue(w: *Writer, v: anytype, ind: usize) Writer.Error!void {
    const T = @TypeOf(v);
    switch (@typeInfo(T)) {
        .bool => try w.print("{}", .{v}),
        .int, .comptime_int => try w.print("{d}", .{v}),
        .float => try w.print("{d}", .{v}),
        .@"enum" => try w.print("{s}", .{@tagName(v)}),
        .optional => if (v) |x| {
            try w.writeAll("Some(");
            try debugValue(w, x, ind);
            try w.writeByte(')');
        } else try w.writeAll("None"),
        .array => |a| if (a.child == u8) try w.print("0x{x}", .{&v}) else try debugSlice(w, &v, ind),
        .pointer => |p| switch (p.size) {
            .slice => if (p.child == u8) try w.print("\"{f}\"", .{std.zig.fmtString(v)}) else try debugSlice(w, v, ind),
            .one => switch (@typeInfo(p.child)) {
                .@"fn", .@"opaque" => try w.writeAll(".."),
                else => try debugValue(w, v.*, ind),
            },
            else => try w.writeAll(".."),
        },
        .@"union" => |u| {
            if (T == keys.config.KeyLocation) return switch (v) {
                .path => |p| w.print("File(\"{f}\")", .{std.zig.fmtString(p)}),
                .value => w.writeAll("Value([REDACTED])"),
            };
            if (u.tag_type == null) return w.writeAll("..");
            switch (v) {
                inline else => |x, tag| {
                    try w.writeAll(@tagName(tag));
                    if (@TypeOf(x) != void) {
                        try w.writeByte('(');
                        try debugValue(w, x, ind);
                        try w.writeByte(')');
                    }
                },
            }
        },
        .@"struct" => |s| {
            if (s.is_tuple) {
                try w.writeAll("(\n");
                inline for (s.field_names) |fname| {
                    try w.splatByteAll(' ', ind + 4);
                    try debugValue(w, @field(v, fname), ind + 4);
                    try w.writeAll(",\n");
                }
                try w.splatByteAll(' ', ind);
                return w.writeByte(')');
            }
            if (s.field_names.len == 0) return w.writeAll("{}");
            if (comptime @hasDecl(T, "Indexer") and @hasDecl(T, "count")) {
                // std.EnumSet: its members
                try w.writeByte('{');
                var it = v.iterator();
                var first = true;
                while (it.next()) |k| {
                    try w.print("{s}{s}", .{ if (first) "" else ", ", @tagName(k) });
                    first = false;
                }
                return w.writeByte('}');
            }
            try w.writeAll("{\n");
            inline for (s.field_names) |fname| {
                try w.splatByteAll(' ', ind + 4);
                try w.print("{s}: ", .{fname});
                try debugValue(w, @field(v, fname), ind + 4);
                try w.writeAll(",\n");
            }
            try w.splatByteAll(' ', ind);
            try w.writeByte('}');
        },
        .void => try w.writeAll("()"),
        else => try w.writeAll(".."),
    }
}

fn debugSlice(w: *Writer, items: anytype, ind: usize) Writer.Error!void {
    if (items.len == 0) return w.writeAll("[]");
    try w.writeAll("[\n");
    for (items) |x| {
        try w.splatByteAll(' ', ind + 4);
        try debugValue(w, x, ind + 4);
        try w.writeAll(",\n");
    }
    try w.splatByteAll(' ', ind);
    try w.writeByte(']');
}

test "debugValue prints nested config values with masked keys" {
    var out: Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    const V = struct {
        name: []const u8,
        port: u16,
        key: ?keys.config.KeyLocation,
        secret: ?keys.config.KeyLocation,
        peers: []const []const u8,
        o: ?u64,
    };
    try debugValue(&out.writer, V{ .name = "a\"b", .port = 1337, .key = .{ .path = "/k" }, .secret = .{ .value = "AAAA" }, .peers = &.{"x"}, .o = null }, 0);
    try std.testing.expectEqualStrings(
        \\{
        \\    name: "a\"b",
        \\    port: 1337,
        \\    key: Some(File("/k")),
        \\    secret: Some(Value([REDACTED])),
        \\    peers: [
        \\        "x",
        \\    ],
        \\    o: None,
        \\}
    , out.written());
}
