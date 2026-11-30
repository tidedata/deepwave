//! sui-core `check_for_split_brain` and `diagnose_split_brain` (checkpoints/mod.rs) for the running
//! validator. On every vote after which no digest can reach quorum at the checkpoint being
//! certified, as Rust:
//!   - `debug_fatal!` "Split brain detected in checkpoint signature aggregation ..." (an error log
//!     here: a release build of sui-node logs it and goes on);
//!   - `split_brain_checkpoint_forks` += 1;
//!   - a detached diagnosis: one random validator of every faction whose digest differs from ours
//!     is asked for its pending checkpoint with contents (`CheckpointV2`, TLS pinned to its network
//!     key, 30 s request timeout as `default_mysten_network_config`), and the answers are written as
//!     `checkpoint_fork_dump.txt` in a new temp directory (checkpoints/fork_dump.zig), the text also
//!     logged at debug.
//!
//! Where Rust panics inside the spawned task (no disagreeing validator; a certified answer), the
//! diagnosis logs the panic message and ends without a dump, as the task does.
const std = @import("std");
const checkpoints = @import("../checkpoints/root.zig");
const api = @import("../api/root.zig");
const rpc_exec = @import("rpc_exec");
const runtime = @import("runtime.zig");

const fork_dump = checkpoints.fork_dump;
const aggregator = checkpoints.aggregator;
const grpc = rpc_exec.live.grpc_client;
const validators = rpc_exec.live.validators;
const Allocator = std.mem.Allocator;
const log = std.log.scoped(.checkpoints);

const request_timeout_ms = 30_000;

pub const Diag = struct {
    rt: *runtime.Runtime = undefined,

    pub fn hook(d: *Diag, rt: *runtime.Runtime) aggregator.SplitBrainHook {
        d.rt = rt;
        return .{ .ctx = d, .f = onSplitBrain };
    }

    fn onSplitBrain(ctx: *anyopaque, info: *const aggregator.SplitBrain) void {
        const d: *Diag = @ptrCast(@alignCast(ctx));
        const rt = d.rt;
        var ar = std.heap.ArenaAllocator.init(std.heap.smp_allocator);
        defer ar.deinit();
        if (aggregator.splitBrainMessage(ar.allocator(), info)) |msg| log.err("{s}", .{msg}) else |_| {}
        rt.metrics.counter("split_brain_checkpoint_forks").inc();
        const job = Job.create(rt, info) catch |e| {
            log.err("split brain diagnostics for checkpoint {d} not started: {s}", .{ info.seq, @errorName(e) });
            return;
        };
        const t = std.Thread.spawn(.{}, Job.run, .{job}) catch |e| {
            log.err("split brain diagnostics for checkpoint {d} not started: {s}", .{ info.seq, @errorName(e) });
            job.destroy();
            return;
        };
        t.detach();
    }
};

const Target = struct { name: [96]u8, digest: [32]u8, host: []const u8, port: u16, network_key: [32]u8 };

/// Everything the detached diagnosis needs, copied out of the runtime.
const Job = struct {
    arena: std.heap.ArenaAllocator,
    io: std.Io,
    me: [96]u8,
    seq: u64,
    local: fork_dump.Checkpoint,
    targets: []Target,
    /// Set when Rust would panic before the queries.
    no_target: bool,

    fn create(rt: *runtime.Runtime, info: *const aggregator.SplitBrain) !*Job {
        const gpa = std.heap.smp_allocator;
        const j = try gpa.create(Job);
        errdefer gpa.destroy(j);
        j.arena = std.heap.ArenaAllocator.init(gpa);
        errdefer j.arena.deinit();
        const a = j.arena.allocator();
        j.io = rt.io;
        j.me = rt.own_name;
        j.seq = info.seq;
        const contents = (try rt.ckpt.store().builtContents(a, info.seq)) orelse return error.NoLocalContents;
        j.local = .{ .summary = try a.dupe(u8, info.summary), .contents = contents };
        var ts: std.ArrayList(Target) = .empty;
        for (info.values) |v| {
            if (std.mem.eql(u8, &v.digest, &info.local_digest) or v.authorities.len == 0) continue;
            // `validators.choose(&mut get_rng())`
            var r: [4]u8 = undefined;
            rt.io.random(&r);
            const name = v.authorities[std.mem.readInt(u32, &r, .little) % v.authorities.len];
            const gv = for (rt.genesis.validators) |*g| {
                if (std.mem.eql(u8, &g.protocol_pubkey, &name)) break g;
            } else {
                log.err("Failed to get network client for {x}", .{name[0..4]});
                continue;
            };
            const hp = validators.parseMultiaddr(gv.net_address) orelse {
                log.err("Failed to get checkpoint contents from validator for fork diagnostics: bad network address {s}", .{gv.net_address});
                continue;
            };
            try ts.append(a, .{ .name = name, .digest = v.digest, .host = try a.dupe(u8, hp.host), .port = hp.port, .network_key = gv.network_pubkey });
        }
        j.no_target = for (info.values) |v| {
            if (!std.mem.eql(u8, &v.digest, &info.local_digest)) break false;
        } else true;
        j.targets = ts.items;
        return j;
    }

    fn destroy(j: *Job) void {
        j.arena.deinit();
        std.heap.smp_allocator.destroy(j);
    }

    fn run(j: *Job) void {
        defer j.destroy();
        const a = j.arena.allocator();
        log.debug("Running split brain diagnostics... checkpoint_seq={d}", .{j.seq});
        var ts: std.c.timespec = undefined;
        _ = std.c.clock_gettime(.REALTIME, &ts);
        const time: fork_dump.Time = .{ .sec = @intCast(ts.sec), .nsec = @intCast(ts.nsec) };
        if (j.no_target) {
            log.err("Given split brain condition, there should be at least one validator that disagrees with local signature", .{});
            return;
        }
        var others: std.ArrayList(fork_dump.Other) = .empty;
        const req = fork_dump.requestV2(j.seq);
        for (j.targets) |t| {
            const ans = query(a, j.io, &t, &req) catch |e| {
                log.err("Failed to get checkpoint contents from validator for fork diagnostics: {s}", .{@errorName(e)});
                continue;
            };
            switch (ans) {
                .pending => |c| others.append(a, .{ .name = t.name, .digest = t.digest, .checkpoint = c }) catch return,
                .certified => {
                    log.err("Expected pending checkpoint, but got certified checkpoint", .{});
                    return;
                },
                .no_summary => log.err("Summary for checkpoint {d} not found on validator k#{x}", .{ j.seq, &t.name }),
                .no_contents => log.err("Contents for checkpoint {d} not found on validator k#{x}", .{ j.seq, &t.name }),
            }
        }
        const text = fork_dump.dump(a, &j.me, time, j.local, others.items) catch |e| {
            log.err("checkpoint fork dump of checkpoint {d}: {s}", .{ j.seq, @errorName(e) });
            return;
        };
        const tmp = if (std.c.getenv("TMPDIR")) |p| std.mem.span(p) else "/tmp";
        _ = fork_dump.writeFile(a, j.io, tmp, text) catch |e| {
            log.err("checkpoint fork dump of checkpoint {d} not written: {s}", .{ j.seq, @errorName(e) });
        };
        log.debug("{s}", .{text});
    }

    fn query(a: Allocator, io: std.Io, t: *const Target, req: []const u8) !fork_dump.Answer {
        const c = try grpc.Conn.open(std.heap.smp_allocator, io, .{ .host = t.host, .port = t.port, .security = .{ .pinned = t.network_key } });
        defer c.release();
        const res = try grpc.callBlocking(a, c, api.server.service_path ++ "CheckpointV2", req, request_timeout_ms);
        return switch (res) {
            .ok => |b| try fork_dump.parseResponseV2(a, b),
            .status => error.RpcStatus,
        };
    }
};
