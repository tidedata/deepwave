//! Golden vectors for the validator gRPC service (PARITY.md G25-G27): testdata
//! valapi-v141.txt.zst (mainnet-v1.83.1) and valapi-v142.txt.zst (1.84), written by
//! tools/truth/validator-api from Mysten's own `AuthorityServer` over a `TestAuthorityBuilder`
//! state (two executed transfers on top of genesis), called through `NetworkAuthorityClient`.
//!
//! Here the same state is rebuilt in deepwave's validator stores (exec store from the `tx` lines,
//! checkpoint store from the `checkpoint` line, the signer from the `authority` key), the API
//! server is started over them exactly as `deepwave-validator run` wires it (`StoreReads`,
//! `apiSubmit`, `apiWait`), and every `case` request is replayed over h2c: response bytes, or
//! gRPC code, message and status details (BCS SuiError), must be equal. `typed` lines are
//! Mysten's own conversions of responses the mock consensus cannot produce (finalized, rejected
//! and expired pings, a ping's position, the error statuses); they are compared with deepwave's
//! encoders of the same values.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const protocol = @import("protocol");
const consensus = @import("consensus");
const rpc_exec = @import("rpc_exec");
const authority = @import("../authority/root.zig");
const api = @import("../api/root.zig");
const runtime = @import("runtime.zig");
const exec_store = @import("exec_store.zig");
const ckpt_store = @import("ckpt_store.zig");
const signer_mod = @import("../signer.zig");
const gate = @import("../gate.zig");
const material = @import("../keys/material.zig");
const grpc = rpc_exec.live.grpc_client;
const dw = api.wire.driver_wire;
const submit_mod = authority.submit;
const SuiErrorKind = api.backend.SuiErrorKind;
const Atomic = std.atomic.Value;
const Allocator = std.mem.Allocator;

const v141 = @embedFile("../api/testdata/valapi-v141.txt.zst");
const v142 = @embedFile("../api/testdata/valapi-v142.txt.zst");

fn hexAlloc(arena: Allocator, h: []const u8) ![]u8 {
    const out = try arena.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

fn unescape(arena: Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < s.len) : (i += 1) {
        if (s[i] == '\\' and i + 1 < s.len) {
            i += 1;
            try out.append(arena, switch (s[i]) {
                't' => '\t',
                'n' => '\n',
                else => s[i],
            });
        } else try out.append(arena, s[i]);
    }
    return out.items;
}

/// `ok <hex>` or `err <code> <details hex|-> <message>`.
const Verdict = union(enum) {
    ok: []const u8,
    err: struct { code: u8, details: []const u8, message: []const u8 },

    fn parse(arena: Allocator, v: []const u8) !Verdict {
        if (std.mem.startsWith(u8, v, "ok ")) return .{ .ok = try hexAlloc(arena, v[3..]) };
        if (!std.mem.startsWith(u8, v, "err ")) return error.BadVector;
        var it = std.mem.splitScalar(u8, v[4..], ' ');
        const code = try std.fmt.parseInt(u8, it.next() orelse return error.BadVector, 10);
        const d = it.next() orelse return error.BadVector;
        return .{ .err = .{ .code = code, .details = if (std.mem.eql(u8, d, "-")) "" else try hexAlloc(arena, d), .message = try unescape(arena, it.rest()) } };
    }

    fn ofResult(r: grpc.Result) Verdict {
        return switch (r) {
            .ok => |b| .{ .ok = b },
            .status => |s| .{ .err = .{ .code = s.code, .details = s.details, .message = s.message } },
        };
    }

    fn ofError(arena: Allocator, k: SuiErrorKind) !Verdict {
        return .{ .err = .{ .code = 13, .details = try bcs.encodeAlloc(SuiErrorKind, arena, &k), .message = try k.text(arena) } };
    }

    fn expectEqual(want: Verdict, got: Verdict, name: []const u8) !void {
        const same = switch (want) {
            .ok => |w| got == .ok and std.mem.eql(u8, w, got.ok),
            .err => |w| got == .err and w.code == got.err.code and std.mem.eql(u8, w.details, got.err.details) and std.mem.eql(u8, w.message, got.err.message),
        };
        if (same) return;
        if (want == .ok and got == .ok) {
            const w = want.ok;
            const g = got.ok;
            var i: usize = 0;
            while (i < @min(w.len, g.len) and w[i] == g[i]) i += 1;
            std.debug.print("\n{s}: bytes differ at {d} (want {d} bytes, got {d})\n  want: {x}\n  got:  {x}\n", .{ name, i, w.len, g.len, w[i..@min(w.len, i + 120)], g[i..@min(g.len, i + 120)] });
            return error.TestUnexpectedResult;
        }
        std.debug.print("\n{s}: mismatch\n  want: ", .{name});
        dump(want);
        std.debug.print("\n  got:  ", .{});
        dump(got);
        std.debug.print("\n", .{});
        return error.TestUnexpectedResult;
    }

    fn dump(v: Verdict) void {
        switch (v) {
            .ok => |b| std.debug.print("ok {x}", .{b}),
            .err => |e| std.debug.print("err {d} details {x} message \"{s}\"", .{ e.code, e.details, e.message }),
        }
    }
};

const File = struct {
    authority_key: [32]u8,
    epoch: u64,
    certified0: []const u8,
    contents0: []const u8,
    txs: []const Tx,
    cases: []const Case,
    typed: []const Typed,

    const Tx = struct { digest: [32]u8, ssd: []const u8, td: []const u8, effects: []const u8, events: ?[]const u8, written: []const []const u8, removed: []const exec_store.Removed };
    const Case = struct { name: []const u8, method: []const u8, req: []const u8, verdict: Verdict };
    const Typed = struct { name: []const u8, verdict: Verdict };

    fn parse(arena: Allocator, z: []const u8) !File {
        const text = try @import("harness").decompressZstd(arena, z, 1 << 28);
        var f: File = undefined;
        var txs: std.ArrayList(Tx) = .empty;
        var cases: std.ArrayList(Case) = .empty;
        var typed: std.ArrayList(Typed) = .empty;
        var it = std.mem.splitScalar(u8, text, '\n');
        while (it.next()) |line| {
            if (line.len == 0 or line[0] == '#') continue;
            var fs: std.ArrayList([]const u8) = .empty;
            var ft = std.mem.splitScalar(u8, line, '\t');
            while (ft.next()) |x| try fs.append(arena, x);
            const l = fs.items;
            if (std.mem.eql(u8, l[0], "authority")) {
                _ = try std.fmt.hexToBytes(&f.authority_key, l[1]);
                f.epoch = try std.fmt.parseInt(u64, l[3], 10);
            } else if (std.mem.eql(u8, l[0], "checkpoint")) {
                f.certified0 = try hexAlloc(arena, l[2]);
                f.contents0 = try hexAlloc(arena, l[3]);
            } else if (std.mem.eql(u8, l[0], "tx")) {
                var t: Tx = undefined;
                _ = try std.fmt.hexToBytes(&t.digest, l[1]);
                t.ssd = try hexAlloc(arena, l[2]);
                t.td = try hexAlloc(arena, l[3]);
                t.effects = try hexAlloc(arena, l[4]);
                t.events = if (std.mem.eql(u8, l[5], "-")) null else try hexAlloc(arena, l[5]);
                var ws: std.ArrayList([]const u8) = .empty;
                if (!std.mem.eql(u8, l[6], "-")) {
                    var wi = std.mem.splitScalar(u8, l[6], ',');
                    while (wi.next()) |w| try ws.append(arena, try hexAlloc(arena, w));
                }
                t.written = ws.items;
                var rs: std.ArrayList(exec_store.Removed) = .empty;
                if (!std.mem.eql(u8, l[7], "-")) {
                    var ri = std.mem.splitScalar(u8, l[7], ',');
                    while (ri.next()) |r| {
                        var p = std.mem.splitScalar(u8, r, ':');
                        var id: [32]u8 = undefined;
                        _ = try std.fmt.hexToBytes(&id, p.next().?);
                        const ver = try std.fmt.parseInt(u64, p.next().?, 10);
                        const kind: exec_store.VersionKind = @enumFromInt(try std.fmt.parseInt(u8, p.next().?, 10));
                        try rs.append(arena, .{ .id = id, .version = ver, .kind = kind });
                    }
                }
                t.removed = rs.items;
                try txs.append(arena, t);
            } else if (std.mem.eql(u8, l[0], "case")) {
                try cases.append(arena, .{ .name = l[1], .method = l[2], .req = try hexAlloc(arena, l[3]), .verdict = try Verdict.parse(arena, l[4]) });
            } else if (std.mem.eql(u8, l[0], "typed")) {
                try typed.append(arena, .{ .name = l[1], .verdict = try Verdict.parse(arena, l[2]) });
            }
        }
        f.txs = txs.items;
        f.cases = cases.items;
        f.typed = typed.items;
        return f;
    }

    fn case(f: *const File, name: []const u8) ?Case {
        for (f.cases) |c| if (std.mem.eql(u8, c.name, name)) return c;
        return null;
    }
    fn typedOf(f: *const File, name: []const u8) !Verdict {
        for (f.typed) |t| if (std.mem.eql(u8, t.name, name)) return t.verdict;
        std.debug.print("missing typed vector {s}\n", .{name});
        return error.BadVector;
    }
};

/// One seat as the API sees it: the running epoch's Submit (over the preverify fixture's
/// checker), consensus adapter, status cache and WaitForEffects, plus a proposer thread that
/// acks every proposal as `BlockRef::MIN` (Mysten's mock consensus answers every submission
/// with that block).
const Seat = struct {
    epoch: u64,
    api_epoch: Atomic(u64),
    exec: *exec_store.ExecStore,
    sub: *submit_mod.Submit,
    adapter: *authority.adapter.Adapter,
    statuses: authority.status.StatusCache,
    bridge: authority.exec_bridge.Bridge,
    wait: submit_mod.WaitForEffects = undefined,
    stop: Atomic(bool) = .init(false),
    last_built: u64 = 0,

    fn pin(ctx: *anyopaque) ?runtime.ApiEpoch {
        const s: *Seat = @ptrCast(@alignCast(ctx));
        return .{ .epoch = s.epoch, .submit = s.sub, .adapter = s.adapter, .wait = &s.wait, .stop = &s.stop, .handle = s };
    }
    fn unpin(_: *anyopaque, _: *anyopaque) void {}
    fn seat(s: *Seat) runtime.ApiSeat {
        return .{ .ctx = s, .exec = s.exec, .api_epoch = &s.api_epoch, .pin = pin, .unpin = unpin };
    }
    fn submit(ctx: *anyopaque, arena: Allocator, req: api.backend.SubmitRequest) api.backend.Result([]const dw.RawSubmitResult) {
        const s: *Seat = @ptrCast(@alignCast(ctx));
        return runtime.apiSubmit(s.seat(), arena, req);
    }
    fn waitFx(ctx: *anyopaque, arena: Allocator, req: api.backend.WaitRequest) api.backend.Result(dw.RawWaitResponse) {
        const s: *Seat = @ptrCast(@alignCast(ctx));
        return runtime.apiWait(s.seat(), arena, req);
    }
    fn health(ctx: *anyopaque) api.wire.Health {
        const s: *Seat = @ptrCast(@alignCast(ctx));
        return .{
            .pending_certificates = s.bridge.pending(),
            .inflight_consensus_messages = s.adapter.inflight(),
            .consensus_round = s.statuses.lastCommitted(),
            .checkpoint_sequence = s.last_built,
            .staggering_active = false,
        };
    }
    fn authority_(s: *Seat) api.backend.Authority {
        return .{ .ctx = s, .submit = submit, .wait_for_effects = waitFx, .health = health };
    }

    fn propose(s: *Seat) void {
        var out: [16]consensus.types.Transaction = undefined;
        while (!s.stop.load(.acquire)) {
            _ = s.adapter.next(&out, 1 << 20);
            s.adapter.ack(.{ .round = 0, .author = 0, .digest = @splat(0) });
            var ts: std.c.timespec = .{ .sec = 0, .nsec = std.time.ns_per_ms };
            _ = std.c.nanosleep(&ts, &ts);
        }
    }
};

fn noRun(_: *anyopaque, _: Allocator, _: *const authority.exec_bridge.Item) authority.exec_bridge.RunError!authority.exec_bridge.Outcome {
    return error.Unsupported;
}
fn noReady(_: *anyopaque, _: *const authority.exec_bridge.Item) bool {
    return false;
}
const no_runner_vt: authority.exec_bridge.Runner.VTable = .{ .ready = noReady, .run = noRun };

fn nowMs() u64 {
    return 1_000_000;
}

fn testLicense() gate.License {
    const addrs = [_][]const u8{"127.0.0.1:1"};
    return gate.decide(.{ .chain_id = "0badc0de", .addresses = &addrs, .key_source = .localnet_config }).allowed;
}

/// Replays one vector file; `ping_timeout` also runs the 10 s ping timeout case.
fn replay(z: []const u8, version: u64, ping_timeout: bool) !void {
    const gpa = std.testing.allocator;
    const io = std.testing.io;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const f = try File.parse(arena, z);

    // ---- stores: genesis and the two transfers, checkpoint 0
    var exec = exec_store.ExecStore.openMem(gpa, io);
    defer exec.close();
    for (f.txs) |t| {
        // a system transaction (genesis) is stored without its SenderSignedData, as the runner
        // stores it; TransactionInfo rebuilds it (`Executed.ssdOf`)
        const sys = t.ssd.len == t.td.len + 5 and std.mem.eql(u8, t.ssd[0..4], &.{ 1, 0, 0, 0 }) and std.mem.eql(u8, t.ssd[4 .. 4 + t.td.len], t.td) and t.ssd[t.ssd.len - 1] == 0;
        try exec.commitTx(&.{ .digest = t.digest, .td_bcs = t.td, .effects_bcs = t.effects, .events_bcs = t.events, .written = t.written, .removed = t.removed, .ssd_bcs = if (sys) null else t.ssd });
    }
    var ckpt = ckpt_store.CkptStore.openMem(gpa, io);
    defer ckpt.close();
    // the digest keys the by-digest index only, which no Validator method reads
    try ckpt.putCertified(0, @splat(0), f.certified0);
    var reads: runtime.StoreReads = .{ .exec = &exec, .ckpt = &ckpt, .genesis_certified = f.certified0, .genesis_contents = f.contents0 };

    // ---- signer: Mysten's authority key
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pbuf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = pbuf[0..try tmp.dir.realPath(io, &pbuf)];
    const lic = testLicense();
    var keys = material.generate(&@as([32]u8, @splat(1)), 0);
    keys.authority = @import("bls").SecretKey.fromBytes(&f.authority_key) orelse return error.BadVector;
    keys.authority_pk = keys.authority.publicKey().toBytes();
    const signer = try signer_mod.Signer.open(gpa, io, &lic, dir, .{ .localnet_config = keys });
    defer signer.close();

    // ---- the running epoch
    const fixture = authority.preverify_fixture;
    const fx = try fixture.Fixture.create(gpa);
    defer fx.destroy();
    var ctl = try authority.env.LocalEpochControl.init(gpa, &fx.stakes);
    defer ctl.deinit();
    var state = authority.state.EpochState.init(gpa);
    defer state.deinit();
    var adapter = authority.adapter.Adapter.init(gpa, .{});
    defer adapter.deinit();
    var sub: submit_mod.Submit = .{
        .gpa = gpa,
        .params = fx.params,
        .cfg = try protocol.get(version, .unknown),
        .check_env = &fx.env,
        .state = &state,
        .epoch_ctl = ctl.control(),
        .adapter = &adapter,
        .own_index = 0,
        .own_name = .{ .@"0" = @splat(0) },
        .now_ms = nowMs,
    };
    defer sub.deinit();
    var seat: Seat = .{
        .epoch = f.epoch,
        .api_epoch = .init(f.epoch),
        .exec = &exec,
        .sub = &sub,
        .adapter = &adapter,
        .statuses = .{ .gpa = gpa },
        .bridge = authority.exec_bridge.Bridge.init(gpa, .{ .ctx = undefined, .vtable = &no_runner_vt }),
    };
    defer seat.statuses.deinit();
    defer seat.bridge.deinit();
    seat.wait = .{ .epoch = f.epoch, .statuses = &seat.statuses, .exec = &seat.bridge };
    const proposer = try std.Thread.spawn(.{}, Seat.propose, .{&seat});
    defer {
        seat.stop.store(true, .release);
        proposer.join();
    }

    var node: api.NodeBackend = .{ .authority = seat.authority_(), .reads = reads.reads(), .signer = signer, .epoch = &seat.api_epoch };
    var reg = api.metrics.Registry.init(io);
    const srv = try api.Server.start(gpa, io, "127.0.0.1:0", node.asBackend(), &reg, &seat.api_epoch, .{});
    defer _ = srv.stop();
    const c = try grpc.Conn.open(std.heap.page_allocator, io, .{ .host = "127.0.0.1", .port = srv.port(), .security = .plain });
    defer c.release();

    var ran: usize = 0;
    var failed: usize = 0;
    for (f.cases) |cs| {
        if (std.mem.eql(u8, cs.name, "wait/ping-timeout") and !ping_timeout) continue;
        var path_buf: [128]u8 = undefined;
        const path = try std.fmt.bufPrint(&path_buf, "{s}{s}", .{ api.service_path, cs.method });
        const r = try grpc.callBlocking(arena, c, path, cs.req, 30_000);
        var got = Verdict.ofResult(r);
        if (std.mem.eql(u8, cs.name, "health") and version < 142 and got == .ok) {
            // 1.83.1 has no `staggering_active` (tag 5): deepwave answers as 1.84 does
            const b = got.ok;
            if (b.len >= 2 and b[b.len - 2] == 0x28) got = .{ .ok = b[0 .. b.len - 2] };
        }
        Verdict.expectEqual(cs.verdict, got, cs.name) catch {
            failed += 1;
        };
        ran += 1;
    }
    try std.testing.expect(ran >= 40);
    if (failed != 0) {
        std.debug.print("validator API vectors (protocol {d}): {d} of {d} cases differ\n", .{ version, failed, ran });
        return error.TestUnexpectedResult;
    }
    std.debug.print("validator API vectors (protocol {d}): {d} cases, 0 mismatches\n", .{ version, ran });

    // ---- typed: Mysten's conversions of values the mock consensus cannot produce
    try Verdict.expectEqual(try f.typedOf("wait/ping-finalized-details"), .{ .ok = try dw.waitForEffectsResponse(arena, .{ .Executed = .{ .effects_digest = @splat(0), .details = .{ .effects = try submit_mod.pingDetailsEffects(arena) } } }) }, "wait/ping-finalized-details");
    try Verdict.expectEqual(try f.typedOf("wait/ping-finalized"), .{ .ok = try dw.waitForEffectsResponse(arena, .{ .Executed = .{ .effects_digest = @splat(0), .details = null } }) }, "wait/ping-finalized");
    try Verdict.expectEqual(try f.typedOf("wait/ping-rejected"), .{ .ok = try dw.waitForEffectsResponse(arena, .{ .Rejected = null }) }, "wait/ping-rejected");
    try Verdict.expectEqual(try f.typedOf("wait/ping-expired"), .{ .ok = try dw.waitForEffectsResponse(arena, .{ .Expired = .{ .epoch = 3, .round = 17 } }) }, "wait/ping-expired");
    var pbuf2: [50]u8 = undefined;
    const pos = submit_mod.encodePosition(&pbuf2, 7, .{ .block = .{ .round = 12, .author = 3, .digest = @splat(9) }, .index = consensus.types.PING_TRANSACTION_INDEX });
    try Verdict.expectEqual(try f.typedOf("submit/ping-position"), .{ .ok = try dw.submitTxResponse(arena, &.{.{ .Submitted = pos }}) }, "submit/ping-position");
    try Verdict.expectEqual(try f.typedOf("error/consensus-lagging"), try Verdict.ofError(arena, .{ .ValidatorConsensusLagging = .{ .round = 900, .last_committed_round = 100 } }), "error/consensus-lagging");
    try Verdict.expectEqual(try f.typedOf("error/epoch-ended"), try Verdict.ofError(arena, .{ .EpochEnded = 4 }), "error/epoch-ended");
    try Verdict.expectEqual(try f.typedOf("error/timeout"), try Verdict.ofError(arena, .TimeoutError), "error/timeout");
    try Verdict.expectEqual(try f.typedOf("error/halted"), try Verdict.ofError(arena, .ValidatorHaltedAtEpochEnd), "error/halted");
    try Verdict.expectEqual(try f.typedOf("error/wait-outer-timeout"), .{ .err = .{ .code = 13, .details = "", .message = "Timeout waiting for effects" } }, "error/wait-outer-timeout");
}

test "validator API golden vectors, mainnet-v1.83.1 (protocol 141)" {
    try replay(v141, 141, true);
}

test "validator API golden vectors, 1.84 (protocol 142)" {
    try replay(v142, 142, false);
}

test "a Mysten 1.84 ValidatorHealth carries staggering_active = Some(false)" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const f = try File.parse(arena_state.allocator(), v142);
    const h = f.case("health") orelse return error.BadVector;
    const b = h.verdict.ok;
    try std.testing.expectEqualSlices(u8, &.{ 0x28, 0 }, b[b.len - 2 ..]);
}
