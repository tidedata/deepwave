//! Traffic control of the running validator: the `policy-config` controller the validator gRPC
//! server consults (api/server.zig, `handle_with_decoration!`), the admin port's
//! `/traffic-control` reaches (node admin `traffic_ctl`), and `firewall-config` delegation
//! (sui-core traffic_controller `delegate_policy_response`, `nodefw_client.rs`):
//!
//!   - a client a delegated policy (`delegate-spam-blocking`, `delegate-error-blocking`) decides
//!     to block goes to the remote firewall as `POST {remote-fw-url}/block_addresses` with
//!     `{"addresses":[{"source_address":IP,"destination_port":PORT,"ttl":SECS}]}` instead of
//!     the local blocklist (a failed POST counts `firewall_delegation_request_fail` and logs);
//!   - the dead man's switch: when no tally arrived for `drain-timeout-secs` it logs an error and,
//!     unless drained already, creates `drain-path` and stops delegating (the blocks go to the
//!     local blocklist again). The drained state is memoized as sui-node's: read once at start
//!     (the file exists), set when the switch fires, never cleared until the process restarts.
//!
//! The POSTs run on this module's thread (sui-node awaits them on its tally task), so a slow
//! firewall never holds a gRPC call; at most `channel-capacity` blocks wait (sui-node's tally
//! channel holds as many). With an allow list the controller has no policies and, as sui-node's
//! (which spawns no tally task then), no firewall thread.
const std = @import("std");
const node = @import("node");
const serve = @import("serve");
const keys = @import("../keys/root.zig");
const api = @import("../api/root.zig");
const Spin = @import("../authority/sync.zig").Spin;

const traffic = serve.traffic;
const netguard = node.netguard;
const Io = std.Io;
const Atomic = std.atomic.Value;
const Allocator = std.mem.Allocator;
const log = std.log.scoped(.traffic_controller);

/// Rust `IpAddr` Display: dotted quad, `::ffff:a.b.c.d` for an IPv4-mapped IPv6 address, else
/// the lowercase hex groups with the longest run (two or more, the first of equals) of zero
/// groups written `::`.
pub fn writeIp(w: *Io.Writer, ip: traffic.IpAddr) Io.Writer.Error!void {
    const b = ip.b;
    if (!ip.v6) return w.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
    if (std.mem.allEqual(u8, b[0..10], 0) and b[10] == 0xff and b[11] == 0xff)
        return w.print("::ffff:{d}.{d}.{d}.{d}", .{ b[12], b[13], b[14], b[15] });
    var seg: [8]u16 = undefined;
    for (&seg, 0..) |*s, i| s.* = std.mem.readInt(u16, b[2 * i ..][0..2], .big);
    var best_start: usize = 0;
    var best_len: usize = 0;
    var cur_start: usize = 0;
    var cur_len: usize = 0;
    for (seg, 0..) |s, i| {
        if (s == 0) {
            if (cur_len == 0) cur_start = i;
            cur_len += 1;
            if (cur_len > best_len) {
                best_len = cur_len;
                best_start = cur_start;
            }
        } else cur_len = 0;
    }
    if (best_len > 1) {
        try groups(w, seg[0..best_start]);
        try w.writeAll("::");
        try groups(w, seg[best_start + best_len ..]);
    } else try groups(w, &seg);
}

fn groups(w: *Io.Writer, s: []const u16) Io.Writer.Error!void {
    for (s, 0..) |g, i| {
        if (i > 0) try w.writeByte(':');
        try w.print("{x}", .{g});
    }
}

/// `BlockAddresses` of one policy response as serde_json writes it (compact, field order).
pub fn blockBody(a: Allocator, ip: traffic.IpAddr, port: u16, ttl: u64) Allocator.Error![]u8 {
    var out: Io.Writer.Allocating = .init(a);
    errdefer out.deinit();
    writeBody(&out.writer, ip, port, ttl) catch return error.OutOfMemory;
    return out.toOwnedSlice();
}

fn writeBody(w: *Io.Writer, ip: traffic.IpAddr, port: u16, ttl: u64) Io.Writer.Error!void {
    try w.writeAll("{\"addresses\":[{\"source_address\":\"");
    try writeIp(w, ip);
    try w.print("\",\"destination_port\":{d},\"ttl\":{d}}}]}}", .{ port, ttl });
}

const Block = struct { ip: traffic.IpAddr, ttl: u64, spam: bool };

pub const Firewall = struct {
    gpa: Allocator,
    io: Io,
    cfg: keys.config.Firewall,
    ctl: *traffic.Controller,
    reg: ?*api.metrics.Registry,
    now: *const fn () u64,
    /// `mem_drainfile_present`.
    drained: Atomic(bool) = .init(false),
    mu: Spin = .{},
    queue: std.ArrayList(Block) = .empty,
    cap: usize = 100,
    /// When the switch was armed: start, the last tally, or the last time it fired.
    armed_ns: u64 = 0,
    stop_flag: Atomic(bool) = .init(false),
    thread: ?std.Thread = null,
    timeout_ms: u64 = 15_000,

    pub fn init(f: *Firewall, gpa: Allocator, io: Io, cfg: keys.config.Firewall, ctl: *traffic.Controller, reg: ?*api.metrics.Registry) void {
        f.* = .{ .gpa = gpa, .io = io, .cfg = cfg, .ctl = ctl, .reg = reg, .now = ctl.now, .cap = @max(ctl.cfg.channel_capacity, 1) };
        f.armed_ns = f.now();
        const present = exists(io, cfg.drain_path);
        f.drained.store(present, .release);
        if (reg) |r| r.gauge("deadmans_switch_enabled").set(@intFromBool(present));
    }

    pub fn delegate(f: *Firewall) traffic.Delegate {
        return .{ .ctx = f, .spam = f.cfg.delegate_spam_blocking, .err = f.cfg.delegate_error_blocking, .drained = drainedFn, .block = blockFn };
    }

    fn drainedFn(ctx: *anyopaque) bool {
        const f: *Firewall = @ptrCast(@alignCast(ctx));
        return f.drained.load(.acquire);
    }

    /// Under the controller's lock: queue only.
    fn blockFn(ctx: *anyopaque, ip: traffic.IpAddr, ttl: u64, spam: bool) void {
        const f: *Firewall = @ptrCast(@alignCast(ctx));
        f.mu.lock();
        defer f.mu.unlock();
        if (f.queue.items.len >= f.cap) return; // a full tally channel drops the tally
        f.queue.append(f.gpa, .{ .ip = ip, .ttl = ttl, .spam = spam }) catch {};
    }

    pub fn start(f: *Firewall) void {
        f.thread = std.Thread.spawn(.{ .stack_size = 4 << 20 }, run, .{f}) catch |e| blk: {
            log.err("firewall delegation not started: {s}", .{@errorName(e)});
            break :blk null;
        };
    }

    pub fn stop(f: *Firewall) void {
        f.stop_flag.store(true, .release);
        if (f.thread) |t| t.join();
        f.thread = null;
        f.queue.deinit(f.gpa);
        f.queue = .empty;
    }

    fn take(f: *Firewall) ?Block {
        f.mu.lock();
        defer f.mu.unlock();
        if (f.queue.items.len == 0) return null;
        return f.queue.orderedRemove(0);
    }

    fn run(f: *Firewall) void {
        var client: std.http.Client = .{ .allocator = f.gpa, .io = f.io };
        defer client.deinit();
        while (!f.stop_flag.load(.acquire)) {
            while (f.take()) |b| {
                if (f.stop_flag.load(.acquire)) break;
                f.send(&client, b) catch |e| {
                    if (f.stop_flag.load(.acquire)) break;
                    if (f.reg) |r| r.counter("firewall_delegation_request_fail").inc();
                    log.warn("Error handling {s} tally: {s}", .{ if (b.spam) "spam" else "error", @errorName(e) });
                    client.deinit();
                    client = .{ .allocator = f.gpa, .io = f.io };
                };
            }
            _ = f.deadMansSwitch(f.now());
            Io.sleep(f.io, .fromMilliseconds(100), .awake) catch {};
        }
    }

    /// The tally loop's `sleep(drain_timeout)` branch: true when it fired at `now`.
    pub fn deadMansSwitch(f: *Firewall, now: u64) bool {
        const last = f.ctl.last_tally.load(.monotonic);
        if (last > f.armed_ns) f.armed_ns = last;
        if (now -| f.armed_ns < f.cfg.drain_timeout_secs *| std.time.ns_per_s) return false;
        f.armed_ns = now;
        // error! in sui-core; a warning under test, where std.log.err fails the test
        if (@import("builtin").is_test) log.warn("No traffic tallies received in {d} seconds.", .{f.cfg.drain_timeout_secs}) else log.err("No traffic tallies received in {d} seconds.", .{f.cfg.drain_timeout_secs});
        if (f.drained.load(.acquire)) return true;
        if (!exists(f.io, f.cfg.drain_path)) {
            f.drained.store(true, .release);
            log.warn("Draining Node firewall.", .{});
            touch(f.io, f.cfg.drain_path) catch |e| log.err("Failed to touch nodefw drain file: {s}", .{@errorName(e)});
            if (f.reg) |r| r.gauge("deadmans_switch_enabled").set(1);
        }
        return true;
    }

    fn send(f: *Firewall, client: *std.http.Client, b: Block) !void {
        var arena = std.heap.ArenaAllocator.init(f.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        const body = try blockBody(a, b.ip, f.cfg.destination_port, b.ttl);
        const url = try std.fmt.allocPrint(a, "{s}/block_addresses", .{f.cfg.remote_fw_url});
        if (f.reg) |r| r.counter("blocks_delegated_to_firewall").inc();
        var resp: Io.Writer.Allocating = .init(a);
        var ab: netguard.Abort = .{};
        const status = try netguard.timed(f.io, f.timeout_ms, &f.stop_flag, &ab, postJson, .{ client, url, body, &resp.writer, &ab });
        // reqwest `error_for_status`: 4xx and 5xx fail
        if (@intFromEnum(status) >= 400) return error.HttpStatus;
    }
};

fn exists(io: Io, path: []const u8) bool {
    Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

fn touch(io: Io, path: []const u8) !void {
    const fh = try Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
    fh.close(io);
}

fn postJson(c: *std.http.Client, url: []const u8, body: []u8, w: *Io.Writer, abort: *netguard.Abort) !std.http.Status {
    const uri = try std.Uri.parse(url);
    var req = try c.request(.POST, uri, .{
        .redirect_behavior = .unhandled,
        .headers = .{ .content_type = .{ .override = "application/json" }, .accept_encoding = .omit },
    });
    defer req.deinit();
    errdefer if (req.connection) |conn| {
        conn.closing = true;
    };
    try abort.arm(netguard.socketOf(req.connection.?));
    defer abort.disarm();
    try req.sendBodyComplete(body);
    var res = try req.receiveHead(&.{});
    const reader = res.reader(&.{});
    _ = reader.streamRemaining(w) catch |err| switch (err) {
        error.ReadFailed => return res.bodyErr() orelse error.ReadFailed,
        else => |e| return e,
    };
    return res.head.status;
}

/// The validator's traffic control: the controller (null with `policy-config: null`) and the
/// firewall delegation when `firewall-config` is set.
pub const State = struct {
    /// The parsed policy (allow list) lives as long as the controller.
    arena: ?std.heap.ArenaAllocator = null,
    ctl: traffic.Controller = undefined,
    on: bool = false,
    fw: Firewall = undefined,
    fw_on: bool = false,

    /// Builds the controller from `policy-config` (absent: sui-node's default DoS policy).
    /// Errors are the config's: sui-node fails to start on them too.
    pub fn start(st: *State, gpa: Allocator, io: Io, c: *const keys.config.ValidatorConfig, reg: ?*api.metrics.Registry) !?*traffic.Controller {
        for (c.policy_notes) |n| log.warn("{s}", .{n.text});
        st.arena = std.heap.ArenaAllocator.init(gpa);
        const pc = (try traffic.parseItems(st.arena.?.allocator(), c.policy_items)) orelse {
            node.node.admin.traffic_ctl = null;
            return null;
        };
        st.ctl = try traffic.Controller.init(gpa, pc, serve.h2.meta.monoNs);
        st.on = true;
        if (c.firewall) |fc| if (pc.allow_list == null) {
            st.fw.init(gpa, io, fc, &st.ctl, reg);
            st.ctl.delegate = st.fw.delegate();
            st.fw_on = true;
            st.fw.start();
        };
        node.node.admin.traffic_ctl = &st.ctl;
        log.info("traffic control on (dry run {}, firewall {s})", .{ pc.dry_run, if (st.fw_on) c.firewall.?.remote_fw_url else "none" });
        return &st.ctl;
    }

    /// Stops the firewall thread. The controller stays: connection threads of a server that did
    /// not drain may still consult it (the process is exiting).
    pub fn stop(st: *State) void {
        if (st.fw_on) {
            st.ctl.delegate = null;
            st.fw.stop();
            st.fw_on = false;
        }
    }
};

test "firewall: Rust IpAddr Display and the BlockAddresses body" {
    const a = std.testing.allocator;
    const cases = [_][2][]const u8{
        .{ "1.2.3.4", "1.2.3.4" },
        .{ "::1", "::1" },
        .{ "::", "::" },
        .{ "2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1" },
        .{ "2001:0:0:1:0:0:0:1", "2001:0:0:1::1" },
        .{ "1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7" },
        .{ "::ffff:10.0.0.1", "::ffff:10.0.0.1" },
        .{ "fe80::abcd", "fe80::abcd" },
    };
    for (cases) |cs| {
        var out: Io.Writer.Allocating = .init(a);
        defer out.deinit();
        try writeIp(&out.writer, traffic.parseIp(cs[0]).?);
        try std.testing.expectEqualStrings(cs[1], out.written());
    }
    const body = try blockBody(a, traffic.parseIp("10.1.2.3").?, 8080, 60);
    defer a.free(body);
    try std.testing.expectEqualStrings("{\"addresses\":[{\"source_address\":\"10.1.2.3\",\"destination_port\":8080,\"ttl\":60}]}", body);
}

var test_clock: u64 = 0;
fn testNow() u64 {
    return test_clock;
}

test "firewall: delegated blocks skip the local blocklist until the dead man's switch drains" {
    const a = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const dir = path_buf[0..try tmp.dir.realPath(io, &path_buf)];
    const drain = try std.fmt.allocPrint(a, "{s}/drain", .{dir});
    defer a.free(drain);

    test_clock = 1_000 * std.time.ns_per_s;
    var pc: traffic.PolicyConfig = .{ .dry_run = false, .spam_sample_rate = 1 };
    pc.spam_policy_type = .{ .freq_threshold = .{ .client_threshold = 1, .window_size_secs = 2, .update_interval_secs = 1 } };
    var ctl = try traffic.Controller.init(a, pc, testNow);
    defer ctl.deinit();
    var fw: Firewall = undefined;
    fw.init(a, io, .{ .remote_fw_url = "http://127.0.0.1:1", .destination_port = 9000, .delegate_spam_blocking = true, .drain_path = drain, .drain_timeout_secs = 300 }, &ctl, null);
    defer fw.stop();
    ctl.delegate = fw.delegate();
    try std.testing.expect(!fw.drained.load(.acquire));

    const ip = traffic.parseIp("10.0.0.7").?;
    for (0..20) |_| ctl.tally(ip, 1, null);
    // delegated: queued for the firewall, the local blocklist still lets the client in
    try std.testing.expect(fw.queue.items.len > 0);
    try std.testing.expectEqual(@as(u64, 60), fw.queue.items[0].ttl);
    try std.testing.expect(ctl.check(ip));

    // tallies keep the switch armed; 300 s of silence fires it and creates the drain file
    try std.testing.expect(!fw.deadMansSwitch(test_clock + 299 * std.time.ns_per_s));
    try std.testing.expect(fw.deadMansSwitch(test_clock + 300 * std.time.ns_per_s));
    try std.testing.expect(fw.drained.load(.acquire));
    try std.testing.expect(exists(io, drain));

    // drained: blocks land in the local blocklist again
    fw.queue.clearRetainingCapacity();
    test_clock += 301 * std.time.ns_per_s;
    const ip2 = traffic.parseIp("10.0.0.8").?;
    for (0..20) |_| ctl.tally(ip2, 1, null);
    try std.testing.expectEqual(@as(usize, 0), fw.queue.items.len);
    try std.testing.expect(!ctl.check(ip2));

    // a drain file present at start is the memoized drained state
    var fw2: Firewall = undefined;
    fw2.init(a, io, .{ .remote_fw_url = "http://127.0.0.1:1", .destination_port = 9000, .delegate_spam_blocking = true, .drain_path = drain }, &ctl, null);
    defer fw2.stop();
    try std.testing.expect(fw2.drained.load(.acquire));
}
