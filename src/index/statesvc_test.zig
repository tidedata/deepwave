//! StateService 1.86.1 (cursor.zig, filter.zig, moveparse.zig, state.zig): the parsers, cursors
//! and filters against answers of Mysten's own code (vectors/statesvc-1861.txt, printed by
//! tools/truth/statesvc), and the calls against the unit tests of sui-rpc-api
//! `grpc/v2/state_service/*.rs` and sui-e2e-tests `rpc/v2/state_service`.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const store = @import("store");
const serve = @import("serve");
const index = @import("root.zig");
const cursor = @import("cursor.zig");
const filter = @import("filter.zig");
const moveparse = @import("moveparse.zig");
const state = @import("state.zig");
const window = @import("window.zig");

const testing = std.testing;
const proto = serve.proto;
const Allocator = std.mem.Allocator;

// ------------------------------------------------------------------ vectors

const vectors = @embedFile("vectors/statesvc-1861.txt");

/// The tab-separated fields of the vector lines of `kind` (the kind itself left out).
const Lines = struct {
    kind: []const u8,
    it: std.mem.SplitIterator(u8, .scalar),
    buf: [6][]const u8 = undefined,

    fn of(kind: []const u8) Lines {
        return .{ .kind = kind, .it = std.mem.splitScalar(u8, vectors, '\n') };
    }
    fn next(l: *Lines) ?[]const []const u8 {
        while (l.it.next()) |line| {
            var fields = std.mem.splitScalar(u8, line, '\t');
            if (!std.mem.eql(u8, fields.first(), l.kind)) continue;
            var n: usize = 0;
            while (fields.next()) |f| : (n += 1) l.buf[n] = f;
            return l.buf[0..n];
        }
        return null;
    }
};

fn unhex(a: Allocator, s: []const u8) ![]const u8 {
    const out = try a.alloc(u8, s.len / 2);
    return std.fmt.hexToBytes(out, s);
}

fn addr(n: u8) [32]u8 {
    var x: [32]u8 = @splat(0);
    x[31] = n;
    return x;
}

/// The `TypeFilter` prefix of the truth's `package:`, `module:` or `type:` text.
fn prefixOf(a: Allocator, text: []const u8) !filter.Pattern {
    var parts = std.mem.splitScalar(u8, text, ':');
    const kind = parts.first();
    const body = try unhex(a, parts.next().?);
    if (std.mem.eql(u8, kind, "package")) return .{ .prefix = body };
    if (std.mem.eql(u8, kind, "type")) {
        const t = try bcs.decode(types.StructTag, a, body);
        return .{ .prefix = if (t.type_args.len == 0) body[0 .. body.len - 1] else body, .tag = body };
    }
    const name = parts.next().?;
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, body);
    if (name.len >= 0x80) try out.append(a, @as(u8, @truncate(name.len)) | 0x80);
    try out.append(a, @intCast(if (name.len >= 0x80) name.len >> 7 else name.len));
    try out.appendSlice(a, name);
    return .{ .prefix = out.items };
}

test "addresses, modules, types and patterns parse as Mysten's parsers do, with their error texts" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var p: moveparse.Parser = .{ .arena = a };
    const Kind = enum { address, module, @"struct", type, pattern, name };
    var total: usize = 0;
    inline for (comptime std.enums.values(Kind)) |kind| {
        var lines = Lines.of(@tagName(kind));
        while (lines.next()) |f| {
            total += 1;
            const text = try unhex(a, f[0]);
            errdefer std.debug.print("{s} of {s}\n", .{ @tagName(kind), text });
            const got: moveparse.Error![]const u8 = switch (kind) {
                .address => if (p.address(text)) |x| try a.dupe(u8, &x) else |e| e,
                .module => if (p.moduleId(text)) |x| try std.mem.concat(a, u8, &.{ &x.address, x.module }) else |e| e,
                .@"struct" => if (p.structTag(text)) |x| try bcs.encodeAlloc(types.StructTag, a, &x) else |e| e,
                .type => if (p.typeTag(text)) |x| try bcs.encodeAlloc(types.TypeTag, a, &x) else |e| e,
                .pattern => if (filter.structPattern(&p, text)) |x| x.prefix else |e| e,
                .name => filter.namePrefix(&p, text),
            };
            if (std.mem.eql(u8, f[1], "err")) {
                try testing.expectError(error.Invalid, got);
                try testing.expectEqualStrings(try unhex(a, f[2]), p.err);
                continue;
            }
            const want = switch (kind) {
                .address, .@"struct", .type => try unhex(a, f[2]),
                .module => blk: {
                    const i = std.mem.indexOfScalar(u8, f[2], ':').?;
                    break :blk try std.mem.concat(a, u8, &.{ try unhex(a, f[2][0..i]), f[2][i + 1 ..] });
                },
                .pattern => blk: {
                    const w = try prefixOf(a, f[2]);
                    const tag = (try filter.structPattern(&p, text)).tag;
                    try testing.expectEqual(w.tag == null, tag == null);
                    if (tag) |t| try testing.expectEqualSlices(u8, w.tag.?, t);
                    break :blk w.prefix;
                },
                .name => if (std.mem.startsWith(u8, f[2], "exact:")) try unhex(a, f[2]["exact:".len..]) else try std.mem.concat(a, u8, &.{ &.{7}, (try prefixOf(a, f[2])).prefix }),
            };
            try testing.expectEqualSlices(u8, want, try got);
        }
    }
    try testing.expectEqual(@as(usize, 672), total);
}

fn scopeNamed(name: []const u8) cursor.Scope {
    const eql = std.mem.eql;
    const mismatch = "cursor of another scope";
    if (eql(u8, name, "balances")) return .{ .listing = .balances, .kind = .none, .owner = addr(1), .mismatch = mismatch };
    if (eql(u8, name, "fields")) return .{ .listing = .dynamic_fields, .kind = .none, .owner = addr(3), .mismatch = mismatch };
    if (eql(u8, name, "objects")) return .{ .listing = .objects, .kind = .none, .owner = null, .mismatch = mismatch };
    if (eql(u8, name, "objects-by-owner")) return .{ .listing = .objects, .kind = .object, .owner = addr(2), .mismatch = mismatch };
    if (eql(u8, name, "owned-object")) return .{ .listing = .owned_objects, .kind = .object, .owner = addr(2), .mismatch = mismatch };
    if (eql(u8, name, "owned-shared")) return .{ .listing = .owned_objects, .kind = .shared, .owner = null, .mismatch = mismatch };
    if (eql(u8, name, "owned-immutable")) return .{ .listing = .owned_objects, .kind = .immutable, .owner = null, .mismatch = mismatch };
    return .{ .listing = .owned_objects, .kind = .address, .owner = addr(1), .mismatch = mismatch };
}

test "cursors encode as StateCursor::encode, decode back, and refuse what it refuses" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var v: cursor.Violation = .{};
    var lines = Lines.of("cursor");
    var n: usize = 0;
    while (lines.next()) |f| : (n += 1) {
        errdefer std.debug.print("cursor {s}\n", .{f[0]});
        const want = try unhex(a, f[2]);
        const checkpoint = try std.fmt.parseInt(u64, f[1], 10);
        const c = try cursor.decode("page_token", want, &v);
        const scope = scopeNamed(f[0]);
        try testing.expectEqual(checkpoint, c.checkpoint);
        try testing.expectEqualSlices(u8, want, try cursor.encode(a, &scope, checkpoint, try c.suffix(a)));
        // and only within its own scope
        var others = Lines.of("cursor");
        while (others.next()) |g| {
            const p = cursor.parsePage(a, null, try unhex(a, g[2]), null, null, &scope, &v);
            const same = std.mem.eql(u8, f[0], g[0]) or (std.mem.startsWith(u8, f[0], "owned-address") and std.mem.startsWith(u8, g[0], "owned-address"));
            if (same) _ = try p else {
                try testing.expectError(error.Violation, p);
                try testing.expectEqualStrings("cursor of another scope", v.description);
            }
        }
    }
    try testing.expectEqual(@as(usize, 18), n);
    lines = Lines.of("decode");
    n = 0;
    while (lines.next()) |f| : (n += 1) {
        errdefer std.debug.print("decode {s}\n", .{f[0]});
        const data = if (std.mem.startsWith(u8, f[1], "len:")) blk: {
            const z = try a.alloc(u8, try std.fmt.parseInt(usize, f[1][4..], 10));
            @memset(z, 0);
            break :blk z;
        } else try unhex(a, f[1]);
        const got = cursor.decode("options.after", data, &v);
        if (std.mem.eql(u8, f[2], "ok")) {
            _ = try got;
            continue;
        }
        try testing.expectError(error.Violation, got);
        try expectViolation(a, &v, f[2..]);
    }
    try testing.expectEqual(@as(usize, 36), n);
}

/// `want`: the status code, the google.rpc.Status bytes and the message.
fn expectViolation(a: Allocator, v: *const cursor.Violation, want: []const []const u8) !void {
    try testing.expectEqualStrings("3", want[0]);
    try testing.expectEqualStrings(try unhex(a, want[2]), v.description);
    try testing.expectEqualSlices(u8, try unhex(a, want[1]), try serve.status.badRequest(a, 3, v.field, v.description, if (v.missing) .field_missing else .field_invalid));
}

test "filters select the key ranges of owned_object_ranges and dynamic_field_ranges" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var n: usize = 0;
    for ([_][]const u8{ "ofilter", "ffilter" }) |kind| {
        var lines = Lines.of(kind);
        while (lines.next()) |f| : (n += 1) {
            errdefer std.debug.print("{s} {s}\n", .{ kind, f[0] });
            const body = try unhex(a, f[1]);
            var v: cursor.Violation = .{};
            const got = if (kind[0] == 'o') filter.objectRanges(a, &.{body}, &v) else filter.fieldRanges(a, &.{body}, &v);
            if (std.mem.eql(u8, f[2], "err")) {
                try testing.expectError(error.Violation, got);
                try expectViolation(a, &v, f[3..]);
                continue;
            }
            // the truth's ranges hold the owner's prefix and end where the owner ends
            var owner: [33]u8 = [1]u8{if (std.mem.eql(u8, f[3], "object")) 1 else 0} ++ addr(0x10);
            var want: std.ArrayList(filter.Range) = .empty;
            var it = std.mem.splitScalar(u8, f[4], ',');
            while (it.next()) |r| if (r.len > 0) {
                const i = std.mem.indexOfScalar(u8, r, ':').?;
                const start = try unhex(a, r[0..i]);
                const end = try unhex(a, r[i + 1 ..]);
                try testing.expectEqualSlices(u8, &owner, start[0..33]);
                const own_end = std.mem.startsWith(u8, end, &owner);
                if (!own_end) {
                    owner[32] += 1;
                    defer owner[32] -= 1;
                    try testing.expectEqualSlices(u8, &owner, end);
                }
                try want.append(a, .{ .start = start[33..], .end = if (own_end) end[33..] else null });
            };
            const ranges = try got;
            try testing.expectEqual(want.items.len, ranges.len);
            for (want.items, ranges) |w, g| {
                try testing.expectEqualSlices(u8, w.start, g.start);
                try testing.expectEqual(w.end == null, g.end == null);
                if (w.end) |e| try testing.expectEqualSlices(u8, e, g.end.?);
            }
        }
    }
    try testing.expectEqual(@as(usize, 39), n);
}

// ------------------------------------------------------------------ calls

const Change = index.Index.Change;

/// A store and an index the calls run over. Objects reach the index whether or not the store holds
/// them, as the index of a pruned node does.
const Env = struct {
    arena: std.heap.ArenaAllocator,
    sim: *store.SimIo,
    st: *store.Store,
    ix: index.Index,
    svc: serve.service.Service,
    cfg: store.Config,
    committed: u64 = 0,

    fn init(e: *Env, checkpoints: u64) !void {
        const gpa = testing.allocator;
        e.arena = .init(gpa);
        e.cfg = .{
            .max_live_objects = 1024,
            .max_object_versions = 4096,
            .max_transactions = 1024,
            .max_checkpoints = 1024,
            .max_batch_bytes = 4 << 20,
            .max_batch_objects = 256,
            .max_segments = 64,
            .index_flush_interval = 8,
            .segment_reserve = 8 << 20,
            .seed = 41,
        };
        e.sim = try store.SimIo.init(gpa, 41, .{}, 16 << 20);
        e.st = try store.Store.open(gpa, .{ .sim = e.sim }, &e.cfg);
        e.ix = try index.Index.init(gpa);
        e.ix.retain(.{ .checkpoints = checkpoints });
        e.svc = .{ .gpa = gpa, .store = e.st, .chain_id = @splat(0) };
        e.svc.state = state.hook(&e.ix);
        e.committed = 0;
    }
    fn deinit(e: *Env) void {
        e.svc.deinit();
        e.ix.deinit();
        e.st.deinit();
        e.sim.deinit();
        e.arena.deinit();
    }
    fn a(e: *Env) Allocator {
        return e.arena.allocator();
    }

    /// Puts objects into the store.
    fn keep(e: *Env, objs: []const []const u8) !void {
        e.committed += 1;
        const b = try e.st.begin(e.committed, 0);
        for (objs) |raw| {
            const o = try bcs.decode(types.Object, e.a(), raw);
            const id: [32]u8, const v: u64 = switch (o.data) {
                .Move => |m| .{ m.contents[0..32].*, m.version.@"0" },
                .Package => |p| .{ p.id.@"0".@"0", p.version.@"0" },
            };
            try b.putObject(&id, v, &types.digest.objectDigest(raw), raw);
        }
        try b.checkpoint("summary", "contents");
        try e.st.commit(b);
    }
    /// `TestStateStore::take_snapshot`: the index is at `seq`.
    fn apply(e: *Env, seq: u64, changes: []const Change) !void {
        try e.ix.applyChanges(seq, changes);
    }
    /// Stores `objs` and indexes them at `seq`.
    fn put(e: *Env, seq: u64, objs: []const []const u8) !void {
        try e.keep(objs);
        const cs = try e.a().alloc(Change, objs.len);
        for (cs, objs) |*c, o| c.* = .{ .old = null, .new = o };
        try e.apply(seq, cs);
    }

    const Reply = struct {
        status: serve.h2.Status,
        msg: []const u8,
        details: []const u8,
        frames: []const []const u8,

        fn only(r: *const Reply) ![]const u8 {
            errdefer std.debug.print("{s}\n", .{r.msg});
            try testing.expectEqual(serve.h2.Status.ok, r.status);
            try testing.expectEqual(@as(usize, 1), r.frames.len);
            return r.frames[0];
        }
    };

    fn call(e: *Env, method: []const u8, body: []const u8) !Reply {
        const Sink = struct {
            a: Allocator,
            frames: std.ArrayList([]const u8) = .empty,

            fn write(impl: *anyopaque, _: *const [5]u8, payload: []const u8) anyerror!void {
                const s: *@This() = @ptrCast(@alignCast(impl));
                try s.frames.append(s.a, try s.a.dupe(u8, payload));
            }
            fn cancelled(_: *anyopaque) bool {
                return false;
            }
            const vt: serve.h2.ResponseStream.VTable = .{ .write = write, .cancelled = cancelled };
        };
        var sink: Sink = .{ .a = e.a() };
        var rs: serve.h2.ResponseStream = .{ .gpa = testing.allocator, .impl = &sink, .vt = &Sink.vt };
        defer rs.release();
        const req: serve.h2.Request = .{ .path = try std.mem.concat(e.a(), u8, &.{ serve.service.state_prefix, method }), .authority = "test", .body = body, .stream_id = 1 };
        const st = serve.service.call(&e.svc, &req, &rs);
        return .{ .status = st, .msg = try e.a().dupe(u8, rs.msg), .details = try e.a().dupe(u8, rs.details_bin), .frames = sink.frames.items };
    }

    /// A refusal with an `ErrorInfo` (reader.rs `assert_refusal`, `assert_not_served_here`).
    fn expectRefused(e: *Env, r: *const Reply, code: u8, reason: []const u8, message: []const u8, metadata: []const [2][]const u8) !void {
        try testing.expectEqualStrings(message, r.msg);
        try testing.expectEqual(code, @intFromEnum(r.status));
        try testing.expectEqualSlices(u8, try serve.status.errorInfo(e.a(), code, message, reason, metadata), r.details);
    }
    fn expectBelowFloor(e: *Env, r: *const Reply, floor: u64) !void {
        const f = try std.fmt.allocPrint(e.a(), "{d}", .{floor});
        try e.expectRefused(r, 11, "BELOW_EARLIEST_AVAILABLE", try std.fmt.allocPrint(e.a(), "requested data below earliest available; lowest available checkpoint is {s}", .{f}), &.{.{ "lowestAvailableCheckpoint", f }});
    }
    fn expectInvalid(e: *Env, r: *const Reply, field: []const u8, description: []const u8) !void {
        try testing.expectEqualStrings(description, r.msg);
        try testing.expectEqual(serve.h2.Status.invalid_argument, r.status);
        try testing.expectEqualSlices(u8, try serve.status.badRequest(e.a(), 3, field, description, .field_invalid), r.details);
    }
};

/// Builds request messages.
const B = struct {
    a: Allocator,
    out: std.ArrayList(u8) = .empty,

    fn bytes(b: *B, n: u32, v: []const u8) *B {
        const buf = b.a.alloc(u8, v.len + 32) catch unreachable;
        var w = proto.Writer.init(buf);
        w.bytes(n, v) catch unreachable;
        b.out.appendSlice(b.a, w.bytesWritten()) catch unreachable;
        return b;
    }
    fn uint(b: *B, n: u32, v: u64) *B {
        var buf: [32]u8 = undefined;
        var w = proto.Writer.init(&buf);
        w.uint(n, v) catch unreachable;
        b.out.appendSlice(b.a, w.bytesWritten()) catch unreachable;
        return b;
    }
    fn address(b: *B, n: u32, v: [32]u8) *B {
        return b.bytes(n, std.fmt.allocPrint(b.a, "0x{s}", .{&std.fmt.bytesToHex(v, .lower)}) catch unreachable);
    }
    fn mask(b: *B, n: u32, paths: []const u8) *B {
        var m: B = .{ .a = b.a };
        var it = std.mem.splitScalar(u8, paths, ',');
        while (it.next()) |p| _ = m.bytes(1, p);
        return b.bytes(n, m.out.items);
    }
    const Options = struct { limit: ?u32 = null, after: ?[]const u8 = null, before: ?[]const u8 = null, descending: bool = false };
    fn options(b: *B, n: u32, o: Options) *B {
        var m: B = .{ .a = b.a };
        if (o.limit) |x| _ = m.uint(1, x);
        if (o.after) |x| _ = m.bytes(2, x);
        if (o.before) |x| _ = m.bytes(3, x);
        if (o.descending) _ = m.uint(4, 1);
        return b.bytes(n, m.out.items);
    }
    /// An `ObjectFilter` of one literal.
    fn typeFilter(b: *B, n: u32, object_type: []const u8, negated: bool) *B {
        var t: B = .{ .a = b.a };
        _ = t.bytes(1, object_type);
        var l: B = .{ .a = b.a };
        if (negated) _ = l.uint(1, 1);
        _ = l.bytes(2, t.out.items);
        var term: B = .{ .a = b.a };
        _ = term.bytes(1, l.out.items);
        var f: B = .{ .a = b.a };
        _ = f.bytes(1, term.out.items);
        return b.bytes(n, f.out.items);
    }
    fn done(b: *B) []const u8 {
        return b.out.items;
    }
};

/// The occurrences of length-delimited field `n`, and the last value of a varint field.
fn items(a: Allocator, msg: []const u8, n: u32) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    var r = proto.Reader.init(msg);
    while (try r.next()) |f| if (f.number == n) try out.append(a, try proto.Reader.bytesOf(f));
    return out.items;
}
fn itemOf(msg: []const u8, n: u32) !?[]const u8 {
    var out: ?[]const u8 = null;
    var r = proto.Reader.init(msg);
    while (try r.next()) |f| if (f.number == n) {
        out = try proto.Reader.bytesOf(f);
    };
    return out;
}
fn number(msg: []const u8, n: u32) !?u64 {
    var out: ?u64 = null;
    var r = proto.Reader.init(msg);
    while (try r.next()) |f| if (f.number == n) {
        out = try proto.Reader.varintOf(f);
    };
    return out;
}
fn endReason(msg: []const u8, n: u32) !?cursor.EndReason {
    const end = try itemOf(msg, n) orelse return null;
    return @enumFromInt((try number(end, 1)).?);
}

fn structTag(a: Allocator, s: []const u8) !types.StructTag {
    return index.typeparse.structTag(a, s);
}

/// `make_struct_object`.
fn structObject(a: Allocator, id: [32]u8, version: u64, owner: types.Owner, ty: []const u8, contents: []const u8) ![]const u8 {
    std.debug.assert(std.mem.eql(u8, contents[0..32], &id));
    const o: types.Object = .{
        .data = .{ .Move = .{ .type_ = .{ .@"0" = .{ .Other = try structTag(a, ty) } }, .has_public_transfer = false, .version = .{ .@"0" = version }, .contents = contents } },
        .owner = owner,
        .previous_transaction = .{ .@"0" = .{ .@"0" = @splat(0) } },
        .storage_rebate = 0,
    };
    return bcs.encodeAlloc(types.Object, a, &o);
}
/// `dummy_struct_bytes`.
fn dummy(a: Allocator, id: [32]u8, payload: u64) ![]const u8 {
    return std.mem.concat(a, u8, &.{ &id, std.mem.asBytes(&std.mem.nativeToLittle(u64, payload)) });
}
/// `make_coin_object` of `Coin<0x2::sui::SUI>`, or of `0x2::c::<name>`.
fn coin(a: Allocator, id: [32]u8, version: u64, owner: types.Owner, name: ?[]const u8, value: u64) ![]const u8 {
    const o: types.Object = .{
        .data = .{ .Move = .{
            .type_ = .{ .@"0" = if (name) |n| .{ .Coin = .{ .@"struct" = try structTag(a, try std.mem.concat(a, u8, &.{ "0x2::c::", n })) } } else .GasCoin },
            .has_public_transfer = true,
            .version = .{ .@"0" = version },
            .contents = try dummy(a, id, value),
        } },
        .owner = owner,
        .previous_transaction = .{ .@"0" = .{ .@"0" = @splat(0) } },
        .storage_rebate = 0,
    };
    return bcs.encodeAlloc(types.Object, a, &o);
}
fn ownedBy(x: [32]u8) types.Owner {
    return .{ .AddressOwner = .{ .@"0" = x } };
}
fn childOf(x: [32]u8) types.Owner {
    return .{ .ObjectOwner = .{ .@"0" = x } };
}

/// The ids an answer's objects (or fields) carry, by the last byte.
fn idBytes(a: Allocator, objs: []const []const u8, n: u32) ![]const u8 {
    const out = try a.alloc(u8, objs.len);
    for (out, objs) |*o, m| {
        const s = (try itemOf(m, n)).?;
        o.* = try std.fmt.parseInt(u8, s[s.len - 2 ..], 16);
    }
    return out;
}

const indexed_methods = [_][]const u8{ "GetBalance", "BatchGetBalances", "ListBalances", "ListDynamicFields", "ListOwnedObjects", "ListObjects", "GetCoinInfo" };

test "every method is not served without indexes, before it looks at the request" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    e.svc.state = null;
    for (indexed_methods) |m| {
        const r = try e.call(m, "");
        try e.expectRefused(&r, 12, "NOT_SERVED_HERE", "rpc indexes are disabled", &.{.{ "cause", "no_rpc_indexes" }});
    }
    try testing.expectEqual(serve.h2.Status.unimplemented, (try e.call("ListNothing", "")).status);
    try testing.expectEqualStrings("", (try e.call("ListNothing", "")).msg);
}

const disabled_text = "checkpoint-pinned state reads are disabled on this server";

test "a node that keeps no snapshots refuses every pinned read, after validation, and serves the others" {
    var e: Env = undefined;
    try e.init(0);
    defer e.deinit();
    const a = e.a();
    const alice = addr(0x10);
    try e.put(1, &.{ try coin(a, addr(1), 1, ownedBy(alice), null, 5), try coin(a, addr(2), 1, ownedBy(alice), null, 7) });
    var q: [12]B = @splat(.{ .a = a });
    const pinned = [_]struct { []const u8, []const u8 }{
        .{ "GetBalance", q[0].address(1, alice).bytes(2, "0x2::sui::SUI").uint(3, 1).done() },
        .{ "BatchGetBalances", q[1].bytes(1, q[0].done()).done() },
        .{ "ListBalances", q[2].address(1, alice).uint(5, 1).done() },
        .{ "ListBalances", q[3].address(1, alice).options(4, .{}).done() },
        .{ "ListDynamicFields", q[4].address(1, alice).options(6, .{}).done() },
        .{ "ListOwnedObjects", q[5].address(1, alice).uint(8, 1).done() },
        .{ "ListOwnedObjects", q[6].uint(9, 3).options(7, .{}).done() },
        .{ "ListObjects", "" },
        .{ "ListObjects", q[7].address(5, alice).done() },
    };
    for (pinned) |p| {
        const r = try e.call(p[0], p[1]);
        try e.expectRefused(&r, 12, "NOT_SERVED_HERE", disabled_text, &.{.{ "cause", "disabled_by_config" }});
        try testing.expectEqual(@as(usize, 0), r.frames.len);
    }
    // a bad request is told first
    const bad = try e.call("ListObjects", q[8].uint(6, 1).done());
    try testing.expectEqual(serve.h2.Status.invalid_argument, bad.status);
    // the current state
    const r = try e.call("ListOwnedObjects", q[9].address(1, alice).mask(4, "object_id,balance").done());
    try testing.expectEqualSlices(u8, &.{ 2, 1 }, try idBytes(a, try items(a, try r.only(), 1), 2));
    const b = try e.call("GetBalance", q[10].address(1, alice).bytes(2, "0x2::sui::SUI").done());
    try testing.expectEqual(@as(?u64, 12), try number((try itemOf(try b.only(), 1)).?, 3));
}

test "checkpoints below, in a gap of, and above the retained window" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    const at = struct {
        fn f(x: Allocator, k: ?u64, o: [32]u8) []const u8 {
            var b: B = .{ .a = x };
            _ = b.address(1, o);
            return if (k) |n| b.uint(5, n).done() else b.options(4, .{}).done();
        }
    }.f;
    const objs = struct {
        fn f(x: Allocator, k: ?u64, o: [32]u8) []const u8 {
            var b: B = .{ .a = x };
            _ = b.address(1, o);
            return if (k) |n| b.uint(8, n).done() else b.options(7, .{}).done();
        }
    }.f;
    // an index without a checkpoint
    for ([_]?u64{ 5, null }) |k| {
        const r = try e.call("ListBalances", at(a, k, alice));
        try e.expectRefused(&r, 14, "NOT_READY", "rpc index is empty", &.{.{ "cause", "index_empty" }});
    }
    // snapshots 10 and 11 of a window 7..=11
    try e.put(10, &.{try coin(a, addr(1), 1, ownedBy(alice), null, 5)});
    try e.apply(11, &.{});
    var r = try e.call("ListBalances", at(a, 6, alice));
    try e.expectBelowFloor(&r, 7);
    r = try e.call("ListBalances", at(a, 8, alice));
    try e.expectRefused(&r, 14, "NOT_READY", "checkpoint 8 is within the retained checkpoint range (7..=11) but is not servable on this replica", &.{.{ "cause", "checkpoint_unavailable" }});
    r = try e.call("ListBalances", at(a, 12, alice));
    try e.expectRefused(&r, 11, "ABOVE_LATEST_AVAILABLE", "requested data above latest available; at_checkpoint is 12, and only checkpoints below 12 are available", &.{ .{ "bound", "at_checkpoint" }, .{ "requestedCheckpoint", "12" }, .{ "firstUnavailableCheckpoint", "12" } });
    const scope: cursor.Scope = .{ .listing = .balances, .kind = .none, .owner = alice, .mismatch = "" };
    const far = try cursor.encode(a, &scope, 15, &(.{7} ++ addr(2) ++ "\x03sui\x03SUI\x00".*));
    var b: B = .{ .a = a };
    r = try e.call("ListBalances", b.address(1, alice).options(4, .{ .after = far }).done());
    try e.expectRefused(&r, 11, "ABOVE_LATEST_AVAILABLE", "requested data above latest available; cursor is at checkpoint 15, and only checkpoints below 12 are available", &.{ .{ "bound", "cursor" }, .{ "requestedCheckpoint", "15" }, .{ "firstUnavailableCheckpoint", "12" } });
    _ = try (try e.call("ListBalances", at(a, 10, alice))).only();
    _ = try (try e.call("ListBalances", at(a, null, alice))).only();

    // the object pruning floor (10: checkpoint 11 is the lowest with its objects) bounds only
    // what loads objects
    e.svc.lowest_checkpoint = 12;
    _ = try (try e.call("ListBalances", at(a, 10, alice))).only();
    r = try e.call("ListOwnedObjects", objs(a, 10, alice));
    try e.expectBelowFloor(&r, 11);
    r = try e.call("ListOwnedObjects", objs(a, 8, alice));
    try e.expectBelowFloor(&r, 11);
    e.svc.lowest_checkpoint = 13;
    r = try e.call("ListOwnedObjects", objs(a, null, alice));
    try e.expectRefused(&r, 14, "NOT_READY", "checkpoint 11 fell below the object pruning floor (12)", &.{.{ "cause", "pruning_race" }});
}

test "owner kinds and object_type filter levels" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(0x10);
    const parent = addr(0x20);
    try e.put(1, &.{
        try structObject(a, addr(1), 1, ownedBy(alice), "0x1::mod_a::Foo", try dummy(a, addr(1), 1)),
        try structObject(a, addr(2), 1, .{ .ConsensusAddressOwner = .{ .start_version = .{ .@"0" = 1 }, .owner = .{ .@"0" = alice } } }, "0x1::mod_b::Bar", try dummy(a, addr(2), 2)),
        try structObject(a, addr(3), 1, childOf(parent), "0x1::mod_a::Foo", try dummy(a, addr(3), 3)),
        try structObject(a, addr(4), 1, .{ .Shared = .{ .initial_shared_version = .{ .@"0" = 1 } } }, "0x2::kiosk::Kiosk", try dummy(a, addr(4), 4)),
    });
    var q: [16]B = @splat(.{ .a = a });
    for ([_]struct { []const u8, []const u8 }{
        .{ q[0].address(1, alice).bytes(5, "0x1").options(7, .{}).done(), &.{ 1, 2 } },
        .{ q[1].address(1, alice).bytes(5, "0x1::mod_a").options(7, .{}).done(), &.{1} },
        .{ q[2].address(1, parent).uint(9, 2).bytes(5, "0x1::mod_a::Foo").options(7, .{}).done(), &.{3} },
        .{ q[3].address(1, alice).typeFilter(6, "0x1::mod_a", true).done(), &.{2} },
        .{ q[4].address(1, alice).typeFilter(6, "0x1", true).done(), &.{} },
    }) |c| {
        const r = try e.call("ListOwnedObjects", c[0]);
        try testing.expectEqualSlices(u8, c[1], try idBytes(a, try items(a, try r.only(), 1), 2));
    }
    // shared and immutable objects: not in this index
    for ([_]u64{ 3, 4 }) |kind| {
        var b: B = .{ .a = a };
        const r = try e.call("ListOwnedObjects", b.uint(9, kind).options(7, .{}).done());
        try testing.expectEqual(serve.h2.Status.unimplemented, r.status);
        const name = if (kind == 3) "owner must be unset when owner_kind is SHARED" else "owner must be unset when owner_kind is IMMUTABLE";
        var c: B = .{ .a = a };
        try e.expectInvalid(&try e.call("ListOwnedObjects", c.address(1, alice).uint(9, kind).options(7, .{}).done()), "owner", name);
        var d: B = .{ .a = a };
        try e.expectInvalid(&try e.call("ListOwnedObjects", d.uint(9, kind).done()), "owner_kind", "owner_kind other than ADDRESS requires options or at_checkpoint");
    }
    for ([_]u64{ 0, 5, 99 }) |kind| {
        var b: B = .{ .a = a };
        try e.expectInvalid(&try e.call("ListOwnedObjects", b.address(1, alice).uint(9, kind).options(7, .{}).done()), "owner_kind", "owner_kind must be one of ADDRESS, OBJECT, SHARED, or IMMUTABLE");
    }
    // what is checked first: owner, type, filter, mask, paging
    const broken = "0x2::a::$";
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[5].bytes(1, "zz").bytes(5, broken).done()), "owner", "invalid owner: Unable to parse Address (must be hex string of length 32)");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[6].address(1, alice).bytes(5, broken).typeFilter(6, broken, false).done()), "object_type", "invalid object_type: Invalid datatype: 0x2::a::$. Got error: unrecognized token: $");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[7].address(1, alice).bytes(5, "0x1").typeFilter(6, broken, false).mask(4, "nope").done()), "filter", "set at most one of `object_type` and `filter`");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[8].address(1, alice).typeFilter(6, broken, false).mask(4, "nope").done()), "filter.terms.literals.object_type.object_type", "invalid type `0x2::a::$`: Invalid datatype: 0x2::a::$. Got error: unrecognized token: $");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[9].address(1, alice).mask(4, "nope").uint(2, 1).options(7, .{}).done()), "read_mask", "invalid read_mask path: nope");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[10].address(1, alice).uint(2, 1).options(7, .{}).done()), "page_size", "page_size and options are mutually exclusive");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[11].address(1, alice).bytes(3, "x").options(7, .{}).done()), "page_token", "page_token and options are mutually exclusive");
    try e.expectInvalid(&try e.call("ListOwnedObjects", q[12].address(1, alice).bytes(3, "x").done()), "page_token", "invalid cursor");
}

test "coins by balance, reversed, and the size limit ends a page with ITEM_LIMIT" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(0x10);
    const big = addr(0x11);
    try e.put(1, &.{ try coin(a, addr(1), 1, ownedBy(alice), null, 100), try coin(a, addr(2), 1, ownedBy(alice), null, 500), try coin(a, addr(3), 1, ownedBy(alice), null, 200) });
    for ([_]bool{ false, true }) |back| {
        var b: B = .{ .a = a };
        const r = try e.call("ListOwnedObjects", b.address(1, alice).mask(4, "object_id,balance").options(7, .{ .descending = back }).done());
        const m = try r.only();
        const objs = try items(a, m, 1);
        try testing.expectEqual(@as(usize, 3), objs.len);
        for (objs, if (back) [3]u64{ 100, 200, 500 } else [3]u64{ 500, 200, 100 }) |o, w| try testing.expectEqual(@as(?u64, w), try number(o, 101));
        try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(m, 4)).?);
        try testing.expectEqual(@as(usize, 3), (try items(a, m, 3)).len);
        try testing.expect(try itemOf(m, 2) == null);
    }
    for (10..13) |i| {
        const payload = try a.alloc(u8, 300 * 1024);
        @memset(payload, 0);
        payload[0..32].* = addr(@intCast(i));
        try e.put(i - 8, &.{try structObject(a, addr(@intCast(i)), 1, ownedBy(big), "0x1::big::Blob", payload)});
    }
    var b: B = .{ .a = a };
    const m = try (try e.call("ListOwnedObjects", b.address(1, big).mask(4, "object_id,contents").options(7, .{ .limit = 50 }).done())).only();
    try testing.expectEqual(@as(usize, 2), (try items(a, m, 1)).len);
    try testing.expectEqual(cursor.EndReason.item_limit, (try endReason(m, 4)).?);
}

test "a pinned read loads the version of its checkpoint and refuses a missing one; an unpinned one skips it" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(0x10);
    const v1 = try coin(a, addr(1), 1, ownedBy(alice), null, 50);
    const v2 = try coin(a, addr(1), 2, ownedBy(alice), null, 99);
    try e.keep(&.{v1});
    try e.keep(&.{v2});
    try e.apply(5, &.{.{ .old = null, .new = v1 }});
    try e.apply(6, &.{.{ .old = v1, .new = v2 }});
    var q: [4]B = @splat(.{ .a = a });
    const at5 = q[0].address(1, alice).uint(8, 5).mask(4, "object_id,version,digest,balance").options(7, .{}).done();
    const objs = try items(a, try (try e.call("ListOwnedObjects", at5)).only(), 1);
    try testing.expectEqual(@as(usize, 1), objs.len);
    try testing.expectEqual(@as(?u64, 1), try number(objs[0], 3));
    try testing.expectEqual(@as(?u64, 50), try number(objs[0], 101));

    // another owner whose objects the store never held
    const bob = addr(0x12);
    const gone = try coin(a, addr(9), 1, ownedBy(bob), null, 50);
    try e.apply(7, &.{.{ .old = null, .new = gone }});
    const at7 = q[1].address(1, bob).uint(8, 7).mask(4, "digest").options(7, .{}).done();
    var r = try e.call("ListOwnedObjects", at7);
    try e.expectRefused(&r, 14, "NOT_READY", "indexed object 0x0000000000000000000000000000000000000000000000000000000000000009 at version 1 is missing for checkpoint 7", &.{.{ "cause", "pruning_race" }});
    e.svc.lowest_checkpoint = 9;
    r = try e.call("ListOwnedObjects", at7);
    try e.expectBelowFloor(&r, 8);
    e.svc.lowest_checkpoint = 0;
    const cur = try (try e.call("ListOwnedObjects", q[2].address(1, bob).mask(4, "object_id,version,digest").done())).only();
    try testing.expectEqual(@as(usize, 0), cur.len);
}

/// (the last letter of the coin type, balance) of each entry.
fn balancesOf(a: Allocator, m: []const u8) ![]const struct { u8, u64 } {
    const bs = try items(a, m, 1);
    const out = try a.alloc(struct { u8, u64 }, bs.len);
    for (out, bs) |*o, b| {
        const t = (try itemOf(b, 1)).?;
        o.* = .{ t[t.len - 1], (try number(b, 3)).? };
    }
    return out;
}

test "ListBalances pages by cursor in both directions, pinned to the first page's checkpoint" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const owner = addr(1);
    const start = try coin(a, addr(0xa), 1, ownedBy(owner), "A", 10);
    try e.apply(10, &.{
        .{ .old = null, .new = start },
        .{ .old = null, .new = try coin(a, addr(0xb), 1, ownedBy(owner), "B", 20) },
        .{ .old = null, .new = try coin(a, addr(0xc), 1, ownedBy(owner), "C", 30) },
        .{ .old = null, .new = try coin(a, addr(0xd), 1, ownedBy(owner), "D", 40) },
    });
    const Row = struct { u8, u64 };
    var q: [10]B = @splat(.{ .a = a });
    const p1 = try (try e.call("ListBalances", q[0].address(1, owner).options(4, .{ .limit = 2 }).done())).only();
    try testing.expectEqualSlices(Row, @ptrCast(&[_]Row{ .{ 'A', 10 }, .{ 'B', 20 } }), @ptrCast(try balancesOf(a, p1)));
    try testing.expect(try itemOf(p1, 2) == null);
    try testing.expectEqual(cursor.EndReason.item_limit, (try endReason(p1, 4)).?);
    const c1 = try items(a, p1, 3);
    try testing.expectEqual(@as(usize, 2), c1.len);
    try e.apply(11, &.{
        .{ .old = null, .new = try coin(a, addr(0xe), 1, ownedBy(owner), "C", 900) },
        .{ .old = null, .new = try coin(a, addr(0xf), 1, ownedBy(owner), "E", 50) },
        .{ .old = start, .new = try coin(a, addr(0xa), 2, ownedBy(owner), "A", 1010) },
    });
    const p2 = try (try e.call("ListBalances", q[1].address(1, owner).options(4, .{ .limit = 10, .after = c1[1] }).done())).only();
    try testing.expectEqualSlices(Row, @ptrCast(&[_]Row{ .{ 'C', 30 }, .{ 'D', 40 } }), @ptrCast(try balancesOf(a, p2)));
    try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(p2, 4)).?);
    const c2 = try items(a, p2, 3);

    const desc = try (try e.call("ListBalances", q[2].address(1, owner).uint(5, 10).options(4, .{ .limit = 10, .descending = true }).done())).only();
    try testing.expectEqualSlices(Row, @ptrCast(&[_]Row{ .{ 'D', 40 }, .{ 'C', 30 }, .{ 'B', 20 }, .{ 'A', 10 } }), @ptrCast(try balancesOf(a, desc)));
    try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(desc, 4)).?);
    for ([_]bool{ false, true }) |back| {
        var b: B = .{ .a = a };
        const m = try (try e.call("ListBalances", b.address(1, owner).options(4, .{ .after = c1[0], .before = c2[1], .descending = back }).done())).only();
        const want = [_]Row{ .{ 'B', 20 }, .{ 'C', 30 } };
        const got = try balancesOf(a, m);
        try testing.expectEqual(@as(usize, 2), got.len);
        for (got, 0..) |g, i| try testing.expectEqual(want[if (back) 1 - i else i][0], g[0]);
        try testing.expectEqual(cursor.EndReason.cursor_bound, (try endReason(m, 4)).?);
    }
    try e.expectInvalid(&try e.call("ListBalances", q[3].address(1, owner).uint(2, 1).options(4, .{}).done()), "page_size", "page_size and options are mutually exclusive");
    try e.expectInvalid(&try e.call("ListBalances", q[4].address(1, owner).bytes(3, c1[0]).options(4, .{}).done()), "page_token", "page_token and options are mutually exclusive");
    try e.expectInvalid(&try e.call("ListBalances", q[5].address(1, addr(2)).options(4, .{ .after = c1[0] }).done()), "options.after", "cursor does not match this ListBalances owner");

    // page tokens: bare BCS of the next row unpinned, a cursor of the last row pinned
    const l1 = try (try e.call("ListBalances", q[6].address(1, owner).uint(2, 4).done())).only();
    const legacy = (try itemOf(l1, 2)).?;
    try testing.expectEqualSlices(u8, &(owner ++ addr(2) ++ "\x01c\x01E\x00".*), legacy);
    try testing.expect(try itemOf(l1, 4) == null and try itemOf(l1, 3) == null);
    const l2 = try (try e.call("ListBalances", q[7].address(1, owner).bytes(3, legacy).done())).only();
    try testing.expectEqualSlices(Row, @ptrCast(&[_]Row{.{ 'E', 50 }}), @ptrCast(try balancesOf(a, l2)));
    const t1 = try (try e.call("ListBalances", q[8].address(1, owner).uint(2, 1).uint(5, 10).done())).only();
    const pinned = (try itemOf(t1, 2)).?;
    try testing.expectEqualSlices(u8, c1[0], pinned);
    const t2 = try (try e.call("ListBalances", q[9].address(1, owner).bytes(3, pinned).done())).only();
    try testing.expectEqualSlices(Row, @ptrCast(&[_]Row{ .{ 'B', 20 }, .{ 'C', 30 }, .{ 'D', 40 } }), @ptrCast(try balancesOf(a, t2)));
    var b: B = .{ .a = a };
    try e.expectInvalid(&try e.call("ListBalances", b.address(1, owner).bytes(3, pinned).uint(5, 11).done()), "page_token", "page_token checkpoint 10 does not match at_checkpoint 11");
    var d: B = .{ .a = a };
    try e.expectInvalid(&try e.call("ListBalances", d.address(1, owner).bytes(3, legacy).uint(5, 11).done()), "page_token", "legacy page_token cannot be combined with at_checkpoint");
}

test "ListBalances skips rows that sum to zero across pages" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const owner = addr(1);
    const b1 = try coin(a, addr(0xb), 1, ownedBy(owner), "B", 50);
    const d1 = try coin(a, addr(0xd), 1, ownedBy(owner), "D", 10);
    try e.apply(9, &.{
        .{ .old = null, .new = try coin(a, addr(0xa), 1, ownedBy(owner), "A", 100) },
        .{ .old = null, .new = b1 },
        .{ .old = null, .new = try coin(a, addr(0xc), 1, ownedBy(owner), "C", 200) },
        .{ .old = null, .new = d1 },
    });
    try e.apply(10, &.{ .{ .old = b1, .new = null }, .{ .old = d1, .new = null } });
    const want = [_]struct { back: bool, types: []const u8 }{ .{ .back = false, .types = "AC" }, .{ .back = true, .types = "CA" } };
    for (want) |w| {
        var at: ?[]const u8 = null;
        for (w.types, 0..) |t, i| {
            var b: B = .{ .a = a };
            const m = try (try e.call("ListBalances", b.address(1, owner).options(4, .{ .limit = 1, .descending = w.back, .after = if (w.back) null else at, .before = if (w.back) at else null }).done())).only();
            const got = try balancesOf(a, m);
            errdefer std.debug.print("page {d}\n", .{i});
            try testing.expectEqual(@as(usize, 1), got.len);
            try testing.expectEqual(t, got[0][0]);
            try testing.expectEqual(cursor.EndReason.item_limit, (try endReason(m, 4)).?);
            at = (try items(a, m, 3))[0];
        }
        var b: B = .{ .a = a };
        const m = try (try e.call("ListBalances", b.address(1, owner).options(4, .{ .limit = 1, .descending = w.back, .after = if (w.back) null else at, .before = if (w.back) at else null }).done())).only();
        try testing.expectEqual(@as(usize, 0), (try items(a, m, 1)).len);
        try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(m, 4)).?);
    }
    // page_size 1: B is skipped and D gives no token
    for ([_]?u64{ null, 10 }) |k| {
        var b: B = .{ .a = a };
        _ = b.address(1, owner).uint(2, 1);
        if (k) |n| _ = b.uint(5, n);
        const m1 = try (try e.call("ListBalances", b.done())).only();
        try testing.expectEqual(@as(u8, 'A'), (try balancesOf(a, m1))[0][0]);
        var c: B = .{ .a = a };
        const m2 = try (try e.call("ListBalances", c.address(1, owner).uint(2, 1).bytes(3, (try itemOf(m1, 2)).?).done())).only();
        try testing.expectEqual(@as(u8, 'C'), (try balancesOf(a, m2))[0][0]);
        try testing.expect(try itemOf(m2, 2) == null);
    }
}

test "GetBalance at a checkpoint, and BatchGetBalances of several" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const owner = addr(1);
    const v1 = try coin(a, addr(0xa), 1, ownedBy(owner), "A", 100);
    try e.apply(10, &.{.{ .old = null, .new = v1 }});
    try e.apply(11, &.{.{ .old = v1, .new = try coin(a, addr(0xa), 2, ownedBy(owner), "A", 750) }});
    const one = struct {
        fn f(x: Allocator, o: ?[32]u8, t: []const u8, k: ?u64) []const u8 {
            var b: B = .{ .a = x };
            if (o) |y| _ = b.address(1, y);
            _ = b.bytes(2, t);
            if (k) |n| _ = b.uint(3, n);
            return b.done();
        }
    }.f;
    for ([_]?u64{ 10, 11, null }, [_]u64{ 100, 750, 750 }) |k, w| {
        const m = try (try e.call("GetBalance", one(a, owner, "0x2::c::A", k))).only();
        try testing.expectEqual(@as(?u64, w), try number((try itemOf(m, 1)).?, 3));
    }
    const batch = struct {
        fn f(x: Allocator, qs: []const []const u8) []const u8 {
            var b: B = .{ .a = x };
            for (qs) |q| _ = b.bytes(1, q);
            return b.done();
        }
    }.f;
    const m = try (try e.call("BatchGetBalances", batch(a, &.{ one(a, owner, "0x2::c::A", 10), one(a, owner, "0x2::c::A", 11), one(a, owner, "0x2::c::Z", 10), one(a, owner, "0x2::c::A", null) }))).only();
    const got = try balancesOf(a, m);
    try testing.expectEqual(@as(usize, 4), got.len);
    for (got, [_]u64{ 100, 750, 0, 750 }) |g, w| try testing.expectEqual(w, g[1]);
    // an empty batch
    try testing.expectEqual(@as(usize, 0), (try (try e.call("BatchGetBalances", "")).only()).len);
    // one bad item, or one checkpoint that is not served, fails the batch
    const bad = try e.call("BatchGetBalances", batch(a, &.{ one(a, owner, "0x2::c::A", 99), one(a, owner, "bad", 10) }));
    try e.expectInvalid(&bad, "requests[1].coin_type", "invalid coin_type: unable to parse type \"bad\"");
    const none = try e.call("BatchGetBalances", batch(a, &.{one(a, null, "0x2::c::A", 10)}));
    try testing.expectEqualSlices(u8, try serve.status.badRequest(a, 3, "requests[0].owner", "missing owner", .field_missing), none.details);
    const above = try e.call("BatchGetBalances", batch(a, &.{ one(a, owner, "0x2::c::A", 10), one(a, owner, "0x2::c::A", 99) }));
    try testing.expectEqual(serve.h2.Status.out_of_range, above.status);
    const many = try a.alloc([]const u8, 1001);
    @memset(many, one(a, owner, "0x2::c::A", null));
    _ = try (try e.call("BatchGetBalances", batch(a, many[0..1000]))).only();
    try e.expectInvalid(&try e.call("BatchGetBalances", batch(a, many)), "requests", "number of batch requests exceeds limit of 1000");
}

test "BatchGetBalances: checkpoints that left the window fail the batch" {
    var e: Env = undefined;
    try e.init(2);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    for ([_]u64{ 10, 25, 30, 40 }, 1..) |n, i| try e.apply(i, &.{.{ .old = null, .new = try coin(a, addr(@intCast(i)), 1, ownedBy(alice), null, n) }});
    // the index is at 4: 3 and 4 are retained
    for ([_]u64{ 2, 5 }) |k| {
        var b: B = .{ .a = a };
        for ([_]u64{ 3, k }) |n| {
            var r: B = .{ .a = a };
            _ = b.bytes(1, r.address(1, alice).bytes(2, "0x2::sui::SUI").uint(3, n).done());
        }
        const r = try e.call("BatchGetBalances", b.done());
        if (k == 2) try e.expectBelowFloor(&r, 3) else try e.expectRefused(&r, 11, "ABOVE_LATEST_AVAILABLE", "requested data above latest available; at_checkpoint is 5, and only checkpoints below 5 are available", &.{ .{ "bound", "at_checkpoint" }, .{ "requestedCheckpoint", "5" }, .{ "firstUnavailableCheckpoint", "5" } });
    }
}

/// The package 0x2 with the modules a dynamic field's layout needs.
fn fieldPackage(a: Allocator) ![]const u8 {
    const Entry = @FieldType(types.MovePackage, "module_map").Entry;
    const origins = [_]types.TypeOrigin{
        .{ .module_name = .{ .@"0" = "object" }, .datatype_name = .{ .@"0" = "ID" }, .package = .{ .@"0" = .{ .@"0" = addr(2) } } },
        .{ .module_name = .{ .@"0" = "object" }, .datatype_name = .{ .@"0" = "UID" }, .package = .{ .@"0" = .{ .@"0" = addr(2) } } },
        .{ .module_name = .{ .@"0" = "dynamic_field" }, .datatype_name = .{ .@"0" = "Field" }, .package = .{ .@"0" = .{ .@"0" = addr(2) } } },
        .{ .module_name = .{ .@"0" = "dynamic_object_field" }, .datatype_name = .{ .@"0" = "Wrapper" }, .package = .{ .@"0" = .{ .@"0" = addr(2) } } },
    };
    var entries: [3]Entry = undefined;
    var rest: []const u8 = @embedFile("vectors/dynamic-field-modules.bin");
    for (&entries) |*x| {
        const n = rest[0];
        const len = std.mem.readInt(u32, rest[1 + n ..][0..4], .little);
        x.* = .{ .key = .{ .@"0" = rest[1..][0..n] }, .value = rest[5 + n ..][0..len] };
        rest = rest[5 + n + len ..];
    }
    std.mem.sort(Entry, &entries, {}, struct {
        fn f(_: void, x: Entry, y: Entry) bool {
            return x.key.@"0".len < y.key.@"0".len; // by their BCS
        }
    }.f);
    const o: types.Object = .{
        .data = .{ .Package = .{ .id = .{ .@"0" = .{ .@"0" = addr(2) } }, .version = .{ .@"0" = 1 }, .module_map = .{ .entries = &entries }, .type_origin_table = &origins, .linkage_table = .{ .entries = &.{} } } },
        .owner = .Immutable,
        .previous_transaction = .{ .@"0" = .{ .@"0" = @splat(0) } },
        .storage_rebate = 0,
    };
    return bcs.encodeAlloc(types.Object, a, &o);
}

/// `make_dynamic_field_u64`, `make_dynamic_object_field_u64`.
fn inlineField(a: Allocator, parent: [32]u8, id: [32]u8, version: u64, name: u64, value: u64) ![]const u8 {
    const c = try std.mem.concat(a, u8, &.{ &id, std.mem.asBytes(&std.mem.nativeToLittle(u64, name)), std.mem.asBytes(&std.mem.nativeToLittle(u64, value)) });
    return structObject(a, id, version, childOf(parent), "0x2::dynamic_field::Field<u64, u64>", c);
}
fn objectField(a: Allocator, parent: [32]u8, id: [32]u8, version: u64, name: u64, child: [32]u8) ![]const u8 {
    const c = try std.mem.concat(a, u8, &.{ &id, std.mem.asBytes(&std.mem.nativeToLittle(u64, name)), &child });
    return structObject(a, id, version, childOf(parent), "0x2::dynamic_field::Field<0x2::dynamic_object_field::Wrapper<u64>, 0x2::object::ID>", c);
}

test "dynamic fields at a checkpoint: the field's and the child's versions of it" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const parent = addr(0xaa);
    const widget = "0x9::item::Widget";
    const f1 = try inlineField(a, parent, addr(1), 1, 7, 111);
    const o1 = try objectField(a, parent, addr(0x12), 1, 8, addr(3));
    const c1 = try structObject(a, addr(3), 1, childOf(addr(0x12)), widget, try dummy(a, addr(3), 222));
    const f2 = try inlineField(a, parent, addr(1), 2, 7, 999);
    const o2 = try objectField(a, parent, addr(0x12), 2, 8, addr(3));
    const c2 = try structObject(a, addr(3), 2, childOf(addr(0x12)), widget, try dummy(a, addr(3), 888));
    try e.keep(&.{ try fieldPackage(a), f1, o1, c1 });
    try e.keep(&.{ f2, o2, c2 });
    try e.apply(10, &.{ .{ .old = null, .new = f1 }, .{ .old = null, .new = o1 }, .{ .old = null, .new = c1 } });
    try e.apply(11, &.{ .{ .old = f1, .new = f2 }, .{ .old = o1, .new = o2 }, .{ .old = c1, .new = c2 } });
    const mask = "kind,parent,field_id,name,value,value_type,child_id,field_object.version,child_object.version,child_object.contents";
    var first_ids: [2]u8 = undefined;
    for ([_]?u64{ 10, 11, null }, [_]u64{ 1, 2, 2 }, [_]u64{ 111, 999, 999 }, [_]u64{ 222, 888, 888 }) |k, version, inline_value, payload| {
        var b: B = .{ .a = a };
        _ = b.address(1, parent).mask(4, mask);
        if (k) |n| _ = b.uint(7, n).options(6, .{});
        const m = try (try e.call("ListDynamicFields", b.done())).only();
        const fs = try items(a, m, 1);
        try testing.expectEqual(@as(usize, 2), fs.len);
        if (k != null) {
            try testing.expectEqual(@as(usize, 2), (try items(a, m, 3)).len);
            try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(m, 4)).?);
        }
        @memcpy(&first_ids, try idBytes(a, fs, 3));
        for (fs) |f| {
            try testing.expectEqual(@as(?u64, version), try number((try itemOf(f, 4)).?, 3));
            if ((try number(f, 1)).? == 1) {
                try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u64, inline_value)), (try itemOf((try itemOf(f, 6)).?, 2)).?);
                continue;
            }
            const child = (try itemOf(f, 9)).?;
            try testing.expectEqual(@as(?u64, version), try number(child, 3));
            try testing.expectEqualSlices(u8, try dummy(a, addr(3), payload), (try itemOf((try itemOf(child, 8)).?, 2)).?);
            try testing.expect(std.mem.endsWith(u8, (try itemOf(f, 7)).?, "9::item::Widget"));
        }
    }
    var q: [6]B = @splat(.{ .a = a });
    const desc = try (try e.call("ListDynamicFields", q[0].address(1, parent).uint(7, 10).options(6, .{ .descending = true }).done())).only();
    const back = try idBytes(a, try items(a, desc, 1), 3);
    try testing.expectEqualSlices(u8, &.{ first_ids[1], first_ids[0] }, back);
    // filters: by name type (inline and object fields), object fields only
    for ([_]struct { []const u8, []const u8 }{
        .{ &(.{ 0x12, 5, 0x0a, 3 } ++ "u64".*), &first_ids },
        .{ &.{ 0x1a, 0 }, &.{0x12} },
        .{ &.{ 0x08, 1, 0x1a, 0 }, &.{1} },
        .{ &(.{ 0x12, 4, 0x0a, 2 } ++ "u8".*), &.{} },
    }) |c| {
        var lit: B = .{ .a = a };
        _ = lit.bytes(1, c[0]);
        var term: B = .{ .a = a };
        _ = term.bytes(1, lit.done());
        var b: B = .{ .a = a };
        const m = try (try e.call("ListDynamicFields", b.address(1, parent).bytes(5, term.done()).done())).only();
        try testing.expectEqualSlices(u8, c[1], try idBytes(a, try items(a, m, 1), 3));
    }
    // a cursor of the parent's owned objects is another listing's
    const scope: cursor.Scope = .{ .listing = .owned_objects, .kind = .object, .owner = parent, .mismatch = "" };
    const u64_field = try bcs.encodeAlloc(types.StructTag, a, &try structTag(a, "0x2::dynamic_field::Field<u64, u64>"));
    const other = try cursor.encode(a, &scope, 10, try index.ownerSuffix(a, u64_field, null, &addr(1)));
    try e.expectInvalid(&try e.call("ListDynamicFields", q[1].address(1, parent).options(6, .{ .after = other }).done()), "options.after", "cursor does not match this ListDynamicFields parent");
}

test "a pinned dynamic-field listing refuses a missing field or child; an unpinned one skips it" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const widget = "0x9::item::Widget";
    const gone = addr(0xab);
    const parent = addr(0xaa);
    const o1 = try objectField(a, parent, addr(0x12), 1, 8, addr(3));
    const c1 = try structObject(a, addr(3), 1, childOf(addr(0x12)), widget, try dummy(a, addr(3), 42));
    // `parent`: the store lacks the child; `gone`: it lacks the field; 0xac: the index lacks the child
    const o2 = try objectField(a, gone, addr(4), 1, 8, addr(5));
    const o3 = try objectField(a, addr(0xac), addr(6), 1, 8, addr(7));
    try e.keep(&.{ try fieldPackage(a), o1, o3 });
    try e.apply(1, &.{ .{ .old = null, .new = o1 }, .{ .old = null, .new = c1 }, .{ .old = null, .new = o2 }, .{ .old = null, .new = o3 } });
    const ask = struct {
        fn f(x: Allocator, p: [32]u8, k: ?u64, mask: []const u8) []const u8 {
            var b: B = .{ .a = x };
            _ = b.address(1, p).mask(4, mask);
            if (k) |n| _ = b.uint(7, n);
            return b.done();
        }
    }.f;
    const vt = try items(a, try (try e.call("ListDynamicFields", ask(a, parent, 1, "kind,value_type"))).only(), 1);
    try testing.expectEqual(@as(usize, 1), vt.len);
    try testing.expectEqualStrings("0x0000000000000000000000000000000000000000000000000000000000000009::item::Widget", (try itemOf(vt[0], 7)).?);
    var r = try e.call("ListDynamicFields", ask(a, parent, 1, "kind,child_object.version"));
    try e.expectRefused(&r, 14, "NOT_READY", "indexed object 0x0000000000000000000000000000000000000000000000000000000000000003 at version 1 is missing for checkpoint 1", &.{.{ "cause", "pruning_race" }});
    r = try e.call("ListDynamicFields", ask(a, gone, 1, "value"));
    try e.expectRefused(&r, 14, "NOT_READY", "indexed object 0x0000000000000000000000000000000000000000000000000000000000000004 at version 1 is missing for checkpoint 1", &.{.{ "cause", "pruning_race" }});
    r = try e.call("ListDynamicFields", ask(a, addr(0xac), 1, "value_type"));
    try testing.expectEqual(serve.h2.Status.internal, r.status);
    try testing.expectEqualStrings("missing dynamic object field child 0x0000000000000000000000000000000000000000000000000000000000000007 under field 0x0000000000000000000000000000000000000000000000000000000000000006 at checkpoint 1", r.msg);
    for ([_][32]u8{ gone, parent }) |p| {
        const m = try (try e.call("ListDynamicFields", ask(a, p, null, "kind,field_object.version,child_object.version"))).only();
        try testing.expectEqual(@as(usize, 0), m.len);
    }
}

test "a field listing pages past coins the parent owns" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const parent = addr(0xbb);
    try e.put(1, &.{ try coin(a, addr(0x10), 1, childOf(parent), null, 500), try coin(a, addr(0x11), 1, childOf(parent), null, 100) });
    var seen: std.ArrayList(u8) = .empty;
    var after: ?[]const u8 = null;
    for (0..5) |_| {
        var b: B = .{ .a = a };
        const m = try (try e.call("ListDynamicFields", b.address(1, parent).uint(7, 1).options(6, .{ .limit = 1, .after = after }).done())).only();
        try seen.appendSlice(a, try idBytes(a, try items(a, m, 1), 3));
        if ((try endReason(m, 4)).? != .item_limit) break;
        after = (try items(a, m, 3))[0];
    }
    try testing.expectEqualSlices(u8, &.{ 0x10, 0x11 }, seen.items);
}

test "ListObjects streams an owner's objects with a cursor each and ends once" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    const bob = addr(2);
    const parent = addr(20);
    const small = try coin(a, addr(1), 1, ownedBy(alice), null, 100);
    const rest = [_][]const u8{
        try coin(a, addr(2), 1, .{ .ConsensusAddressOwner = .{ .start_version = .{ .@"0" = 1 }, .owner = .{ .@"0" = alice } } }, null, 500),
        try structObject(a, addr(3), 1, ownedBy(alice), "0x3::nft::Nft", try dummy(a, addr(3), 3)),
        try coin(a, addr(4), 1, ownedBy(bob), null, 999),
        try structObject(a, addr(5), 1, childOf(parent), "0x4::child::Child", try dummy(a, addr(5), 5)),
    };
    try e.keep(&rest);
    // the store lacks `small`: a mask the index answers does not load it
    var cs: [5]Change = undefined;
    cs[0] = .{ .old = null, .new = small };
    for (cs[1..], rest) |*c, o| c.* = .{ .old = null, .new = o };
    try e.apply(10, &cs);
    var q: [10]B = @splat(.{ .a = a });
    const all = try e.call("ListObjects", q[0].address(5, alice).uint(4, 10).mask(2, "object_id,version,object_type,balance").done());
    try testing.expectEqual(serve.h2.Status.ok, all.status);
    try testing.expectEqual(@as(usize, 4), all.frames.len);
    for (all.frames[0..3], [_]u8{ 2, 1, 3 }, [_]?u64{ 500, 100, null }) |f, id, bal| {
        const o = (try itemOf(f, 1)).?;
        try testing.expectEqualSlices(u8, &.{id}, try idBytes(a, &.{o}, 2));
        try testing.expectEqual(bal, try number(o, 101));
        try testing.expect(try itemOf(f, 2) != null and try itemOf(f, 3) == null);
    }
    try testing.expectEqualSlices(u8, &.{ 0x1a, 2, 8, 3 }, all.frames[3]); // end CHECKPOINT_BOUND alone

    const p1 = try e.call("ListObjects", q[1].address(5, alice).uint(6, 1).uint(4, 10).options(3, .{ .limit = 2, .descending = true }).done());
    try testing.expectEqual(@as(usize, 2), p1.frames.len);
    for (p1.frames, [_]u8{ 3, 1 }) |f, id| try testing.expectEqualSlices(u8, &.{id}, try idBytes(a, try items(a, f, 1), 2));
    try testing.expect(try itemOf(p1.frames[0], 3) == null);
    try testing.expectEqual(cursor.EndReason.item_limit, (try endReason(p1.frames[1], 3)).?);
    const p2 = try e.call("ListObjects", q[2].address(5, alice).options(3, .{ .descending = true, .before = (try itemOf(p1.frames[1], 2)).? }).done());
    try testing.expectEqual(@as(usize, 2), p2.frames.len);
    try testing.expectEqualSlices(u8, &.{2}, try idBytes(a, try items(a, p2.frames[0], 1), 2));
    const kid = try e.call("ListObjects", q[3].address(5, parent).uint(6, 2).done());
    try testing.expectEqualSlices(u8, &.{5}, try idBytes(a, try items(a, kid.frames[0], 1), 2));
    const none = try e.call("ListObjects", q[4].address(5, alice).options(3, .{ .after = (try itemOf(all.frames[0], 2)).?, .before = (try itemOf(all.frames[1], 2)).? }).done());
    try testing.expectEqual(@as(usize, 1), none.frames.len);
    try testing.expectEqual(cursor.EndReason.cursor_bound, (try endReason(none.frames[0], 3)).?);

    // a missing object fails the stream, and no frame of its chunk is sent
    const gone = try e.call("ListObjects", q[5].address(5, alice).mask(2, "object_id,contents").done());
    try testing.expectEqual(@as(usize, 0), gone.frames.len);
    try testing.expectEqualStrings("indexed object 0x0000000000000000000000000000000000000000000000000000000000000001 at version 1 is missing for checkpoint 10", gone.msg);

    // owner rules, cursor scopes
    const third = "owner_kind must be one of ADDRESS, OBJECT, SHARED, or IMMUTABLE";
    const Case = struct { ?u64, ?[]const u8 };
    const hex = "0x1";
    for ([_]Case{ .{ 1, null }, .{ 2, null }, .{ 3, hex }, .{ 4, hex }, .{ 5, hex }, .{ 0, null }, .{ null, "not-an-address" } }) |c| {
        var b: B = .{ .a = a };
        if (c[1]) |o| _ = b.bytes(5, o);
        if (c[0]) |k| _ = b.uint(6, k);
        const r = try e.call("ListObjects", b.uint(4, 10).done());
        try testing.expectEqual(serve.h2.Status.invalid_argument, r.status);
        if (c[0] == 5 or c[0] == 0) try testing.expectEqualStrings(third, r.msg);
    }
    const alice_cursor = (try itemOf(all.frames[0], 2)).?;
    const listed: cursor.Scope = .{ .listing = .owned_objects, .kind = .address, .owner = alice, .mismatch = "" };
    var v: cursor.Violation = .{};
    const suffix = try (try cursor.decode("", alice_cursor, &v)).suffix(a);
    const unscoped: cursor.Scope = .{ .listing = .objects, .kind = .none, .owner = null, .mismatch = "" };
    const other = "cursor does not match this ListObjects owner";
    try e.expectInvalid(&try e.call("ListObjects", q[6].options(3, .{ .after = alice_cursor }).done()), "options.after", "cursor does not match ListObjects");
    try e.expectInvalid(&try e.call("ListObjects", q[7].address(5, bob).options(3, .{ .after = alice_cursor }).done()), "options.after", other);
    try e.expectInvalid(&try e.call("ListObjects", q[8].address(5, alice).options(3, .{ .after = try cursor.encode(a, &listed, 10, suffix) }).done()), "options.after", other);
    try e.expectInvalid(&try e.call("ListObjects", q[9].address(5, alice).options(3, .{ .after = try cursor.encodeParts(a, &unscoped, 10, suffix[0 .. suffix.len - 41], null, &addr(2)) }).done()), "options.after", other);
}

test "ListObjects streams past its 64-row chunks in both directions" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    var cs: [130]Change = undefined;
    // coins of one balance on both sides of row 64
    for (&cs, 1..) |*c, i| c.* = .{ .old = null, .new = try coin(a, addr(@intCast(i)), 1, ownedBy(alice), null, if (i <= 60) 1000 else if (i <= 70) 500 else 100) };
    try e.apply(1, &cs);
    var b: B = .{ .a = a };
    const up = try e.call("ListObjects", b.address(5, alice).uint(4, 1).options(3, .{ .limit = 1000 }).done());
    try testing.expectEqual(@as(usize, 131), up.frames.len);
    for (up.frames[0..130], 1..) |f, i| {
        try testing.expectEqualSlices(u8, &.{@intCast(i)}, try idBytes(a, try items(a, f, 1), 2));
        try testing.expect(try itemOf(f, 3) == null);
    }
    try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(up.frames[130], 3)).?);
    var c: B = .{ .a = a };
    const down = try e.call("ListObjects", c.address(5, alice).uint(4, 1).options(3, .{ .limit = 128, .descending = true }).done());
    try testing.expectEqual(@as(usize, 128), down.frames.len);
    for (down.frames, 0..) |f, i| try testing.expectEqualSlices(u8, &.{@intCast(130 - i)}, try idBytes(a, try items(a, f, 1), 2));
    for (down.frames[0..127]) |f| try testing.expect(try itemOf(f, 3) == null);
    try testing.expectEqual(cursor.EndReason.item_limit, (try endReason(down.frames[127], 3)).?);
}

/// The most bytes held at once of those asked for through it.
const Peak = struct {
    held: usize = 0,
    most: usize = 0,

    fn allocator(p: *Peak) Allocator {
        return .{ .ptr = p, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn change(p: *Peak, old: usize, new: usize) void {
        p.held = p.held - old + new;
        p.most = @max(p.most, p.held);
    }
    fn alloc(x: *anyopaque, n: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(x));
        const m = testing.allocator.rawAlloc(n, al, ra) orelse return null;
        p.change(0, n);
        return m;
    }
    fn resize(x: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
        const p: *Peak = @ptrCast(@alignCast(x));
        if (!testing.allocator.rawResize(m, al, n, ra)) return false;
        p.change(m.len, n);
        return true;
    }
    fn remap(x: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const p: *Peak = @ptrCast(@alignCast(x));
        const q = testing.allocator.rawRemap(m, al, n, ra) orelse return null;
        p.change(m.len, n);
        return q;
    }
    fn free(x: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
        const p: *Peak = @ptrCast(@alignCast(x));
        testing.allocator.rawFree(m, al, ra);
        p.change(m.len, 0);
    }
};

test "a pinned dynamic-field listing does not keep the scans of its child lookups" {
    var e: Env = undefined;
    try e.init(1000);
    defer e.deinit();
    const a = e.a();
    const parent = addr(0xaa);
    var objs: std.ArrayList([]const u8) = .empty;
    for (0..200) |i| {
        var f = addr(0x11);
        f[0] = @intCast(i);
        var k = addr(0x12);
        k[0] = @intCast(i);
        try objs.append(a, try objectField(a, parent, f, 1, i, k));
        try objs.append(a, try structObject(a, k, 1, childOf(f), "0x9::item::Widget", try dummy(a, k, i)));
    }
    try e.keep(&.{try fieldPackage(a)});
    try e.keep(objs.items[0..200]);
    try e.keep(objs.items[200..]);
    const cs = try a.alloc(Change, objs.items.len);
    for (cs, objs.items) |*c, o| c.* = .{ .old = null, .new = o };
    try e.apply(1, cs);
    for (2..600) |i| try e.apply(i, &.{.{ .old = null, .new = try coin(a, addr(9), i, ownedBy(addr(8)), null, i) }});
    var peak: Peak = .{};
    e.svc.gpa = peak.allocator();
    defer e.svc.gpa = testing.allocator;
    var b: B = .{ .a = a };
    const m = try (try e.call("ListDynamicFields", b.address(1, parent).mask(4, "value_type").uint(7, 1).options(6, .{ .limit = 200 }).done())).only();
    try testing.expectEqual(@as(usize, 200), (try items(a, m, 1)).len);
    try testing.expect(peak.most < 1 << 20);
}

test "BatchGetBalances lets go of the index between its items and keeps no scan" {
    var e: Env = undefined;
    try e.init(1000);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    for (1..600) |i| try e.apply(i, &.{.{ .old = null, .new = try coin(a, addr(9), i, ownedBy(alice), null, 1) }});
    var b: B = .{ .a = a };
    for (0..1000) |i| {
        var r: B = .{ .a = a };
        _ = b.bytes(1, r.address(1, alice).bytes(2, "0x2::sui::SUI").uint(3, 1 + i % 2).done());
    }
    var peak: Peak = .{};
    e.svc.gpa = peak.allocator();
    defer e.svc.gpa = testing.allocator;
    const Free = struct {
        var times: usize = 0;
        fn check(ix: *index.Index) void {
            testing.expect(ix.lock.tryLock()) catch unreachable;
            ix.lock.unlock();
            times += 1;
        }
    };
    Free.times = 0;
    state.test_on_row = Free.check;
    defer state.test_on_row = null;
    const got = try balancesOf(a, try (try e.call("BatchGetBalances", b.done())).only());
    try testing.expectEqual(@as(usize, 1000), got.len);
    for (got, 0..) |g, i| try testing.expectEqual(1 + i % 2, g[1]);
    for (&e.ix.window.pins) |*p| try testing.expectEqual(@as(u64, std.math.maxInt(u64)), p.load(.monotonic));
    try testing.expect(peak.most < 3 << 20);
    try testing.expect(Free.times >= 1000 / 64);
}

test "a pinned listing over an owner that was busy since lets go of the lock on the way" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    const ids = [_]u32{ 1, 5000, 9999 };
    const later = 10_000;
    var cs: [later]Change = undefined;
    var old: [ids.len]Change = undefined;
    var n: usize = 0;
    for (&cs, 0..) |*c, i| {
        var id = addr(0xee);
        std.mem.writeInt(u32, id[0..4], @intCast(i), .big);
        c.* = .{ .old = null, .new = try coin(a, id, 1, ownedBy(alice), null, 7) };
        if (std.mem.indexOfScalar(u32, &ids, @intCast(i)) != null) {
            old[n] = c.*;
            c.* = .{ .old = c.new, .new = try coin(a, id, 2, ownedBy(alice), null, 8) };
            n += 1;
        }
    }
    try e.apply(1, &old);
    try e.apply(2, &cs);
    // the rows that are not there at checkpoint 1 end a hold of the lock every 4096
    const prefix = index.Index.ownedPrefix(.address, &alice);
    for ([_]bool{ false, true }) |back| {
        var it = try e.ix.scan(a, &prefix, filter.everything, .{ .at = 1, .back = back, .rest = 4096 });
        var there: usize = 0;
        var gone: usize = 0;
        while (try it.next()) |r| if (r.val.empty()) {
            gone += 1;
        } else {
            there += 1;
        };
        try testing.expectEqual(ids.len, there);
        try testing.expect(gone >= 2);
        var b: B = .{ .a = a };
        const m = try (try e.call("ListOwnedObjects", b.address(1, alice).mask(4, "object_id,version").uint(8, 1).options(7, .{ .descending = back }).done())).only();
        const got = try items(a, m, 1);
        try testing.expectEqual(ids.len, got.len);
        for (got, 0..) |g, i| {
            try testing.expectEqual(@as(?u64, 1), try number(g, 3));
            const id = ids[if (back) ids.len - 1 - i else i];
            try testing.expectEqual(id, try std.fmt.parseInt(u32, (try itemOf(g, 2)).?[2..10], 16));
        }
        try testing.expectEqual(cursor.EndReason.checkpoint_bound, (try endReason(m, 4)).?);
    }
}

test "ListObjects over a connection: one frame a message, then the status" {
    var e: Env = undefined;
    try e.init(5);
    defer e.deinit();
    const a = e.a();
    const alice = addr(1);
    var objs: [100][]const u8 = undefined;
    for (&objs, 0..) |*o, i| o.* = try coin(a, addr(@intCast(i + 10)), 1, ownedBy(alice), null, i);
    try e.put(3, &objs);
    var q: [2]B = @splat(.{ .a = a });
    const body = q[0].address(5, alice).options(3, .{ .limit = 1000 }).done();
    const want = try e.call("ListObjects", body);
    try testing.expectEqual(@as(usize, 101), want.frames.len);

    const h2 = serve.h2;
    const Frames = struct {
        fn put(al: Allocator, out: *std.ArrayList(u8), t: u8, flags: u8, sid: u32, payload: []const u8) !void {
            var h: [9]u8 = undefined;
            std.mem.writeInt(u24, h[0..3], @intCast(payload.len), .big);
            h[3] = t;
            h[4] = flags;
            std.mem.writeInt(u32, h[5..9], sid, .big);
            try out.appendSlice(al, &h);
            try out.appendSlice(al, payload);
        }
    };
    var any = try std.Io.net.IpAddress.parseIp4("127.0.0.1", 0);
    var server = try any.listen(testing.io, .{ .reuse_address = true });
    defer server.deinit(testing.io);
    const t = try std.Thread.spawn(.{}, struct {
        fn run(s: *std.Io.net.Server, handler: h2.Handler) void {
            const st = s.accept(testing.io) catch return;
            h2.server.serveStreamOpts(testing.allocator, testing.io, st, .{}, handler);
        }
    }.run, .{ &server, e.svc.handler() });
    defer t.join();
    var to = try std.Io.net.IpAddress.parseIp4("127.0.0.1", server.socket.address.getPort());
    const st = try to.connect(testing.io, .{ .mode = .stream });
    defer st.close(testing.io);

    var head: std.ArrayList(u8) = .empty;
    try h2.hpack.encodeLiteral(&head, a, ":method", "POST");
    try h2.hpack.encodeLiteral(&head, a, ":path", "/sui.rpc.v2.StateService/ListObjects");
    try h2.hpack.encodeLiteral(&head, a, "content-type", "application/grpc");
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, h2.conn.preface);
    try Frames.put(a, &out, 4, 0, 0, &.{});
    // stream 1: the listing; stream 3: a request refused before its stream starts
    for ([_]u32{ 1, 3 }, [_][]const u8{ body, q[1].uint(6, 1).done() }) |sid, b| {
        var len: [5]u8 = @splat(0);
        std.mem.writeInt(u32, len[1..5], @intCast(b.len), .big);
        try Frames.put(a, &out, 1, 4, sid, head.items);
        try Frames.put(a, &out, 0, 1, sid, try std.mem.concat(a, u8, &.{ &len, b }));
    }
    var wbuf: [512]u8 = undefined;
    var w = st.writer(testing.io, &wbuf);
    try w.interface.writeAll(out.items);
    try w.interface.flush();

    var data: [2]std.ArrayList(u8) = @splat(.empty);
    var status: [2]?u8 = .{ null, null };
    var in: std.ArrayList(u8) = .empty;
    var pos: usize = 0;
    while (status[0] == null or status[1] == null) {
        var buf: [16384]u8 = undefined;
        var iov = [_][]u8{&buf};
        const n = try st.read(testing.io, &iov);
        try testing.expect(n > 0);
        try in.appendSlice(a, buf[0..n]);
        while (in.items.len - pos >= 9) {
            const len: usize = std.mem.readInt(u24, in.items[pos..][0..3], .big);
            if (in.items.len - pos < 9 + len) break;
            const sid = std.mem.readInt(u32, in.items[pos + 5 ..][0..4], .big);
            const payload = in.items[pos + 9 ..][0..len];
            if (in.items[pos + 3] == 0) try data[sid / 2].appendSlice(a, payload);
            if (in.items[pos + 3] == 1) if (std.mem.indexOf(u8, payload, "grpc-status")) |i| {
                status[sid / 2] = payload[i + 12];
            };
            pos += 9 + len;
        }
    }
    try testing.expectEqual(@as(?u8, '0'), status[0]);
    try testing.expectEqual(@as(?u8, '3'), status[1]);
    try testing.expectEqual(@as(usize, 0), data[1].items.len);
    var rest: []const u8 = data[0].items;
    for (want.frames) |f| {
        const len = std.mem.readInt(u32, rest[1..5], .big);
        try testing.expectEqualSlices(u8, f, rest[5..][0..len]);
        rest = rest[5 + len ..];
    }
    try testing.expectEqual(@as(usize, 0), rest.len);
}
