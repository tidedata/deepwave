//! The validator's admin port (sui-node 1.83.1/1.84 `admin.rs`, routes identical in both):
//! plain HTTP/1.1 on 127.0.0.1:`admin-interface-port`, no authentication, its own thread.
//!
//! Routes and what answers them here:
//!   GET  /logging, POST /logging            the runtime log filter (node logfilter.zig; deepwave-validator
//!                                           installs it as its std.log filter)
//!   POST /enable-tracing, /reset-tracing    the trace filter (node admin, sui-node's texts)
//!   GET  /capabilities                      the epoch's AuthorityCapabilitiesV2, one `{:?}` per line
//!                                           in table (authority name) order
//!   GET  /node-config                       the parsed validator.yaml (deepwave's own `{:#?}`-style text:
//!                                           NodeConfig's derived Debug prints ~50 nested defaults
//!                                           deepwave does not model; keys masked as sui-node masks them)
//!   POST /set-override-buffer-stake?buffer_bps=&epoch=, /clear-override-buffer-stake?epoch=
//!                                           the epoch's protocol-upgrade buffer stake override (used
//!                                           by the end-of-epoch protocol vote), WrongEpoch otherwise
//!   POST /force-close-epoch?epoch=          `close_epoch`: RejectUserCerts, then this validator's
//!                                           EndOfPublish through consensus
//!   GET  /randomness-partial-sigs?round=    this validator's partial signatures (base64url, no pad)
//!   POST /randomness-inject-partial-sigs?hex_authority_name=&round=&base64_sigs=
//!   POST /randomness-inject-full-sig?round=&base64_sig=
//!   GET  /get-tx-cost?tx_digest=            the execution time estimate (µs) of an executed tx
//!   GET  /dump-consensus-tx-cost-estimates  the estimator's observations (deepwave text, see Backend)
//!   POST /traffic-control?...               the validator's traffic controller (serve/traffic.zig)
//!   POST /update-endpoint?...               validated as sui-node; deepwave-validator dials the committee's
//!                                           chain addresses only, so an override is refused (400)
//!   GET  /address-prober-report             503 (sui-node's text: no prober runs)
//!   GET/DELETE /db-shell/*                  503: deepwave's stores are not sui-node's RocksDB tables
//!   POST /broadcast-transaction-deny-config, /withdraw-transaction-deny-config
//!   GET  /transaction-deny-config           the deny manager (local, peers, effective, voting)
//! Anything else is 404, a known route with another method 405 (axum).
const std = @import("std");
const node = @import("node");
const serve = @import("serve");
const messages = @import("../messages.zig");

const node_admin = node.node.admin;
/// The runtime log filter `GET/POST /logging` reads and sets (deepwave-validator's std.log filter).
pub const logfilter = node.node.logfilter;
const util = node_admin.util;
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const EpochAnswer = union(enum) {
    ok,
    /// `SuiErrorKind::WrongEpoch`: the running epoch.
    wrong_epoch: u64,
    err: []const u8,
};

pub const TxCost = union(enum) { not_found, no_estimate, micros: u64 };

pub const DenyAnswer = union(enum) {
    flag_off,
    no_adapter,
    generation: u64,
    err: []const u8,
};

pub const Backend = struct {
    ctx: *anyopaque,
    vt: *const VTable,

    pub const VTable = struct {
        capabilities: *const fn (ctx: *anyopaque, arena: Allocator) anyerror![]const messages.AuthorityCapabilitiesV2,
        node_config: *const fn (ctx: *anyopaque, w: *Writer) anyerror!void,
        /// null bps: clear.
        buffer_stake: *const fn (ctx: *anyopaque, expected_epoch: u64, bps: ?u64) EpochAnswer,
        close_epoch: *const fn (ctx: *anyopaque, expected_epoch: u64) EpochAnswer,
        partial_sigs: *const fn (ctx: *anyopaque, arena: Allocator, round: u64) anyerror![]const u8,
        /// null: injected; else the error text (anyhow Display).
        inject_partial: *const fn (ctx: *anyopaque, arena: Allocator, name: *const [96]u8, round: u64, sigs: []const u8) ?[]const u8,
        inject_full: *const fn (ctx: *anyopaque, arena: Allocator, round: u64, sig: *const [48]u8) ?[]const u8,
        tx_cost: *const fn (ctx: *anyopaque, digest: *const [32]u8) TxCost,
        cost_estimates: *const fn (ctx: *anyopaque, arena: Allocator, w: *Writer) anyerror!void,
        deny_submit: *const fn (ctx: *anyopaque, withdraw: bool) DenyAnswer,
        deny_dump: *const fn (ctx: *anyopaque, arena: Allocator, w: *Writer) anyerror!void,
    };
};

/// Answers one parsed request into `out` (no IO; unit-tested). 0: no reply (sui-node panics in
/// that handler and the connection closes).
pub fn route(gpa: Allocator, be: Backend, method: []const u8, target: []const u8, body: []const u8, out: *Writer.Allocating) !u16 {
    const eql = std.mem.eql;
    const q = std.mem.indexOfScalar(u8, target, '?');
    const path = if (q) |i| target[0..i] else target;
    const query = if (q) |i| target[i + 1 ..] else "";
    const get = eql(u8, method, "GET");
    const post = eql(u8, method, "POST");
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const w = &out.writer;

    if (eql(u8, path, "/capabilities")) {
        if (!get) return 405;
        const caps = try be.vt.capabilities(be.ctx, a);
        const sorted = try a.dupe(messages.AuthorityCapabilitiesV2, caps);
        std.mem.sort(messages.AuthorityCapabilitiesV2, sorted, {}, struct {
            fn lt(_: void, x: messages.AuthorityCapabilitiesV2, y: messages.AuthorityCapabilitiesV2) bool {
                return std.mem.order(u8, &x.authority.@"0", &y.authority.@"0") == .lt;
            }
        }.lt);
        for (sorted) |*c| {
            try writeCapabilities(w, c);
            try w.writeByte('\n');
        }
        return 200;
    }
    if (eql(u8, path, "/node-config")) {
        if (!get) return 405;
        try be.vt.node_config(be.ctx, w);
        return 200;
    }
    if (eql(u8, path, "/set-override-buffer-stake")) {
        if (!post) return 405;
        const f = (try fields(a, query, &.{ "buffer_bps", "epoch" }, w)) orelse return 400;
        const bps = (try uintField(f[0].?, "buffer_bps", w)) orelse return 400;
        const epoch = (try uintField(f[1].?, "epoch", w)) orelse return 400;
        return switch (be.vt.buffer_stake(be.ctx, epoch, bps)) {
            .ok => blk: {
                try w.print("protocol upgrade buffer stake set to '{d}'\n", .{bps});
                break :blk 200;
            },
            .wrong_epoch => |actual| wrongEpoch(w, epoch, actual),
            .err => |t| errText(w, 500, t),
        };
    }
    if (eql(u8, path, "/clear-override-buffer-stake")) {
        if (!post) return 405;
        const f = (try fields(a, query, &.{"epoch"}, w)) orelse return 400;
        const epoch = (try uintField(f[0].?, "epoch", w)) orelse return 400;
        return switch (be.vt.buffer_stake(be.ctx, epoch, null)) {
            .ok => blk: {
                try w.writeAll("protocol upgrade buffer stake cleared\n");
                break :blk 200;
            },
            .wrong_epoch => |actual| wrongEpoch(w, epoch, actual),
            .err => |t| errText(w, 500, t),
        };
    }
    if (eql(u8, path, "/force-close-epoch")) {
        if (!post) return 405;
        const f = (try fields(a, query, &.{"epoch"}, w)) orelse return 400;
        const epoch = (try uintField(f[0].?, "epoch", w)) orelse return 400;
        return switch (be.vt.close_epoch(be.ctx, epoch)) {
            .ok => blk: {
                try w.writeAll("close_epoch() called successfully\n");
                break :blk 200;
            },
            .wrong_epoch => |actual| wrongEpoch(w, epoch, actual),
            .err => |t| errText(w, 500, t),
        };
    }
    if (eql(u8, path, "/randomness-partial-sigs")) {
        if (!get) return 405;
        const f = (try fields(a, query, &.{"round"}, w)) orelse return 400;
        const round = (try uintField(f[0].?, "round", w)) orelse return 400;
        const sigs = try be.vt.partial_sigs(be.ctx, a, round);
        const enc = std.base64.url_safe_no_pad.Encoder;
        const buf = try a.alloc(u8, enc.calcSize(sigs.len));
        try w.print("{s}\n", .{enc.encode(buf, sigs)});
        return 200;
    }
    if (eql(u8, path, "/randomness-inject-partial-sigs")) {
        if (!post) return 405;
        const f = (try fields(a, query, &.{ "hex_authority_name", "round", "base64_sigs" }, w)) orelse return 400;
        const round = (try uintField(f[1].?, "round", w)) orelse return 400;
        // AuthorityName::from_str: Hex::decode then from_bytes (96 bytes)
        const name_bytes = (try util.hexDecode(a, f[0].?)) orelse return errText(w, 400, util.fastcrypto_invalid_input);
        if (name_bytes.len != 96) return errText(w, 400, util.fastcrypto_invalid_input);
        const raw = switch (try b64UrlDecode(a, f[2].?)) {
            .ok => |x| x,
            .err => |t| return errText(w, 400, t),
        };
        if (bcsPartialsError(raw)) |t| return errText(w, 400, t);
        if (be.vt.inject_partial(be.ctx, a, name_bytes[0..96], round, raw)) |t| return errText(w, 400, t);
        try w.writeAll("partial signatures injected\n");
        return 200;
    }
    if (eql(u8, path, "/randomness-inject-full-sig")) {
        if (!post) return 405;
        const f = (try fields(a, query, &.{ "round", "base64_sig" }, w)) orelse return 400;
        const round = (try uintField(f[0].?, "round", w)) orelse return 400;
        const raw = switch (try b64UrlDecode(a, f[1].?)) {
            .ok => |x| x,
            .err => |t| return errText(w, 400, t),
        };
        // bcs::from_bytes::<RandomnessSignature>: 48 bytes (a fixed-size G1 encoding)
        if (raw.len < 48) return errText(w, 400, "unexpected end of input");
        if (raw.len > 48) return errText(w, 400, "remaining input");
        if (be.vt.inject_full(be.ctx, a, round, raw[0..48])) |t| return errText(w, 400, t);
        try w.writeAll("full signature injected\n");
        return 200;
    }
    if (eql(u8, path, "/get-tx-cost")) {
        if (!get) return 405;
        const f = (try fields(a, query, &.{"tx_digest"}, w)) orelse return 400;
        // TransactionDigest::from_str(..).unwrap(): a bad digest panics the handler (no reply)
        const d = util.digestFromBase58(f[0].?) orelse return 0;
        return switch (be.vt.tx_cost(be.ctx, &d)) {
            .not_found => errText(w, 400, "Transaction not found"),
            .no_estimate => errText(w, 400, "No estimate available"),
            .micros => |us| blk: {
                try w.print("{d}", .{us});
                break :blk 200;
            },
        };
    }
    if (eql(u8, path, "/dump-consensus-tx-cost-estimates")) {
        if (!get) return 405;
        try be.vt.cost_estimates(be.ctx, a, w);
        return 200;
    }
    if (eql(u8, path, "/update-endpoint")) {
        if (!post) return 405;
        return updateEndpoint(a, query, w);
    }
    if (eql(u8, path, "/broadcast-transaction-deny-config") or eql(u8, path, "/withdraw-transaction-deny-config")) {
        if (!post) return 405;
        return switch (be.vt.deny_submit(be.ctx, eql(u8, path, "/withdraw-transaction-deny-config"))) {
            .flag_off => errText(w, 412, "share_transaction_deny_config_in_consensus protocol flag is not enabled\n"),
            .no_adapter => errText(w, 503, "validator components not running; consensus adapter unavailable\n"),
            .generation => |g| blk: {
                try w.print("UpdateTransactionDenyConfig submitted at generation {d}\n", .{g});
                break :blk 200;
            },
            .err => |t| blk: {
                try w.print("{s}\n", .{t});
                break :blk 500;
            },
        };
    }
    if (eql(u8, path, "/transaction-deny-config")) {
        if (!get) return 405;
        try be.vt.deny_dump(be.ctx, a, w);
        return 200;
    }
    // sui-node has no /version
    if (eql(u8, path, "/version")) return 404;
    // the routes the full node's admin answers the same way: /logging, /enable-tracing,
    // /reset-tracing, /traffic-control, /address-prober-report, /db-shell/* (no store: 503)
    var ct: []const u8 = node_admin.dbshell.text_plain;
    return node_admin.routeCt(gpa, nodeSource(), method, target, body, out, &ct);
}

fn nodeSource() node_admin.Source {
    const S = struct {
        fn none(_: *anyopaque, _: *Writer) anyerror!void {}
        var dummy: u8 = 0;
    };
    return .{ .ctx = &S.dummy, .config = S.none, .version = S.none, .db = null };
}

fn errText(w: *Writer, code: u16, text: []const u8) !u16 {
    try w.writeAll(text);
    return code;
}

/// `SuiErrorKind::WrongEpoch` Display (`err.to_string()`, 500).
fn wrongEpoch(w: *Writer, expected: u64, actual: u64) !u16 {
    try w.print("Signature or certificate from wrong epoch, expected {d}, got {d}", .{ expected, actual });
    return 500;
}

/// axum `Query<T>` (serde_urlencoded into a struct of required fields): unknown keys are
/// ignored, a duplicate or missing field is a 400 `Failed to deserialize query string: ...`.
/// The values are form-decoded.
fn fields(a: Allocator, query: []const u8, comptime names: []const []const u8, w: *Writer) !?[names.len]?[]const u8 {
    var vals: [names.len]?[]const u8 = @splat(null);
    for (try util.pairs(a, query)) |kv| {
        const i = for (names, 0..) |n, k| {
            if (std.mem.eql(u8, kv.key, n)) break k;
        } else continue;
        if (vals[i] != null) {
            try w.print(util.query_reject ++ "duplicate field `{s}`", .{names[i]});
            return null;
        }
        vals[i] = kv.value;
    }
    inline for (names, 0..) |n, i| if (vals[i] == null) {
        try w.print(util.query_reject ++ "missing field `{s}`", .{n});
        return null;
    };
    return vals;
}

fn uintField(v: []const u8, name: []const u8, w: *Writer) !?u64 {
    return util.parseUint(u64, v) catch |e| {
        try w.print(util.query_reject ++ "{s}: {s}", .{ name, util.intErrorText(e) });
        return null;
    };
}

/// `{:?}` of AuthorityCapabilitiesV2 (its own Debug impl, named "AuthorityCapabilities").
pub fn writeCapabilities(w: *Writer, c: *const messages.AuthorityCapabilitiesV2) Writer.Error!void {
    var b58: [serve.b58.max_len_32]u8 = undefined;
    try w.print("AuthorityCapabilities {{ authority: k#{x}.., generation: {d}, supported_protocol_versions: SupportedProtocolVersionsWithHashes {{ versions: [", .{ c.authority.@"0"[0..4], c.generation });
    for (c.supported_protocol_versions.versions, 0..) |v, i| {
        if (i != 0) try w.writeAll(", ");
        try w.print("(ProtocolVersion({d}), {s})", .{ v[0].@"0", serve.b58.encode32(&b58, &v[1].@"0") });
    }
    try w.writeAll("] }, available_system_packages: [");
    for (c.available_system_packages, 0..) |r, i| {
        if (i != 0) try w.writeAll(", ");
        try w.print("(0x{x}, SequenceNumber({d}), o#{s})", .{ &r[0].@"0".@"0", r[1].@"0", serve.b58.encode32(&b58, &r[2].@"0".@"0") });
    }
    try w.writeAll("] }");
}

const B64 = union(enum) { ok: []u8, err: []const u8 };

/// base64 0.21.7 `URL_SAFE_NO_PAD.decode` (GeneralPurpose: padding forbidden, trailing bits
/// checked), with its error order and DecodeError Display texts: the length check first, then
/// every 8-symbol chunk but the last strictly, then the last chunk's padding and trailing bits.
pub fn b64UrlDecode(a: Allocator, s: []const u8) !B64 {
    const val = struct {
        fn of(ch: u8) ?u6 {
            return switch (ch) {
                'A'...'Z' => @intCast(ch - 'A'),
                'a'...'z' => @intCast(ch - 'a' + 26),
                '0'...'9' => @intCast(ch - '0' + 52),
                '-' => 62,
                '_' => 63,
                else => null,
            };
        }
    }.of;
    const invalid = struct {
        fn byte(ar: Allocator, i: usize, b: u8) !B64 {
            return .{ .err = try std.fmt.allocPrint(ar, "Invalid byte {d}, offset {d}.", .{ b, i }) };
        }
    }.byte;
    const rem = s.len % 8;
    if (rem == 1 or rem == 5) {
        const last = s[s.len - 1];
        if (last != '=' and val(last) == null) return invalid(a, s.len - 1, last);
        return .{ .err = "Encoded text cannot have a 6-bit remainder." };
    }
    if (s.len == 0) return .{ .ok = try a.alloc(u8, 0) };
    const start = ((s.len + 7) / 8 - 1) * 8;
    for (s[0..start], 0..) |b, i| if (val(b) == null) return invalid(a, i, b);
    var padding: usize = 0;
    var first_pad: usize = 0;
    var morsels: u6 = 0;
    var bits: u64 = 0;
    var last_sym: u8 = 0;
    for (s[start..], 0..) |b, i| {
        if (b == '=') {
            if (i % 4 < 2) return invalid(a, start + if (padding > 0) first_pad else i, b);
            if (padding == 0) first_pad = i;
            padding += 1;
            continue;
        }
        if (padding > 0) return invalid(a, start + first_pad, '=');
        last_sym = b;
        const v = val(b) orelse return invalid(a, start + i, b);
        const shift: u6 = @intCast(64 - (@as(u32, morsels) + 1) * 6);
        bits |= @as(u64, v) << shift;
        morsels += 1;
    }
    if (padding > 0) return .{ .err = "Invalid padding" };
    const ready: u6 = switch (morsels) {
        0 => 0,
        2 => 8,
        3 => 16,
        4 => 24,
        6 => 32,
        7 => 40,
        8 => 48,
        else => unreachable,
    };
    const mask = ~@as(u64, 0) >> ready;
    if (bits & mask != 0) return .{ .err = try std.fmt.allocPrint(a, "Invalid last symbol {d}, offset {d}.", .{ last_sym, start + morsels - 1 }) };
    const out = try a.alloc(u8, start / 8 * 6 + ready / 8);
    var acc: u32 = 0;
    var nbits: u5 = 0;
    var n: usize = 0;
    for (s) |ch| {
        acc = (acc << 6) | val(ch).?;
        nbits += 6;
        if (nbits >= 8) {
            nbits -= 8;
            if (n < out.len) out[n] = @truncate(acc >> nbits);
            n += 1;
            acc &= (@as(u32, 1) << nbits) - 1;
        }
    }
    return .{ .ok = out };
}

/// bcs::from_bytes::<Vec<RandomnessPartialSignature>> framing: ULEB128 count, then 50 bytes each
/// (u16 index, 48-byte G1). Null when well formed.
fn bcsPartialsError(raw: []const u8) ?[]const u8 {
    var i: usize = 0;
    var n: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        if (i >= raw.len) return "unexpected end of input";
        const b = raw[i];
        i += 1;
        n |= @as(u64, b & 0x7f) << shift;
        if (b & 0x80 == 0) break;
        if (shift >= 28) return "unexpected end of input";
        shift += 7;
    }
    const need = std.math.mul(u64, n, 50) catch return "unexpected end of input";
    if (raw.len - i < need) return "unexpected end of input";
    if (raw.len - i > need) return "remaining input";
    return null;
}

/// `update_endpoint`: the three fields, the id for its type, every address as a multiaddr; then
/// the endpoint manager. deepwave-validator dials the addresses the committee publishes on chain and
/// has no EndpointManager, so a valid request is refused instead of being ignored silently.
fn updateEndpoint(a: Allocator, query: []const u8, w: *Writer) !u16 {
    const f = (try fields(a, query, &.{ "endpoint_type", "id", "addresses" }, w)) orelse return 400;
    const kind = f[0].?;
    const id = f[1].?;
    const p2p = std.mem.eql(u8, kind, "p2p");
    if (!p2p and !std.mem.eql(u8, kind, "consensus")) return errText(w, 400, try std.fmt.allocPrint(a, "Unknown endpoint_type: {s}", .{kind}));
    const bytes = (try util.hexDecode(a, id)) orelse return errText(w, 400, "Invalid id hex encoding: " ++ util.fastcrypto_invalid_input);
    if (p2p and bytes.len != 32) return errText(w, 400, "p2p id must be 32 bytes");
    if (!p2p) {
        const ok = bytes.len == 32 and if (std.crypto.ecc.Edwards25519.fromBytes(bytes[0..32].*)) |_| true else |_| false;
        if (!ok) return errText(w, 400, "Invalid network public key: InvalidInput");
    }
    var it = std.mem.splitScalar(u8, f[2].?, ',');
    while (it.next()) |raw| {
        const ad = std.mem.trim(u8, raw, " \t\r\n\x0b\x0c");
        if (ad.len == 0) continue;
        var err: []const u8 = "";
        if ((try util.parseMultiaddr(a, ad, &err)) == null) return errText(w, 400, try std.fmt.allocPrint(a, "Invalid address '{s}': {s}", .{ ad, err }));
    }
    return errText(w, 400, try std.fmt.allocPrint(a, "deepwave-validator applies no {s} endpoint overrides: peers are dialed at the committee's on-chain addresses", .{kind}));
}

// ------------------------------------------------------------------ server

const sock = serve.h2.sock;
const max_request = 64 << 10;
const read_timeout_ms = 5000;

pub const Server = struct {
    gpa: Allocator,
    io: std.Io,
    be: Backend,
    listener: std.Io.net.Server,
    stop_flag: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    /// Binds `127.0.0.1:port` as sui-node (`Ipv4Addr::LOCALHOST`); 0 picks a free port.
    pub fn start(gpa: Allocator, io: std.Io, port_num: u16, be: Backend) !*Server {
        const s = try gpa.create(Server);
        errdefer gpa.destroy(s);
        const addr = try std.Io.net.IpAddress.parse("127.0.0.1", port_num);
        s.* = .{ .gpa = gpa, .io = io, .be = be, .listener = try addr.listen(io, .{ .reuse_address = true }) };
        s.thread = try std.Thread.spawn(.{}, run, .{s});
        return s;
    }

    pub fn port(s: *const Server) u16 {
        return s.listener.socket.address.getPort();
    }

    pub fn stop(s: *Server) void {
        s.stop_flag.store(true, .release);
        const st: std.Io.net.Stream = .{ .socket = s.listener.socket };
        st.shutdown(s.io, .both) catch {};
        var ad = s.listener.socket.address;
        if (ad.connect(s.io, .{ .mode = .stream })) |c| c.close(s.io) else |_| {}
        if (s.thread) |t| t.join();
        s.listener.deinit(s.io);
        s.gpa.destroy(s);
    }

    fn run(s: *Server) void {
        while (!s.stop_flag.load(.acquire)) {
            const stream = s.listener.accept(s.io) catch |e| switch (e) {
                error.SocketNotListening, error.Canceled => return,
                else => {
                    sock.sleepMs(10);
                    continue;
                },
            };
            if (s.stop_flag.load(.acquire)) {
                stream.close(s.io);
                return;
            }
            s.serveOne(stream.socket.handle);
            stream.close(s.io);
        }
    }

    fn serveOne(s: *Server, fd: std.c.fd_t) void {
        var buf: std.ArrayList(u8) = .empty;
        defer buf.deinit(s.gpa);
        var rb: [4096]u8 = undefined;
        var head_end: ?usize = null;
        var need: usize = 0;
        while (true) {
            if (head_end == null) if (std.mem.indexOf(u8, buf.items, "\r\n\r\n")) |i| {
                head_end = i + 4;
                need = i + 4 + contentLength(buf.items[0..i]);
            };
            if (head_end != null and buf.items.len >= need) break;
            if (buf.items.len > max_request or need > max_request) return reply(fd, 413, "");
            const ready = sock.waitReadable(fd, read_timeout_ms) catch return;
            if (!ready) return;
            const n = sock.read(fd, &rb) catch return;
            if (n == 0) return;
            buf.appendSlice(s.gpa, rb[0..n]) catch return;
        }
        const he = head_end.?;
        const line_end = std.mem.indexOf(u8, buf.items, "\r\n") orelse return reply(fd, 400, "");
        var parts = std.mem.tokenizeScalar(u8, buf.items[0..line_end], ' ');
        const method = parts.next() orelse return reply(fd, 400, "");
        const target = parts.next() orelse return reply(fd, 400, "");
        var out: Writer.Allocating = .init(s.gpa);
        defer out.deinit();
        const code = route(s.gpa, s.be, method, target, buf.items[he..need], &out) catch 500;
        if (code == 0) return;
        reply(fd, code, out.written());
    }

    fn contentLength(head: []const u8) usize {
        var it = std.mem.splitSequence(u8, head, "\r\n");
        while (it.next()) |l| {
            const c = std.mem.indexOfScalar(u8, l, ':') orelse continue;
            if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, l[0..c], " "), "content-length"))
                return std.fmt.parseInt(usize, std.mem.trim(u8, l[c + 1 ..], " "), 10) catch max_request + 1;
        }
        return 0;
    }

    fn reply(fd: std.c.fd_t, code: u16, body: []const u8) void {
        const reason: []const u8 = switch (code) {
            200 => "OK",
            400 => "Bad Request",
            404 => "Not Found",
            405 => "Method Not Allowed",
            412 => "Precondition Failed",
            413 => "Payload Too Large",
            422 => "Unprocessable Entity",
            503 => "Service Unavailable",
            else => "Internal Server Error",
        };
        var hb: [256]u8 = undefined;
        const head = std.fmt.bufPrint(&hb, "HTTP/1.1 {d} {s}\r\ncontent-type: text/plain; charset=utf-8\r\ncontent-length: {d}\r\nconnection: close\r\n\r\n", .{ code, reason, body.len }) catch return;
        sock.writeAll(fd, head) catch return;
        sock.writeAll(fd, body) catch return;
    }
};

// ------------------------------------------------------------------ tests

const Fake = struct {
    epoch: u64 = 3,
    bps: ?u64 = null,
    closed: bool = false,
    injected: usize = 0,
    caps: []const messages.AuthorityCapabilitiesV2 = &.{},

    fn self(ctx: *anyopaque) *Fake {
        return @ptrCast(@alignCast(ctx));
    }
    fn capabilities(ctx: *anyopaque, _: Allocator) anyerror![]const messages.AuthorityCapabilitiesV2 {
        return self(ctx).caps;
    }
    fn nodeConfig(_: *anyopaque, w: *Writer) anyerror!void {
        try w.writeAll("NodeConfig {}\n");
    }
    fn bufferStake(ctx: *anyopaque, e: u64, bps: ?u64) EpochAnswer {
        const f = self(ctx);
        if (e != f.epoch) return .{ .wrong_epoch = f.epoch };
        f.bps = bps;
        return .ok;
    }
    fn closeEpoch(ctx: *anyopaque, e: u64) EpochAnswer {
        const f = self(ctx);
        if (e != f.epoch) return .{ .wrong_epoch = f.epoch };
        f.closed = true;
        return .ok;
    }
    fn partialSigs(_: *anyopaque, _: Allocator, _: u64) anyerror![]const u8 {
        return &.{ 1, 2, 0xff };
    }
    fn injectPartial(ctx: *anyopaque, _: Allocator, _: *const [96]u8, _: u64, _: []const u8) ?[]const u8 {
        self(ctx).injected += 1;
        return null;
    }
    fn injectFull(_: *anyopaque, _: Allocator, _: u64, _: *const [48]u8) ?[]const u8 {
        return "invalid full signature: InvalidSignature";
    }
    fn txCost(_: *anyopaque, d: *const [32]u8) TxCost {
        return if (d[0] == 0) .not_found else .{ .micros = 1234 };
    }
    fn costEstimates(_: *anyopaque, _: Allocator, w: *Writer) anyerror!void {
        try w.writeAll("[]");
    }
    fn denySubmit(_: *anyopaque, withdraw: bool) DenyAnswer {
        return if (withdraw) .flag_off else .{ .generation = 77 };
    }
    fn denyDump(_: *anyopaque, _: Allocator, w: *Writer) anyerror!void {
        try w.writeAll("{}\n");
    }
    const vt: Backend.VTable = .{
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
    fn backend(f: *Fake) Backend {
        return .{ .ctx = f, .vt = &vt };
    }
};

fn expectRoute(be: Backend, method: []const u8, target: []const u8, code: u16, body: ?[]const u8) !void {
    var out: Writer.Allocating = .init(std.testing.allocator);
    defer out.deinit();
    const got = try route(std.testing.allocator, be, method, target, "", &out);
    if (got != code or (body != null and !std.mem.eql(u8, body.?, out.written()))) {
        std.debug.print("{s} {s}: {d} {s}\n", .{ method, target, got, out.written() });
        return error.TestUnexpectedResult;
    }
}

test "admin: buffer stake, force close and their errors as sui-node answers them" {
    var f: Fake = .{};
    const be = f.backend();
    try expectRoute(be, "POST", "/set-override-buffer-stake?buffer_bps=1500&epoch=3", 200, "protocol upgrade buffer stake set to '1500'\n");
    try std.testing.expectEqual(@as(?u64, 1500), f.bps);
    try expectRoute(be, "POST", "/set-override-buffer-stake?buffer_bps=1500&epoch=2", 500, "Signature or certificate from wrong epoch, expected 2, got 3");
    try expectRoute(be, "POST", "/set-override-buffer-stake?epoch=2", 400, "Failed to deserialize query string: missing field `buffer_bps`");
    try expectRoute(be, "POST", "/set-override-buffer-stake?buffer_bps=x&epoch=2", 400, "Failed to deserialize query string: buffer_bps: invalid digit found in string");
    try expectRoute(be, "GET", "/set-override-buffer-stake?buffer_bps=1&epoch=3", 405, "");
    try expectRoute(be, "POST", "/clear-override-buffer-stake?epoch=3", 200, "protocol upgrade buffer stake cleared\n");
    try std.testing.expectEqual(@as(?u64, null), f.bps);
    try expectRoute(be, "POST", "/force-close-epoch?epoch=4", 500, "Signature or certificate from wrong epoch, expected 4, got 3");
    try expectRoute(be, "POST", "/force-close-epoch?epoch=3", 200, "close_epoch() called successfully\n");
    try std.testing.expect(f.closed);
}

test "admin: randomness, tx cost, deny config, endpoint and fallthrough routes" {
    var f: Fake = .{};
    const be = f.backend();
    try expectRoute(be, "GET", "/randomness-partial-sigs?round=5", 200, "AQL_\n");
    try expectRoute(be, "POST", "/randomness-inject-full-sig?round=5&base64_sig=AA", 400, "unexpected end of input");
    try expectRoute(be, "POST", "/randomness-inject-full-sig?round=5&base64_sig=A", 400, "Encoded text cannot have a 6-bit remainder.");
    try expectRoute(be, "POST", "/randomness-inject-full-sig?round=5&base64_sig=A%3D%3D", 400, "Invalid byte 61, offset 1.");
    try expectRoute(be, "POST", "/randomness-inject-full-sig?round=5&base64_sig=AA%3D%3D", 400, "Invalid padding");
    // an empty Vec<RandomnessPartialSignature> (BCS 0x00 = "AA") from a valid 96-byte name
    var name_hex: [192]u8 = @splat('1');
    var target: std.ArrayList(u8) = .empty;
    defer target.deinit(std.testing.allocator);
    try target.print(std.testing.allocator, "/randomness-inject-partial-sigs?hex_authority_name={s}&round=1&base64_sigs=AA", .{&name_hex});
    try expectRoute(be, "POST", target.items, 200, "partial signatures injected\n");
    try std.testing.expectEqual(@as(usize, 1), f.injected);
    try expectRoute(be, "POST", "/randomness-inject-partial-sigs?hex_authority_name=zz&round=1&base64_sigs=AA", 400, "Invalid value was given to the function");
    try expectRoute(be, "GET", "/get-tx-cost?tx_digest=11111111111111111111111111111111", 400, "Transaction not found");
    try expectRoute(be, "GET", "/get-tx-cost?tx_digest=11111111111111111111111111111112", 400, "Transaction not found");
    try expectRoute(be, "GET", "/get-tx-cost?tx_digest=4uQeVj5tqViQh7yWWGStvkEG1Zmhx6uasJtWCJziofM", 200, "1234");
    try expectRoute(be, "GET", "/get-tx-cost?tx_digest=nope", 0, null);
    try expectRoute(be, "POST", "/broadcast-transaction-deny-config", 200, "UpdateTransactionDenyConfig submitted at generation 77\n");
    try expectRoute(be, "POST", "/withdraw-transaction-deny-config", 412, "share_transaction_deny_config_in_consensus protocol flag is not enabled\n");
    try expectRoute(be, "GET", "/transaction-deny-config", 200, "{}\n");
    try expectRoute(be, "POST", "/update-endpoint?endpoint_type=x&id=00&addresses=", 400, "Unknown endpoint_type: x");
    try expectRoute(be, "POST", "/update-endpoint?endpoint_type=p2p&id=00&addresses=", 400, "p2p id must be 32 bytes");
    try expectRoute(be, "GET", "/address-prober-report", 503, "address prober is not running (node is not a validator, or the prober is disabled)\n");
    try expectRoute(be, "GET", "/version", 404, "");
    try expectRoute(be, "GET", "/nope", 404, "");
    try expectRoute(be, "GET", "/node-config", 200, "NodeConfig {}\n");
}

test "admin: capabilities print as AuthorityCapabilitiesV2's Debug, in authority order" {
    var f: Fake = .{};
    var n1: [96]u8 = @splat(0xbb);
    n1[0] = 0xbb;
    const n0: [96]u8 = @splat(0x0a);
    const vers = [_]struct { @import("types").ProtocolVersion, @import("types").Digest }{.{ .{ .@"0" = 141 }, .{ .@"0" = @splat(0) } }};
    var id: [32]u8 = @splat(0);
    id[31] = 2;
    const pkgs = [_]messages.ObjectRef{.{ .{ .@"0" = .{ .@"0" = id } }, .{ .@"0" = 7 }, .{ .@"0" = .{ .@"0" = @splat(0) } } }};
    const caps = [_]messages.AuthorityCapabilitiesV2{
        .{ .authority = .{ .@"0" = n1 }, .generation = 5, .supported_protocol_versions = .{ .versions = &vers }, .available_system_packages = &.{} },
        .{ .authority = .{ .@"0" = n0 }, .generation = 9, .supported_protocol_versions = .{ .versions = &.{} }, .available_system_packages = &pkgs },
    };
    f.caps = &caps;
    try expectRoute(f.backend(), "GET", "/capabilities", 200,
        "AuthorityCapabilities { authority: k#0a0a0a0a.., generation: 9, supported_protocol_versions: SupportedProtocolVersionsWithHashes { versions: [] }, available_system_packages: [(0x0000000000000000000000000000000000000000000000000000000000000002, SequenceNumber(7), o#11111111111111111111111111111111)] }\n" ++
            "AuthorityCapabilities { authority: k#bbbbbbbb.., generation: 5, supported_protocol_versions: SupportedProtocolVersionsWithHashes { versions: [(ProtocolVersion(141), 11111111111111111111111111111111)] }, available_system_packages: [] }\n");
}

test "base64 url-safe no-pad decode and its errors" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 0xff }, (try b64UrlDecode(a, "AQL_")).ok);
    try std.testing.expectEqualSlices(u8, &.{0}, (try b64UrlDecode(a, "AA")).ok);
    try std.testing.expectEqualStrings("Invalid byte 43, offset 1.", (try b64UrlDecode(a, "A+AA")).err);
    try std.testing.expectEqualStrings("Invalid byte 61, offset 2.", (try b64UrlDecode(a, "AA=AAAAAAAAAAAAA")).err);
    try std.testing.expectEqualStrings("Invalid byte 32, offset 8.", (try b64UrlDecode(a, "AAAAAAAA ")).err);
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0, 0xfb, 0xef, 0xbe }, (try b64UrlDecode(a, "AAAAAAAA----")).ok);
    try std.testing.expectEqualStrings("Invalid last symbol 66, offset 1.", (try b64UrlDecode(a, "AB")).err);
}
