//! StateService cursors and `QueryOptions`: the port of sui-rpc-api 1.86.1
//! `grpc/v2/state_service/cursor.rs`. A cursor is a `sui.rpc.cursor.v1.CursorToken` whose position
//! is a `StatePosition`: the checkpoint a listing is pinned to, the listing, its owner and the sort
//! key of one row. Keys leave this file as index key suffixes (root.zig), so a bound compares with
//! the rows directly.
const std = @import("std");
const Allocator = std.mem.Allocator;
const bcs = @import("bcs");
const types = @import("types");
const serve = @import("serve");
const index = @import("root.zig");
const proto = serve.proto;

/// `MAX_CURSOR_BYTES`.
pub const max_bytes = 64 * 1024;
pub const default_limit = 50;
pub const max_limit = 1000;

/// A `FieldViolation` a request is refused with (INVALID_ARGUMENT).
pub const Violation = struct {
    field: []const u8 = "",
    description: []const u8 = "",
    missing: bool = false,

    pub fn set(v: *Violation, field: []const u8, description: []const u8) error{Violation} {
        v.* = .{ .field = field, .description = description };
        return error.Violation;
    }
    pub fn setMissing(v: *Violation, field: []const u8, description: []const u8) error{Violation} {
        v.* = .{ .field = field, .description = description, .missing = true };
        return error.Violation;
    }
    fn fmt(v: *Violation, a: Allocator, field: []const u8, comptime f: []const u8, args: anytype) Error {
        return v.set(field, try std.fmt.allocPrint(a, f, args));
    }
};
pub const Error = error{ Violation, OutOfMemory };

/// `StateListing`.
pub const Listing = enum(u8) { balances = 1, owned_objects = 2, dynamic_fields = 3, objects = 4 };
/// `StateOwnerKind`.
pub const OwnerKind = enum(u8) { none = 0, address = 1, object = 2, shared = 3, immutable = 4 };

/// What a listing accepts cursors of (`extract_key`), and what it puts in its own.
pub const Scope = struct {
    listing: Listing,
    kind: OwnerKind,
    owner: ?[32]u8,
    /// The refusal of a cursor of another scope.
    mismatch: []const u8,

    fn accepts(s: *const Scope, c: *const Cursor) bool {
        if (s.listing != c.listing or s.kind != c.kind) return false;
        const want = s.owner orelse return true;
        const got = c.owner orelse return false;
        return std.mem.eql(u8, &want, &got);
    }
};

pub const Cursor = struct {
    checkpoint: u64,
    listing: Listing,
    kind: OwnerKind,
    owner: ?[32]u8,
    /// bcs(StructTag).
    move_type: []const u8,
    balance: ?u64,
    object_id: ?[32]u8,

    /// The row's key below its owner: `TypeTag::Struct(coin type)` in the balance table, the
    /// owner-index suffix in the others.
    pub fn suffix(c: *const Cursor, a: Allocator) ![]const u8 {
        if (c.listing == .balances) return std.mem.concat(a, u8, &.{ &.{7}, c.move_type });
        return index.ownerSuffix(a, c.move_type, c.balance, &c.object_id.?);
    }
};

/// `StateCursor::encode`: the cursor of the row `suffix` (below the scope's owner) at `checkpoint`.
pub fn encode(a: Allocator, scope: *const Scope, checkpoint: u64, suffix: []const u8) ![]const u8 {
    var move_type: []const u8 = undefined;
    var balance: ?u64 = null;
    var id: ?*const [32]u8 = null;
    if (scope.listing == .balances) {
        move_type = suffix[1..];
    } else {
        const row = try index.splitOwnerSuffix(suffix);
        move_type = row.ty_bcs;
        balance = row.balance;
        id = row.id;
    }
    return encodeParts(a, scope, checkpoint, move_type, balance, id);
}

pub fn encodeParts(a: Allocator, scope: *const Scope, checkpoint: u64, move_type: []const u8, balance: ?u64, id: ?*const [32]u8) ![]const u8 {
    var w = proto.Writer.init(try a.alloc(u8, move_type.len + 192));
    try w.uint(5, 1); // CURSOR_KIND_ITEM
    const m = try w.begin(10, move_type.len + 100);
    try w.uint(1, checkpoint);
    try w.uint(2, @intFromEnum(scope.listing));
    if (scope.kind != .none) try w.uint(3, @intFromEnum(scope.kind));
    if (scope.owner) |*o| try w.bytes(4, o);
    try w.bytes(5, move_type);
    if (balance) |b| try w.uint(6, b);
    if (id) |x| try w.bytes(7, x);
    try w.end(m);
    return w.bytesWritten();
}

/// `StatePosition` as it decodes, before any check.
const Position = struct {
    checkpoint: ?u64 = null,
    listing: i32 = 0,
    kind: i32 = 0,
    owner: ?[]const u8 = null,
    move_type: ?[]const u8 = null,
    balance: ?u64 = null,
    object_id: ?[]const u8 = null,

    fn merge(p: *Position, data: []const u8) !void {
        var r = proto.Reader.init(data);
        while (try r.next()) |f| switch (f.number) {
            1 => p.checkpoint = try proto.Reader.varintOf(f),
            2 => p.listing = enumOf(try proto.Reader.varintOf(f)),
            3 => p.kind = enumOf(try proto.Reader.varintOf(f)),
            4 => p.owner = try proto.Reader.bytesOf(f),
            5 => p.move_type = try proto.Reader.bytesOf(f),
            6 => p.balance = try proto.Reader.varintOf(f),
            7 => p.object_id = try proto.Reader.bytesOf(f),
            else => {},
        };
    }
};

/// prost reads an enum as the low 32 bits of its varint.
fn enumOf(v: u64) i32 {
    return @bitCast(@as(u32, @truncate(v)));
}

/// `CursorToken::decode` and the checks that make it an item cursor with a state position. The
/// other positions and `public_position` only need to decode.
fn position(data: []const u8) error{Malformed}!Position {
    var kind: i32 = 0;
    var public = false;
    var state: ?Position = null;
    var r = proto.Reader.init(data);
    while (try r.next()) |f| switch (f.number) {
        5 => kind = enumOf(try proto.Reader.varintOf(f)),
        6, 7, 8 => {
            try varints(try proto.Reader.bytesOf(f), switch (f.number) {
                6 => &.{1},
                7 => &.{2},
                else => &.{ 2, 3 },
            });
            state = null;
        },
        9 => {
            try varints(try proto.Reader.bytesOf(f), &.{ 1, 2, 3 });
            public = true;
        },
        10 => {
            if (state == null) state = .{};
            try state.?.merge(try proto.Reader.bytesOf(f));
        },
        else => {},
    };
    if (kind != 1 or public) return error.Malformed;
    return state orelse error.Malformed;
}

fn varints(data: []const u8, fields: []const u32) error{Malformed}!void {
    var r = proto.Reader.init(data);
    while (try r.next()) |f| if (std.mem.indexOfScalar(u32, fields, f.number) != null) {
        _ = try proto.Reader.varintOf(f);
    };
}

/// `StateCursor::decode`. `v.field` is `field` on a refusal.
pub fn decode(field: []const u8, data: []const u8, v: *Violation) Error!Cursor {
    if (data.len > max_bytes) return v.set(field, "cursor exceeds maximum length");
    const p = position(data) catch return v.set(field, "invalid cursor");
    const checkpoint = p.checkpoint orelse return v.set(field, "cursor missing checkpoint");
    const move_type = p.move_type orelse return v.set(field, "cursor missing type");
    if (!isStructTag(move_type)) return v.set(field, "invalid cursor type");
    const listing = std.enums.fromInt(Listing, std.math.cast(u8, p.listing) orelse 0xff) orelse
        return v.set(field, if (p.listing == 0) "missing cursor listing" else "invalid cursor listing");
    var c: Cursor = .{ .checkpoint = checkpoint, .listing = listing, .kind = .none, .owner = null, .move_type = move_type, .balance = p.balance, .object_id = null };
    switch (listing) {
        .balances => {
            if (p.kind != 0 or p.balance != null or p.object_id != null) return v.set(field, "invalid balance cursor");
            c.owner = try address(p.owner, field, v);
        },
        .owned_objects => {
            try ownedOwner(&c, &p, field, v);
            c.object_id = try objectId(p.object_id, field, v);
        },
        .dynamic_fields => {
            if (p.kind != 0) return v.set(field, "invalid dynamic-field cursor");
            c.owner = try objectId(p.owner, field, v);
            c.object_id = try objectId(p.object_id, field, v);
        },
        .objects => {
            c.object_id = try objectId(p.object_id, field, v);
            if (p.kind == 0) {
                if (p.owner != null or p.balance != null) return v.set(field, "invalid objects cursor");
            } else try ownedOwner(&c, &p, field, v);
        },
    }
    return c;
}

/// `bcs::from_bytes_with_limit::<StructTag>(MAX_CONTAINER_DEPTH - 1)` succeeds.
fn isStructTag(data: []const u8) bool {
    var r = bcs.Reader.initWithLimit(data, bcs.max_container_depth - 1);
    bcs.skip(types.StructTag, &r) catch return false;
    r.finish() catch return false;
    return true;
}

/// `decode_owned_owner`.
fn ownedOwner(c: *Cursor, p: *const Position, field: []const u8, v: *Violation) Error!void {
    c.kind = std.enums.fromInt(OwnerKind, std.math.cast(u8, p.kind) orelse 0xff) orelse return v.set(field, "invalid owned-object cursor owner kind");
    switch (c.kind) {
        .address => c.owner = try address(p.owner, field, v),
        .object => c.owner = try objectId(p.owner, field, v),
        .shared => if (p.owner != null) return v.set(field, "invalid shared-object cursor"),
        .immutable => if (p.owner != null) return v.set(field, "invalid immutable-object cursor"),
        .none => return v.set(field, "missing owned-object cursor owner kind"),
    }
}

fn address(b: ?[]const u8, field: []const u8, v: *Violation) Error![32]u8 {
    const raw = b orelse return v.set(field, "cursor missing owner");
    if (raw.len != 32) return v.set(field, "invalid cursor owner length");
    return raw[0..32].*;
}

fn objectId(b: ?[]const u8, field: []const u8, v: *Violation) Error![32]u8 {
    const raw = b orelse return v.set(field, "cursor missing object id");
    if (raw.len != 32) return v.set(field, "invalid cursor object id length");
    return raw[0..32].*;
}

/// `PinSource`: the checkpoint a read is pinned to, and who chose it.
pub const Pin = union(enum) {
    at_checkpoint: u64,
    cursor: u64,
    latest,

    pub fn checkpoint(p: Pin) ?u64 {
        return switch (p) {
            .at_checkpoint, .cursor => |k| k,
            .latest => null,
        };
    }
    /// The `bound` of an ABOVE_LATEST_AVAILABLE refusal.
    pub fn bound(p: Pin) []const u8 {
        return if (p == .cursor) "cursor" else "at_checkpoint";
    }
};

/// `QueryEndReason`.
pub const EndReason = enum(u8) { item_limit = 1, cursor_bound = 4, checkpoint_bound = 3 };

/// A lower bound on the listing's key suffixes.
pub const Lower = struct { key: []const u8, inclusive: bool };

/// How one listing call reads: `StateQueryOptions` with its bounds, or the legacy page fields.
pub const Paging = struct {
    limit: usize,
    descending: bool = false,
    lower: ?Lower = null,
    /// Exclusive.
    upper: ?[]const u8 = null,
    /// Null: the current state, unpinned.
    pin: ?Pin,
    /// Set in `options` mode (cursors and `end` in the response): the reason when the listing
    /// runs out before `limit` (`exhausted_end_reason`).
    exhausted: ?EndReason = null,
};

/// The bytes of a `QueryOptions` message (its occurrences in the request, which prost merges).
pub const RawOptions = struct {
    limit: ?u64 = null,
    after: ?[]const u8 = null,
    before: ?[]const u8 = null,
    ordering: ?i32 = null,

    pub fn merge(o: *RawOptions, data: []const u8) error{Malformed}!void {
        var r = proto.Reader.init(data);
        while (try r.next()) |f| switch (f.number) {
            1 => o.limit = try proto.Reader.varintOf(f),
            2 => o.after = try proto.Reader.bytesOf(f),
            3 => o.before = try proto.Reader.bytesOf(f),
            4 => o.ordering = enumOf(try proto.Reader.varintOf(f)),
            else => {},
        };
    }
};

/// A `uint32` page size: the low 32 bits of its varint, clamped.
pub fn clampLimit(v: ?u64) usize {
    const s = v orelse return default_limit;
    return std.math.clamp(@as(usize, @as(u32, @truncate(s))), 1, max_limit);
}

/// `parse_query_options`.
pub fn parseOptions(a: Allocator, o: *const RawOptions, at_checkpoint: ?u64, scope: *const Scope, v: *Violation) Error!Paging {
    const descending = switch (o.ordering orelse 0) {
        0 => false,
        1 => true,
        else => return v.set("options.ordering", "invalid ordering"),
    };
    const after = if (o.after) |b| try scoped(a, "options.after", b, scope, v) else null;
    const before = if (o.before) |b| try scoped(a, "options.before", b, scope, v) else null;
    if (after != null and before != null and after.?.checkpoint != before.?.checkpoint)
        return v.fmt(a, "options.before", "after cursor checkpoint {d} does not match before cursor checkpoint {d}", .{ after.?.checkpoint, before.?.checkpoint });
    const at_cursor: ?u64 = if (after) |x| x.checkpoint else if (before) |x| x.checkpoint else null;
    if (at_checkpoint) |req| if (at_cursor) |cur| if (req != cur)
        return v.fmt(a, if (after != null) "options.after" else "options.before", "cursor checkpoint {d} does not match at_checkpoint {d}", .{ cur, req });
    return .{
        .limit = clampLimit(o.limit),
        .descending = descending,
        .lower = if (after) |x| .{ .key = x.key, .inclusive = false } else null,
        .upper = if (before) |x| x.key else null,
        .pin = if (at_checkpoint) |k| .{ .at_checkpoint = k } else if (at_cursor) |k| .{ .cursor = k } else .latest,
        .exhausted = if ((if (descending) after else before) != null) .cursor_bound else .checkpoint_bound,
    };
}

const Scoped = struct { checkpoint: u64, key: []const u8 };

fn scoped(a: Allocator, field: []const u8, data: []const u8, scope: *const Scope, v: *Violation) Error!Scoped {
    const c = try decode(field, data, v);
    if (!scope.accepts(&c)) return v.set(field, scope.mismatch);
    return .{ .checkpoint = c.checkpoint, .key = c.suffix(a) catch return error.OutOfMemory };
}

/// `decode_page_token`. `legacy` is the row the token names when it is a bare-BCS token of this
/// listing and scope (null otherwise); such a token resumes at that row, inclusive.
pub fn parsePage(a: Allocator, page_size: ?u64, token: ?[]const u8, at_checkpoint: ?u64, legacy: ?[]const u8, scope: *const Scope, v: *Violation) Error!Paging {
    var p: Paging = .{ .limit = clampLimit(page_size), .pin = if (at_checkpoint) |k| .{ .at_checkpoint = k } else null };
    const data = token orelse return p;
    if (data.len > max_bytes) return v.set("page_token", "page_token exceeds maximum length");
    if (legacy) |key| {
        if (at_checkpoint != null) return v.set("page_token", "legacy page_token cannot be combined with at_checkpoint");
        p.lower = .{ .key = key, .inclusive = true };
        return p;
    }
    const c = try scoped(a, "page_token", data, scope, v);
    if (at_checkpoint) |req| {
        if (req != c.checkpoint) return v.fmt(a, "page_token", "page_token checkpoint {d} does not match at_checkpoint {d}", .{ c.checkpoint, req });
    } else p.pin = .{ .cursor = c.checkpoint };
    p.lower = .{ .key = c.key, .inclusive = false };
    return p;
}

/// `reject_legacy_paging_with_options`.
pub fn rejectLegacy(page_size: ?u64, token: ?[]const u8, v: *Violation) Error!void {
    if (page_size != null) return v.set("page_size", "page_size and options are mutually exclusive");
    if (token != null) return v.set("page_token", "page_token and options are mutually exclusive");
}
