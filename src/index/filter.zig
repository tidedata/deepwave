//! StateService filters (`ObjectFilter`, `DynamicFieldFilter`) as key ranges of the owner index:
//! the port of sui-rpc-api 1.86.1 `grpc/v2/state_service/filter.rs`, sui-types
//! `storage/object_filter.rs` and sui-rpc-store `reader/key_ranges.rs`. Every predicate selects the
//! keys under a byte prefix (a union and difference of prefixes for a field's name type), and AND,
//! OR and NOT of such sets are again sorted, disjoint ranges, so a listing only reads matching
//! rows. Ranges are over key suffixes: the owner prefix is not part of them.
const std = @import("std");
const Allocator = std.mem.Allocator;
const bcs = @import("bcs");
const types = @import("types");
const serve = @import("serve");
const cursor = @import("cursor.zig");
const moveparse = @import("moveparse.zig");
const proto = serve.proto;
const Violation = cursor.Violation;

const max_literals = 32;
/// `MAX_ECHOED_LEN`.
const max_echoed = 256;

// ---------------------------------------------------------------------------- ranges

/// `[start, end)`; a null `end` is unbounded.
pub const Range = struct {
    start: []const u8,
    end: ?[]const u8,

    fn holds(r: *const Range, key: []const u8) bool {
        return !less(key, r.start) and beforeEnd(key, r.end);
    }
};

fn less(a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}
/// `before_end`.
pub fn beforeEnd(key: []const u8, end: ?[]const u8) bool {
    return less(key, end orelse return true);
}
/// `end_at_or_before`.
fn endsFirst(a: ?[]const u8, b: ?[]const u8) bool {
    const y = b orelse return true;
    const x = a orelse return false;
    return !less(y, x);
}

/// `KeyRanges`: sorted ranges that neither overlap nor touch.
pub const Ranges = []const Range;

pub const everything: Ranges = &.{.{ .start = "", .end = null }};

/// Every key that starts with `p`.
pub fn prefixRange(a: Allocator, p: []const u8) !Ranges {
    const out = try a.alloc(Range, 1);
    out[0] = .{ .start = p, .end = try nextPrefix(a, p) };
    return out;
}

/// `next_prefix`: the lowest string above every string with prefix `p` (null: there is none).
pub fn nextPrefix(a: Allocator, p: []const u8) !?[]const u8 {
    var n = p.len;
    while (n > 0 and p[n - 1] == 0xff) n -= 1;
    if (n == 0) return null;
    const out = try a.dupe(u8, p[0..n]);
    out[n - 1] += 1;
    return out;
}

fn unite(a: Allocator, x: Ranges, y: Ranges) !Ranges {
    const all = try std.mem.concat(a, Range, &.{ x, y });
    std.mem.sort(Range, all, {}, struct {
        fn f(_: void, l: Range, r: Range) bool {
            return less(l.start, r.start);
        }
    }.f);
    var n: usize = 0;
    for (all) |r| {
        if (n > 0) {
            const last = &all[n - 1];
            if (last.end == null or !less(last.end.?, r.start)) {
                if (!endsFirst(r.end, last.end)) last.end = r.end;
                continue;
            }
        }
        all[n] = r;
        n += 1;
    }
    return all[0..n];
}

pub fn intersect(a: Allocator, x: Ranges, y: Ranges) !Ranges {
    var out: std.ArrayList(Range) = .empty;
    var i: usize = 0;
    var j: usize = 0;
    while (i < x.len and j < y.len) {
        const start = if (less(x[i].start, y[j].start)) y[j].start else x[i].start;
        const x_first = endsFirst(x[i].end, y[j].end);
        const end = if (x_first) x[i].end else y[j].end;
        if (beforeEnd(start, end)) try out.append(a, .{ .start = start, .end = end });
        if (x_first) i += 1 else j += 1;
    }
    return out.items;
}

fn complement(a: Allocator, x: Ranges) !Ranges {
    var out: std.ArrayList(Range) = .empty;
    var gap: ?[]const u8 = "";
    for (x) |r| {
        const start = gap orelse break;
        if (less(start, r.start)) try out.append(a, .{ .start = start, .end = r.start });
        gap = r.end;
    }
    if (gap) |start| try out.append(a, .{ .start = start, .end = null });
    return out.items;
}

fn subtract(a: Allocator, x: Ranges, y: Ranges) !Ranges {
    return intersect(a, x, try complement(a, y));
}

/// `KeyRanges::restrict` to what a listing call may still return.
pub fn restrict(a: Allocator, x: Ranges, lower: ?cursor.Lower, upper: ?[]const u8) !Ranges {
    if (lower == null and upper == null) return x;
    const start = if (lower) |l| (if (l.inclusive) l.key else try std.mem.concat(a, u8, &.{ l.key, &.{0} })) else "";
    return intersect(a, x, &.{.{ .start = start, .end = upper }});
}

pub fn contains(x: Ranges, key: []const u8) bool {
    for (x) |*r| if (r.holds(key)) return true;
    return false;
}

// ---------------------------------------------------------------------------- patterns

/// `StructTypePattern` as `TypeFilter` encodes it: the leading bytes of bcs(StructTag) of every
/// type it matches. `tag` is the full BCS of a `Type` pattern.
pub const Pattern = struct { prefix: []const u8, tag: ?[]const u8 = null };

/// `StructTypePattern::from_str`. On error.Invalid `p.err` holds the text.
pub fn structPattern(p: *moveparse.Parser, s: []const u8) moveparse.Error!Pattern {
    const head = s[0 .. std.mem.indexOfScalar(u8, s, '<') orelse s.len];
    switch (std.mem.count(u8, head, "::")) {
        0 => {
            const a = try p.address(s);
            return .{ .prefix = try p.arena.dupe(u8, &a) };
        },
        1 => {
            const m = try p.moduleId(s);
            var out: std.ArrayList(u8) = .empty;
            try out.appendSlice(p.arena, &m.address);
            try appendIdent(p.arena, &out, m.module);
            return .{ .prefix = out.items };
        },
        2 => return typePattern(p.arena, try p.structTag(s)),
        else => {
            p.err = "expected `address[::module[::Name[<type_params>]]]`";
            return error.Invalid;
        },
    }
}

/// A type without parameters matches every instantiation: its encoding stops after the name.
fn typePattern(a: Allocator, t: types.StructTag) !Pattern {
    const full = bcs.encodeAlloc(types.StructTag, a, &t) catch return error.OutOfMemory;
    return .{ .tag = full, .prefix = if (t.type_args.len == 0) full[0 .. full.len - 1] else full };
}

fn appendIdent(a: Allocator, out: *std.ArrayList(u8), s: []const u8) !void {
    var n = s.len;
    while (n >= 0x80) : (n >>= 7) try out.append(a, @as(u8, @truncate(n)) | 0x80);
    try out.append(a, @truncate(n));
    try out.appendSlice(a, s);
}

/// `NameTypePattern::from_str` and `name_type_prefix`: the leading bytes of bcs(TypeTag) of every
/// name type it matches.
pub fn namePrefix(p: *moveparse.Parser, s: []const u8) moveparse.Error![]const u8 {
    const a = p.arena;
    if (p.typeTag(s)) |t| {
        switch (t) {
            .@"struct" => |st| return structName(a, (try typePattern(a, st)).prefix),
            else => return bcs.encodeAlloc(types.TypeTag, a, &t) catch return error.OutOfMemory,
        }
    } else |e| if (e != error.Invalid) return e;
    const type_error = p.err;
    const pat = structPattern(p, s) catch |e| {
        p.err = type_error;
        return e;
    };
    return structName(a, pat.prefix);
}

fn structName(a: Allocator, prefix: []const u8) ![]const u8 {
    return std.mem.concat(a, u8, &.{ &.{7}, prefix });
}

/// `truncate_echo`: at most 256 bytes of client text, cut on a character boundary.
pub fn truncateEcho(a: Allocator, text: []const u8) ![]const u8 {
    if (text.len <= max_echoed) return text;
    var n: usize = max_echoed;
    while (n > 0 and text[n] & 0xc0 == 0x80) n -= 1;
    return std.fmt.allocPrint(a, "{s}... ({d} bytes)", .{ text[0..n], text.len });
}

// ---------------------------------------------------------------------------- request filters

const literals_field = "filter.terms.literals";
const object_type_field = "filter.terms.literals.object_type.object_type";
const name_type_field = "filter.terms.literals.name_type.name_type";

const Predicate = union(enum) { unset, text: ?[]const u8, dynamic_object_field };
const Literal = struct { negated: bool = false, predicate: Predicate = .unset };
const Kind = enum { objects, fields };
pub const Error = cursor.Error || error{Malformed};

/// The terms of a filter message (`parts`: every occurrence of the request's filter field, which
/// prost merges: their terms add up).
fn decodeTerms(a: Allocator, parts: []const []const u8, kind: Kind) Error![]const []const Literal {
    var terms: std.ArrayList([]const Literal) = .empty;
    for (parts) |part| {
        var r = proto.Reader.init(part);
        while (try r.next()) |f| if (f.number == 1) {
            var lits: std.ArrayList(Literal) = .empty;
            var tr = proto.Reader.init(try proto.Reader.bytesOf(f));
            while (try tr.next()) |lf| if (lf.number == 1) try lits.append(a, try decodeLiteral(try proto.Reader.bytesOf(lf), kind));
            try terms.append(a, lits.items);
        };
    }
    return terms.items;
}

fn decodeLiteral(data: []const u8, kind: Kind) error{Malformed}!Literal {
    var l: Literal = .{};
    var r = proto.Reader.init(data);
    while (try r.next()) |f| switch (f.number) {
        1 => l.negated = (try proto.Reader.varintOf(f)) != 0,
        2 => {
            const body = try proto.Reader.bytesOf(f);
            if (l.predicate != .text) l.predicate = .{ .text = null };
            var tr = proto.Reader.init(body);
            while (try tr.next()) |tf| if (tf.number == 1) {
                l.predicate.text = try proto.Reader.stringOf(tf);
            };
        },
        3 => if (kind == .fields) {
            _ = try proto.Reader.bytesOf(f);
            l.predicate = .dynamic_object_field;
        },
        else => {},
    };
    return l;
}

/// `validate_shape`.
fn validateShape(a: Allocator, terms: []const []const Literal, v: *Violation) Error!void {
    if (terms.len == 0) return v.setMissing("filter.terms", "at least one filter term is required");
    var total: usize = 0;
    for (terms) |t| {
        if (t.len == 0) return v.setMissing(literals_field, "every filter term needs at least one literal");
        total += t.len;
    }
    if (total > max_literals) return v.set(literals_field, try std.fmt.allocPrint(a, "filter contains {d} literals; at most {d} are allowed", .{ total, max_literals }));
}

fn required(text: ?[]const u8, field: []const u8, v: *Violation) Error![]const u8 {
    return text orelse return v.setMissing(field, "type is required");
}

fn invalidType(a: Allocator, text: []const u8, err: []const u8, field: []const u8, v: *Violation) Error {
    return v.set(field, try std.fmt.allocPrint(a, "invalid type `{s}`: {s}", .{ try truncateEcho(a, text), try truncateEcho(a, err) }));
}

const unset_text = "predicate is unset or not supported by this server";

/// `owned_object_filter` and `owned_object_ranges`: the key suffixes an `ObjectFilter` selects.
pub fn objectRanges(a: Allocator, parts: []const []const u8, v: *Violation) Error!Ranges {
    const terms = try decodeTerms(a, parts, .objects);
    try validateShape(a, terms, v);
    var p: moveparse.Parser = .{ .arena = a };
    var out: Ranges = &.{};
    for (terms) |term| {
        var sel = everything;
        for (term) |lit| {
            const text = switch (lit.predicate) {
                .text => |t| try required(t, object_type_field, v),
                else => return v.setMissing(literals_field, unset_text),
            };
            const pat = structPattern(&p, text) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Invalid => return invalidType(a, text, p.err, object_type_field, v),
            };
            sel = try narrow(a, sel, try prefixRange(a, pat.prefix), lit.negated);
        }
        out = try unite(a, out, sel);
    }
    return out;
}

fn narrow(a: Allocator, sel: Ranges, r: Ranges, negated: bool) !Ranges {
    return if (negated) subtract(a, sel, r) else intersect(a, sel, r);
}

/// `0x2::dynamic_field::Field` up to its first type parameter, the name type.
const field_prefix = framework ++ [_]u8{13} ++ "dynamic_field".* ++ [_]u8{5} ++ "Field".* ++ [_]u8{2};
/// ... whose name type is `0x2::dynamic_object_field::Wrapper`, up to its parameter count.
const wrapper_prefix = field_prefix ++ [_]u8{7} ++ framework ++ [_]u8{20} ++ "dynamic_object_field".* ++ [_]u8{7} ++ "Wrapper".*;
const framework: [32]u8 = blk: {
    var x: [32]u8 = @splat(0);
    x[31] = 2;
    break :blk x;
};

/// `dynamic_field_filter` and `dynamic_field_ranges`. A name type selects the fields of that name
/// type and, behind `Wrapper`, the dynamic object fields of it; only `Field` objects match.
pub fn fieldRanges(a: Allocator, parts: []const []const u8, v: *Violation) Error!Ranges {
    const terms = try decodeTerms(a, parts, .fields);
    try validateShape(a, terms, v);
    const universe = try prefixRange(a, &field_prefix);
    const object_fields = try prefixRange(a, &wrapper_prefix);
    var p: moveparse.Parser = .{ .arena = a };
    var out: Ranges = &.{};
    for (terms) |term| {
        var sel = universe;
        for (term) |lit| {
            const r = switch (lit.predicate) {
                .unset => return v.setMissing(literals_field, unset_text),
                .dynamic_object_field => object_fields,
                .text => |t| blk: {
                    const text = try required(t, name_type_field, v);
                    const name = namePrefix(&p, text) catch |e| switch (e) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.Invalid => return invalidType(a, text, p.err, name_type_field, v),
                    };
                    const inline_value = try subtract(a, try prefixRange(a, try std.mem.concat(a, u8, &.{ &field_prefix, name })), object_fields);
                    const object_value = try prefixRange(a, try std.mem.concat(a, u8, &.{ &wrapper_prefix, &.{1}, name }));
                    break :blk try unite(a, inline_value, object_value);
                },
            };
            sel = try narrow(a, sel, r, lit.negated);
        }
        out = try unite(a, out, sel);
    }
    return out;
}
