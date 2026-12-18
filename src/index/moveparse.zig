//! move-core-types' text parser for addresses, module ids and types with its error texts
//! (`parsing/{parser,types,address,values}.rs`), over sui's named addresses
//! (`sui_types::{parse_sui_address, parse_sui_module_id, parse_sui_struct_tag, parse_sui_type_tag}`).
//! typeparse.zig is the sui-sdk-types parser, which the coin types of the requests go through.
const std = @import("std");
const Allocator = std.mem.Allocator;
const types = @import("types");

pub const Error = error{ Invalid, OutOfMemory };

const max_type_depth = 128;
const max_type_nodes = 256;
/// `U256_MAX_DECIMAL_DIGITS`.
const max_decimal_digits = 241 * 32 / 100 + 1;

/// The tokens of both of Rust's token types that a type or an address can hold; `other` is a
/// `ValueToken` no address starts with (`text` is then its Display).
const Kind = enum { space, ident, number, colons, lt, gt, comma, other };
const Tok = struct { kind: Kind, text: []const u8 };

fn typeTokName(k: Kind) []const u8 {
    return switch (k) {
        .space => "[whitespace]",
        .ident => "[identifier]",
        .number => "[address]",
        .colons => "::",
        .lt => "<",
        .gt => ">",
        .comma => ",",
        .other => unreachable,
    };
}

/// One parse: `err` is the Rust error's Display when a call returns error.Invalid.
pub const Parser = struct {
    arena: Allocator,
    err: []const u8 = "",
    toks: []const Tok = &.{},
    pos: usize = 0,
    count: u32 = 0,
    /// The first named address with no binding, in the order `into_type_tag` resolves them. Rust
    /// resolves names only after the whole text parsed.
    unbound: ?[]const u8 = null,

    fn fail(p: *Parser, comptime fmt: []const u8, args: anytype) Error {
        p.err = try std.fmt.allocPrint(p.arena, fmt, args);
        return error.Invalid;
    }

    fn next(p: *Parser) Error!Tok {
        if (p.pos >= p.toks.len) return p.fail("unexpected end of tokens", .{});
        defer p.pos += 1;
        return p.toks[p.pos];
    }
    fn peek(p: *const Parser) ?Kind {
        return if (p.pos < p.toks.len) p.toks[p.pos].kind else null;
    }
    fn expect(p: *Parser, k: Kind) Error![]const u8 {
        const t = try p.next();
        if (t.kind != k) return p.fail("expected token {s}, got {s}", .{ typeTokName(k), typeTokName(t.kind) });
        return t.text;
    }
    fn finish(p: *Parser) Error!void {
        if (p.pos < p.toks.len) return p.fail("Expected end of token stream. Got: {s}", .{p.toks[p.pos].text});
        if (p.unbound) |n| return p.fail("Unbound named address: '{s}'", .{n});
    }

    fn isIdent(c: u8) bool {
        return std.ascii.isAlphanumeric(c) or c == '_';
    }
    /// Rust's `is_ascii_whitespace` (no vertical tab).
    fn isSpace(c: u8) bool {
        return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == 0x0c;
    }
    fn runLen(s: []const u8, from: usize, comptime pred: fn (u8) bool) usize {
        var i = from;
        while (i < s.len and pred(s[i])) i += 1;
        return i;
    }
    fn isHexOr_(c: u8) bool {
        return std.ascii.isHex(c) or c == '_';
    }
    fn isDigitOr_(c: u8) bool {
        return std.ascii.isDigit(c) or c == '_';
    }

    /// `TypeToken::tokenize`.
    fn typeTokens(p: *Parser, text: []const u8) Error!void {
        var out: std.ArrayList(Tok) = .empty;
        var s = text;
        while (s.len > 0) {
            const c = s[0];
            var n: usize = 1;
            const kind: Kind = switch (c) {
                '<' => .lt,
                '>' => .gt,
                ',' => .comma,
                ':' => blk: {
                    if (s.len < 2 or s[1] != ':') return p.fail("unrecognized token: {s}", .{s});
                    n = 2;
                    break :blk .colons;
                },
                else => blk: {
                    if (c == '0' and s.len > 1 and s[1] == 'x') {
                        if (s.len < 3 or !std.ascii.isHex(s[2])) return p.fail("unrecognized token: {s}", .{s});
                        n = runLen(s, 3, isHexOr_);
                        break :blk .number;
                    }
                    if (std.ascii.isDigit(c)) {
                        n = runLen(s, 1, isDigitOr_);
                        break :blk .number;
                    }
                    if (isSpace(c)) {
                        n = runLen(s, 1, isSpace);
                        break :blk .space;
                    }
                    if (std.ascii.isAlphabetic(c) or (c == '_' and s.len > 1 and isIdent(s[1]))) {
                        n = runLen(s, 1, isIdent);
                        break :blk .ident;
                    }
                    return p.fail("unrecognized token: {s}", .{s});
                },
            };
            if (kind != .space) try out.append(p.arena, .{ .kind = kind, .text = s[0..n] });
            s = s[n..];
        }
        p.toks = out.items;
        p.pos = 0;
    }

    /// `ValueToken::tokenize` (what `ParsedAddress::parse` runs on). Tokens are kept with their
    /// Display in `names` since most of them can only be an error.
    fn valueTokens(p: *Parser, text: []const u8, names: *std.ArrayList([]const u8)) Error!void {
        var out: std.ArrayList(Tok) = .empty;
        var s = text;
        while (s.len > 0) {
            const c = s[0];
            var n: usize = 1;
            var kind: Kind = .other;
            var name: []const u8 = "";
            if (std.mem.startsWith(u8, s, "true")) {
                name = "true";
                n = 4;
            } else if (std.mem.startsWith(u8, s, "false")) {
                name = "false";
                n = 5;
            } else if (std.mem.indexOfScalar(u8, "@{}[]()<>,", c) != null) {
                name = s[0..1];
            } else if (c == ':') {
                n = if (s.len > 1 and s[1] == ':') 2 else 1;
                name = s[0..n];
            } else if (c == '0' and s.len > 1 and s[1] == 'x' or std.ascii.isDigit(c)) {
                if (c == '0' and s.len > 1 and s[1] == 'x') {
                    if (s.len < 3 or !std.ascii.isHex(s[2])) return p.fail("unrecognized token: {s}", .{s});
                    n = runLen(s, 3, isHexOr_);
                } else n = runLen(s, 1, isDigitOr_);
                kind = .number;
                name = "[num]";
                for ([_][]const u8{ "u8", "u64", "u16", "u32", "u128", "u256" }) |suffix| if (std.mem.startsWith(u8, s[n..], suffix)) {
                    n += suffix.len;
                    kind = .other;
                    name = "[num typed]";
                    break;
                };
            } else if (c == 'b' and s.len > 1 and s[1] == '"') {
                n = 2;
                while (true) {
                    if (n >= s.len) return p.fail("Unexpected end of string before end quote: {s}", .{s});
                    if (s[n] == '"') break;
                    if (s[n] >= 0x80) return p.fail("Unexpected non-ascii character '{s}' in byte string: {s}", .{ try escapeDefault(p.arena, s[n..]), s });
                    n += 1;
                }
                n += 1;
                if (std.mem.indexOfScalar(u8, s[0..n], '\\') != null) return p.fail("Escape characters not yet supported in byte string: {s}", .{s[0..n]});
                name = "[byte string]";
            } else if (c == 'x' and s.len > 1 and s[1] == '"') {
                n = 2;
                while (true) {
                    if (n >= s.len) return p.fail("Unexpected end of string before end quote: {s}", .{s});
                    if (s[n] == '"') break;
                    if (!std.ascii.isHex(s[n])) return p.fail("Unexpected non-hexdigit '{s}' in hex string: {s}", .{ try escapeDefault(p.arena, s[n..]), s });
                    n += 1;
                }
                n += 1;
                if ((n - 3) % 2 != 0) return p.fail("Expected an even number of hex digits in hex string: {s}", .{s[0..n]});
                name = "[hex string]";
            } else if (c == '"') {
                const q = std.mem.indexOfScalarPos(u8, s, 1, '"') orelse return p.fail("Unexpected end of string before end quote: {s}", .{s});
                n = q + 1;
                if (std.mem.indexOfScalar(u8, s[0..n], '\\') != null) return p.fail("Escape characters not yet supported in utf8 string: {s}", .{s[0..n]});
                name = "[utf8 string]";
            } else if (isSpace(c)) {
                n = runLen(s, 1, isSpace);
                kind = .space;
            } else if (std.ascii.isAlphabetic(c)) {
                n = runLen(s, 1, isIdent);
                kind = .ident;
                name = "[identifier]";
            } else return p.fail("unrecognized token: {s}", .{s});
            if (kind != .space) {
                try out.append(p.arena, .{ .kind = kind, .text = s[0..n] });
                try names.append(p.arena, name);
            }
            s = s[n..];
        }
        p.toks = out.items;
        p.pos = 0;
    }

    /// `char::escape_default` of the first character of `s`.
    fn escapeDefault(a: Allocator, s: []const u8) Error![]const u8 {
        const l = std.unicode.utf8ByteSequenceLength(s[0]) catch return s[0..1];
        if (l > s.len) return s[0..1];
        const cp = std.unicode.utf8Decode(s[0..l]) catch return s[0..1];
        return switch (cp) {
            '\t' => "\\t",
            '\r' => "\\r",
            '\n' => "\\n",
            '\'' => "\\'",
            '"' => "\\\"",
            '\\' => "\\\\",
            0x20, 0x21, 0x23...0x26, 0x28...0x5b, 0x5d...0x7e => s[0..1],
            else => std.fmt.allocPrint(a, "\\u{{{x}}}", .{cp}),
        };
    }

    fn named(n: []const u8) ?u16 {
        const known = [_]struct { []const u8, u16 }{ .{ "deepbook", 0xdee9 }, .{ "std", 1 }, .{ "sui", 2 }, .{ "sui_system", 3 }, .{ "bridge", 0xb } };
        for (known) |k| if (std.mem.eql(u8, n, k[0])) return k[1];
        return null;
    }

    /// `parse_address_impl` and the name's binding (`resolve_address`).
    fn addressOf(p: *Parser, t: Tok) Error![32]u8 {
        if (t.kind == .ident) {
            var out: [32]u8 = @splat(0);
            if (named(t.text)) |v| {
                std.mem.writeInt(u16, out[30..32], v, .big);
            } else if (p.unbound == null) p.unbound = t.text;
            return out;
        }
        return numberOf(t.text) orelse p.fail("Failed to parse numerical address '{s}'. Got error: Invalid address literal. The numeric value is too large. The maximum size is 32 bytes", .{t.text});
    }

    /// `parse_address_number`: decimal or 0x hex, `_` skipped.
    fn numberOf(text: []const u8) ?[32]u8 {
        const hex = std.mem.startsWith(u8, text, "0x");
        const base: u512 = if (hex) 16 else 10;
        var digits: usize = 0;
        var v: u512 = 0;
        for (if (hex) text[2..] else text) |c| {
            if (c == '_') continue;
            digits += 1;
            if (digits > @as(usize, if (hex) 64 else max_decimal_digits)) return null;
            v = v * base + (std.fmt.charToDigit(c, 16) catch return null);
        }
        if (digits == 0 or v > std.math.maxInt(u256)) return null;
        var out: [32]u8 = undefined;
        std.mem.writeInt(u256, &out, @intCast(v), .big);
        return out;
    }

    const ModuleId = struct { address: [32]u8, module: []const u8 };

    /// `parse_module_id_from_type_token`.
    fn moduleIdFrom(p: *Parser, t: Tok) Error!ModuleId {
        if (t.kind != .ident and t.kind != .number) return p.fail("unexpected token {s}, expected address", .{typeTokName(t.kind)});
        const a = try p.addressOf(t);
        _ = try p.expect(.colons);
        return .{ .address = a, .module = try p.expect(.ident) };
    }

    /// `parse_type_impl`.
    fn typeImpl(p: *Parser, depth: u32) Error!types.TypeTag {
        p.count += 1;
        if (depth > max_type_depth or p.count > max_type_nodes) return p.fail("Type exceeds maximum nesting depth or node count", .{});
        const t = try p.next();
        if (t.kind == .ident) {
            const prims = [_]struct { []const u8, types.TypeTag }{
                .{ "u8", .u8 },     .{ "u16", .u16 },   .{ "u32", .u32 },         .{ "u64", .u64 },       .{ "u128", .u128 },
                .{ "u256", .u256 }, .{ "bool", .bool }, .{ "address", .address }, .{ "signer", .signer },
            };
            for (prims) |pr| if (std.mem.eql(u8, t.text, pr[0])) return pr[1];
            if (std.mem.eql(u8, t.text, "vector")) {
                _ = try p.expect(.lt);
                const inner = try p.arena.create(types.TypeTag);
                inner.* = try p.typeImpl(depth + 1);
                _ = try p.expect(.gt);
                return .{ .vector = inner };
            }
        } else if (t.kind != .number) return p.fail("unexpected token {s}, expected type", .{typeTokName(t.kind)});
        const m = try p.moduleIdFrom(t);
        _ = try p.expect(.colons);
        const name = try p.expect(.ident);
        var args: std.ArrayList(types.TypeTag) = .empty;
        if (p.peek() == .lt) {
            p.pos += 1;
            while (p.peek() != .gt) {
                try args.append(p.arena, try p.typeImpl(depth + 1));
                if (p.peek() == .gt) break;
                _ = try p.expect(.comma);
            }
            _ = try p.expect(.gt);
            if (args.items.len == 0) return p.fail("expected at least one type argument", .{});
        }
        return .{ .@"struct" = .{ .address = .{ .@"0" = m.address }, .module = .{ .@"0" = m.module }, .name = .{ .@"0" = name }, .type_args = args.items } };
    }

    fn reset(p: *Parser) void {
        p.* = .{ .arena = p.arena };
    }

    /// `parse_sui_type_tag`.
    pub fn typeTag(p: *Parser, s: []const u8) Error!types.TypeTag {
        p.reset();
        try p.typeTokens(s);
        const t = try p.typeImpl(0);
        try p.finish();
        return t;
    }

    /// `parse_sui_struct_tag`.
    pub fn structTag(p: *Parser, s: []const u8) Error!types.StructTag {
        p.reset();
        const t = p.parseDatatype(s) catch |e| {
            if (e == error.Invalid) return p.fail("Invalid datatype: {s}. Got error: {s}", .{ s, p.err });
            return e;
        };
        const st = switch (t) {
            .@"struct" => |x| x,
            else => return p.fail("Invalid datatype: {s}", .{s}),
        };
        if (p.unbound) |n| return p.fail("Unbound named address: '{s}'", .{n});
        return st;
    }
    fn parseDatatype(p: *Parser, s: []const u8) Error!types.TypeTag {
        try p.typeTokens(s);
        const t = try p.typeImpl(0);
        if (p.pos < p.toks.len) return p.fail("Expected end of token stream. Got: {s}", .{p.toks[p.pos].text});
        return t;
    }

    /// `parse_sui_module_id`.
    pub fn moduleId(p: *Parser, s: []const u8) Error!ModuleId {
        p.reset();
        try p.typeTokens(s);
        const m = try p.moduleIdFrom(try p.next());
        try p.finish();
        return m;
    }

    /// `parse_sui_address`.
    pub fn address(p: *Parser, s: []const u8) Error![32]u8 {
        p.reset();
        var names: std.ArrayList([]const u8) = .empty;
        try p.valueTokens(s, &names);
        const t = try p.next();
        if (t.kind != .ident and t.kind != .number) return p.fail("unexpected token {s}, expected identifier or number", .{names.items[0]});
        const a = try p.addressOf(t);
        try p.finish();
        return a;
    }
};
