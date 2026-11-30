//! The checkpoint fork dump of sui-core `checkpoints/mod.rs` `diagnose_split_brain`: when the
//! signature aggregator finds that no digest can reach quorum, the validator asks one random
//! validator of every disagreeing faction for its pending (locally computed) checkpoint with
//! contents (`CheckpointRequestV2 { sequence_number, request_content: true, certified: false }`)
//! and writes `checkpoint_fork_dump.txt` into a fresh temp directory:
//!
//!   Checkpoint Fork Dump - Authority k#<4 bytes hex>..: \nDatetime: SystemTime { .. }
//!
//! then, per answering validator (joined by two blank lines), the sequence number, both names and
//! digests, and four unified diffs (diffy 0.3 `create_patch`, local as "original", the other as
//! "modified"): the summaries' `{:?}`, the contents' `{:?}`, the transaction digests' `{:#?}` and the
//! effects digests' `{:#?}`.
//!
//! The text is the Rust one byte for byte for what deepwave can print: the Debug forms below are those
//! the derives of sui-types produce (base58 digests, `k#` hex authority names, `OnceCell(Uninit)` for
//! the contents' skipped digest cell, which neither side has computed when it is printed), and the
//! diff is a port of diffy 0.3.0 (Myers with its divide and conquer, `cleanup::compact`, hunks with
//! three lines of context, `PatchFormatter` without colour). User signatures print as the parsed
//! Rust values do, MultiSig, MultiSigLegacy, zkLogin and passkey included (vectors sig_*); a
//! non-ASCII string in a zkLogin or passkey field prints raw, not with `escape_debug`.
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const b58 = @import("serve").b58;

const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

// ------------------------------------------------------------------ diffy 0.3.0 create_patch

const R = struct {
    s: []const u64,
    off: usize,
    len: usize,

    fn items(r: R) []const u64 {
        return r.s[r.off..][0..r.len];
    }
    fn slice(r: R, lo: usize, hi: usize) R {
        return .{ .s = r.s, .off = r.off + lo, .len = hi - lo };
    }
};

const Tag = enum { equal, delete, insert };

/// `DiffRange`: `a` is the inner range (old for Equal and Delete, new for Insert), `b` the new
/// range of an Equal.
const DR = struct {
    tag: Tag,
    a: R,
    b: R = .{ .s = &.{}, .off = 0, .len = 0 },

    fn len(d: DR) usize {
        return d.a.len;
    }
    fn isEmpty(d: DR) bool {
        return d.a.len == 0;
    }
    fn each(d: *DR, comptime f: fn (*R, usize) void, n: usize) void {
        f(&d.a, n);
        if (d.tag == .equal) f(&d.b, n);
    }
    fn growUp(r: *R, n: usize) void {
        r.off -= n;
        r.len += n;
    }
    fn growDown(r: *R, n: usize) void {
        r.len += n;
    }
    fn shrinkFront(r: *R, n: usize) void {
        r.off += n;
        r.len -= n;
    }
    fn shrinkBack(r: *R, n: usize) void {
        r.len -= n;
    }
    fn shiftUp(r: *R, n: usize) void {
        r.off -= n;
    }
    fn shiftDown(r: *R, n: usize) void {
        r.off += n;
    }
};

fn prefixLen(x: []const u64, y: []const u64) usize {
    const n = @min(x.len, y.len);
    for (0..n) |i| if (x[i] != y[i]) return i;
    return n;
}

fn suffixLen(x: []const u64, y: []const u64) usize {
    const n = @min(x.len, y.len);
    for (0..n) |i| if (x[x.len - 1 - i] != y[y.len - 1 - i]) return i;
    return n;
}

const V = struct {
    off: isize,
    v: []usize,
    fn at(s: *V, k: isize) *usize {
        return &s.v[@intCast(k + s.off)];
    }
};

fn maxD(l1: usize, l2: usize) usize {
    return (l1 + l2 + 1) / 2 + 1;
}

const Snake = struct { x_start: usize, y_start: usize };

fn absI(x: isize) isize {
    return if (x < 0) -x else x;
}

/// `find_middle_snake`.
fn middleSnake(old: R, new: R, vf: *V, vb: *V) Snake {
    const n = old.len;
    const m = new.len;
    const ni: isize = @intCast(n);
    const mi: isize = @intCast(m);
    const delta = ni - mi;
    const odd = (delta & 1) == 1;
    vf.at(1).* = 0;
    vb.at(1).* = 0;
    const d_max: isize = @intCast(maxD(n, m));
    var d: isize = 0;
    while (d < d_max) : (d += 1) {
        var k = d;
        while (k >= -d) : (k -= 2) {
            var x: usize = if (k == -d or (k != d and vf.at(k - 1).* < vf.at(k + 1).*)) vf.at(k + 1).* else vf.at(k - 1).* + 1;
            var y: isize = @as(isize, @intCast(x)) - k;
            const x0 = x;
            const y0 = y;
            if (x <= n and y >= 0 and y <= mi) {
                const adv = prefixLen(old.items()[x..], new.items()[@intCast(y)..]);
                x += adv;
                y += @intCast(adv);
            }
            vf.at(k).* = x;
            if (odd and absI(k - delta) <= d - 1) {
                if (vf.at(k).* + vb.at(-(k - delta)).* >= n) return .{ .x_start = x0, .y_start = @intCast(y0) };
            }
        }
        k = d;
        while (k >= -d) : (k -= 2) {
            var x: usize = if (k == -d or (k != d and vb.at(k - 1).* < vb.at(k + 1).*)) vb.at(k + 1).* else vb.at(k - 1).* + 1;
            var y: isize = @as(isize, @intCast(x)) - k;
            if (x < n and y >= 0 and y < mi) {
                const adv = suffixLen(old.items()[0 .. n - x], new.items()[0..@intCast(mi - y)]);
                x += adv;
                y += @intCast(adv);
            }
            vb.at(k).* = x;
            if (!odd and absI(k - delta) <= d) {
                if (vb.at(k).* + vf.at(-(k - delta)).* >= n) return .{ .x_start = n - x, .y_start = @intCast(mi - y) };
            }
        }
    }
    unreachable; // "unable to find a middle snake"
}

fn conquer(gpa: Allocator, old0: R, new0: R, vf: *V, vb: *V, sol: *std.ArrayList(DR)) Allocator.Error!void {
    var old = old0;
    var new = new0;
    const pre = prefixLen(old.items(), new.items());
    if (pre > 0) try sol.append(gpa, .{ .tag = .equal, .a = old.slice(0, pre), .b = new.slice(0, pre) });
    old = old.slice(pre, old.len);
    new = new.slice(pre, new.len);
    const suf = suffixLen(old.items(), new.items());
    const suffix: DR = .{ .tag = .equal, .a = old.slice(old.len - suf, old.len), .b = new.slice(new.len - suf, new.len) };
    old = old.slice(0, old.len - suf);
    new = new.slice(0, new.len - suf);
    if (old.len == 0 and new.len == 0) {} else if (old.len == 0) {
        try sol.append(gpa, .{ .tag = .insert, .a = new });
    } else if (new.len == 0) {
        try sol.append(gpa, .{ .tag = .delete, .a = old });
    } else {
        const sn = middleSnake(old, new, vf, vb);
        try conquer(gpa, old.slice(0, sn.x_start), new.slice(0, sn.y_start), vf, vb, sol);
        try conquer(gpa, old.slice(sn.x_start, old.len), new.slice(sn.y_start, new.len), vf, vb, sol);
    }
    if (suf > 0) try sol.append(gpa, suffix);
}

/// `myers::diff` over line ids.
fn myers(gpa: Allocator, old: []const u64, new: []const u64) Allocator.Error!std.ArrayList(DR) {
    const md = maxD(old.len, new.len);
    var vf: V = .{ .off = @intCast(md), .v = try gpa.alloc(usize, 2 * md) };
    defer gpa.free(vf.v);
    var vb: V = .{ .off = @intCast(md), .v = try gpa.alloc(usize, 2 * md) };
    defer gpa.free(vb.v);
    @memset(vf.v, 0);
    @memset(vb.v, 0);
    var sol: std.ArrayList(DR) = .empty;
    errdefer sol.deinit(gpa);
    try conquer(gpa, .{ .s = old, .off = 0, .len = old.len }, .{ .s = new, .off = 0, .len = new.len }, &vf, &vb, &sol);
    return sol;
}

/// `shift_diff_up`.
fn shiftDiffUp(gpa: Allocator, d: *std.ArrayList(DR), p0: usize) Allocator.Error!usize {
    var p = p0;
    while (p >= 1) {
        const this = d.items[p];
        const prev = d.items[p - 1];
        if (prev.tag == .equal and this.tag != .equal) {
            // Insert against the Equal's old side, Delete against its new side
            const other = if (this.tag == .insert) prev.a else prev.b;
            const s = suffixLen(this.a.items(), other.items());
            if (s != 0) {
                if (p + 1 < d.items.len and d.items[p + 1].tag == .equal) {
                    d.items[p + 1].each(DR.growUp, s);
                } else {
                    const eq: DR = if (this.tag == .insert)
                        .{ .tag = .equal, .a = prev.a.slice(prev.a.len - s, prev.a.len), .b = this.a.slice(this.a.len - s, this.a.len) }
                    else
                        .{ .tag = .equal, .a = this.a.slice(this.a.len - s, this.a.len), .b = prev.b.slice(prev.b.len - s, prev.b.len) };
                    try d.insert(gpa, p + 1, eq);
                }
                d.items[p].each(DR.shiftUp, s);
                d.items[p - 1].each(DR.shrinkBack, s);
                if (d.items[p - 1].isEmpty()) {
                    _ = d.orderedRemove(p - 1);
                    p -= 1;
                }
            } else if (d.items[p - 1].isEmpty()) {
                _ = d.orderedRemove(p - 1);
                p -= 1;
            } else break;
        } else if (this.tag != prev.tag) {
            std.mem.swap(DR, &d.items[p - 1], &d.items[p]);
            p -= 1;
        } else if (this.tag != .equal) {
            d.items[p - 1].each(DR.growDown, this.len());
            _ = d.orderedRemove(p);
            p -= 1;
        } else unreachable; // "range to shift must be either Insert or Delete"
    }
    return p;
}

/// `shift_diff_down`.
fn shiftDiffDown(gpa: Allocator, d: *std.ArrayList(DR), p0: usize) Allocator.Error!usize {
    var p = p0;
    while (p + 1 < d.items.len) {
        const this = d.items[p];
        const next = d.items[p + 1];
        if (next.tag == .equal and this.tag != .equal) {
            const other = if (this.tag == .insert) next.a else next.b;
            const s = prefixLen(this.a.items(), other.items());
            if (s != 0) {
                if (p >= 1 and d.items[p - 1].tag == .equal) {
                    d.items[p - 1].each(DR.growDown, s);
                } else {
                    const eq: DR = if (this.tag == .insert)
                        .{ .tag = .equal, .a = next.a.slice(0, s), .b = this.a.slice(0, s) }
                    else
                        .{ .tag = .equal, .a = this.a.slice(0, s), .b = next.b.slice(0, s) };
                    try d.insert(gpa, p, eq);
                    p += 1;
                }
                d.items[p].each(DR.shiftDown, s);
                d.items[p + 1].each(DR.shrinkFront, s);
                if (d.items[p + 1].isEmpty()) _ = d.orderedRemove(p + 1);
            } else if (d.items[p + 1].isEmpty()) {
                _ = d.orderedRemove(p + 1);
            } else break;
        } else if (this.tag != next.tag) {
            std.mem.swap(DR, &d.items[p], &d.items[p + 1]);
            p += 1;
        } else if (this.tag != .equal) {
            d.items[p].each(DR.growDown, next.len());
            _ = d.orderedRemove(p + 1);
        } else unreachable;
    }
    return p;
}

/// `cleanup::compact`: deletions first, then insertions.
fn compact(gpa: Allocator, d: *std.ArrayList(DR)) Allocator.Error!void {
    inline for (.{ Tag.delete, Tag.insert }) |t| {
        var p: usize = 0;
        while (p < d.items.len) {
            if (d.items[p].tag == t) {
                p = try shiftDiffUp(gpa, d, p);
                p = try shiftDiffDown(gpa, d, p);
            }
            p += 1;
        }
    }
}

/// `LineIter`: lines with their `\n`, the last one without when the text does not end in one.
fn splitLines(gpa: Allocator, text: []const u8) Allocator.Error![][]const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(gpa);
    var rest = text;
    while (rest.len > 0) {
        const end = if (std.mem.indexOfScalar(u8, rest, '\n')) |i| i + 1 else rest.len;
        try out.append(gpa, rest[0..end]);
        rest = rest[end..];
    }
    return out.toOwnedSlice(gpa);
}

const Classifier = struct {
    ids: std.StringHashMapUnmanaged(u64) = .empty,
    next: u64 = 0,
    fn classify(c: *Classifier, gpa: Allocator, lines: []const []const u8) Allocator.Error![]u64 {
        const out = try gpa.alloc(u64, lines.len);
        for (lines, out) |l, *o| {
            const gop = try c.ids.getOrPut(gpa, l);
            if (!gop.found_existing) {
                gop.value_ptr.* = c.next;
                c.next += 1;
            }
            o.* = gop.value_ptr.*;
        }
        return out;
    }
};

const Edit = struct { old_lo: usize, old_hi: usize, new_lo: usize, new_hi: usize };

/// `build_edit_script`.
fn editScript(gpa: Allocator, sol: []const DR) Allocator.Error![]Edit {
    var out: std.ArrayList(Edit) = .empty;
    errdefer out.deinit(gpa);
    var ia: usize = 0;
    var ib: usize = 0;
    var cur: ?Edit = null;
    for (sol) |d| {
        switch (d.tag) {
            .equal => {
                ia += d.a.len;
                ib += d.b.len;
                if (cur) |c| try out.append(gpa, c);
                cur = null;
            },
            .delete => {
                if (cur) |*c| c.old_hi += d.a.len else cur = .{ .old_lo = ia, .old_hi = ia + d.a.len, .new_lo = ib, .new_hi = ib };
                ia += d.a.len;
            },
            .insert => {
                if (cur) |*c| c.new_hi += d.a.len else cur = .{ .old_lo = ia, .old_hi = ia, .new_lo = ib, .new_hi = ib + d.a.len };
                ib += d.a.len;
            },
        }
    }
    if (cur) |c| try out.append(gpa, c);
    return out.toOwnedSlice(gpa);
}

const Line = struct { sign: u8, text: []const u8 };

fn calcEnd(ctx: usize, l1: usize, l2: usize, e1: usize, e2: usize) struct { usize, usize } {
    const post = @min(ctx, @min(l1 -| e1, l2 -| e2));
    return .{ e1 + post, e2 + post };
}

/// `lines.get(lo..hi)` flattened: nothing when the range is out of bounds.
fn getRange(lines: []const []const u8, lo: usize, hi: usize) []const []const u8 {
    if (lo > hi or hi > lines.len) return &.{};
    return lines[lo..hi];
}

fn writeHunkRange(w: *Writer, start: usize, len: usize) Writer.Error!void {
    try w.print("{d}", .{start});
    if (len != 1) try w.print(",{d}", .{len});
}

/// `diffy::create_patch(original, modified).to_string()`.
pub fn createPatch(gpa: Allocator, w: *Writer, original: []const u8, modified: []const u8) (Allocator.Error || Writer.Error)!void {
    var ar = std.heap.ArenaAllocator.init(gpa);
    defer ar.deinit();
    const a = ar.allocator();
    const l1 = try splitLines(a, original);
    const l2 = try splitLines(a, modified);
    var cls: Classifier = .{};
    const id1 = try cls.classify(a, l1);
    const id2 = try cls.classify(a, l2);
    var sol = try myers(a, id1, id2);
    try compact(a, &sol);
    const script = try editScript(a, sol.items);

    try w.writeAll("--- original\n+++ modified\n");
    const ctx = 3;
    var lines: std.ArrayList(Line) = .empty;
    var idx: usize = 0;
    while (idx < script.len) {
        var s = script[idx];
        const start1 = s.old_lo -| ctx;
        const start2 = s.new_lo -| ctx;
        var end1, var end2 = calcEnd(ctx, l1.len, l2.len, s.old_hi, s.new_hi);
        lines.clearRetainingCapacity();
        for (getRange(l2, start2, s.new_lo)) |t| try lines.append(a, .{ .sign = ' ', .text = t });
        while (true) {
            for (getRange(l1, s.old_lo, s.old_hi)) |t| try lines.append(a, .{ .sign = '-', .text = t });
            for (getRange(l2, s.new_lo, s.new_hi)) |t| try lines.append(a, .{ .sign = '+', .text = t });
            if (idx + 1 < script.len) {
                const nx = script[idx + 1];
                const start1_next = @min(nx.old_lo, l1.len -% 1) -| ctx;
                if (start1_next < end1) {
                    const between = @min(nx.old_lo -| s.old_hi, nx.new_lo -| s.new_hi);
                    for (0..between) |j| {
                        const k2 = s.new_hi + j;
                        if (k2 < l2.len) try lines.append(a, .{ .sign = ' ', .text = l2[k2] });
                    }
                    end1, end2 = calcEnd(ctx, l1.len, l2.len, nx.old_hi, nx.new_hi);
                    s = nx;
                    idx += 1;
                    continue;
                }
            }
            break;
        }
        for (getRange(l2, s.new_hi, end2)) |t| try lines.append(a, .{ .sign = ' ', .text = t });

        const len1 = end1 - start1;
        const len2 = end2 - start2;
        try w.writeAll("@@ -");
        try writeHunkRange(w, if (len1 > 0) start1 + 1 else start1, len1);
        try w.writeAll(" +");
        try writeHunkRange(w, if (len2 > 0) start2 + 1 else start2, len2);
        try w.writeAll(" @@\n");
        for (lines.items) |l| {
            if (l.sign == ' ' and std.mem.eql(u8, l.text, "\n")) {
                try w.writeAll(l.text);
            } else {
                try w.writeByte(l.sign);
                try w.writeAll(l.text);
            }
            if (!std.mem.endsWith(u8, l.text, "\n")) try w.writeAll("\n\\ No newline at end of file\n");
        }
        idx += 1;
    }
}

// ------------------------------------------------------------------ sui-types Debug forms

fn writeB58(w: *Writer, d: *const [32]u8) Writer.Error!void {
    var buf: [b58.max_len_32]u8 = undefined;
    try w.writeAll(b58.encode32(&buf, d));
}

fn writeBytes(w: *Writer, b: []const u8) Writer.Error!void {
    try w.writeByte('[');
    for (b, 0..) |x, i| {
        if (i != 0) try w.writeAll(", ");
        try w.print("{d}", .{x});
    }
    try w.writeByte(']');
}

/// `ConciseAuthorityPublicKeyBytesRef` Debug: `k#` and the first four bytes in hex, then `..`.
pub fn writeConciseName(w: *Writer, name: *const [96]u8) Writer.Error!void {
    try w.print("k#{x}..", .{name[0..4]});
}

fn writeCommitment(w: *Writer, c: *const types.gen.CheckpointCommitment) Writer.Error!void {
    switch (c.*) {
        .ECMHLiveObjectSetDigest => |x| {
            try w.writeAll("ECMHLiveObjectSetDigest(ECMHLiveObjectSetDigest { digest: ");
            try writeB58(w, &x.digest.@"0");
            try w.writeAll(" })");
        },
        .CheckpointArtifactsDigest => |x| {
            try w.writeAll("CheckpointArtifactsDigest(CheckpointArtifactsDigest(");
            try writeB58(w, &x.@"0".@"0");
            try w.writeAll("))");
        },
    }
}

fn writeCommitments(w: *Writer, cs: []const types.gen.CheckpointCommitment) Writer.Error!void {
    try w.writeByte('[');
    for (cs, 0..) |*c, i| {
        if (i != 0) try w.writeAll(", ");
        try writeCommitment(w, c);
    }
    try w.writeByte(']');
}

/// `{:?}` of a `CheckpointSummary`.
pub fn writeSummary(w: *Writer, s: *const types.CheckpointSummary) Writer.Error!void {
    try w.print("CheckpointSummary {{ epoch: {d}, sequence_number: {d}, network_total_transactions: {d}, content_digest: CheckpointContentsDigest(", .{ s.epoch, s.sequence_number, s.network_total_transactions });
    try writeB58(w, &s.content_digest.@"0".@"0");
    try w.writeAll("), previous_digest: ");
    if (s.previous_digest) |p| {
        try w.writeAll("Some(CheckpointDigest(");
        try writeB58(w, &p.@"0".@"0");
        try w.writeAll("))");
    } else try w.writeAll("None");
    const g = s.epoch_rolling_gas_cost_summary;
    try w.print(", epoch_rolling_gas_cost_summary: GasCostSummary {{ computation_cost: {d}, storage_cost: {d}, storage_rebate: {d}, non_refundable_storage_fee: {d} }}, timestamp_ms: {d}, checkpoint_commitments: ", .{ g.computationCost, g.storageCost, g.storageRebate, g.nonRefundableStorageFee, s.timestamp_ms });
    try writeCommitments(w, s.checkpoint_commitments);
    try w.writeAll(", end_of_epoch_data: ");
    if (s.end_of_epoch_data) |*e| {
        try w.writeAll("Some(EndOfEpochData { next_epoch_committee: [");
        for (e.nextEpochCommittee, 0..) |m, i| {
            if (i != 0) try w.writeAll(", ");
            // AuthorityPublicKeyBytes Debug: `k#` and the full key in hex
            try w.print("(k#{x}, {d})", .{ &m.@"0".@"0", m.@"1" });
        }
        try w.print("], next_epoch_protocol_version: ProtocolVersion({d}), epoch_commitments: ", .{e.nextEpochProtocolVersion.@"0"});
        try writeCommitments(w, e.epochCommitments);
        try w.writeAll(" })");
    } else try w.writeAll("None");
    try w.writeAll(", version_specific_data: ");
    try writeBytes(w, s.version_specific_data);
    try w.writeAll(" }");
}

/// `{:?}` of a `GenericSignature`. The single-key schemes are exact; MultiSig, zkLogin and passkey
/// print their bytes (see the file comment).
pub fn writeSignature(w: *Writer, sig: *const types.gen.GenericSignature) Writer.Error!void {
    const b = sig.@"0";
    const scheme = types.gen.GenericSignature.classify(b) orelse return w.print("GenericSignature(0x{x})", .{b});
    const simple: ?[]const u8 = switch (scheme) {
        .ed25519 => "Ed25519SuiSignature",
        .secp256k1 => "Secp256k1SuiSignature",
        .secp256r1 => "Secp256r1SuiSignature",
        .mldsa65 => "MLDSA65SuiSignature",
        else => null,
    };
    if (simple) |n| {
        try w.print("Signature({s}({s}(", .{ n, n });
        try writeBytes(w, b);
        return w.writeAll(")))");
    }
    // `classify` validated the bytes as Rust's `from_bytes` does, so the parses below succeed
    (switch (scheme) {
        .multisig => writeMultiSig(w, b[1..]),
        .multisig_legacy => writeMultiSigLegacy(w, b[1..]),
        .zklogin => writeZkLogin(w, b[1..]),
        else => writePasskey(w, b[1..]),
    }) catch |e| switch (e) {
        error.WriteFailed => return error.WriteFailed,
        else => unreachable,
    };
}

const SigError = Writer.Error || bcs.Error || error{InvalidValue};

/// `[u8]` behind a BCS length prefix.
fn readVec(r: *bcs.Reader) bcs.Error![]const u8 {
    return r.bytes(try r.length());
}

/// `CompressedSignature` Debug (sui-types crypto.rs).
fn writeCompressedSig(w: *Writer, r: *bcs.Reader) SigError!void {
    const tag = try r.length();
    const Spec = struct { []const u8, ?usize };
    const spec: Spec = switch (tag) {
        0 => .{ "Ed25519(BytesRepresentation(", 64 },
        1 => .{ "Secp256k1(BytesRepresentation(", 64 },
        2 => .{ "Secp256r1(BytesRepresentation(", 64 },
        3 => .{ "ZkLogin(ZkLoginAuthenticatorAsBytes(", null },
        4 => .{ "Passkey(PasskeyAuthenticatorAsBytes(", null },
        5 => .{ "MLDSA65(BytesRepresentation(", 3309 },
        else => return error.InvalidValue,
    };
    const name, const len = spec;
    try w.writeAll(name);
    try writeBytes(w, if (len) |n| try r.bytes(n) else try readVec(r));
    try w.writeAll("))");
}

/// `PublicKey` Debug of flag ++ key bytes (the BCS variant index or the base64 flag byte).
fn writePublicKey(w: *Writer, tag: usize, key: []const u8) Writer.Error!void {
    try w.writeAll(switch (tag) {
        0 => "Ed25519(BytesRepresentation(",
        1 => "Secp256k1(BytesRepresentation(",
        2 => "Secp256r1(BytesRepresentation(",
        3 => "ZkLogin(ZkLoginPublicIdentifier(",
        4 => "Passkey(BytesRepresentation(",
        else => "MLDSA65(BytesRepresentation(",
    });
    try writeBytes(w, key);
    try w.writeAll("))");
}

fn writeSigs(w: *Writer, r: *bcs.Reader) SigError!void {
    try w.writeAll("sigs: [");
    for (0..try r.length()) |i| {
        if (i != 0) try w.writeAll(", ");
        try writeCompressedSig(w, r);
    }
    try w.writeByte(']');
}

/// `GenericSignature::MultiSig` Debug (sui-types multisig.rs derive).
fn writeMultiSig(w: *Writer, inner: []const u8) SigError!void {
    var r = bcs.Reader.init(inner);
    try w.writeAll("MultiSig(MultiSig { ");
    try writeSigs(w, &r);
    try w.print(", bitmap: {d}, multisig_pk: MultiSigPublicKey {{ pk_map: [", .{try r.int(u16)});
    for (0..try r.length()) |i| {
        if (i != 0) try w.writeAll(", ");
        const tag = try r.length();
        const key = switch (tag) {
            0 => try r.bytes(32),
            1, 2, 4 => try r.bytes(33),
            3 => try readVec(&r),
            5 => try r.bytes(1952),
            else => return error.InvalidValue,
        };
        try w.writeByte('(');
        try writePublicKey(w, tag, key);
        try w.print(", {d})", .{try r.int(u8)});
    }
    try w.print("], threshold: {d} }}, bytes: OnceCell(Uninit) }})", .{try r.int(u16)});
}

/// `GenericSignature::MultiSigLegacy` Debug (sui-types multisig_legacy.rs): the bitmap as roaring
/// 0.11 prints it, the keys as `PublicKey::decode_base64` returns them.
fn writeMultiSigLegacy(w: *Writer, inner: []const u8) SigError!void {
    const roaring = types.roaring;
    var r = bcs.Reader.init(inner);
    try w.writeAll("MultiSigLegacy(MultiSigLegacy { ");
    try writeSigs(w, &r);
    // sui's deserializer rebuilds the bitmap: array containers only (`roaring.canonical`)
    var cbuf: [roaring.max_canonical]u8 = undefined;
    const cb = try roaring.canonical(try readVec(&r), &cbuf);
    const nc = std.mem.readInt(u32, cb[4..8], .little);
    var vals: [roaring.max_cardinality]u32 = undefined;
    var n: usize = 0;
    var at: usize = 8 + 8 * @as(usize, nc);
    for (0..nc) |i| {
        const key: u32 = std.mem.readInt(u16, cb[8 + 4 * i ..][0..2], .little);
        const card = @as(usize, std.mem.readInt(u16, cb[8 + 4 * i + 2 ..][0..2], .little)) + 1;
        for (0..card) |_| {
            vals[n] = (key << 16) | std.mem.readInt(u16, cb[at..][0..2], .little);
            n += 1;
            at += 2;
        }
    }
    if (n < 16) {
        try w.writeAll(", bitmap: RoaringBitmap<[");
        for (vals[0..n], 0..) |v, i| {
            if (i != 0) try w.writeAll(", ");
            try w.print("{d}", .{v});
        }
        try w.writeAll("]>");
    } else try w.print(", bitmap: RoaringBitmap<{d} values between {d} and {d} in {d} containers>", .{ n, vals[0], vals[n - 1], nc });
    try w.writeAll(", multisig_pk: MultiSigPublicKeyLegacy { pk_map: [");
    var kbuf: [types.hand.Base64PublicKey.max_decoded]u8 = undefined;
    for (0..try r.length()) |i| {
        if (i != 0) try w.writeAll(", ");
        const key = types.hand.Base64PublicKey.decodeCanonical(try bcs.readStr(&r), &kbuf) orelse return error.InvalidValue;
        try w.writeByte('(');
        // base64 flags: 0 ed25519, 1 k1, 2 r1, 6 passkey, 7 ML-DSA-65 (PublicKey variants 0, 1, 2, 4, 5)
        try writePublicKey(w, switch (key[0]) {
            6 => 4,
            7 => 5,
            else => key[0],
        }, key[1..]);
        try w.print(", {d})", .{try r.int(u8)});
    }
    try w.print("], threshold: {d} }}, bytes: OnceCell(Uninit) }})", .{try r.int(u16)});
}

/// fastcrypto `Bn254FqElement`/`Bn254FrElement` Debug: the 32 big-endian bytes of the decimal
/// reduced modulo the field prime (ark-ff `from_str`).
fn writeBn254(w: *Writer, comptime name: []const u8, comptime modulus: []const u8, dec: []const u8) SigError!void {
    const p = comptime blk: {
        @setEvalBranchQuota(1_000_000);
        break :blk std.fmt.parseInt(u256, modulus, 10) catch unreachable;
    };
    var acc: u256 = 0;
    for (dec) |c| {
        if (c < '0' or c > '9') return error.InvalidValue;
        acc = @intCast((@as(u512, acc) * 10 + (c - '0')) % p);
    }
    var be: [32]u8 = undefined;
    std.mem.writeInt(u256, &be, acc, .big);
    try w.writeAll(name ++ "(");
    try writeBytes(w, &be);
    try w.writeByte(')');
}
const fq_modulus = "21888242871839275222246405745257275088696311157297823662689037894645226208583";
const fr_modulus = "21888242871839275222246405745257275088548364400416034343698204186575808495617";

fn writeFqList(w: *Writer, r: *bcs.Reader) SigError!void {
    try w.writeByte('[');
    for (0..try r.length()) |i| {
        if (i != 0) try w.writeAll(", ");
        try writeBn254(w, "Bn254FqElement", fq_modulus, try bcs.readStr(r));
    }
    try w.writeByte(']');
}

/// Rust `str` Debug for ASCII text: quoted, `escape_debug`.
fn writeDebugStr(w: *Writer, s: []const u8) Writer.Error!void {
    try w.writeByte('"');
    for (s) |c| switch (c) {
        '"' => try w.writeAll("\\\""),
        '\\' => try w.writeAll("\\\\"),
        '\n' => try w.writeAll("\\n"),
        '\r' => try w.writeAll("\\r"),
        '\t' => try w.writeAll("\\t"),
        0 => try w.writeAll("\\0"),
        1...8, 11, 12, 14...31, 127 => try w.print("\\u{{{x}}}", .{c}),
        else => try w.writeByte(c),
    };
    try w.writeByte('"');
}

/// `GenericSignature::ZkLoginAuthenticator` Debug (sui-types zk_login_authenticator.rs and
/// fastcrypto-zkp `ZkLoginInputs`), with the `jwt_details` that `ZkLoginInputs::init` fills in:
/// the JWT header's `kid` and the `iss` claim decoded from `iss_base64_details`.
fn writeZkLogin(w: *Writer, inner: []const u8) SigError!void {
    const sp = types.sigparse;
    var r = bcs.Reader.init(inner);
    try w.writeAll("ZkLoginAuthenticator(ZkLoginAuthenticator { inputs: ZkLoginInputs { proof_points: ZkLoginProof { a: ");
    try writeFqList(w, &r);
    try w.writeAll(", b: [");
    for (0..try r.length()) |i| {
        if (i != 0) try w.writeAll(", ");
        try writeFqList(w, &r);
    }
    try w.writeAll("], c: ");
    try writeFqList(w, &r);
    const iss = try bcs.readStr(&r);
    const idx = try r.int(u8);
    const header = try bcs.readStr(&r);
    try w.writeAll(" }, iss_base64_details: Claim { value: ");
    try writeDebugStr(w, iss);
    try w.print(", index_mod_4: {d} }}, header_base64: ", .{idx});
    try writeDebugStr(w, header);
    try w.writeAll(", address_seed: ");
    try writeBn254(w, "Bn254FrElement", fr_modulus, try bcs.readStr(&r));

    // the scratch layout of sigparse.zkLoginInitOk
    const need = 3 * sp.b64.decodedLen(header.len) + 3 * iss.len + 2;
    var stack: [4096]u8 = undefined;
    const heap = need > stack.len;
    const scratch = if (heap) std.heap.page_allocator.alloc(u8, need) catch return error.InvalidValue else stack[0..need];
    defer if (heap) std.heap.page_allocator.free(scratch);
    var rest = scratch;
    const hdr = sp.b64.decodeUrlUnpadded(header, rest) orelse return error.InvalidValue;
    rest = rest[hdr.len..];
    const h = sp.jwt.jwtHeader(hdr, rest[0 .. 2 * hdr.len]) catch return error.InvalidValue;
    rest = rest[2 * hdr.len ..];
    var fail: sp.errors.Fail = .none;
    const ext = sp.b64.decodeBase64UrlBits(iss, idx, rest, &fail) orelse return error.InvalidValue;
    rest = rest[ext.len..];
    if (ext.len == 0) return error.InvalidValue;
    const text = rest[0 .. ext.len + 1];
    text[0] = '{';
    @memcpy(text[1..ext.len], ext[0 .. ext.len - 1]);
    text[ext.len] = '}';
    const iss_value = (sp.jwt.claimValue(text, "iss", rest[ext.len + 1 ..]) catch return error.InvalidValue) orelse return error.InvalidValue;
    try w.writeAll(", jwt_details: JWTDetails { kid: ");
    try writeDebugStr(w, h.kid);
    try w.writeAll(", header: ");
    try writeDebugStr(w, header);
    try w.writeAll(", iss: ");
    try writeDebugStr(w, iss_value);
    try w.print(" }} }}, max_epoch: {d}, user_signature: ", .{try r.int(u64)});
    const us = try readVec(&r);
    const n = switch (us[0]) {
        0 => "Ed25519SuiSignature",
        1 => "Secp256k1SuiSignature",
        2 => "Secp256r1SuiSignature",
        else => "MLDSA65SuiSignature",
    };
    try w.print("{s}({s}(", .{ n, n });
    try writeBytes(w, us);
    try w.writeAll(")), bytes: OnceCell(Uninit) })");
}

/// p256 0.13 `FieldElement` Debug: the Montgomery form (x * 2^256 mod p), upper hex.
fn writeP256Fe(w: *Writer, be: *const [32]u8) Writer.Error!void {
    const p: u512 = std.crypto.ecc.P256.Fe.field_order;
    const m: u256 = @intCast((@as(u512, std.mem.readInt(u256, be, .big)) << 256) % p);
    var out: [32]u8 = undefined;
    std.mem.writeInt(u256, &out, m, .big);
    try w.print("FieldElement(0x{X})", .{out[0..]});
}

/// `GenericSignature::PasskeyAuthenticator` Debug (sui-types passkey_authenticator.rs, fastcrypto
/// `Secp256r1Signature`/`Secp256r1PublicKey`, p256 0.13 key and point, ecdsa 0.16 signature).
fn writePasskey(w: *Writer, inner: []const u8) SigError!void {
    const sp = types.sigparse;
    const P256 = std.crypto.ecc.P256;
    var r = bcs.Reader.init(inner);
    try w.writeAll("PasskeyAuthenticator(PasskeyAuthenticator { authenticator_data: ");
    try writeBytes(w, try readVec(&r));
    const cdj = try bcs.readStr(&r);
    try w.writeAll(", client_data_json: ");
    try writeDebugStr(w, cdj);
    const us = try readVec(&r);
    if (us.len != 98) return error.InvalidValue;
    try w.print(", signature: Secp256r1Signature {{ sig: ecdsa::Signature<NistP256>({X}), bytes: OnceCell(Uninit) }}", .{us[1..65]});
    // the point as p256 parsed it: SEC1 compressed, or compact (x only, the smaller of y, p - y)
    var sec1: [33]u8 = us[65..98].*;
    const is_compact = sec1[0] == 5;
    if (is_compact) sec1[0] = 2;
    const pt = (P256.fromSec1(&sec1) catch return error.InvalidValue).affineCoordinates();
    var y = pt.y.toBytes(.big);
    if (is_compact) {
        const ny = pt.y.neg().toBytes(.big);
        if (std.mem.order(u8, &y, &ny) == .gt) y = ny;
    }
    const x = pt.x.toBytes(.big);
    try w.writeAll(", pk: Secp256r1PublicKey { pubkey: VerifyingKey { inner: PublicKey { point: AffinePoint { x: ");
    try writeP256Fe(w, &x);
    try w.writeAll(", y: ");
    try writeP256Fe(w, &y);
    try w.writeAll(", infinity: 0 } } }, bytes: OnceCell(");
    try writeBytes(w, us[65..98]);
    var cbuf: [64]u8 = undefined;
    const cd = sp.clientdata.parse(cdj, &cbuf) orelse return error.InvalidValue;
    var ch: [48]u8 = undefined;
    const c = sp.b64.decodeUrlUnpadded(cd.challenge, &ch) orelse return error.InvalidValue;
    try w.writeAll(") }, challenge: ");
    try writeBytes(w, c);
    try w.writeAll(", bytes: OnceCell(Uninit) })");
}

fn writeExecDigests(w: *Writer, d: *const types.gen.ExecutionDigests) Writer.Error!void {
    try w.writeAll("ExecutionDigests { transaction: TransactionDigest(");
    try writeB58(w, &d.transaction.@"0".@"0");
    try w.writeAll("), effects: TransactionEffectsDigest(");
    try writeB58(w, &d.effects.@"0".@"0");
    try w.writeAll(") }");
}

/// `{:?}` of a `CheckpointContents` as read from a store or the wire (digest cell not computed).
pub fn writeContents(w: *Writer, c: *const types.CheckpointContents) Writer.Error!void {
    switch (c.*) {
        .V1 => |v| {
            try w.writeAll("V1(CheckpointContentsV1 { digest: OnceCell(Uninit), transactions: [");
            for (v.transactions, 0..) |*t, i| {
                if (i != 0) try w.writeAll(", ");
                try writeExecDigests(w, t);
            }
            try w.writeAll("], user_signatures: [");
            for (v.user_signatures, 0..) |sigs, i| {
                if (i != 0) try w.writeAll(", ");
                try w.writeByte('[');
                for (sigs, 0..) |*s, j| {
                    if (j != 0) try w.writeAll(", ");
                    try writeSignature(w, s);
                }
                try w.writeByte(']');
            }
            try w.writeAll("] })");
        },
        .V2 => |v| {
            try w.writeAll("V2(CheckpointContentsV2 { digest: OnceCell(Uninit), transactions: [");
            for (v.transactions, 0..) |*t, i| {
                if (i != 0) try w.writeAll(", ");
                try w.writeAll("CheckpointTransactionContents { digest: ");
                try writeExecDigests(w, &t.digest);
                try w.writeAll(", user_signatures: [");
                for (t.user_signatures, 0..) |*s, j| {
                    if (j != 0) try w.writeAll(", ");
                    try w.writeByte('(');
                    try writeSignature(w, &s.@"0");
                    if (s.@"1") |v2| try w.print(", Some(SequenceNumber({d})))", .{v2.@"0"}) else try w.writeAll(", None)");
                }
                try w.writeAll("] }");
            }
            try w.writeAll("] })");
        },
    }
}

/// `{:#?}` of a `Vec<TransactionDigest>` (or `Vec<TransactionEffectsDigest>`).
pub fn writeDigestsPretty(w: *Writer, comptime name: []const u8, ds: []const [32]u8) Writer.Error!void {
    if (ds.len == 0) return w.writeAll("[]");
    try w.writeAll("[\n");
    for (ds) |*d| {
        try w.writeAll("    " ++ name ++ "(\n        ");
        try writeB58(w, d);
        try w.writeAll(",\n    ),\n");
    }
    try w.writeByte(']');
}

/// `enumerate_transactions`: the transaction and effects digests in order.
fn execDigests(a: Allocator, c: *const types.CheckpointContents) Allocator.Error!struct { tx: [][32]u8, fx: [][32]u8 } {
    const n = switch (c.*) {
        inline else => |v| v.transactions.len,
    };
    const tx = try a.alloc([32]u8, n);
    const fx = try a.alloc([32]u8, n);
    switch (c.*) {
        .V1 => |v| for (v.transactions, tx, fx) |t, *x, *f| {
            x.* = t.transaction.@"0".@"0";
            f.* = t.effects.@"0".@"0";
        },
        .V2 => |v| for (v.transactions, tx, fx) |t, *x, *f| {
            x.* = t.digest.transaction.@"0".@"0";
            f.* = t.digest.effects.@"0".@"0";
        },
    }
    return .{ .tx = tx, .fx = fx };
}

// ------------------------------------------------------------------ the dump

/// A checkpoint as BCS: `CheckpointSummary` and `CheckpointContents`.
pub const Checkpoint = struct { summary: []const u8, contents: []const u8 };

/// One disagreeing validator's answer: its name, the digest it signed (the aggregator's key, not
/// recomputed from the answer) and its pending checkpoint.
pub const Other = struct { name: [96]u8, digest: [32]u8, checkpoint: Checkpoint };

/// `SystemTime` Debug on unix: `SystemTime { tv_sec: S, tv_nsec: N }`.
pub const Time = struct { sec: i64, nsec: u32 };

pub const Error = Allocator.Error || Writer.Error || error{Malformed};

fn debugText(a: Allocator, comptime f: anytype, v: anytype) Error![]const u8 {
    var out: Writer.Allocating = .init(a);
    f(&out.writer, v) catch return error.OutOfMemory;
    return out.written();
}

fn digestsText(a: Allocator, comptime name: []const u8, ds: []const [32]u8) Error![]const u8 {
    var out: Writer.Allocating = .init(a);
    writeDigestsPretty(&out.writer, name, ds) catch return error.OutOfMemory;
    return out.written();
}

const Decoded = struct {
    summary: types.CheckpointSummary,
    contents: types.CheckpointContents,
    summary_text: []const u8,
    contents_text: []const u8,
};

fn decode(a: Allocator, c: Checkpoint) Error!Decoded {
    const s = bcs.decode(types.CheckpointSummary, a, c.summary) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
    const k = bcs.decode(types.CheckpointContents, a, c.contents) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
    return .{
        .summary = s,
        .contents = k,
        .summary_text = try debugText(a, writeSummary, &s),
        .contents_text = try debugText(a, writeContents, &k),
    };
}

/// One validator's part of the dump (`diff_patches` item).
pub fn writeSection(a: Allocator, w: *Writer, local_name: *const [96]u8, local: Checkpoint, other: *const Other) Error!void {
    const l = try decode(a, local);
    const o = try decode(a, other.checkpoint);
    const ld = try execDigests(a, &l.contents);
    const od = try execDigests(a, &o.contents);
    const local_digest = types.digest.checkpointSummaryDigest(local.summary);
    try w.print("Checkpoint: {d}\nLocal validator (original): ", .{l.summary.sequence_number});
    try writeConciseName(w, local_name);
    try w.writeAll(", digest: CheckpointDigest(");
    try writeB58(w, &local_digest);
    try w.writeAll(")\nOther validator (modified): ");
    try writeConciseName(w, &other.name);
    try w.writeAll(", digest: CheckpointDigest(");
    try writeB58(w, &other.digest);
    try w.writeAll(")\n\nSummary Diff: \n");
    try createPatch(a, w, l.summary_text, o.summary_text);
    try w.writeAll("\n\nContents Diff: \n");
    try createPatch(a, w, l.contents_text, o.contents_text);
    try w.writeAll("\n\nTransactions Diff: \n");
    try createPatch(a, w, try digestsText(a, "TransactionDigest", ld.tx), try digestsText(a, "TransactionDigest", od.tx));
    try w.writeAll("\n\nEffects Diff: \n");
    try createPatch(a, w, try digestsText(a, "TransactionEffectsDigest", ld.fx), try digestsText(a, "TransactionEffectsDigest", od.fx));
}

/// The whole `fork_logs_text`: header, the sections joined by two blank lines, two newlines.
pub fn dump(a: Allocator, local_name: *const [96]u8, time: Time, local: Checkpoint, others: []const Other) Error![]const u8 {
    var out: Writer.Allocating = .init(a);
    const w = &out.writer;
    w.writeAll("Checkpoint Fork Dump - Authority ") catch return error.OutOfMemory;
    writeConciseName(w, local_name) catch return error.OutOfMemory;
    w.print(": \nDatetime: SystemTime {{ tv_sec: {d}, tv_nsec: {d} }}\n\n", .{ time.sec, time.nsec }) catch return error.OutOfMemory;
    for (others, 0..) |*o, i| {
        if (i != 0) w.writeAll("\n\n\n") catch return error.OutOfMemory;
        writeSection(a, w, local_name, local, o) catch |e| return if (e == error.WriteFailed) error.OutOfMemory else e;
    }
    w.writeAll("\n\n") catch return error.OutOfMemory;
    return out.written();
}

/// The `error!` of `CheckpointStore::check_for_checkpoint_fork` as tracing's fmt layer prints it
/// (message, then the fields): `Local checkpoint fork detected! verified_checkpoint=<summary>
/// verified_contents="<contents>" local_checkpoint=<summary> local_contents="<contents>"`, a
/// missing contents as Rust's "... checkpoint contents not found, digest: ..." text.
pub fn localForkText(a: Allocator, verified: Checkpoint, local_summary: []const u8, local_contents: ?[]const u8) Error![]const u8 {
    return localForkTextOpt(a, verified.summary, verified.contents, local_summary, local_contents);
}

/// `localForkText` when the verified contents may be missing too (the builder's check: Rust
/// looks them up by the verified summary's content digest).
pub fn localForkTextOpt(a: Allocator, verified_summary: []const u8, verified_contents: ?[]const u8, local_summary: []const u8, local_contents: ?[]const u8) Error![]const u8 {
    const vs = bcs.decode(types.CheckpointSummary, a, verified_summary) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
    const ls = bcs.decode(types.CheckpointSummary, a, local_summary) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
    var out: Writer.Allocating = .init(a);
    writeLocalFork(a, &out.writer, &vs, verified_contents, &ls, local_contents) catch |e| return if (e == error.WriteFailed) error.OutOfMemory else e;
    return out.written();
}

/// The BCS CheckpointSummary at the front of a BCS CertifiedCheckpointSummary (the envelope's
/// data; the quorum signature follows).
pub fn summaryOfCertified(a: Allocator, certified: []const u8) Error![]const u8 {
    var r = bcs.Reader.init(certified);
    _ = bcs.decodeFrom(types.CheckpointSummary, a, &r) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
    return certified[0..r.at];
}

/// `CheckpointBuilder::write_checkpoints`' fatal! when a sequence was built before with another
/// result: `Checkpoint N was previously built with a different result: previously_computed_summary
/// CheckpointDigest(..) vs current_summary CheckpointDigest(..)`.
pub fn previouslyBuiltText(a: Allocator, seq: u64, previous: *const [32]u8, current: *const [32]u8) Error![]const u8 {
    var out: Writer.Allocating = .init(a);
    const w = &out.writer;
    (struct {
        fn f(ww: *Writer, sq: u64, p: *const [32]u8, c: *const [32]u8) Writer.Error!void {
            try ww.print("Checkpoint {d} was previously built with a different result: previously_computed_summary CheckpointDigest(", .{sq});
            try writeB58(ww, p);
            try ww.writeAll(") vs current_summary CheckpointDigest(");
            try writeB58(ww, c);
            try ww.writeByte(')');
        }
    }).f(w, seq, previous, current) catch return error.OutOfMemory;
    return out.written();
}

fn writeLocalFork(a: Allocator, w: *Writer, v: *const types.CheckpointSummary, vc: ?[]const u8, l: *const types.CheckpointSummary, lc: ?[]const u8) Error!void {
    try w.writeAll("Local checkpoint fork detected! verified_checkpoint=");
    try writeSummary(w, v);
    try w.writeAll(" verified_contents=");
    try writeContentsOr(a, w, "Verified", &v.content_digest.@"0".@"0", vc);
    try w.writeAll(" local_checkpoint=");
    try writeSummary(w, l);
    try w.writeAll(" local_contents=");
    try writeContentsOr(a, w, "Local", &l.content_digest.@"0".@"0", lc);
}

/// A contents' `{:?}` (or Rust's not-found text) as a String Debug, in quotes.
fn writeContentsOr(a: Allocator, w: *Writer, which: []const u8, digest: *const [32]u8, bytes: ?[]const u8) Error!void {
    try w.writeByte('"');
    if (bytes) |b| {
        const c = bcs.decode(types.CheckpointContents, a, b) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
        try writeContents(w, &c);
    } else {
        try w.print("{s} checkpoint contents not found, digest: CheckpointContentsDigest(", .{which});
        try writeB58(w, digest);
        try w.writeByte(')');
    }
    try w.writeByte('"');
}

/// `CheckpointRequestV2 { sequence_number: Some(seq), request_content: true, certified: false }`.
pub fn requestV2(seq: u64) [11]u8 {
    var b: [11]u8 = undefined;
    b[0] = 1;
    std.mem.writeInt(u64, b[1..9], seq, .little);
    b[9] = 1;
    b[10] = 0;
    return b;
}

/// What `diagnose_split_brain` makes of a `CheckpointResponseV2`, in its match order.
pub const Answer = union(enum) {
    pending: Checkpoint,
    /// "Expected pending checkpoint, but got certified checkpoint" (a panic in Rust).
    certified,
    /// "Summary for checkpoint {seq} not found on validator {name}".
    no_summary,
    /// "Contents for checkpoint {seq} not found on validator {name}".
    no_contents,
};

pub fn parseResponseV2(a: Allocator, b: []const u8) error{ OutOfMemory, Malformed }!Answer {
    var r = bcs.Reader.init(b);
    const some = r.int(u8) catch return error.Malformed;
    var kind: ?u8 = null;
    var summary: []const u8 = &.{};
    switch (some) {
        0 => {},
        1 => {
            kind = r.int(u8) catch return error.Malformed;
            const start = r.pos();
            if (kind.? > 1) return error.Malformed;
            _ = bcs.decodeFrom(types.CheckpointSummary, a, &r) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
            // Certified: the summary and its AuthorityQuorumSignInfo
            if (kind.? == 0) _ = bcs.decodeFrom(types.gen.AuthorityQuorumSignInfo, a, &r) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
            summary = b[start..r.pos()];
        },
        else => return error.Malformed,
    }
    const has_contents = switch (r.int(u8) catch return error.Malformed) {
        0 => false,
        1 => true,
        else => return error.Malformed,
    };
    const contents = b[r.pos()..];
    if (has_contents) {
        var cr = bcs.Reader.init(contents);
        _ = bcs.decodeFrom(types.CheckpointContents, a, &cr) catch |e| return if (e == error.OutOfMemory) error.OutOfMemory else error.Malformed;
        if (cr.pos() != contents.len) return error.Malformed;
    } else if (contents.len != 0) return error.Malformed;
    const k = kind orelse return .no_summary;
    if (k == 1 and has_contents) return .{ .pending = .{ .summary = summary, .contents = contents } };
    if (k == 0) return .certified;
    return .no_contents;
}

/// `tempfile::tempdir().keep().join("checkpoint_fork_dump.txt")`: `$TMPDIR` (else /tmp), a new
/// directory `.tmp` + six random alphanumerics, the file in it. Returns the file's path.
pub fn writeFile(a: Allocator, io: std.Io, tmpdir: []const u8, text: []const u8) ![]const u8 {
    const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const dir = std.Io.Dir.cwd();
    var tries: usize = 0;
    while (true) : (tries += 1) {
        var rnd: [6]u8 = undefined;
        io.random(&rnd);
        var name: [10]u8 = ".tmp______".*;
        for (rnd, name[4..]) |r, *c| c.* = alnum[r % alnum.len];
        const path = try std.fmt.allocPrint(a, "{s}/{s}", .{ std.mem.trimEnd(u8, tmpdir, "/"), &name });
        dir.createDir(io, path, .default_dir) catch |e| switch (e) {
            error.PathAlreadyExists => if (tries < 16) continue else return e,
            else => return e,
        };
        const file = try std.fmt.allocPrint(a, "{s}/checkpoint_fork_dump.txt", .{path});
        try dir.writeFile(io, .{ .sub_path = file, .data = text });
        return file;
    }
}

// ------------------------------------------------------------------ tests

fn patchText(a: Allocator, x: []const u8, y: []const u8) ![]const u8 {
    var out: Writer.Allocating = .init(a);
    try createPatch(a, &out.writer, x, y);
    return out.written();
}

test "create_patch: diffy's documented example" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const original =
        \\I am afraid, however, that all I have known - that my story - will be forgotten.
        \\I am afraid for the world that is to come.
        \\Afraid that my plans will fail.
        \\Afraid of a doom worse than the Deepness.
        \\
    ;
    const modified =
        \\I am afraid, however, that all I have known - that my story - will be forgotten.
        \\I am afraid for the world that is to come.
        \\Afraid that Alendi will fail.
        \\Afraid of a doom brought by the Deepness.
        \\
    ;
    const expected =
        \\--- original
        \\+++ modified
        \\@@ -1,4 +1,4 @@
        \\ I am afraid, however, that all I have known - that my story - will be forgotten.
        \\ I am afraid for the world that is to come.
        \\-Afraid that my plans will fail.
        \\-Afraid of a doom worse than the Deepness.
        \\+Afraid that Alendi will fail.
        \\+Afraid of a doom brought by the Deepness.
        \\
    ;
    try std.testing.expectEqualStrings(expected, try patchText(ar.allocator(), original, modified));
}

test "create_patch: identical texts, one-line texts without newline, separate hunks, empty side" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    try std.testing.expectEqualStrings("--- original\n+++ modified\n", try patchText(a, "x\ny", "x\ny"));
    try std.testing.expectEqualStrings(
        "--- original\n+++ modified\n@@ -1 +1 @@\n-a\n\\ No newline at end of file\n+b\n\\ No newline at end of file\n",
        try patchText(a, "a", "b"),
    );
    // diffy tests.rs `test_unified_diff`-style: two edits 8 lines apart give two hunks
    const o = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n";
    const m = "1\nX\n3\n4\n5\n6\n7\n8\n9\n10\nY\n12\n";
    try std.testing.expectEqualStrings(
        "--- original\n+++ modified\n@@ -1,5 +1,5 @@\n 1\n-2\n+X\n 3\n 4\n 5\n@@ -8,5 +8,5 @@\n 8\n 9\n 10\n-11\n+Y\n 12\n",
        try patchText(a, o, m),
    );
    // edits 6 lines apart share one hunk (the next hunk's context starts before this one's end)
    const m2 = "1\nX\n3\n4\n5\n6\n7\nY\n9\n10\n11\n12\n";
    try std.testing.expectEqualStrings(
        "--- original\n+++ modified\n@@ -1,11 +1,11 @@\n 1\n-2\n+X\n 3\n 4\n 5\n 6\n 7\n-8\n+Y\n 9\n 10\n 11\n",
        try patchText(a, o, m2),
    );
    try std.testing.expectEqualStrings("--- original\n+++ modified\n@@ -0,0 +1,2 @@\n+a\n+b\n", try patchText(a, "", "a\nb\n"));
    try std.testing.expectEqualStrings("--- original\n+++ modified\n@@ -1,2 +0,0 @@\n-a\n-b\n", try patchText(a, "a\nb\n", ""));
}

test "create_patch: compaction slides an insertion to the last of equal candidates" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    // inserting "b\n" after "a\nb\n": Myers may place it at either b; compact keeps one block
    const got = try patchText(ar.allocator(), "a\nb\nc\n", "a\nb\nb\nc\n");
    try std.testing.expectEqualStrings("--- original\n+++ modified\n@@ -1,3 +1,4 @@\n a\n b\n+b\n c\n", got);
}

test "Debug forms: summary, contents V1/V2, pretty digest lists, concise name" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const g = types.gen;
    const z: [32]u8 = @splat(0);
    const one: [32]u8 = @splat(1);
    var zb: [b58.max_len_32]u8 = undefined;
    const z58 = b58.encode32(&zb, &z);
    var ob: [b58.max_len_32]u8 = undefined;
    const o58 = b58.encode32(&ob, &one);
    const s: types.CheckpointSummary = .{
        .epoch = 3,
        .sequence_number = 9,
        .network_total_transactions = 20,
        .content_digest = .{ .@"0" = .{ .@"0" = z } },
        .previous_digest = .{ .@"0" = .{ .@"0" = one } },
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 1, .storageCost = 2, .storageRebate = 3, .nonRefundableStorageFee = 4 },
        .timestamp_ms = 77,
        .checkpoint_commitments = &.{.{ .CheckpointArtifactsDigest = .{ .@"0" = .{ .@"0" = z } } }},
        .end_of_epoch_data = null,
        .version_specific_data = &.{ 0, 1 },
    };
    const st = try debugText(a, writeSummary, &s);
    const want_s = try std.fmt.allocPrint(a, "CheckpointSummary {{ epoch: 3, sequence_number: 9, network_total_transactions: 20, content_digest: CheckpointContentsDigest({s}), previous_digest: Some(CheckpointDigest({s})), epoch_rolling_gas_cost_summary: GasCostSummary {{ computation_cost: 1, storage_cost: 2, storage_rebate: 3, non_refundable_storage_fee: 4 }}, timestamp_ms: 77, checkpoint_commitments: [CheckpointArtifactsDigest(CheckpointArtifactsDigest({s}))], end_of_epoch_data: None, version_specific_data: [0, 1] }}", .{ z58, o58, z58 });
    try std.testing.expectEqualStrings(want_s, st);

    const ed: g.ExecutionDigests = .{ .transaction = .{ .@"0" = .{ .@"0" = z } }, .effects = .{ .@"0" = .{ .@"0" = one } } };
    const c1: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{ed}, .user_signatures = &.{&.{}} } };
    const want_c1 = try std.fmt.allocPrint(a, "V1(CheckpointContentsV1 {{ digest: OnceCell(Uninit), transactions: [ExecutionDigests {{ transaction: TransactionDigest({s}), effects: TransactionEffectsDigest({s}) }}], user_signatures: [[]] }})", .{ z58, o58 });
    try std.testing.expectEqualStrings(want_c1, try debugText(a, writeContents, &c1));

    var sig_bytes: [97]u8 = @splat(0);
    sig_bytes[1] = 5;
    const sig: g.GenericSignature = .{ .@"0" = &sig_bytes };
    const sig_text = try debugText(a, writeSignature, &sig);
    try std.testing.expect(std.mem.startsWith(u8, sig_text, "Signature(Ed25519SuiSignature(Ed25519SuiSignature([0, 5, 0, "));
    try std.testing.expect(std.mem.endsWith(u8, sig_text, ", 0])))"));
    const c2: types.CheckpointContents = .{ .V2 = .{ .transactions = &.{.{ .digest = ed, .user_signatures = &.{ .{ sig, null }, .{ sig, .{ .@"0" = 4 } } } }} } };
    const t2 = try debugText(a, writeContents, &c2);
    try std.testing.expect(std.mem.indexOf(u8, t2, "CheckpointTransactionContents { digest: ExecutionDigests {") != null);
    try std.testing.expect(std.mem.indexOf(u8, t2, ", None), (Signature(") != null);
    try std.testing.expect(std.mem.endsWith(u8, t2, ", Some(SequenceNumber(4)))] }] })"));

    const want_l = try std.fmt.allocPrint(a, "[\n    TransactionDigest(\n        {s},\n    ),\n    TransactionDigest(\n        {s},\n    ),\n]", .{ z58, o58 });
    try std.testing.expectEqualStrings(want_l, try digestsText(a, "TransactionDigest", &.{ z, one }));
    try std.testing.expectEqualStrings("[]", try digestsText(a, "TransactionDigest", &.{}));

    var name: [96]u8 = @splat(0);
    name[0] = 0xab;
    name[3] = 0x01;
    var nb: [32]u8 = undefined;
    var nw: Writer = .fixed(&nb);
    try writeConciseName(&nw, &name);
    try std.testing.expectEqualStrings("k#ab000001..", nw.buffered());
}

test "local fork text: both summaries and contents, a missing local contents" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    var s: types.CheckpointSummary = .{
        .epoch = 0,
        .sequence_number = 3,
        .network_total_transactions = 0,
        .content_digest = .{ .@"0" = .{ .@"0" = @splat(0) } },
        .previous_digest = null,
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 0, .storageCost = 0, .storageRebate = 0, .nonRefundableStorageFee = 0 },
        .timestamp_ms = 1,
        .checkpoint_commitments = &.{},
        .end_of_epoch_data = null,
        .version_specific_data = &.{},
    };
    const vb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    s.timestamp_ms = 2;
    const lb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    const c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{}, .user_signatures = &.{} } };
    const cb = try bcs.encodeAlloc(types.CheckpointContents, a, &c);
    const t = try localForkText(a, .{ .summary = vb, .contents = cb }, lb, null);
    var zb: [b58.max_len_32]u8 = undefined;
    const z = b58.encode32(&zb, &@as([32]u8, @splat(0)));
    const want = try std.fmt.allocPrint(a, "Local checkpoint fork detected! verified_checkpoint=CheckpointSummary {{ epoch: 0, sequence_number: 3, network_total_transactions: 0, content_digest: CheckpointContentsDigest({s}), previous_digest: None, epoch_rolling_gas_cost_summary: GasCostSummary {{ computation_cost: 0, storage_cost: 0, storage_rebate: 0, non_refundable_storage_fee: 0 }}, timestamp_ms: 1, checkpoint_commitments: [], end_of_epoch_data: None, version_specific_data: [] }} verified_contents=\"V1(CheckpointContentsV1 {{ digest: OnceCell(Uninit), transactions: [], user_signatures: [] }})\" local_checkpoint=CheckpointSummary {{ epoch: 0, sequence_number: 3, network_total_transactions: 0, content_digest: CheckpointContentsDigest({s}), previous_digest: None, epoch_rolling_gas_cost_summary: GasCostSummary {{ computation_cost: 0, storage_cost: 0, storage_rebate: 0, non_refundable_storage_fee: 0 }}, timestamp_ms: 2, checkpoint_commitments: [], end_of_epoch_data: None, version_specific_data: [] }} local_contents=\"Local checkpoint contents not found, digest: CheckpointContentsDigest({s})\"", .{ z, z, z });
    try std.testing.expectEqualStrings(want, t);
}

test "CheckpointV2 request and response as diagnose_split_brain reads them" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const req = requestV2(0x0102);
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 1, 0, 0, 0, 0, 0, 0, 1, 0 }, &req);
    const s: types.CheckpointSummary = .{
        .epoch = 1,
        .sequence_number = 7,
        .network_total_transactions = 1,
        .content_digest = .{ .@"0" = .{ .@"0" = @splat(3) } },
        .previous_digest = null,
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 0, .storageCost = 0, .storageRebate = 0, .nonRefundableStorageFee = 0 },
        .timestamp_ms = 5,
        .checkpoint_commitments = &.{},
        .end_of_epoch_data = null,
        .version_specific_data = &.{},
    };
    const sb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    const c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{}, .user_signatures = &.{} } };
    const cb = try bcs.encodeAlloc(types.CheckpointContents, a, &c);
    const ok = try std.mem.concat(a, u8, &.{ &.{ 1, 1 }, sb, &.{1}, cb });
    const got = try parseResponseV2(a, ok);
    try std.testing.expectEqualSlices(u8, sb, got.pending.summary);
    try std.testing.expectEqualSlices(u8, cb, got.pending.contents);
    try std.testing.expect((try parseResponseV2(a, try std.mem.concat(a, u8, &.{ &.{ 1, 1 }, sb, &.{0} }))) == .no_contents);
    try std.testing.expect((try parseResponseV2(a, &.{ 0, 0 })) == .no_summary);
    try std.testing.expect((try parseResponseV2(a, try std.mem.concat(a, u8, &.{ &.{0}, &.{1}, cb }))) == .no_summary);
    try std.testing.expectError(error.Malformed, parseResponseV2(a, &.{ 1, 2 }));
    try std.testing.expectError(error.Malformed, parseResponseV2(a, &.{ 0, 0, 0 }));
}

test "dump: header, one section per disagreeing validator, contents and effects diffs" {
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const g = types.gen;
    const ed = struct {
        fn f(t: u8, e: u8) g.ExecutionDigests {
            return .{ .transaction = .{ .@"0" = .{ .@"0" = @splat(t) } }, .effects = .{ .@"0" = .{ .@"0" = @splat(e) } } };
        }
    }.f;
    const local_c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{ ed(1, 2), ed(3, 4) }, .user_signatures = &.{ &.{}, &.{} } } };
    const other_c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{ ed(1, 2), ed(3, 5) }, .user_signatures = &.{ &.{}, &.{} } } };
    const lcb = try bcs.encodeAlloc(types.CheckpointContents, a, &local_c);
    const ocb = try bcs.encodeAlloc(types.CheckpointContents, a, &other_c);
    var s: types.CheckpointSummary = .{
        .epoch = 1,
        .sequence_number = 7,
        .network_total_transactions = 12,
        .content_digest = .{ .@"0" = .{ .@"0" = types.digest.checkpointContentsDigest(lcb) } },
        .previous_digest = null,
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 0, .storageCost = 0, .storageRebate = 0, .nonRefundableStorageFee = 0 },
        .timestamp_ms = 5,
        .checkpoint_commitments = &.{},
        .end_of_epoch_data = null,
        .version_specific_data = &.{},
    };
    const lsb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    s.content_digest = .{ .@"0" = .{ .@"0" = types.digest.checkpointContentsDigest(ocb) } };
    const osb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    const me: [96]u8 = @splat(0x11);
    const other: Other = .{ .name = @splat(0x22), .digest = types.digest.checkpointSummaryDigest(osb), .checkpoint = .{ .summary = osb, .contents = ocb } };
    const text = try dump(a, &me, .{ .sec = 1700000000, .nsec = 5 }, .{ .summary = lsb, .contents = lcb }, &.{ other, other });
    try std.testing.expect(std.mem.startsWith(u8, text, "Checkpoint Fork Dump - Authority k#11111111..: \nDatetime: SystemTime { tv_sec: 1700000000, tv_nsec: 5 }\n\nCheckpoint: 7\nLocal validator (original): k#11111111.., digest: CheckpointDigest("));
    try std.testing.expect(std.mem.indexOf(u8, text, "Other validator (modified): k#22222222.., digest: CheckpointDigest(") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "\n\n"));
    // two sections, separated by two blank lines
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, text, "Checkpoint: 7\n"));
    try std.testing.expect(std.mem.indexOf(u8, text, "\n\n\nCheckpoint: 7\n") != null);
    // the transactions agree: header-only patch
    try std.testing.expect(std.mem.indexOf(u8, text, "Transactions Diff: \n--- original\n+++ modified\n\n\nEffects Diff: \n--- original\n+++ modified\n@@ -3,6 +3,6 @@\n") != null);
    var eb: [b58.max_len_32]u8 = undefined;
    const e4 = b58.encode32(&eb, &@as([32]u8, @splat(4)));
    try std.testing.expect(std.mem.indexOf(u8, text, try std.fmt.allocPrint(a, "-        {s},\n", .{e4})) != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "Summary Diff: \n--- original\n+++ modified\n@@ -1 +1 @@\n-CheckpointSummary { epoch: 1, sequence_number: 7,") != null);
}

test "vectors: sui-core 1.84 fork texts (tools/truth/checkpoints/fork-dump)" {
    const vec = @import("fork_dump_vectors.zig");
    var ar = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const g = types.gen;
    const ed = struct {
        fn f(t: u8, e: u8) g.ExecutionDigests {
            return .{ .transaction = .{ .@"0" = .{ .@"0" = @splat(t) } }, .effects = .{ .@"0" = .{ .@"0" = @splat(e) } } };
        }
    }.f;
    // the dump: two disagreeing answers, one effects digest differs
    const local_c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{ ed(1, 2), ed(3, 4) }, .user_signatures = &.{ &.{}, &.{} } } };
    const other_c: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{ ed(1, 2), ed(3, 5) }, .user_signatures = &.{ &.{}, &.{} } } };
    const lcb = try bcs.encodeAlloc(types.CheckpointContents, a, &local_c);
    const ocb = try bcs.encodeAlloc(types.CheckpointContents, a, &other_c);
    var s: types.CheckpointSummary = .{
        .epoch = 1,
        .sequence_number = 7,
        .network_total_transactions = 12,
        .content_digest = .{ .@"0" = .{ .@"0" = types.digest.checkpointContentsDigest(lcb) } },
        .previous_digest = null,
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 0, .storageCost = 0, .storageRebate = 0, .nonRefundableStorageFee = 0 },
        .timestamp_ms = 5,
        .checkpoint_commitments = &.{},
        .end_of_epoch_data = null,
        .version_specific_data = &.{},
    };
    const lsb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    const local_digest = types.digest.checkpointSummaryDigest(lsb);
    s.content_digest = .{ .@"0" = .{ .@"0" = types.digest.checkpointContentsDigest(ocb) } };
    const osb = try bcs.encodeAlloc(types.CheckpointSummary, a, &s);
    const me: [96]u8 = @splat(0x11);
    const other: Other = .{ .name = @splat(0x22), .digest = types.digest.checkpointSummaryDigest(osb), .checkpoint = .{ .summary = osb, .contents = ocb } };
    try std.testing.expectEqualStrings(vec.dump_two, try dump(a, &me, .{ .sec = 1700000000, .nsec = 5 }, .{ .summary = lsb, .contents = lcb }, &.{ other, other }));

    // Debug forms
    const eoe: types.CheckpointSummary = .{
        .epoch = 1,
        .sequence_number = 9,
        .network_total_transactions = 12,
        .content_digest = .{ .@"0" = .{ .@"0" = types.digest.checkpointContentsDigest(lcb) } },
        .previous_digest = .{ .@"0" = .{ .@"0" = local_digest } },
        .epoch_rolling_gas_cost_summary = .{ .computationCost = 1, .storageCost = 2, .storageRebate = 3, .nonRefundableStorageFee = 4 },
        .timestamp_ms = 77,
        .checkpoint_commitments = &.{.{ .CheckpointArtifactsDigest = .{ .@"0" = .{ .@"0" = @splat(7) } } }},
        .end_of_epoch_data = .{
            .nextEpochCommittee = &.{ .{ .{ .@"0" = @splat(0xab) }, 2500 }, .{ .{ .@"0" = @splat(0xcd) }, 7500 } },
            .nextEpochProtocolVersion = .{ .@"0" = 142 },
            .epochCommitments = &.{.{ .ECMHLiveObjectSetDigest = .{ .digest = .{ .@"0" = @splat(8) } } }},
        },
        .version_specific_data = &.{ 0, 1, 255 },
    };
    try std.testing.expectEqualStrings(vec.summary_eoe, try debugText(a, writeSummary, &eoe));
    var sig_bytes: [97]u8 = undefined;
    sig_bytes[0] = 0;
    for (0..64) |i| sig_bytes[1 + i] = @as(u8, @intCast(i)) ^ 0x5a;
    for (0..32) |i| sig_bytes[65 + i] = @as(u8, @intCast(i)) *% 3;
    const sig: g.GenericSignature = .{ .@"0" = &sig_bytes };
    const v1: types.CheckpointContents = .{ .V1 = .{ .transactions = &.{ed(1, 2)}, .user_signatures = &.{&.{sig}} } };
    try std.testing.expectEqualStrings(vec.contents_v1_sig, try debugText(a, writeContents, &v1));
    const v2: types.CheckpointContents = .{ .V2 = .{ .transactions = &.{
        .{ .digest = ed(1, 2), .user_signatures = &.{.{ sig, null }} },
        .{ .digest = ed(3, 4), .user_signatures = &.{.{ sig, .{ .@"0" = 4 } }} },
    } } };
    try std.testing.expectEqualStrings(vec.contents_v2_sig, try debugText(a, writeContents, &v2));
    try std.testing.expectEqualStrings(vec.tx_digests_pretty, try digestsText(a, "TransactionDigest", &.{ @splat(0), @splat(1) }));
    try std.testing.expectEqualStrings(vec.fx_digests_empty, try digestsText(a, "TransactionEffectsDigest", &.{}));
    var nb: [32]u8 = undefined;
    var nw: Writer = .fixed(&nb);
    try writeConciseName(&nw, &@as([96]u8, @splat(0xab)));
    try std.testing.expectEqualStrings(vec.concise, nw.buffered());

    // MultiSig, MultiSigLegacy, zkLogin, passkey and a MultiSig over zkLogin/passkey members
    inline for (.{ "multisig", "multisig_legacy", "zklogin", "passkey", "multisig_mixed" }) |name| {
        const hex = @field(vec, "sig_" ++ name ++ "_hex");
        const raw = try a.alloc(u8, hex.len / 2);
        _ = try std.fmt.hexToBytes(raw, hex);
        const gs: g.GenericSignature = .{ .@"0" = raw };
        try std.testing.expectEqualStrings(@field(vec, "sig_" ++ name ++ "_debug"), try debugText(a, writeSignature, &gs));
    }
    try std.testing.expectEqualStrings(vec.previously_built, try previouslyBuiltText(a, 9, &@as([32]u8, @splat(1)), &@as([32]u8, @splat(2))));

    // diffy create_patch
    const cases = .{
        .{ vec.patch_same, "x\ny", "x\ny" },
        .{ vec.patch_one_line, "a", "b" },
        .{ vec.patch_two_hunks, "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\nX\n3\n4\n5\n6\n7\n8\n9\n10\nY\n12\n" },
        .{ vec.patch_merged, "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\nX\n3\n4\n5\n6\n7\nY\n9\n10\n11\n12\n" },
        .{ vec.patch_repeats, "a\nb\nc\na\nb\nb\na\n", "c\nb\na\nb\na\nc\n" },
        .{ vec.patch_blank_context, "a\n\nb\nc\n", "a\n\nB\nc\n" },
    };
    inline for (cases) |c| try std.testing.expectEqualStrings(c[0], try patchText(a, c[1], c[2]));
}
