//! move-regex-borrow-graph (Mysten 1.83.1; 1.84 is identical): the borrow graph of the
//! regex reference-safety checker (PARITY.md G37). Each edge `p --> s` holds a set of simple
//! regular expressions over path labels (labels, then optionally `.*`), every reference has an
//! epsilon self edge, and every operation charges the verifier meter exactly as Rust's does
//! (`visit_nodes` / `visit_edges` through the bytecode verifier's `GraphMeter`).
//!
//! Layout differs from Rust where nothing observable depends on it:
//! - a `Ref` is a plain u32. Rust's Canonical/Fresh tag only guards misuse; the ids are the same
//!   (canonical: local root 0, local i is i + 1; fresh: counted up from the largest id + 1).
//! - `GraphMap`'s `NodeIndex` indirection is gone: nodes are sorted by ref id and edges by
//!   (predecessor, successor), so a node's outgoing edges are one slice.
//! - regexes are interned per function (equal regexes share an id, which is BTreeMap key
//!   equality in Rust's `Edge`), and an edge's id set is an immutable sorted slice shared by
//!   clones of the state.
//! Iteration order differs from Rust's `IndexMap` order, but every metered quantity is a count or
//! a sum and every query is a predicate over all edges, so neither the units nor the verdicts
//! depend on it.
const std = @import("std");
const c = @import("common.zig");

const Allocator = std.mem.Allocator;
const Ctx = c.Ctx;
const E = c.E;

/// A path label (bytecode verifier `regex_reference_safety::abstract_state::Label`), encoded so
/// that distinct labels are distinct integers.
pub const Label = u64;

/// regex.rs `Regex`: a list of labels, then optionally a dot star.
pub const Regex = struct {
    labels: []const Label,
    dot: bool,

    /// `Regex::is_epsilon`.
    pub fn isEpsilon(r: Regex) bool {
        return r.labels.len == 0 and !r.dot;
    }
    /// `Regex::abstract_size`: 1, plus one per label, plus one for the dot star.
    pub fn abstractSize(r: Regex) usize {
        return 1 + r.labels.len + @intFromBool(r.dot);
    }
    /// collections.rs `Path::starts_with`.
    pub fn startsWith(r: Regex, l: Label) bool {
        return (r.dot and r.labels.len == 0) or (r.labels.len > 0 and r.labels[0] == l);
    }
    /// collections.rs `Path::is_label`.
    pub fn isLabel(r: Regex, l: Label) bool {
        return !r.dot and r.labels.len == 1 and r.labels[0] == l;
    }
};

/// regex.rs `Extension`.
pub const Ext = union(enum) { epsilon, label: Label, dot_star };

/// An interned regex.
pub const Rid = u32;

/// The regexes of one function's analysis, interned.
pub const Regexes = struct {
    arena: Allocator,
    list: std.ArrayList(Regex) = .empty,
    map: std.HashMapUnmanaged(Regex, Rid, MapCtx, 80) = .empty,
    buf: std.ArrayList(Label) = .empty,

    /// `Regex::epsilon()` and `Regex::dot_star()`.
    pub const EPS: Rid = 0;
    pub const DOT: Rid = 1;

    const MapCtx = struct {
        pub fn hash(_: MapCtx, r: Regex) u64 {
            var h = std.hash.Wyhash.init(@intFromBool(r.dot));
            h.update(std.mem.sliceAsBytes(r.labels));
            return h.final();
        }
        pub fn eql(_: MapCtx, a: Regex, b: Regex) bool {
            return a.dot == b.dot and std.mem.eql(Label, a.labels, b.labels);
        }
    };

    pub fn init(arena: Allocator) Allocator.Error!Regexes {
        var rs: Regexes = .{ .arena = arena };
        _ = try rs.intern(&.{}, false);
        _ = try rs.intern(&.{}, true);
        return rs;
    }

    pub fn get(rs: *const Regexes, id: Rid) Regex {
        return rs.list.items[id];
    }

    pub fn size(rs: *const Regexes, id: Rid) usize {
        return rs.list.items[id].abstractSize();
    }

    pub fn intern(rs: *Regexes, labels: []const Label, dot: bool) Allocator.Error!Rid {
        const gop = try rs.map.getOrPut(rs.arena, .{ .labels = labels, .dot = dot });
        if (gop.found_existing) return gop.value_ptr.*;
        const owned: Regex = .{ .labels = try rs.arena.dupe(Label, labels), .dot = dot };
        gop.key_ptr.* = owned;
        const id: Rid = @intCast(rs.list.items.len);
        gop.value_ptr.* = id;
        try rs.list.append(rs.arena, owned);
        return id;
    }

    /// `Extension::into_regex`.
    pub fn ofExt(rs: *Regexes, ext: Ext) Allocator.Error!Rid {
        return switch (ext) {
            .epsilon => EPS,
            .dot_star => DOT,
            .label => |l| rs.intern(&.{l}, false),
        };
    }

    /// `Regex::extend`: a regex ending in `.*` absorbs any extension.
    pub fn extend(rs: *Regexes, id: Rid, ext: Ext) Allocator.Error!Rid {
        const r = rs.get(id);
        if (r.dot) return id;
        switch (ext) {
            .epsilon => return id,
            .dot_star => return rs.intern(r.labels, true),
            .label => |l| {
                rs.buf.clearRetainingCapacity();
                try rs.buf.appendSlice(rs.arena, r.labels);
                try rs.buf.append(rs.arena, l);
                return rs.intern(rs.buf.items, false);
            },
        }
    }

    /// `Regex::remove_prefix`: every q with `id = p q`, for the extension p.
    pub fn removePrefix(rs: *Regexes, id: Rid, p: Ext, out: *std.ArrayList(Rid)) Allocator.Error!void {
        const r = rs.get(id);
        switch (p) {
            .epsilon => try out.append(rs.arena, id),
            .label => |l| {
                if (r.labels.len > 0) {
                    if (r.labels[0] != l) return;
                    try out.append(rs.arena, try rs.intern(r.labels[1..], r.dot));
                } else if (r.dot) {
                    // any prefix leaves the dot star
                    try out.append(rs.arena, DOT);
                }
                // epsilon: no label to remove
            },
            .dot_star => {
                // `r | .*` is `.*`: Rust returns only the dot star for a regex ending in one
                if (r.dot) return out.append(rs.arena, DOT);
                // every suffix, the whole regex first and epsilon last
                var i: usize = 0;
                while (i <= r.labels.len) : (i += 1) try out.append(rs.arena, try rs.intern(r.labels[i..], false));
            },
        }
    }

    /// `Extension::remove_prefix`: every q with `ext = p q`, for the regex p.
    pub fn extRemovePrefix(rs: *Regexes, ext: Ext, pid: Rid, out: *std.ArrayList(Rid)) Allocator.Error!void {
        const p = rs.get(pid);
        if (p.isEpsilon()) return out.append(rs.arena, try rs.ofExt(ext));
        if (p.labels.len > 0) switch (ext) {
            .epsilon => {},
            .label => |l| {
                // p = l (or l.*) leaves epsilon; a longer p cannot be removed from one label
                if (l == p.labels[0] and p.labels.len == 1) try out.append(rs.arena, EPS);
            },
            .dot_star => try out.append(rs.arena, DOT),
        } else switch (ext) {
            // p = .*
            .dot_star => try out.append(rs.arena, DOT),
            .epsilon => try out.append(rs.arena, EPS),
            .label => |l| {
                try out.append(rs.arena, try rs.intern(&.{l}, false));
                try out.append(rs.arena, EPS);
            },
        }
    }
};

/// The bytecode verifier's `GraphMeter`: graph work charged to the function scope at
/// `PER_GRAPH_ITEM` units per node or unit of edge size, never less than one item.
pub const GraphMeter = struct {
    ctx: *Ctx,
    meter: *c.Meter,

    pub const PER_GRAPH_ITEM: u128 = 4;

    pub fn visitNodes(g: GraphMeter, n: usize) error{Vm}!void {
        return g.meter.addItems(g.ctx, .Function, PER_GRAPH_ITEM, @max(n, 1));
    }
    pub fn visitEdges(g: GraphMeter, total_edge_size: usize) error{Vm}!void {
        return g.meter.addItems(g.ctx, .Function, PER_GRAPH_ITEM, @max(total_edge_size, 1));
    }
};

/// What every graph operation needs: the arena, the interned regexes and the meter.
pub const Env = struct {
    arena: Allocator,
    rs: *Regexes,
    gm: GraphMeter,
    tmp: std.ArrayList(Rid) = .empty,
    acc: std.ArrayList(Pending) = .empty,

    /// `bail!` / `ensure!` in the graph: an `InvariantViolation`, which the verifier reports as
    /// UNKNOWN_INVARIANT_VIOLATION_ERROR.
    fn invariant(env: *Env) error{Vm} {
        return env.gm.ctx.invariant();
    }
};

pub const Node = struct { id: u32, mutable: bool };

/// references.rs `Edge`: the regex set of `p --> s` and its abstract size (the sum of the
/// regexes' sizes). `ids` is sorted and never empty.
pub const Edge = struct {
    p: u32,
    s: u32,
    size: usize,
    ids: []const Rid,

    fn lessThan(_: void, a: Edge, b: Edge) bool {
        return a.p < b.p or (a.p == b.p and a.s < b.s);
    }
};

/// One regex `determine_all_new_edges` adds to `p --> s`.
const Pending = struct {
    p: u32,
    s: u32,
    r: Rid,

    fn lessThan(_: void, a: Pending, b: Pending) bool {
        if (a.p != b.p) return a.p < b.p;
        if (a.s != b.s) return a.s < b.s;
        return a.r < b.r;
    }
};

const self_epsilon = [_]Rid{Regexes.EPS};

/// collections.rs `Graph<(), Label>`.
pub const Graph = struct {
    nodes: std.ArrayList(Node) = .empty,
    edges: std.ArrayList(Edge) = .empty,
    /// `fresh_id`: the next fresh reference.
    fresh: u32 = 0,

    pub fn clone(g: *const Graph, a: Allocator) Allocator.Error!Graph {
        var r: Graph = .{ .fresh = g.fresh };
        try r.nodes.appendSlice(a, g.nodes.items);
        try r.edges.appendSlice(a, g.edges.items);
        return r;
    }

    pub fn isEmpty(g: *const Graph) bool {
        return g.nodes.items.len == 0;
    }

    fn nodeAt(g: *const Graph, id: u32) ?usize {
        var lo: usize = 0;
        var hi: usize = g.nodes.items.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            const x = g.nodes.items[mid].id;
            if (x == id) return mid;
            if (x < id) lo = mid + 1 else hi = mid;
        }
        return null;
    }

    pub fn contains(g: *const Graph, id: u32) bool {
        return g.nodeAt(id) != null;
    }

    /// First edge with (p, s) >= (p, s0).
    fn lower(g: *const Graph, p: u32, s: u32) usize {
        var lo: usize = 0;
        var hi: usize = g.edges.items.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            const e = g.edges.items[mid];
            if (e.p < p or (e.p == p and e.s < s)) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// The outgoing edges of `p` (its successors, the self edge included).
    pub fn outgoing(g: *const Graph, p: u32) []const Edge {
        const lo = g.lower(p, 0);
        const hi = if (p == std.math.maxInt(u32)) g.edges.items.len else g.lower(p + 1, 0);
        return g.edges.items[lo..hi];
    }

    fn findEdge(g: *const Graph, p: u32, s: u32) ?usize {
        const i = g.lower(p, s);
        if (i < g.edges.items.len and g.edges.items[i].p == p and g.edges.items[i].s == s) return i;
        return null;
    }

    /// `Graph::is_mutable`.
    pub fn isMutable(g: *const Graph, env: *Env, id: u32) error{Vm}!bool {
        const i = g.nodeAt(id) orelse return env.invariant();
        return g.nodes.items[i].mutable;
    }

    /// `Graph::add_ref`: a fresh reference with its epsilon self edge (not metered).
    pub fn addRef(g: *Graph, env: *Env, mutable: bool) E!u32 {
        const id = g.fresh;
        g.fresh = std.math.add(u32, g.fresh, 1) catch return env.invariant();
        if (g.nodeAt(id) != null) return env.invariant();
        var i = g.nodes.items.len;
        while (i > 0 and g.nodes.items[i - 1].id > id) i -= 1;
        try g.nodes.insert(env.arena, i, .{ .id = id, .mutable = mutable });
        try g.edges.insert(env.arena, g.lower(id, id), .{ .p = id, .s = id, .size = 1, .ids = &self_epsilon });
        return id;
    }

    /// `extend_by_epsilon` / `extend_by_label`: a new reference whose paths extend every source
    /// by `ext` (no source: a root, like the local root).
    pub fn extendBy(g: *Graph, env: *Env, sources: []const u32, mutable: bool, ext: Ext) E!u32 {
        const new = try g.addRef(env, mutable);
        for (sources) |s| if (!g.contains(s)) return env.invariant();
        env.acc.clearRetainingCapacity();
        try g.determineAllNewEdges(env, sources, ext, &.{new});
        try g.addNewEdges(env);
        return new;
    }

    /// `extend_by_dot_star_for_call`: one new reference per entry of `mutabilities`. Mutable
    /// ones extend the mutable sources by `.*`, immutable ones every source, and the immutable
    /// new references borrow each other by `.*`. `sources` is sorted and distinct.
    pub fn extendByDotStarForCall(g: *Graph, env: *Env, sources: []const u32, mutabilities: []const bool, out: []u32) E!void {
        for (sources) |s| if (!g.contains(s)) return env.invariant();
        var mut_sources: std.ArrayList(u32) = .empty;
        for (sources) |s| if (try g.isMutable(env, s)) try mut_sources.append(env.arena, s);
        var mut_new: std.ArrayList(u32) = .empty;
        var imm_new: std.ArrayList(u32) = .empty;
        for (mutabilities, out) |m, *o| {
            o.* = try g.addRef(env, m);
            try (if (m) &mut_new else &imm_new).append(env.arena, o.*);
        }
        env.acc.clearRetainingCapacity();
        try g.determineAllNewEdges(env, mut_sources.items, .dot_star, mut_new.items);
        try g.determineAllNewEdges(env, sources, .dot_star, imm_new.items);
        for (imm_new.items) |x| for (imm_new.items) |y| {
            if (x == y) continue;
            try env.acc.append(env.arena, .{ .p = x, .s = y, .r = Regexes.DOT });
        };
        try g.addNewEdges(env);
    }

    /// `determine_all_new_edges`: for every edge `x --> source` and `source --> x`, the edges
    /// between x and each new reference that extends the source by `ext`, collected in
    /// `env.acc`; charges the nodes and edges visited and the edge size added.
    fn determineAllNewEdges(g: *const Graph, env: *Env, sources: []const u32, ext: Ext, new_refs: []const u32) E!void {
        var nodes_visited: usize = 0;
        var edges_visited: usize = 0;
        var edges_added: usize = 0;
        const rs = env.rs;
        for (sources) |src| {
            nodes_visited +|= 1;
            // x --> source
            for (g.edges.items) |e| {
                if (e.s != src) continue;
                nodes_visited +|= 1;
                for (e.ids) |rid| {
                    edges_visited +|= 1;
                    const ext_id = try rs.extend(rid, ext);
                    const sz = rs.size(ext_id);
                    for (new_refs) |n| {
                        edges_added +|= sz;
                        try env.acc.append(env.arena, .{ .p = e.p, .s = n, .r = ext_id });
                    }
                }
            }
            // source --> x
            for (g.outgoing(src)) |e| {
                nodes_visited +|= 1;
                for (e.ids) |rid| {
                    edges_visited +|= 1;
                    env.tmp.clearRetainingCapacity();
                    try rs.removePrefix(rid, ext, &env.tmp);
                    for (env.tmp.items) |suf| for (new_refs) |n| {
                        edges_added +|= rs.size(suf);
                        try env.acc.append(env.arena, .{ .p = n, .s = e.s, .r = suf });
                    };
                    env.tmp.clearRetainingCapacity();
                    try rs.extRemovePrefix(ext, rid, &env.tmp);
                    for (env.tmp.items) |suf| for (new_refs) |n| {
                        edges_added +|= rs.size(suf);
                        try env.acc.append(env.arena, .{ .p = e.s, .s = n, .r = suf });
                    };
                }
            }
        }
        try env.gm.visitNodes(nodes_visited);
        try env.gm.visitEdges(edges_visited +| edges_added);
    }

    /// `add_new_edges` / `add_edge` for the regexes collected in `env.acc` (not metered): a self
    /// edge must be epsilon and stays as it is; any other edge is new.
    fn addNewEdges(g: *Graph, env: *Env) E!void {
        const acc = env.acc.items;
        std.mem.sort(Pending, acc, {}, Pending.lessThan);
        const first_new = g.edges.items.len;
        var i: usize = 0;
        while (i < acc.len) {
            var j = i;
            while (j < acc.len and acc[j].p == acc[i].p and acc[j].s == acc[i].s) j += 1;
            const p = acc[i].p;
            const s = acc[i].s;
            if (p == s) {
                for (acc[i..j]) |x| if (x.r != Regexes.EPS) return env.invariant();
            } else {
                if (g.findEdge(p, s) != null) return env.invariant();
                var ids: std.ArrayList(Rid) = .empty;
                var size: usize = 0;
                for (acc[i..j]) |x| {
                    if (ids.items.len > 0 and ids.items[ids.items.len - 1] == x.r) continue;
                    try ids.append(env.arena, x.r);
                    size +|= env.rs.size(x.r);
                }
                try g.edges.append(env.arena, .{ .p = p, .s = s, .size = size, .ids = ids.items });
            }
            i = j;
        }
        if (g.edges.items.len != first_new) std.mem.sort(Edge, g.edges.items, {}, Edge.lessThan);
        env.acc.clearRetainingCapacity();
    }

    /// `Graph::release`: charges every node, then drops the reference and its edges.
    pub fn release(g: *Graph, env: *Env, id: u32) E!void {
        try env.gm.visitNodes(g.nodes.items.len);
        const i = g.nodeAt(id) orelse return env.invariant();
        _ = g.nodes.orderedRemove(i);
        var w: usize = 0;
        for (g.edges.items) |e| {
            if (e.p == id or e.s == id) continue;
            g.edges.items[w] = e;
            w += 1;
        }
        g.edges.shrinkRetainingCapacity(w);
    }

    /// `Graph::release_all` (not metered).
    pub fn releaseAll(g: *Graph) void {
        g.nodes.clearRetainingCapacity();
        g.edges.clearRetainingCapacity();
        g.fresh = 0;
    }

    /// `Graph::borrowed_by`: the outgoing edges of `r`, metered by the successors visited (the
    /// self edge included) and the size of the other edges. The caller skips the self edge.
    pub fn borrowedBy(g: *const Graph, env: *Env, r: u32) E![]const Edge {
        if (!g.contains(r)) return env.invariant();
        const out = g.outgoing(r);
        var total: usize = 0;
        for (out) |e| if (e.s != r) {
            total +|= e.size;
        };
        try env.gm.visitNodes(out.len);
        try env.gm.visitEdges(total);
        return out;
    }

    /// `Graph::join`: every edge of `other` between references `g` has, merged into `g`'s edge
    /// (regex set union) or added. Charges `g`'s nodes and the edge size added; true if any was.
    pub fn join(g: *Graph, env: *Env, other: *const Graph) E!bool {
        var inc: usize = 0;
        var out: std.ArrayList(Edge) = .empty;
        try out.ensureTotalCapacity(env.arena, g.edges.items.len + other.edges.items.len);
        const se = g.edges.items;
        var i: usize = 0;
        for (other.edges.items) |oe| {
            if (!g.contains(oe.p) or !g.contains(oe.s)) continue;
            while (i < se.len and Edge.lessThan({}, se[i], oe)) : (i += 1) out.appendAssumeCapacity(se[i]);
            if (i < se.len and se[i].p == oe.p and se[i].s == oe.s) {
                out.appendAssumeCapacity(try mergeEdge(env, se[i], oe, &inc));
                i += 1;
            } else {
                out.appendAssumeCapacity(oe);
                inc +|= oe.size;
            }
        }
        out.appendSliceAssumeCapacity(se[i..]);
        g.edges = out;
        try env.gm.visitNodes(g.nodes.items.len);
        try env.gm.visitEdges(inc);
        return inc > 0;
    }

    /// references.rs `Edge::join`: the regexes of `o` not in `s` added; `inc` grows by their size.
    fn mergeEdge(env: *Env, s: Edge, o: Edge, inc: *usize) Allocator.Error!Edge {
        var added: usize = 0;
        {
            var a: usize = 0;
            for (o.ids) |x| {
                while (a < s.ids.len and s.ids[a] < x) a += 1;
                if (a < s.ids.len and s.ids[a] == x) continue;
                added +|= env.rs.size(x);
            }
        }
        if (added == 0) return s;
        const ids = try env.arena.alloc(Rid, s.ids.len + o.ids.len);
        var a: usize = 0;
        var b: usize = 0;
        var n: usize = 0;
        while (a < s.ids.len or b < o.ids.len) {
            if (b == o.ids.len or (a < s.ids.len and s.ids[a] < o.ids[b])) {
                ids[n] = s.ids[a];
                a += 1;
            } else if (a == s.ids.len or o.ids[b] < s.ids[a]) {
                ids[n] = o.ids[b];
                b += 1;
            } else {
                ids[n] = s.ids[a];
                a += 1;
                b += 1;
            }
            n += 1;
        }
        inc.* +|= added;
        return .{ .p = s.p, .s = s.s, .size = s.size +| added, .ids = ids[0..n] };
    }

    /// `Graph::refresh_refs`: fresh ids continue after the largest reference.
    pub fn refresh(g: *Graph) void {
        var next: u32 = 0;
        for (g.nodes.items) |n| next = @max(next, n.id +| 1);
        g.fresh = next;
    }

    /// `Graph::canonicalize`: every reference renamed by `map` (indexed by the old id), which
    /// must cover all of them and be injective.
    pub fn canonicalize(g: *Graph, env: *Env, map: []const ?u32) E!void {
        var max_to: u32 = 0;
        for (map) |t| if (t) |x| {
            max_to = @max(max_to, x);
        };
        var seen: std.DynamicBitSetUnmanaged = try .initEmpty(env.arena, @as(usize, max_to) + 1);
        for (g.nodes.items) |n| {
            if (n.id >= map.len) return env.invariant();
            const to = map[n.id] orelse return env.invariant();
            if (seen.isSet(to)) return env.invariant();
            seen.set(to);
        }
        for (g.nodes.items) |*n| n.id = map[n.id].?;
        for (g.edges.items) |*e| {
            e.p = map[e.p].?;
            e.s = map[e.s].?;
        }
        std.mem.sort(Node, g.nodes.items, {}, struct {
            fn lt(_: void, a: Node, b: Node) bool {
                return a.id < b.id;
            }
        }.lt);
        std.mem.sort(Edge, g.edges.items, {}, Edge.lessThan);
        g.fresh = 0;
    }
};

// ---------------------------------------------------------------------------------------------
// Tests: regex.rs's documented remove_prefix cases, and graph basics against hand-computed
// meter units.

const testing = std.testing;

fn rx(rs: *Regexes, labels: []const Label, dot: bool) !Rid {
    return rs.intern(labels, dot);
}

fn expectSet(rs: *Regexes, got: []const Rid, want: []const Regex) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| {
        const r = rs.get(g);
        try testing.expectEqual(w.dot, r.dot);
        try testing.expectEqualSlices(Label, w.labels, r.labels);
    }
}

test "regex: Regex::remove_prefix (regex.rs doc cases)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var rs = try Regexes.init(arena_state.allocator());
    var out: std.ArrayList(Rid) = .empty;
    const a: Label = 1;
    const b: Label = 2;
    const cc: Label = 3;
    const R = struct {
        fn r(l: []const Label, d: bool) Regex {
            return .{ .labels = l, .dot = d };
        }
    }.r;
    // remove label
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{ a, b }, false), .{ .label = a }, &out);
    try expectSet(&rs, out.items, &.{R(&.{b}, false)});
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{}, true), .{ .label = a }, &out);
    try expectSet(&rs, out.items, &.{R(&.{}, true)});
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{a}, true), .{ .label = a }, &out);
    try expectSet(&rs, out.items, &.{R(&.{}, true)});
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{ a, b }, true), .{ .label = a }, &out);
    try expectSet(&rs, out.items, &.{R(&.{b}, true)});
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{a}, false), .{ .label = a }, &out);
    try expectSet(&rs, out.items, &.{R(&.{}, false)});
    // no prefix
    out.clearRetainingCapacity();
    try rs.removePrefix(Regexes.EPS, .{ .label = a }, &out);
    try rs.removePrefix(try rx(&rs, &.{ a, b }, false), .{ .label = b }, &out);
    try rs.removePrefix(try rx(&rs, &.{a}, true), .{ .label = b }, &out);
    try testing.expectEqual(@as(usize, 0), out.items.len);
    // remove dot star
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{ a, b, cc }, false), .dot_star, &out);
    try expectSet(&rs, out.items, &.{ R(&.{ a, b, cc }, false), R(&.{ b, cc }, false), R(&.{cc}, false), R(&.{}, false) });
    out.clearRetainingCapacity();
    try rs.removePrefix(Regexes.EPS, .dot_star, &out);
    try expectSet(&rs, out.items, &.{R(&.{}, false)});
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{ a, b }, true), .dot_star, &out);
    try expectSet(&rs, out.items, &.{R(&.{}, true)});
    // remove epsilon
    out.clearRetainingCapacity();
    try rs.removePrefix(try rx(&rs, &.{a}, true), .epsilon, &out);
    try expectSet(&rs, out.items, &.{R(&.{a}, true)});
}

test "regex: Extension::remove_prefix (regex.rs doc cases)" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var rs = try Regexes.init(arena_state.allocator());
    var out: std.ArrayList(Rid) = .empty;
    const a: Label = 1;
    const b: Label = 2;
    const R = struct {
        fn r(l: []const Label, d: bool) Regex {
            return .{ .labels = l, .dot = d };
        }
    }.r;
    try rs.extRemovePrefix(.epsilon, Regexes.EPS, &out);
    try rs.extRemovePrefix(.epsilon, Regexes.DOT, &out);
    try expectSet(&rs, out.items, &.{ R(&.{}, false), R(&.{}, false) });
    out.clearRetainingCapacity();
    try rs.extRemovePrefix(.{ .label = a }, Regexes.EPS, &out);
    try rs.extRemovePrefix(.{ .label = a }, try rx(&rs, &.{a}, false), &out);
    try expectSet(&rs, out.items, &.{ R(&.{a}, false), R(&.{}, false) });
    out.clearRetainingCapacity();
    try rs.extRemovePrefix(.{ .label = a }, Regexes.DOT, &out);
    try expectSet(&rs, out.items, &.{ R(&.{a}, false), R(&.{}, false) });
    out.clearRetainingCapacity();
    try rs.extRemovePrefix(.{ .label = a }, try rx(&rs, &.{a}, true), &out);
    try expectSet(&rs, out.items, &.{R(&.{}, false)});
    out.clearRetainingCapacity();
    for ([_]Rid{ Regexes.EPS, try rx(&rs, &.{a}, false), try rx(&rs, &.{ a, b }, false), Regexes.DOT, try rx(&rs, &.{a}, true) }) |p|
        try rs.extRemovePrefix(.dot_star, p, &out);
    try expectSet(&rs, out.items, &.{ R(&.{}, true), R(&.{}, true), R(&.{}, true), R(&.{}, true), R(&.{}, true) });
    out.clearRetainingCapacity();
    try rs.extRemovePrefix(.epsilon, try rx(&rs, &.{a}, false), &out);
    try rs.extRemovePrefix(.epsilon, try rx(&rs, &.{a}, true), &out);
    try rs.extRemovePrefix(.{ .label = a }, try rx(&rs, &.{b}, false), &out);
    try rs.extRemovePrefix(.{ .label = a }, try rx(&rs, &.{ a, b }, false), &out);
    try rs.extRemovePrefix(.{ .label = a }, try rx(&rs, &.{ b, a }, true), &out);
    try testing.expectEqual(@as(usize, 0), out.items.len);
}

test "regex graph: extend, borrowed_by, release and join metering" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var rs = try Regexes.init(a);
    var ctx: Ctx = .{};
    var meter: c.Meter = .{};
    meter.enterScope(.Function);
    var env: Env = .{ .arena = a, .rs = &rs, .gm = .{ .ctx = &ctx, .meter = &meter } };
    var g: Graph = .{};
    // root: no sources, 4 + 4 units
    const root = try g.extendBy(&env, &.{}, true, .epsilon);
    try testing.expectEqual(@as(u128, 8), meter.fun);
    // x = root.f: source root (1 node), its self edge in and out (2 nodes, 2 edges visited);
    // in: eps.f added (size 2), out: eps.remove_prefix(f) = [], f.remove_prefix(eps) = [f] (2)
    const x = try g.extendBy(&env, &.{root}, true, .{ .label = 7 });
    try testing.expectEqual(@as(u128, 8 + 4 * 3 + 4 * (2 + 4)), meter.fun);
    const bb = try g.borrowedBy(&env, root);
    try testing.expectEqual(@as(usize, 2), bb.len);
    for (bb) |e| if (e.s == x) try testing.expectEqual(@as(usize, 2), e.size);
    // copy of x: in edges root -f-> x and x -eps-> x
    const y = try g.extendBy(&env, &.{x}, true, .epsilon);
    try testing.expect(g.findEdge(root, y) != null);
    try testing.expect(g.findEdge(x, y) != null);
    try testing.expect(g.findEdge(y, x) != null);
    const before = meter.fun;
    try g.release(&env, y);
    try testing.expectEqual(before + 4 * 3, meter.fun);
    try testing.expect(g.findEdge(root, y) == null);
    // join: other has an extra regex on root --> x
    var other = try g.clone(a);
    const i = other.findEdge(root, x).?;
    other.edges.items[i].ids = try a.dupe(Rid, &.{ Regexes.DOT, other.edges.items[i].ids[0] });
    other.edges.items[i].size += 2;
    try testing.expect(try g.join(&env, &other));
    try testing.expect(!try g.join(&env, &other));
    try testing.expectEqual(@as(usize, 4), g.edges.items[g.findEdge(root, x).?].size);
}

test {
    std.testing.refAllDecls(@This());
}
