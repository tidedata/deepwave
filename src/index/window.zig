//! The retained checkpoint window behind checkpoint-pinned StateService reads (`at_checkpoint`,
//! `options`, pinned cursors). sui-node keeps one RocksDB snapshot per checkpoint
//! (`rpc-store-num-checkpoint-snapshots-to-retain`, 15000 by default) and pays for the pinned
//! files on disk. The index here keeps the opposite, in memory only: for every checkpoint after
//! the oldest one served, the rows that undo it. The state at checkpoint K is then the current
//! index with the undo rows of K+1..tip on top, first checkpoint first:
//!
//! - an owner row the checkpoint removed or replaced: put back with its old version;
//! - an owner row it created: deleted;
//! - a balance row: its change with the sign turned.
//!
//! Undo rows come from the checkpoint's own index rows (`Index.planChanges`), so nothing is read
//! for them, nothing is written to disk and an index directory of an older build opens as it is.
//! A restart starts with the tip alone, as a restarted sui-node holds only the snapshots it took
//! since.
//!
//! Rows are kept in immutable blocks, one allocation each, sorted by key. `fan` neighbours of equal
//! span merge into one until a block spans `block_span` checkpoints, so a read merges dozens of
//! sources, not thousands, and a row is copied twice. Only the index's writer changes the block list, under the index lock;
//! readers walk blocks under the shared lock.
const std = @import("std");
const Allocator = std.mem.Allocator;
const lsm = @import("lsm.zig");
const root = @import("root.zig");

/// sui-node's default for `rpc-store-num-checkpoint-snapshots-to-retain`.
pub const default_checkpoints: u64 = 15_000;
pub const fan = 8;
pub const block_span = fan * fan;

pub const Config = struct {
    /// Checkpoints served, the tip included; 0: pinned reads are disabled.
    checkpoints: u64 = 0,
    /// Memory of all undo rows; the oldest blocks go when it is passed, those being read when it
    /// is passed twice over.
    max_bytes: usize = 64 << 20,
};

const Kind = enum(u8) {
    /// Put back: the row's old version follows the key.
    put,
    del,
    /// Added to the row: two i64, or two i128.
    add64,
    add128,

    fn len(k: Kind) usize {
        return switch (k) {
            .put => 8,
            .del => 0,
            .add64 => 16,
            .add128 => 32,
        };
    }
};

const Ent = extern struct {
    off: u32,
    klen: u32,
    /// The checkpoint undone, from the block's first.
    seq: u16,
    kind: Kind,
    _: u8 = 0,
};

/// Undo rows of the checkpoints `lo..=hi`, by (key, checkpoint).
pub const Block = struct {
    lo: u64,
    hi: u64,
    ents: []const Ent,
    heap: []const u8,
    mem: []align(@alignOf(Ent)) u8,

    /// Blocks of a few checkpoints come and go: those are the heap's. The large ones stay for the
    /// window's length and go back to the system when they leave.
    fn allocOf(gpa: Allocator, len: usize) Allocator {
        return if (len < 128 << 10) gpa else std.heap.page_allocator;
    }

    fn key(b: *const Block, i: usize) []const u8 {
        const e = b.ents[i];
        return b.heap[e.off..][0..e.klen];
    }
    fn val(b: *const Block, i: usize) lsm.Val {
        const e = b.ents[i];
        const d = b.heap[e.off + e.klen ..][0..e.kind.len()];
        return switch (e.kind) {
            .put => lsm.Val.put(d),
            .del => .del,
            .add64 => lsm.Val.delta(std.mem.readInt(i64, d[0..8], .little), std.mem.readInt(i64, d[8..16], .little)),
            .add128 => lsm.Val.delta(std.mem.readInt(i128, d[0..16], .little), std.mem.readInt(i128, d[16..32], .little)),
        };
    }
    fn bytes(b: *const Block) usize {
        return b.mem.len;
    }
    fn free(b: *Block, gpa: Allocator) void {
        if (b.mem.len > 0) allocOf(gpa, b.mem.len).free(b.mem);
        gpa.destroy(b);
    }

    /// A block of `n` entries and `heap` bytes, to be filled through `Fill`.
    fn create(gpa: Allocator, lo: u64, hi: u64, n: usize, heap: usize) !struct { b: *Block, f: Fill } {
        if (heap > std.math.maxInt(u32)) return error.OutOfMemory;
        const b = try gpa.create(Block);
        errdefer gpa.destroy(b);
        const eb = n * @sizeOf(Ent);
        const mem: []align(@alignOf(Ent)) u8 = if (n == 0) &.{} else try allocOf(gpa, eb + heap).alignedAlloc(u8, .of(Ent), eb + heap);
        const ents: []Ent = @alignCast(std.mem.bytesAsSlice(Ent, mem[0..eb]));
        b.* = .{ .lo = lo, .hi = hi, .ents = ents, .heap = mem[eb..], .mem = mem };
        return .{ .b = b, .f = .{ .ents = ents, .heap = mem[eb..] } };
    }

    const Fill = struct {
        ents: []Ent,
        heap: []u8,
        n: usize = 0,
        at: usize = 0,

        fn add(f: *Fill, k: []const u8, seq: u64, kind: Kind, data: []const u8) void {
            @memcpy(f.heap[f.at..][0..k.len], k);
            @memcpy(f.heap[f.at + k.len ..][0..data.len], data);
            f.ents[f.n] = .{ .off = @intCast(f.at), .klen = @intCast(k.len), .seq = @intCast(seq), .kind = kind };
            f.n += 1;
            f.at += k.len + data.len;
        }
    };
};

/// The undo rows of checkpoint `seq` from its index rows in the order they were applied. The
/// coin-wrapper table has no pinned read and is left out.
fn layerOf(gpa: Allocator, arena: Allocator, seq: u64, rows: []const root.Index.Planned) !*Block {
    const order = try arena.alloc(u32, rows.len);
    for (order, 0..) |*o, i| o.* = @intCast(i);
    std.mem.sort(u32, order, rows, struct {
        fn f(rs: []const root.Index.Planned, x: u32, y: u32) bool {
            return switch (std.mem.order(u8, rs[x].key, rs[y].key)) {
                .lt => true,
                .gt => false,
                .eq => x < y,
            };
        }
    }.f);
    const Undo = struct { key: []const u8, kind: Kind, data: [32]u8 };
    var out: std.ArrayList(Undo) = .empty;
    var heap: usize = 0;
    var i: usize = 0;
    while (i < order.len) {
        const r = rows[order[i]];
        var j = i + 1;
        while (j < order.len and std.mem.eql(u8, rows[order[j]].key, r.key)) j += 1;
        defer i = j;
        if (r.key[0] == @intFromEnum(root.Table.coin)) continue;
        var u: Undo = .{ .key = r.key, .kind = .del, .data = undefined };
        if (r.val.isDelta()) {
            var sum: [2]i128 = .{ 0, 0 };
            for (order[i..j]) |o| {
                const p = rows[o].val.pair();
                sum[0] -%= p[0];
                sum[1] -%= p[1];
            }
            if (sum[0] == 0 and sum[1] == 0) continue;
            const x = std.math.cast(i64, sum[0]);
            const y = std.math.cast(i64, sum[1]);
            if (x != null and y != null) {
                u.kind = .add64;
                std.mem.writeInt(i64, u.data[0..8], x.?, .little);
                std.mem.writeInt(i64, u.data[8..16], y.?, .little);
            } else {
                u.kind = .add128;
                std.mem.writeInt(i128, u.data[0..16], sum[0], .little);
                std.mem.writeInt(i128, u.data[16..32], sum[1], .little);
            }
        } else if (r.val.op == .del) {
            // The first change of a row tells what was there before the checkpoint.
            u.kind = .put;
            std.mem.writeInt(u64, u.data[0..8], r.was, .little);
        }
        heap += r.key.len + u.kind.len();
        try out.append(arena, u);
    }
    var c = try Block.create(gpa, seq, seq, out.items.len, heap);
    for (out.items) |*u| c.f.add(u.key, 0, u.kind, u.data[0..u.kind.len()]);
    return c.b;
}

/// The rows of neighbouring blocks, oldest first, in one.
fn merge(gpa: Allocator, bs: []const *Block) !*Block {
    var n: usize = 0;
    var heap: usize = 0;
    for (bs) |b| {
        n += b.ents.len;
        heap += b.heap.len;
    }
    const lo = bs[0].lo;
    var c = try Block.create(gpa, lo, bs[bs.len - 1].hi, n, heap);
    var at: [fan]usize = @splat(0);
    for (0..n) |_| {
        var from: ?usize = null;
        for (bs, at[0..bs.len], 0..) |b, i, x| {
            if (i == b.ents.len) continue;
            if (from) |f| if (std.mem.order(u8, b.key(i), bs[f].key(at[f])) != .lt) continue;
            from = x;
        }
        const b = bs[from.?];
        const i = at[from.?];
        const e = b.ents[i];
        c.f.add(b.key(i), b.lo + e.seq - lo, e.kind, b.heap[e.off + e.klen ..][0..e.kind.len()]);
        at[from.?] += 1;
    }
    return c.b;
}

/// A source of the index's merge (lsm.Src): one block's undo rows of the checkpoints >= `from`,
/// resolved to one value per key.
pub const Iter = struct {
    b: *const Block,
    from: u64,
    i: usize = 0,

    /// The next key is the first one >= `key`.
    pub fn seek(it: *Iter, key: []const u8) void {
        var lo: usize = 0;
        var hi = it.b.ents.len;
        while (lo < hi) {
            const mid = (lo + hi) / 2;
            if (std.mem.order(u8, it.b.key(mid), key) == .lt) lo = mid + 1 else hi = mid;
        }
        it.i = lo;
    }
    pub fn seekEnd(it: *Iter) void {
        it.i = it.b.ents.len;
    }

    /// The value of the rows `lo..hi`, all of one key (null: none is of a checkpoint asked for).
    fn resolve(it: *const Iter, lo: usize, hi: usize) ?lsm.Val {
        var acc: ?lsm.Val = null;
        for (lo..hi) |i| {
            if (it.b.lo + it.b.ents[i].seq < it.from) continue;
            const v = it.b.val(i);
            if (acc) |a| {
                if (!a.isDelta()) break;
                acc = lsm.combine(a, v);
            } else acc = v;
        }
        return acc;
    }

    pub fn next(it: *Iter) ?lsm.Entry {
        while (it.i < it.b.ents.len) {
            const lo = it.i;
            const k = it.b.key(lo);
            it.i += 1;
            while (it.i < it.b.ents.len and std.mem.eql(u8, it.b.key(it.i), k)) it.i += 1;
            if (it.resolve(lo, it.i)) |v| return .{ .key = k, .val = v };
        }
        return null;
    }
    pub fn prev(it: *Iter) ?lsm.Entry {
        while (it.i > 0) {
            const hi = it.i;
            const k = it.b.key(hi - 1);
            it.i -= 1;
            while (it.i > 0 and std.mem.eql(u8, it.b.key(it.i - 1), k)) it.i -= 1;
            if (it.resolve(it.i, hi)) |v| return .{ .key = k, .val = v };
        }
        return null;
    }
};

pub const Window = struct {
    cfg: Config = .{},
    /// Oldest first, without gaps; the last one ends at the index's checkpoint.
    blocks: std.ArrayList(*Block) = .empty,
    bytes: usize = 0,
    /// The lowest checkpoint whose state can be read (null: the index has no checkpoint yet).
    held_lo: ?u64 = null,
    /// Checkpoints below this one were let go by the memory bound: gone for good, not merely never
    /// held since the start.
    dropped_below: u64 = 0,
    /// Checkpoints being read; blocks they need stay, up to twice the memory bound (requests that
    /// follow each other could hold the oldest checkpoint for good). A reader that finds no free
    /// slot reads without one, and each looks whether its checkpoint is `readable` whenever it
    /// takes the lock.
    pins: [64]std.atomic.Value(u64) = @splat(.init(free_slot)),

    const free_slot = std.math.maxInt(u64);

    pub fn deinit(w: *Window, gpa: Allocator) void {
        for (w.blocks.items) |b| b.free(gpa);
        w.blocks.deinit(gpa);
    }

    pub fn enabled(w: *const Window) bool {
        return w.cfg.checkpoints != 0;
    }

    /// The configured range below the tip `hi`, less what the memory bound cut off.
    pub fn lowest(w: *const Window, hi: u64) u64 {
        return @max(hi -| (w.cfg.checkpoints - 1), @min(w.dropped_below, hi));
    }

    /// Whether a request for `k` is served (index lock held). Blocks reach a little further back
    /// than the configured count; that is not offered.
    pub fn holds(w: *const Window, k: u64, hi: u64) bool {
        return w.readable(k, hi) and k >= w.lowest(hi);
    }

    /// Whether the state at `k` can be read: what a call that was served `k` goes by from then on.
    pub fn readable(w: *const Window, k: u64, hi: u64) bool {
        return w.enabled() and k <= hi and k >= (w.held_lo orelse return false);
    }

    /// The undo sources of a read at `k` (index lock held, `readable(k)`).
    pub fn sources(w: *const Window, a: Allocator, k: u64) ![]const Iter {
        var first: usize = w.blocks.items.len;
        while (first > 0 and w.blocks.items[first - 1].hi > k) first -= 1;
        const out = try a.alloc(Iter, w.blocks.items.len - first);
        for (out, w.blocks.items[first..]) |*o, b| o.* = .{ .b = b, .from = k + 1 };
        return out;
    }

    /// Keeps the state at `k` readable until `unpin` (shared index lock held). Null: no free slot.
    pub fn pin(w: *Window, k: u64) ?u8 {
        for (&w.pins, 0..) |*p, i| {
            if (p.load(.monotonic) == free_slot and p.cmpxchgStrong(free_slot, k, .acq_rel, .monotonic) == null) return @intCast(i);
        }
        return null;
    }
    pub fn unpin(w: *Window, slot: u8) void {
        w.pins[slot].store(free_slot, .release);
    }
    fn lowestPin(w: *const Window) u64 {
        var m: u64 = free_slot;
        for (&w.pins) |*p| m = @min(m, p.load(.acquire));
        return m;
    }

    // ------------------------------------------------------------------ writer

    /// A checkpoint's change of the window, built without the index lock.
    pub const Step = struct {
        add: ?*Block = null,
        /// How many of the last blocks `add` replaces.
        replaces: usize = 0,
        /// Blocks no longer in the list, freed by `finish`.
        gone: std.ArrayList(*Block) = .empty,
    };

    /// The block for checkpoint `seq`'s rows, merged with the blocks before it once they are `fan` of one span.
    /// `at`: the checkpoint the index is at; a checkpoint that does not follow it starts over.
    pub fn plan(w: *const Window, gpa: Allocator, arena: Allocator, at: ?u64, seq: u64, rows: []const root.Index.Planned) !Step {
        if (!w.enabled() or w.held_lo == null or at == null or at.? + 1 != seq) return .{};
        var s: Step = .{ .add = try layerOf(gpa, arena, seq, rows) };
        errdefer s.add.?.free(gpa);
        const bs = w.blocks.items;
        while (true) {
            const span = s.add.?.hi - s.add.?.lo + 1;
            const left = bs[0 .. bs.len - s.replaces];
            if (span >= block_span or left.len < fan - 1) break;
            var all: [fan]*Block = undefined;
            @memcpy(all[0 .. fan - 1], left[left.len - (fan - 1) ..]);
            all[fan - 1] = s.add.?;
            for (all) |x| {
                if (x.hi - x.lo + 1 != span) break;
            } else {
                const m = try merge(gpa, &all);
                s.add.?.free(gpa);
                s.add = m;
                s.replaces += fan - 1;
                continue;
            }
            break;
        }
        return s;
    }

    /// Takes `s` in: the index is at `seq` (index lock held exclusively, the rows applied). Then
    /// lets go of the checkpoints past the configured count and the memory bound.
    pub fn commit(w: *Window, gpa: Allocator, s: *Step, seq: u64) !void {
        if (!w.enabled()) return;
        const add = s.add orelse return w.restart(gpa, s, seq);
        try s.gone.ensureUnusedCapacity(gpa, w.blocks.items.len + 1);
        try w.blocks.ensureUnusedCapacity(gpa, 1);
        for (0..s.replaces) |_| {
            const b = w.blocks.pop().?;
            w.bytes -= b.bytes();
            s.gone.appendAssumeCapacity(b);
        }
        w.blocks.appendAssumeCapacity(add);
        w.bytes += add.bytes();
        s.add = null;
        const keep_from = @min(seq -| (w.cfg.checkpoints - 1), w.lowestPin());
        var n: usize = 0;
        while (n < w.blocks.items.len) : (n += 1) {
            const b = w.blocks.items[n];
            const over = w.bytes > w.cfg.max_bytes and (b.hi <= w.lowestPin() or w.bytes / 2 > w.cfg.max_bytes);
            if (b.hi > keep_from and !over) break;
            if (b.hi > keep_from) w.dropped_below = b.hi;
            w.bytes -= b.bytes();
            s.gone.appendAssumeCapacity(b);
        }
        if (n > 0) {
            w.held_lo = s.gone.items[s.gone.items.len - 1].hi;
            w.blocks.replaceRangeAssumeCapacity(0, n, &.{});
        }
    }

    /// The index moved to `seq` (null: nowhere) other than by the next checkpoint: only the state
    /// it is at now can be read.
    fn restart(w: *Window, gpa: Allocator, s: *Step, seq: ?u64) !void {
        try s.gone.appendSlice(gpa, w.blocks.items);
        w.blocks.clearRetainingCapacity();
        w.bytes = 0;
        w.held_lo = seq;
        w.dropped_below = 0;
    }

    /// Frees what left the window (the index lock released).
    pub fn finish(gpa: Allocator, s: *Step) void {
        if (s.add) |b| b.free(gpa);
        for (s.gone.items) |b| b.free(gpa);
        s.gone.deinit(gpa);
        s.* = .{};
    }

    /// `restart` for a caller that moves the index itself (a build from a live set, an open).
    /// No reader may hold the index.
    pub fn reset(w: *Window, gpa: Allocator, seq: ?u64) void {
        for (w.blocks.items) |b| b.free(gpa);
        w.blocks.clearRetainingCapacity();
        w.bytes = 0;
        w.held_lo = seq;
        w.dropped_below = 0;
    }
};
