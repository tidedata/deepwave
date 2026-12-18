//! The Backend of the validator port: answers ObjectInfo, TransactionInfo, Checkpoint(V2) and
//! GetSystemStateObject exactly as `AuthorityState` answers them from its stores (authority.rs
//! `handle_object_info_request`, `handle_transaction_info_request`,
//! `handle_checkpoint_request(_v2)`, `get_sui_system_state_object_unsafe`, mainnet-v1.83.1 and
//! 1.84 alike), and forwards SubmitTransaction and WaitForEffects to val-authority's `Authority`.
//!
//! Two read sources: `reads` (`deepwave-validator run`: its own exec store, checkpoint store and
//! genesis; PARITY.md G26, golden vectors in testdata/valapi-v14*.txt.zst) or the full node's
//! `store` (older wiring: ObjectInfo layout generation answers UnsupportedFeatureError there,
//! and CheckpointV2 pending summaries need a `PendingSource`).
const std = @import("std");
const store = @import("store");
const serve = @import("serve");
const types = @import("types");
const sysstate = serve.sysstate;
const rpcindex = serve.rpcindex;
const backend = @import("backend.zig");
const wire = @import("wire.zig");
const signer_mod = @import("../signer.zig");
const Result = backend.Result;

/// val-checkpoints' locally computed (not yet certified) checkpoint summaries.
pub const PendingSource = struct {
    ctx: *anyopaque,
    /// BCS CheckpointSummary of `seq` (null: the latest) and BCS CheckpointContents.
    get: *const fn (ctx: *anyopaque, arena: std.mem.Allocator, seq: ?u64) ?struct { summary: []const u8, contents: ?[]const u8 },
};

/// The validator's own stores, as AuthorityState reads them.
pub const ValidatorReads = struct {
    ctx: *anyopaque,
    vt: *const VTable,

    pub const Tx = struct {
        /// BCS SenderSignedData (`get_transaction_block`).
        ssd: []const u8,
        effects: []const u8,
        events: ?[]const u8,
    };

    pub const VTable = struct {
        /// `get_latest_object_ref_or_tombstone`: the newest version, removals included.
        latest_version: *const fn (ctx: *anyopaque, id: *const [32]u8) ?u64,
        /// `get_object_by_key`: BCS Object at exactly `version` (null for a removal).
        object_at: *const fn (ctx: *anyopaque, id: *const [32]u8, version: u64) ?[]const u8,
        /// The live object (packages for type layouts, the system state).
        live: *const fn (ctx: *anyopaque, id: *const [32]u8) ?[]const u8,
        /// An executed transaction with its effects and events.
        transaction: *const fn (ctx: *anyopaque, arena: std.mem.Allocator, digest: *const [32]u8) ?Tx,
        /// BCS CertifiedCheckpointSummary of `seq` (null: `get_latest_certified_checkpoint`).
        certified: *const fn (ctx: *anyopaque, seq: ?u64) ?[]const u8,
        /// BCS CheckpointSummary of `locally_computed_checkpoints` (null: the latest).
        locally_computed: *const fn (ctx: *anyopaque, seq: ?u64) ?[]const u8,
        /// BCS CheckpointContents by contents digest (`get_checkpoint_contents`).
        contents: *const fn (ctx: *anyopaque, digest: *const [32]u8) ?[]const u8,
    };

    fn packageGet(ctx: *const anyopaque, id: *const [32]u8) ?[]const u8 {
        const r: *const ValidatorReads = @ptrCast(@alignCast(ctx));
        return r.vt.live(r.ctx, id);
    }
    pub fn packages(r: *const ValidatorReads) serve.movelayout.PackageSource {
        return .{ .ctx = r, .get = packageGet };
    }
};

/// The contents digest of a BCS CheckpointSummary or CertifiedCheckpointSummary (the summary
/// comes first): epoch, sequence_number, network_total_transactions, then the Digest (32 bytes
/// behind its BCS length byte).
pub fn summaryContentsDigest(summary: []const u8) ?[32]u8 {
    if (summary.len < 25 + 32 or summary[24] != 32) return null;
    return summary[25..57].*;
}

/// BCS of the annotated `MoveStructLayout` (move-core-types annotated_value): `type_`, then the
/// fields (name, MoveTypeLayout). MoveTypeLayout variants: Bool 0, U8 1, U64 2, U128 3,
/// Address 4, Vector 5, Struct 6, Signer 7, U16 8, U32 9, U256 10, Enum 11; an enum's variants
/// are a BTreeMap keyed (name, tag), so in that order.
pub fn annotatedStructBcs(arena: std.mem.Allocator, st: *const serve.movelayout.Struct) std.mem.Allocator.Error![]const u8 {
    var w: std.ArrayList(u8) = .empty;
    try writeStruct(arena, &w, st);
    return w.items;
}

fn writeUleb(arena: std.mem.Allocator, w: *std.ArrayList(u8), v: usize) std.mem.Allocator.Error!void {
    var x = v;
    while (true) {
        const b: u8 = @intCast(x & 0x7f);
        x >>= 7;
        if (x == 0) return w.append(arena, b);
        try w.append(arena, b | 0x80);
    }
}

fn writeIdent(arena: std.mem.Allocator, w: *std.ArrayList(u8), name: []const u8) std.mem.Allocator.Error!void {
    try writeUleb(arena, w, name.len);
    try w.appendSlice(arena, name);
}

fn writeStruct(arena: std.mem.Allocator, w: *std.ArrayList(u8), st: *const serve.movelayout.Struct) std.mem.Allocator.Error!void {
    try w.appendSlice(arena, try @import("bcs").encodeAlloc(types.StructTag, arena, &st.type_));
    try writeFields(arena, w, st.fields);
}

fn writeFields(arena: std.mem.Allocator, w: *std.ArrayList(u8), fields: []const serve.movelayout.Field) std.mem.Allocator.Error!void {
    try writeUleb(arena, w, fields.len);
    for (fields) |f| {
        try writeIdent(arena, w, f.name);
        try writeLayout(arena, w, f.layout);
    }
}

fn writeLayout(arena: std.mem.Allocator, w: *std.ArrayList(u8), l: serve.movelayout.Layout) std.mem.Allocator.Error!void {
    switch (l) {
        .bool => try w.append(arena, 0),
        .u8 => try w.append(arena, 1),
        .u64 => try w.append(arena, 2),
        .u128 => try w.append(arena, 3),
        .address => try w.append(arena, 4),
        .vector => |e| {
            try w.append(arena, 5);
            try writeLayout(arena, w, e.*);
        },
        .@"struct" => |st| {
            try w.append(arena, 6);
            try writeStruct(arena, w, st);
        },
        .signer => try w.append(arena, 7),
        .u16 => try w.append(arena, 8),
        .u32 => try w.append(arena, 9),
        .u256 => try w.append(arena, 10),
        .@"enum" => |en| {
            try w.append(arena, 11);
            try w.appendSlice(arena, try @import("bcs").encodeAlloc(types.StructTag, arena, &en.type_));
            const order = try arena.alloc(usize, en.variants.len);
            for (order, 0..) |*o, i| o.* = i;
            std.mem.sort(usize, order, en.variants, struct {
                fn less(vs: []const serve.movelayout.Variant, a: usize, b: usize) bool {
                    return switch (std.mem.order(u8, vs[a].name, vs[b].name)) {
                        .lt => true,
                        .gt => false,
                        .eq => vs[a].tag < vs[b].tag,
                    };
                }
            }.less);
            try writeUleb(arena, w, en.variants.len);
            for (order) |i| {
                const v = en.variants[i];
                try writeIdent(arena, w, v.name);
                try w.appendSlice(arena, &std.mem.toBytes(std.mem.nativeToLittle(u16, v.tag)));
                try writeFields(arena, w, v.fields);
            }
        },
    }
}

/// `ObjectInfoResponse.layout` for `LayoutGenerationOption::Generate`: null for a package
/// (`try_as_move` is None), the annotated layout of a Move object's type, or the SuiError the
/// resolver fails with (FailObjectLayout; a stored object's type always resolves).
fn objectLayout(arena: std.mem.Allocator, src: serve.movelayout.PackageSource, object_bcs: []const u8) Result(?[]const u8) {
    const oom = backend.storageError("out of memory");
    const obj = @import("bcs").decode(types.Object, arena, object_bcs) catch return .{ .err = backend.storageError("object decode failed") };
    const mo = switch (obj.data) {
        .Move => |m| m,
        .Package => return .{ .ok = null },
    };
    const tag = serve.movelayout.objectStructTag(arena, mo.type_) catch return .{ .err = oom };
    var res = serve.movelayout.Resolver.initUnlimited(arena, src);
    const lay = (res.structLayout(&tag) catch return .{ .err = oom }) orelse {
        const st = std.fmt.allocPrint(arena, "0x{x}::{s}::{s}", .{ &tag.address.@"0", tag.module.@"0", tag.name.@"0" }) catch return .{ .err = oom };
        return .{ .err = .{ .FailObjectLayout = .{ .st = .{ .@"0" = st } } } };
    };
    const st = switch (lay) {
        .@"struct" => |x| x,
        else => return .{ .err = .{ .ObjectSerializationError = .{ .@"error" = .{ .@"0" = "Expected struct layout but got an enum" } } } },
    };
    return .{ .ok = annotatedStructBcs(arena, st) catch return .{ .err = oom } };
}

pub const NodeBackend = struct {
    /// The validator's own stores (`run`); when set, every read is answered from them.
    reads: ?ValidatorReads = null,
    /// The node store; null serves the validator API without read data (every read answers UnsupportedFeatureError).
    store: ?*store.Store = null,
    authority: ?backend.Authority = null,
    signer: ?*signer_mod.Signer = null,
    pending: ?PendingSource = null,
    /// Current epoch (the epoch of the effects signatures), kept by the epoch manager.
    epoch: *const std.atomic.Value(u64),

    pub fn asBackend(n: *NodeBackend) backend.Backend {
        return .{ .ctx = n, .vt = &vtable };
    }

    fn self(ctx: *anyopaque) *NodeBackend {
        return @ptrCast(@alignCast(ctx));
    }

    fn submit(ctx: *anyopaque, arena: std.mem.Allocator, req: backend.SubmitRequest) Result([]const wire.driver_wire.RawSubmitResult) {
        const n = self(ctx);
        const a = n.authority orelse return .{ .err = backend.unsupported("validator authority is not attached") };
        return a.submit(a.ctx, arena, req);
    }

    fn waitForEffects(ctx: *anyopaque, arena: std.mem.Allocator, req: backend.WaitRequest) Result(wire.driver_wire.RawWaitResponse) {
        const n = self(ctx);
        const a = n.authority orelse return .{ .err = backend.unsupported("validator authority is not attached") };
        return a.wait_for_effects(a.ctx, arena, req);
    }

    fn objectInfo(ctx: *anyopaque, arena: std.mem.Allocator, req: wire.ObjectInfoRequest) Result([]const u8) {
        const n = self(ctx);
        if (n.reads) |*r| {
            const version: u64 = req.version orelse (r.vt.latest_version(r.ctx, &req.object_id) orelse return .{ .err = backend.objectNotFound(&req.object_id, null) });
            const bytes = r.vt.object_at(r.ctx, &req.object_id, version) orelse return .{ .err = backend.objectNotFound(&req.object_id, version) };
            const layout: ?[]const u8 = if (req.generate_layout) switch (objectLayout(arena, r.packages(), bytes)) {
                .ok => |l| l,
                .err => |e| return .{ .err = e },
            } else null;
            const body = wire.objectInfoResponseWithLayout(arena, bytes, layout) catch return .{ .err = backend.storageError("out of memory") };
            return .{ .ok = body };
        }
        const st = n.store orelse return .{ .err = backend.unsupported("no node store attached to this validator") };
        var snap = st.snapshot();
        defer snap.release();
        const version: u64 = req.version orelse blk: {
            const l = snap.latest(&req.object_id) catch return .{ .err = backend.storageError("object store read failed") };
            const lo = l orelse return .{ .err = backend.objectNotFound(&req.object_id, null) };
            break :blk switch (lo) {
                .live => |o| o.version,
                .removed => |r| r.version,
            };
        };
        const bytes = snap.objectAt(&req.object_id, version) orelse return .{ .err = backend.objectNotFound(&req.object_id, version) };
        if (req.generate_layout and sysstate.moveContents(bytes) != null) {
            return .{ .err = backend.unsupported("object layout generation is not available on this validator") };
        }
        const body = wire.objectInfoResponse(arena, bytes) catch return .{ .err = backend.storageError("out of memory") };
        return .{ .ok = body };
    }

    fn transactionInfo(ctx: *anyopaque, arena: std.mem.Allocator, digest: *const [32]u8) Result([]const u8) {
        const n = self(ctx);
        const missing: backend.SuiErrorKind = .{ .TransactionNotFound = .{ .digest = .{ .@"0" = .{ .@"0" = digest.* } } } };
        if (n.reads) |*r| {
            // get_signed_effects_and_maybe_resign: signed with the current epoch, whatever the
            // epoch it executed in
            const rec = r.vt.transaction(r.ctx, arena, digest) orelse return .{ .err = missing };
            const sg = n.signer orelse return .{ .err = backend.unsupported("validator signer is not attached") };
            const epoch = n.epoch.load(.acquire);
            const sig = sg.signEffects(epoch, rec.effects, arena) catch return .{ .err = backend.storageError("effects signing failed") };
            const keys = sg.publicKeys() catch return .{ .err = backend.storageError("signer keys unavailable") };
            const body = wire.transactionInfoExecuted(arena, rec.ssd, rec.effects, epoch, &keys.authority, &sig, rec.events) catch return .{ .err = backend.storageError("out of memory") };
            return .{ .ok = body };
        }
        const st = n.store orelse return .{ .err = backend.unsupported("no node store attached to this validator") };
        var snap = st.snapshot();
        defer snap.release();
        const rec = snap.transaction(digest) orelse return .{ .err = missing };
        const sg = n.signer orelse return .{ .err = backend.unsupported("validator signer is not attached") };
        const epoch = n.epoch.load(.acquire);
        const sig = sg.signEffects(epoch, rec.effects, arena) catch return .{ .err = backend.storageError("effects signing failed") };
        const keys = sg.publicKeys() catch return .{ .err = backend.storageError("signer keys unavailable") };
        const body = wire.transactionInfoExecuted(arena, rec.tx, rec.effects, epoch, &keys.authority, &sig, rec.events) catch return .{ .err = backend.storageError("out of memory") };
        return .{ .ok = body };
    }

    fn checkpoint(ctx: *anyopaque, arena: std.mem.Allocator, q: backend.CheckpointQuery, v2: bool) Result([]const u8) {
        const n = self(ctx);
        const oom = backend.storageError("out of memory");
        if (n.reads) |*r| {
            // the contents come with any summary found, whatever `request_content` says
            const certified = !v2 or q.certified;
            const summary: ?[]const u8 = if (certified) r.vt.certified(r.ctx, q.sequence_number) else r.vt.locally_computed(r.ctx, q.sequence_number);
            const contents: ?[]const u8 = if (summary) |sb| (if (summaryContentsDigest(sb)) |d| r.vt.contents(r.ctx, &d) else null) else null;
            const body = (if (!v2)
                wire.checkpointResponse(arena, summary, contents)
            else
                wire.checkpointResponseV2(arena, if (summary) |sb| .{ .kind = if (certified) .certified else .pending, .bcs = sb } else null, contents)) catch return .{ .err = oom };
            return .{ .ok = body };
        }
        if (v2 and !q.certified) {
            const p = n.pending orelse return .{ .ok = wire.checkpointResponseV2(arena, null, null) catch return .{ .err = oom } };
            const got = p.get(p.ctx, arena, q.sequence_number) orelse return .{ .ok = wire.checkpointResponseV2(arena, null, null) catch return .{ .err = oom } };
            const body = wire.checkpointResponseV2(arena, .{ .kind = .pending, .bcs = got.summary }, if (q.request_content) got.contents else got.contents) catch return .{ .err = oom };
            return .{ .ok = body };
        }
        const st = n.store orelse return .{ .err = backend.unsupported("no node store attached to this validator") };
        var snap = st.snapshot();
        defer snap.release();
        const seq: u64 = q.sequence_number orelse (snap.highestCommitted() orelse {
            return .{ .ok = (if (v2) wire.checkpointResponseV2(arena, null, null) else wire.checkpointResponse(arena, null, null)) catch return .{ .err = oom } };
        });
        const rec = snap.checkpoint(seq) orelse {
            return .{ .ok = (if (v2) wire.checkpointResponseV2(arena, null, null) else wire.checkpointResponse(arena, null, null)) catch return .{ .err = oom } };
        };
        // Rust returns the contents whenever the summary exists (the request flag is not read by
        // handle_checkpoint_request).
        const body = (if (v2)
            wire.checkpointResponseV2(arena, .{ .kind = .certified, .bcs = rec.summary_cert }, rec.contents)
        else
            wire.checkpointResponse(arena, rec.summary_cert, rec.contents)) catch return .{ .err = oom };
        return .{ .ok = body };
    }

    fn systemState(ctx: *anyopaque, arena: std.mem.Allocator) Result([]const u8) {
        const n = self(ctx);
        if (n.reads) |*r| {
            const missing = backend.storageError("system state object not found");
            const w = r.vt.live(r.ctx, &sysstate.system_state_id) orelse return .{ .err = missing };
            const ver = sysstate.wrapperVersion(sysstate.moveContents(w) orelse return .{ .err = missing }) orelse return .{ .err = missing };
            const fid = sysstate.u64FieldId(&sysstate.system_state_id, ver);
            const f = r.vt.live(r.ctx, &fid) orelse return .{ .err = missing };
            const inner = sysstate.innerOfField(sysstate.moveContents(f) orelse return .{ .err = missing }) orelse return .{ .err = missing };
            const body = wire.systemStateResponse(arena, ver, inner) catch return .{ .err = backend.storageError("unsupported system state version") };
            return .{ .ok = body };
        }
        const store_ptr = n.store orelse return .{ .err = backend.unsupported("no node store attached to this validator") };
        var snap = store_ptr.snapshot();
        defer snap.release();
        const st = rpcindex.liveState(&snap) orelse return .{ .err = backend.storageError("system state object not found") };
        const body = wire.systemStateResponse(arena, st.version, st.inner) catch return .{ .err = backend.storageError("unsupported system state version") };
        return .{ .ok = body };
    }

    fn health(ctx: *anyopaque) wire.Health {
        const n = self(ctx);
        var h: wire.Health = if (n.authority) |a| a.health(a.ctx) else .{};
        if (h.checkpoint_sequence == 0 and n.store != null) {
            var snap = n.store.?.snapshot();
            defer snap.release();
            h.checkpoint_sequence = snap.highestCommitted() orelse 0;
        }
        return h;
    }

    const vtable: backend.Backend.VTable = .{
        .submit = submit,
        .wait_for_effects = waitForEffects,
        .object_info = objectInfo,
        .transaction_info = transactionInfo,
        .checkpoint = checkpoint,
        .system_state = systemState,
        .health = health,
    };
};
