//! Genesis and end of epoch against Mysten's executor (PARITY G32). Vectors:
//! `zui-truth-exec-system epoch-vectors` (tools/truth/exec-system/src/epoch.rs), built against
//! mainnet-v1.83.1 for protocol 141 and against 1.84 (e83d6906) for 142:
//!   genesis: a 4-validator network from sui-genesis-builder (ConfigBuilder, Chain::Unknown), its
//!     genesis transaction executed with effects V2;
//!   over that genesis state, at Chain::Unknown and Chain::Mainnet: a plain advance epoch; advance
//!     epoch aborting into `advance_epoch_safe_mode` (wrong epoch, a storage rebate the fund cannot
//!     pay, an aborted PTB after a StoreExecutionTimeObservations setup call); a new system package
//!     (0xdee9) whose modules run `init` (one-time witness, shared/owned/frozen objects, an event),
//!     alone, after safe mode, and after an in-place upgrade of 0x2 in the same ChangeEpoch.
//!   At 147 (1.86.1, epoch_vectors_147): genesis with its FreezeList, a plain advance epoch, and
//!     FreezeListCreate over that state without 0xcf, alone and before a safe-mode abort.
//! deepwave must produce the same effects and events bytes. A genesis line resets the state; the
//! following lines run over the objects deepwave's own genesis wrote (equal to Rust's: the effects
//! carry every object's digest).
const std = @import("std");
const bcs = @import("bcs");
const types = @import("types");
const protocol = @import("protocol");
const objects = @import("../objects.zig");
const sys = @import("root.zig");
const epoch = @import("epoch.zig");
const movecall = @import("movecall.zig");

const Allocator = std.mem.Allocator;
const testing = std.testing;
const Id = [32]u8;
const vectors = @embedFile("../testdata/epoch_vectors.jsonl.zst");
const vectors_147 = @embedFile("../testdata/epoch_vectors_147.jsonl.zst");

fn unhex(a: Allocator, s: []const u8) ![]u8 {
    const out = try a.alloc(u8, s.len / 2);
    _ = try std.fmt.hexToBytes(out, s);
    return out;
}

const Src = struct {
    objects: std.AutoHashMapUnmanaged(Id, []const u8) = .empty,
    packages: std.AutoHashMapUnmanaged(Id, []const u8) = .empty,

    fn of(ctx: *const anyopaque) *const Src {
        return @ptrCast(@alignCast(ctx));
    }
    fn input(ctx: *const anyopaque, id: *const Id, version: u64) ?[]const u8 {
        const raw = of(ctx).objects.get(id.*) orelse return null;
        const v = objects.ObjectView.parse(raw) catch return null;
        return if (v.version == version) raw else null;
    }
    fn child(ctx: *const anyopaque, _: *const Id, c: *const Id, bound: u64) error{NotAvailable}!?[]const u8 {
        const raw = of(ctx).objects.get(c.*) orelse return null;
        const v = objects.ObjectView.parse(raw) catch return error.NotAvailable;
        return if (v.version <= bound) raw else null;
    }
    fn package(ctx: *const anyopaque, id: *const Id) ?[]const u8 {
        return of(ctx).packages.get(id.*);
    }
    fn source(s: *const Src) sys.Source {
        return .{ .ctx = s, .input = input, .child = child, .package = package };
    }
};

fn chainOf(name: []const u8) !protocol.Chain {
    if (std.mem.eql(u8, name, "mainnet")) return .mainnet;
    if (std.mem.eql(u8, name, "testnet")) return .testnet;
    if (std.mem.eql(u8, name, "unknown")) return .unknown;
    return error.BadChain;
}

fn decompress(a: Allocator, compressed: []const u8) ![]u8 {
    var in: std.Io.Reader = .fixed(compressed);
    const zstd = std.compress.zstd;
    const window_buf = try a.alloc(u8, zstd.default_window_len + zstd.block_size_max);
    var d: zstd.Decompress = .init(&in, window_buf, .{});
    return d.reader.allocRemaining(a, .limited(1 << 30));
}

test "genesis and end of epoch (safe mode, new system package with init): effects as Rust at 141 and 142" {
    const pvs = try runVectors(vectors, .{ 141, 142 });
    try testing.expect(pvs[0] >= 15 and pvs[1] >= 15);
}

test "genesis and end of epoch at 147: FreezeListCreate, effects as Rust" {
    const pvs = try runVectors(vectors_147, .{ 147, 0 });
    try testing.expectEqual(@as(usize, 7), pvs[0]);
}

/// Every line of `z`; how many ran at each of `at`, which must be all of them.
fn runVectors(z: []const u8, at: [2]u64) ![2]usize {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    defer movecall.releaseThreadCaches();
    const text = try decompress(a, z);
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    var src: Src = .{};
    var ivs: std.ArrayList(sys.InputVersion) = .empty;
    var n: usize = 0;
    var pvs = [_]usize{ 0, 0 };
    while (lines.next()) |line| {
        const v = (try std.json.parseFromSliceLeaky(std.json.Value, a, line, .{})).object;
        const name = v.get("name").?.string;
        const pv: u64 = @intCast(v.get("pv").?.integer);
        const cfg = try protocol.get(pv, try chainOf(v.get("chain").?.string));
        const is_genesis = v.get("base").? == .null;
        if (is_genesis) {
            // A new chain: framework runtimes cached for another genesis name other bytes.
            movecall.releaseThreadCaches();
            src = .{};
            ivs = .empty;
        }
        const data = try unhex(a, v.get("data").?.string);
        const td = try bcs.decode(types.TransactionData, a, data);
        var digest: Id = undefined;
        _ = try std.fmt.hexToBytes(&digest, v.get("digest").?.string);
        try testing.expectEqualSlices(u8, &digest, &types.digest.transactionDataDigest(data));
        const env: sys.Env = .{ .cfg = cfg, .epoch = @intCast(v.get("epoch").?.integer), .epoch_start_ms = @intCast(v.get("epoch_start_ms").?.integer), .tx_digest = digest };
        // the genesis state without one object (FreezeListCreate)
        var over = src;
        if (v.get("drop")) |h| {
            var id: Id = undefined;
            _ = try std.fmt.hexToBytes(&id, h.string);
            over.objects = try src.objects.clone(a);
            try testing.expect(over.objects.remove(id));
        }
        const res = try sys.execute(a, &env, data, &td.V1, ivs.items, over.source());
        const out = switch (res) {
            .done => |o| o,
            .unsupported => |why| {
                std.debug.print("{s} at {d}: unsupported: {s}\n", .{ name, pv, why });
                return error.Unsupported;
            },
        };
        const want = try unhex(a, v.get("effects").?.string);
        if (!std.mem.eql(u8, want, out.effects)) {
            std.debug.print("{s} at {d} ({s}): effects differ\n  want {any}\n  got  {any}\n", .{ name, pv, v.get("chain").?.string, try bcs.decode(types.TransactionEffects, a, want), try bcs.decode(types.TransactionEffects, a, out.effects) });
            return error.TestExpectedEqual;
        }
        switch (v.get("events").?) {
            .null => try testing.expect(out.events == null),
            .string => |h| try testing.expectEqualSlices(u8, try unhex(a, h), out.events orelse return error.TestExpectedEqual),
            else => return error.BadVector,
        }
        if (is_genesis) {
            for (out.written) |w| {
                const ov = try objects.ObjectView.parse(w.bytes);
                if (ov.is_package) {
                    try src.packages.put(a, w.id, w.bytes);
                } else {
                    try src.objects.put(a, w.id, w.bytes);
                    try ivs.append(a, .{ .id = w.id, .version = ov.version });
                }
            }
        }
        n += 1;
        if (pv == at[0]) pvs[0] += 1 else if (pv == at[1]) pvs[1] += 1;
    }
    try testing.expectEqual(pvs[0] + pvs[1], n);
    return pvs;
}

// ---- per-kind EndOfEpoch asserts (execution_engine.rs `execution_loop`) ---------------------

fn changeEpoch() types.EndOfEpochTransactionKind {
    return .{ .ChangeEpoch = std.mem.zeroes(types.ChangeEpoch) };
}

test "EndOfEpoch kinds whose protocol flag is off panic in Rust: InvariantViolation" {
    const ce = changeEpoch();
    const base = try protocol.get(141, .mainnet);
    // execution_engine.rs:1726-1793 (latest): each kind asserts its flag.
    const Case = struct { kind: types.EndOfEpochTransactionKind, off: []const u8 };
    const cases = comptime [_]Case{
        .{ .kind = .AuthenticatorStateCreate, .off = "enable_jwk_consensus_updates" }, // :1727
        .{ .kind = .{ .AuthenticatorStateExpire = std.mem.zeroes(types.AuthenticatorStateExpire) }, .off = "enable_jwk_consensus_updates" }, // :1731
        .{ .kind = .RandomnessStateCreate, .off = "random_beacon" }, // :1738
        .{ .kind = .DenyListStateCreate, .off = "enable_coin_deny_list" }, // :1742
        .{ .kind = .{ .BridgeStateCreate = std.mem.zeroes(@FieldType(types.EndOfEpochTransactionKind, "BridgeStateCreate")) }, .off = "bridge" }, // :1746
        .{ .kind = .{ .BridgeCommitteeInit = .{ .@"0" = 1 } }, .off = "bridge" }, // :1750
        .{ .kind = .AccumulatorRootCreate, .off = "create_root_accumulator_object" }, // :1769
        .{ .kind = .{ .WriteAccumulatorStorageCost = std.mem.zeroes(types.WriteAccumulatorStorageCost) }, .off = "enable_accumulators" }, // :1775
        .{ .kind = .CoinRegistryCreate, .off = "enable_coin_registry" }, // :1780
        .{ .kind = .DisplayRegistryCreate, .off = "enable_display_registry" }, // :1784
        .{ .kind = .AddressAliasStateCreate, .off = "address_aliases" }, // :1788
        .{ .kind = .ForwardingAddressRegistryCreate, .off = "create_forwarding_address_registry" }, // :1792
    };
    inline for (cases) |c| {
        var cfg = base.*;
        // Flag on: the list passes (some are still off on mainnet at 141).
        @field(cfg.feature_flags, c.off) = true;
        try epoch.checkKinds(&cfg, &.{ c.kind, ce });
        @field(cfg.feature_flags, c.off) = false;
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ c.kind, ce }));
    }
    // BridgeCommitteeInit also asserts should_try_to_finalize_bridge_committee (:1751).
    {
        var cfg = base.*;
        cfg.bridge_should_try_to_finalize_committee = false;
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ .{ .BridgeCommitteeInit = .{ .@"0" = 1 } }, ce }));
    }
    // StoreExecutionTimeObservations under ExecutionTimeEstimate without a chunk size: `.expect` (:1755).
    {
        var cfg = base.*;
        switch (cfg.feature_flags.per_object_congestion_control_mode) {
            .ExecutionTimeEstimate => |*p| p.observations_chunk_size = null,
            else => return error.TestUnexpectedResult,
        }
        const obs: types.EndOfEpochTransactionKind = .{ .StoreExecutionTimeObservations = .{ .V1 = &.{} } };
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ obs, ce }));
        cfg.execution_version = 3; // v3 falls back to the unchunked call
        try epoch.checkKinds(&cfg, &.{ obs, ce });
    }
    // ChangeEpoch not last (`assert_eq!(i, len - 1)`), none at all, an empty list (`unreachable!`).
    try testing.expectError(error.InvariantViolation, epoch.checkKinds(base, &.{ ce, .RandomnessStateCreate }));
    try testing.expectError(error.InvariantViolation, epoch.checkKinds(base, &.{ ce, ce }));
    try testing.expectError(error.InvariantViolation, epoch.checkKinds(base, &.{.RandomnessStateCreate}));
    try testing.expectError(error.InvariantViolation, epoch.checkKinds(base, &.{}));
    // Historical layers: v3 has no ForwardingAddressRegistryCreate, v2 no bridge, v1 no
    // randomness, v0 no EndOfEpochTransaction at all.
    {
        var cfg = base.*;
        cfg.execution_version = 3;
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ .ForwardingAddressRegistryCreate, ce }));
        try epoch.checkKinds(&cfg, &.{ .CoinRegistryCreate, ce });
        cfg.execution_version = 2;
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ .AccumulatorRootCreate, ce }));
        try epoch.checkKinds(&cfg, &.{ .DenyListStateCreate, ce });
        cfg.execution_version = 1;
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ .RandomnessStateCreate, ce }));
        try epoch.checkKinds(&cfg, &.{ .AuthenticatorStateCreate, ce });
        cfg.execution_version = 0;
        try testing.expectError(error.InvariantViolation, epoch.checkKinds(&cfg, &.{ce}));
    }
}
