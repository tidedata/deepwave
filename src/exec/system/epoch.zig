//! EndOfEpochTransaction (`execution_engine` `TransactionKind::EndOfEpochTransaction`): one
//! system PTB built from the kinds in order (create calls, authenticator expiry, execution time
//! observations, accumulator storage cost), ending with ChangeEpoch's `advance_epoch`
//! (`construct_advance_epoch_pt`: mint the storage and computation rewards, advance, destroy
//! the storage rebates), then `process_system_packages`.
//!
//! `process_system_packages`: a package at a later version replaces the system package in place
//! (`Object::new_system_package`, `upgrade_system_package`).
//!
//! A package at version 1 is a new system package, published in system mode and its modules'
//! `init` functions run (`publishSystemPackage`). Bridge creation and committee init are setup
//! calls of the same PTB; when the PTB fails, safe mode runs natively (`safeMode`). The per-kind
//! protocol asserts of `execution_loop` are `checkKinds`.
const std = @import("std");
const types = @import("types");
const bcs = @import("bcs");
const sys = @import("root.zig");
const store_mod = @import("store.zig");
const movecall = @import("movecall.zig");
const move_format = @import("move_format");
const objects = @import("../objects.zig");

const Allocator = std.mem.Allocator;
const PArg = movecall.PArg;
const otw_arg = [_]PArg{.otw};

fn addr(n: u16) [32]u8 {
    var a: [32]u8 = @splat(0);
    std.mem.writeInt(u16, a[30..32], n, .big);
    return a;
}

const framework = addr(2);
const system = addr(3);
const system_state = addr(5);
const authenticator_state = addr(7);
const bridge = addr(9);
const bridge_pkg = addr(0xb);
/// get_mainnet_chain_identifier / get_testnet_chain_identifier (genesis checkpoint digests).
const mainnet_chain: [32]u8 = hexBytes("35834a8ac17ca48fb14ac8f99c17c98747e95dd07294ae41a46b382246a4499b");
const testnet_chain: [32]u8 = hexBytes("4c78adacf2a2f5ad80f27ed7d54aa69d3a78f1ca67fdef9ecf5754f5b8bb77b0");

fn hexBytes(comptime h: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch unreachable;
    return out;
}

const Builder = struct {
    a: Allocator,
    inputs: std.ArrayList(movecall.Arg) = .empty,
    commands: std.ArrayList(movecall.Command) = .empty,

    /// `builder.obj`: one input per object.
    fn obj(b: *Builder, id: [32]u8) !PArg {
        for (b.inputs.items, 0..) |in, i| if (in == .object and std.mem.eql(u8, &in.object, &id)) return .{ .input = @intCast(i) };
        try b.inputs.append(b.a, .{ .object = id });
        return .{ .input = @intCast(b.inputs.items.len - 1) };
    }

    fn pure(b: *Builder, comptime T: type, v: T) !PArg {
        try b.inputs.append(b.a, .{ .pure = try bcs.encodeAlloc(T, b.a, &v) });
        return .{ .input = @intCast(b.inputs.items.len - 1) };
    }

    fn call(b: *Builder, package: [32]u8, module: []const u8, function: []const u8, type_args: []const types.TypeTag, args: []const PArg) !PArg {
        try b.commands.append(b.a, .{ .package = package, .module = module, .function = function, .type_args = type_args, .args = try b.a.dupe(PArg, args) });
        return .{ .result = @intCast(b.commands.items.len - 1) };
    }
};

fn suiType() types.TypeTag {
    return .{ .@"struct" = .{ .address = .{ .@"0" = framework }, .module = .{ .@"0" = "sui" }, .name = .{ .@"0" = "SUI" }, .type_args = &.{} } };
}

pub fn execute(
    arena: Allocator,
    s: *store_mod.Store,
    env: *const sys.Env,
    data: *const types.TransactionDataV1,
    kinds: []const types.EndOfEpochTransactionKind,
    versions: []const sys.InputVersion,
    src: sys.Source,
) !sys.Outcome {
    const cfg = env.cfg;
    var b: Builder = .{ .a = arena };
    const sui = [_]types.TypeTag{suiType()};
    // InputObjects: each kind's shared inputs, deduplicated.
    var shared: std.ArrayList([32]u8) = .empty;
    for (kinds) |*k| {
        const id: ?[32]u8 = switch (k.*) {
            .ChangeEpoch, .StoreExecutionTimeObservations, .WriteAccumulatorStorageCost => system_state,
            .AuthenticatorStateExpire => authenticator_state,
            .BridgeCommitteeInit => bridge,
            else => null,
        };
        const ids = [2]?[32]u8{ id, if (k.* == .BridgeCommitteeInit) system_state else null };
        for (ids) |maybe| if (maybe) |x| {
            const seen = for (shared.items) |y| {
                if (std.mem.eql(u8, &x, &y)) break true;
            } else false;
            if (!seen) try shared.append(arena, x);
        };
    }
    for (shared.items) |*id| {
        const raw = sys.sharedInputOf(src, id, versions) orelse return .{ .unsupported = "shared input not available" };
        try s.addInput(raw, .mutable);
    }

    for (kinds) |*k| switch (k.*) {
        .ChangeEpoch => |*ce| {
            // mint_epoch_rewards_in_pt, then advance_epoch, then destroy the storage rebates.
            const sc = try b.pure(u64, ce.storage_charge);
            const storage_rewards = try b.call(framework, "balance", "create_staking_rewards", &sui, &.{sc});
            const cc = try b.pure(u64, ce.computation_charge);
            const computation_rewards = try b.call(framework, "balance", "create_staking_rewards", &sui, &.{cc});
            const args = [_]PArg{
                storage_rewards,
                computation_rewards,
                try b.obj(system_state),
                try b.pure(u64, ce.epoch),
                try b.pure(u64, ce.protocol_version.@"0"),
                try b.pure(u64, ce.storage_rebate),
                try b.pure(u64, ce.non_refundable_storage_fee),
                try b.pure(u64, cfg.get("storage_fund_reinvest_rate") catch return .{ .unsupported = "protocol config" }),
                try b.pure(u64, cfg.get("reward_slashing_rate") catch return .{ .unsupported = "protocol config" }),
                try b.pure(u64, ce.epoch_start_timestamp_ms),
            };
            const rebates = try b.call(system, "sui_system", "advance_epoch", &.{}, &args);
            _ = try b.call(framework, "balance", "destroy_storage_rebates", &sui, &.{rebates});
        },
        .AuthenticatorStateCreate => _ = try b.call(framework, "authenticator_state", "create", &.{}, &.{}),
        .AuthenticatorStateExpire => |*e| {
            const st = try b.obj(authenticator_state);
            const me = try b.pure(u64, e.min_epoch);
            _ = try b.call(framework, "authenticator_state", "expire_jwks", &.{}, &.{ st, me });
        },
        .RandomnessStateCreate => _ = try b.call(framework, "random", "create", &.{}, &.{}),
        .DenyListStateCreate => _ = try b.call(framework, "deny_list", "create", &.{}, &.{}),
        .AccumulatorRootCreate => _ = try b.call(framework, "accumulator", "create", &.{}, &.{}),
        .CoinRegistryCreate => _ = try b.call(framework, "coin_registry", "create", &.{}, &.{}),
        .DisplayRegistryCreate => _ = try b.call(framework, "display_registry", "create", &.{}, &.{}),
        .AddressAliasStateCreate => _ = try b.call(framework, "address_alias", "create", &.{}, &.{}),
        .ForwardingAddressRegistryCreate => _ = try b.call(framework, "forwarding_address", "create", &.{}, &.{}),
        .FreezeListCreate => _ = try b.call(framework, "coin_regulation", "create", &.{}, &.{}),
        .WriteAccumulatorStorageCost => |*w| {
            const st = try b.obj(system_state);
            const cost = try b.pure(u64, w.storage_cost);
            _ = try b.call(system, "sui_system", "write_accumulator_storage_cost", &.{}, &.{ st, cost });
        },
        .StoreExecutionTimeObservations => |*obs| {
            // Only under the ExecutionTimeEstimate congestion mode; observations chunked by
            // `observations_chunk_size`, each chunk BCS of StoredExecutionTimeObservations::V1.
            const params = switch (cfg.feature_flags.per_object_congestion_control_mode) {
                .ExecutionTimeEstimate => |p| p,
                else => continue,
            };
            const st = try b.obj(system_state);
            const chunk = params.observations_chunk_size orelse {
                // Before chunking (v3 `setup_store_execution_time_estimates`): the whole BCS
                // as one vector<u8>.
                const whole = try bcs.encodeAlloc(types.StoredExecutionTimeObservations, arena, obs);
                const arg = try b.pure([]const u8, whole);
                _ = try b.call(system, "sui_system", "store_execution_time_estimates", &.{}, &.{ st, arg });
                continue;
            };
            const all = obs.V1;
            var chunks: std.ArrayList([]const u8) = .empty;
            if (chunk > 0) {
                var at: usize = 0;
                while (at < all.len) {
                    const end = @min(all.len, at + chunk);
                    const one: types.StoredExecutionTimeObservations = .{ .V1 = all[at..end] };
                    try chunks.append(arena, try bcs.encodeAlloc(types.StoredExecutionTimeObservations, arena, &one));
                    at = end;
                }
            }
            const arg = try b.pure([]const []const u8, chunks.items);
            _ = try b.call(system, "sui_system", "store_execution_time_estimates_v2", &.{}, &.{ st, arg });
        },
        .BridgeStateCreate => |*chain| {
            // setup_bridge_create: bridge::create(UID 0x9 as a pure input, chain id, ctx).
            const uid = try b.pure([32]u8, bridge);
            const d = &chain.@"0".@"0".@"0";
            const chain_id: u8 = if (std.mem.eql(u8, d, &mainnet_chain)) 0 else if (std.mem.eql(u8, d, &testnet_chain)) 1 else 2;
            const cid = try b.pure(u8, chain_id);
            _ = try b.call(bridge_pkg, "bridge", "create", &.{}, &.{ uid, cid });
        },
        .BridgeCommitteeInit => {
            // setup_bridge_committee_update: init_bridge_committee(&mut Bridge,
            // validator_voting_powers(&mut SuiSystemState), 7500, ctx).
            const br = try b.obj(bridge);
            const st = try b.obj(system_state);
            const powers = try b.call(system, "sui_system", "validator_voting_powers", &.{}, &.{st});
            const min = try b.pure(u64, 7500);
            _ = try b.call(bridge_pkg, "bridge", "init_bridge_committee", &.{}, &.{ br, powers, min });
        },
    };
    // One TxContext for the transaction: the advance epoch PTB and the inits of new system
    // packages draw object ids from the same counter.
    var ids: u64 = 0;
    const ptb: movecall.Ptb = .{ .inputs = b.inputs.items, .commands = b.commands.items, .ids_created = &ids };
    const events = switch (try movecall.exec(arena, s, env, src, &data.sender.@"0", &data.gas_data, &ptb)) {
        .ok => |e| e,
        .unsupported => |why| return .{ .unsupported = why },
        .aborted => |ab| blk: {
            // advance_epoch failed: drop the writes (nothing was applied), reset the storage
            // cost and rebate (unmetered: none yet) and enter safe mode natively.
            const ce = switch (kinds[kinds.len - 1]) {
                .ChangeEpoch => |*c| c,
                else => return .{ .unsupported = "end of epoch PTB aborted (Rust: Failure effects)" },
            };
            _ = ab;
            if (cfg.feature_flags.advance_epoch_start_time_in_safe_mode) {
                if (try safeMode(arena, s, cfg, ce, src)) |why| return .{ .unsupported = why };
                break :blk null;
            }
            // Older protocols: construct_advance_epoch_safe_mode_pt, which must succeed.
            var sb: Builder = .{ .a = arena };
            const sc = try sb.pure(u64, ce.storage_charge);
            const storage_rewards = try sb.call(framework, "balance", "create_staking_rewards", &sui, &.{sc});
            const cc = try sb.pure(u64, ce.computation_charge);
            const computation_rewards = try sb.call(framework, "balance", "create_staking_rewards", &sui, &.{cc});
            const args = [_]PArg{
                storage_rewards,
                computation_rewards,
                try sb.obj(system_state),
                try sb.pure(u64, ce.epoch),
                try sb.pure(u64, ce.protocol_version.@"0"),
                try sb.pure(u64, ce.storage_rebate),
                try sb.pure(u64, ce.non_refundable_storage_fee),
            };
            _ = try sb.call(system, "sui_system", "advance_epoch_safe_mode", &.{}, &args);
            const sptb: movecall.Ptb = .{ .inputs = sb.inputs.items, .commands = sb.commands.items, .ids_created = &ids };
            break :blk switch (try movecall.exec(arena, s, env, src, &data.sender.@"0", &data.gas_data, &sptb)) {
                .ok => |e| e,
                .unsupported => |why| return .{ .unsupported = why },
                .aborted => return error.InvariantViolation, // Rust: "Advance epoch with safe mode must succeed"
            };
        },
    };
    // process_system_packages (after advance_epoch, on a VM over the same protocol).
    var all_events = events;
    if (kinds.len > 0 and kinds[kinds.len - 1] == .ChangeEpoch) {
        const sp: SystemPackages = .{ .env = env, .sender = &data.sender.@"0", .gas = &data.gas_data, .ids = &ids };
        switch (try processSystemPackages(arena, s, &sp, &kinds[kinds.len - 1].ChangeEpoch, src)) {
            .unsupported => |why| return .{ .unsupported = why },
            .ok => |init_events| if (init_events) |ie| {
                all_events = try appendEvents(arena, all_events, ie);
            },
        }
    }
    return movecall.finish(s, all_events);
}

/// The BCS `TransactionEvents` of `a` followed by those of `b` (the store's `events` list grows
/// in execution order).
fn appendEvents(arena: Allocator, a: ?[]const u8, b: []const u8) ![]const u8 {
    const first = a orelse return b;
    const x = try bcs.decode(types.TransactionEvents, arena, first);
    const y = try bcs.decode(types.TransactionEvents, arena, b);
    const both = try arena.alloc(types.Event, x.data.len + y.data.len);
    @memcpy(both[0..x.data.len], x.data);
    @memcpy(both[x.data.len..], y.data);
    const te: types.TransactionEvents = .{ .data = both };
    return bcs.encodeAlloc(types.TransactionEvents, arena, &te);
}

/// The panics of `execution_loop`'s EndOfEpochTransaction arm, checked before anything runs (Rust
/// builds the whole PTB first, so any of them panics before execution): error.InvariantViolation.
///   every layer: ChangeEpoch not last (`assert_eq!(i, len - 1)`), no ChangeEpoch at all
///     (`unreachable!`, also an empty list);
///   v0 (historical-versions/v0 execution_engine.rs:459): the kind itself ("should not exist");
///   v1 (v1 :576-641): AuthenticatorStateCreate/Expire assert `enable_jwk_consensus_updates`,
///     every later kind panics ("should not exist in v1");
///   v2 (v2 :596-659): also RandomnessStateCreate (`random_beacon`) and DenyListStateCreate
///     (`enable_coin_deny_list`); bridge onwards panic;
///   v3 (v3 :707-778): as latest, ForwardingAddressRegistryCreate panics;
///   latest (sui-execution/latest execution_engine.rs:1726-1793): AuthenticatorStateCreate/Expire
///     `enable_jwk_consensus_updates`, RandomnessStateCreate `random_beacon`, DenyListStateCreate
///     `enable_coin_deny_list`, BridgeStateCreate `bridge`, BridgeCommitteeInit `bridge` and
///     `should_try_to_finalize_bridge_committee`, AccumulatorRootCreate
///     `create_root_accumulator_object`, WriteAccumulatorStorageCost `enable_accumulators`,
///     CoinRegistryCreate `enable_coin_registry`, DisplayRegistryCreate `enable_display_registry`,
///     AddressAliasStateCreate `address_aliases`, ForwardingAddressRegistryCreate
///     `create_forwarding_address_registry`, FreezeListCreate `create_freeze_list`; StoreExecutionTimeObservations under the
///     ExecutionTimeEstimate mode without `observations_chunk_size` (`.expect`, :1755).
/// The flag getters that assert their own invariants (jwk, bridge, address aliases) panic the
/// same way when those fail.
pub fn checkKinds(cfg: *const @import("protocol").ProtocolConfig, kinds: []const types.EndOfEpochTransactionKind) error{InvariantViolation}!void {
    const derived = @import("protocol").derived;
    const ev = cfg.execution_version orelse 0;
    if (ev == 0) return error.InvariantViolation;
    if (kinds.len == 0 or kinds[kinds.len - 1] != .ChangeEpoch) return error.InvariantViolation;
    const ff = &cfg.feature_flags;
    for (kinds[0 .. kinds.len - 1]) |*k| {
        const ok: bool = switch (k.*) {
            .ChangeEpoch => false,
            .AuthenticatorStateCreate, .AuthenticatorStateExpire => derived.enableJwkConsensusUpdates(cfg) catch false,
            .RandomnessStateCreate => ev >= 2 and ff.random_beacon,
            .DenyListStateCreate => ev >= 2 and ff.enable_coin_deny_list,
            .BridgeStateCreate => ev >= 3 and (derived.bridge(cfg) catch false),
            .BridgeCommitteeInit => ev >= 3 and (derived.bridge(cfg) catch false) and (derived.shouldTryToFinalizeBridgeCommittee(cfg) catch false),
            .StoreExecutionTimeObservations => switch (ff.per_object_congestion_control_mode) {
                .ExecutionTimeEstimate => |p| ev == 3 or (ev >= 4 and p.observations_chunk_size != null),
                else => ev >= 3,
            },
            .AccumulatorRootCreate => ev >= 3 and ff.create_root_accumulator_object,
            .WriteAccumulatorStorageCost => ev >= 3 and ff.enable_accumulators,
            .CoinRegistryCreate => ev >= 3 and ff.enable_coin_registry,
            .DisplayRegistryCreate => ev >= 3 and ff.enable_display_registry,
            .AddressAliasStateCreate => ev >= 3 and (derived.addressAliases(cfg) catch false),
            .ForwardingAddressRegistryCreate => ev >= 4 and ff.create_forwarding_address_registry,
            .FreezeListCreate => ev >= 4 and ff.create_freeze_list,
        };
        if (!ok) return error.InvariantViolation;
    }
}

/// `TemporaryStore::advance_epoch_safe_mode` (protocols with
/// `advance_epoch_start_time_in_safe_mode`): no Move. The system state inner object (the
/// dynamic field of 0x5 named by its `version`) gets the new epoch, protocol version and start
/// time, `safe_mode = true`, and the epoch's charges and rebates added to its safe mode
/// accumulators (`SuiSystemStateInnerV{1,2}::advance_epoch_safe_mode`); it is written as a
/// mutated child (`mutate_child_object`). Returns an unsupported reason, or null.
pub fn safeMode(
    arena: Allocator,
    s: *store_mod.Store,
    cfg: *const @import("protocol").ProtocolConfig,
    ce: *const types.ChangeEpoch,
    src: sys.Source,
) !?[]const u8 {
    if (!cfg.feature_flags.advance_epoch_start_time_in_safe_mode) return "safe mode through the advance_epoch_safe_mode Move call";
    const wrapper = s.input(&system_state) orelse return error.InvariantViolation;
    const wc = wrapper.contents();
    if (wc.len != 40) return error.InvariantViolation;
    // derive_dynamic_field_id(0x5, u64, bcs(version)).
    var len_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_le, 8, .little);
    const fid = @import("hash").blake2b256(&.{ &[_]u8{0xf0}, &system_state, &len_le, wc[32..40], &[_]u8{2} });
    const old = (src.child(src.ctx, &system_state, &fid, std.math.maxInt(u64)) catch return "system state inner object not available") orelse return error.InvariantViolation;
    const o = bcs.decode(types.Object, arena, old) catch return error.InvariantViolation;
    const mo = switch (o.data) {
        .Move => |m| m,
        .Package => return error.InvariantViolation,
    };
    const tag = try movecall.objectTypeTag(arena, &mo.type_);
    const lay = (try movecall.objectLayouts(arena, cfg, src, &.{system}, tag)) orelse return "framework package not available";
    const field = types.layout.decode(arena, lay.plain, mo.contents) catch return error.InvariantViolation;
    // Field<u64, Inner> { id, name, value }.
    if (lay.annotated.* != .@"struct" or field != .@"struct" or field.@"struct".len != 3) return error.InvariantViolation;
    const inner_lay = lay.annotated.@"struct".fields[2].layout;
    if (inner_lay != .@"struct") return error.InvariantViolation;
    const fields = try arena.dupe(types.layout.Value, field.@"struct"[2].@"struct");
    const names = inner_lay.@"struct".fields;
    if (names.len != fields.len) return error.InvariantViolation;
    const Ix = struct {
        fn of(ns: []const @import("natives").objrt.AField, name: []const u8) !usize {
            for (ns, 0..) |f, i| if (std.mem.eql(u8, f.name.@"0", name)) return i;
            return error.InvariantViolation;
        }
    };
    const add = struct {
        fn u(v: *types.layout.Value, x: u64) !void {
            if (v.* != .u64) return error.InvariantViolation;
            v.u64 = std.math.add(u64, v.u64, x) catch return error.InvariantViolation;
        }
        // Balance { value: u64 }: deposit_for_safe_mode.
        fn bal(a: Allocator, v: *types.layout.Value, x: u64) !void {
            if (v.* != .@"struct" or v.@"struct".len != 1) return error.InvariantViolation;
            const b = try a.dupe(types.layout.Value, v.@"struct");
            try u(&b[0], x);
            v.* = .{ .@"struct" = b };
        }
    };
    fields[try Ix.of(names, "epoch")] = .{ .u64 = ce.epoch };
    fields[try Ix.of(names, "safe_mode")] = .{ .bool = true };
    try add.bal(arena, &fields[try Ix.of(names, "safe_mode_storage_rewards")], ce.storage_charge);
    try add.u(&fields[try Ix.of(names, "safe_mode_storage_rebates")], ce.storage_rebate);
    try add.bal(arena, &fields[try Ix.of(names, "safe_mode_computation_rewards")], ce.computation_charge);
    try add.u(&fields[try Ix.of(names, "safe_mode_non_refundable_storage_fee")], ce.non_refundable_storage_fee);
    fields[try Ix.of(names, "epoch_start_timestamp_ms")] = .{ .u64 = ce.epoch_start_timestamp_ms };
    fields[try Ix.of(names, "protocol_version")] = .{ .u64 = ce.protocol_version.@"0" };
    const outer = try arena.dupe(types.layout.Value, field.@"struct");
    outer[2] = .{ .@"struct" = fields };
    const new_contents = try types.layout.encodeAlloc(arena, &.{ .@"struct" = outer });
    const v = objects.ObjectView.parse(old) catch return error.InvariantViolation;
    try s.loadedChild(old);
    try s.write(.{ .id = fid, .header = old[0..v.version_at], .contents = new_contents, .owner = v.ownerBytes() }, .modified);
    return null;
}

/// What the inits of a new system package run with: the transaction's environment, sender and
/// gas data, and its TxContext id counter.
pub const SystemPackages = struct {
    env: *const sys.Env,
    sender: *const [32]u8,
    gas: *const types.GasData,
    ids: *u64,
};

pub const Processed = union(enum) { ok: ?[]const u8, unsupported: []const u8 };

/// `process_system_packages`, in list order: a package at a version after the first replaces
/// the system package of its id in place; a package at version 1 is published in system mode
/// and its modules' `init` functions run. Returns the inits' events (BCS, null when none).
pub fn processSystemPackages(
    arena: Allocator,
    s: *store_mod.Store,
    sp: *const SystemPackages,
    ce: *const types.ChangeEpoch,
    src: sys.Source,
) !Processed {
    var events: ?[]const u8 = null;
    if (ce.system_packages.len == 0) return .{ .ok = null };
    const cfg = sp.env.cfg;
    const bin = movecall.binaryConfig(cfg) catch return .{ .unsupported = "protocol config" };
    for (ce.system_packages) |pkg| {
        if (pkg[0].@"0" == 1) {
            switch (try publishSystemPackage(arena, s, sp, &bin, pkg[1], pkg[2], src)) {
                .unsupported => |why| return .{ .unsupported = why },
                .ok => |e| if (e) |ev| {
                    events = try appendEvents(arena, events, ev);
                },
            }
            continue;
        }
        if (pkg[0].@"0" == 0) return error.InvariantViolation;
        const new = newSystemPackage(arena, &bin, pkg[0].@"0", pkg[1], pkg[2], &s.tx_digest) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvariantViolation, // Rust unwraps the deserialization
        };
        const id = new[1..33].*;
        const old = src.package(src.ctx, &id) orelse return .{ .unsupported = "system package not available" };
        try s.upgradePackage(id, new, old);
    }
    return .{ .ok = events };
}

/// `src` with one more package: the system package this transaction publishes, which its own
/// inits load (Rust pushes it into the PTB's package store).
const WithPackage = struct {
    base: sys.Source,
    id: [32]u8,
    bytes: []const u8,

    fn of(ctx: *const anyopaque) *const WithPackage {
        return @ptrCast(@alignCast(ctx));
    }
    fn input(ctx: *const anyopaque, id: *const [32]u8, version: u64) ?[]const u8 {
        const w = of(ctx);
        return w.base.input(w.base.ctx, id, version);
    }
    fn child(ctx: *const anyopaque, parent: *const [32]u8, c: *const [32]u8, bound: u64) error{NotAvailable}!?[]const u8 {
        const w = of(ctx);
        return w.base.child(w.base.ctx, parent, c, bound);
    }
    fn package(ctx: *const anyopaque, id: *const [32]u8) ?[]const u8 {
        const w = of(ctx);
        if (std.mem.eql(u8, id, &w.id)) return w.bytes;
        return w.base.package(w.base.ctx, id);
    }
    fn source(w: *const WithPackage) sys.Source {
        return .{ .ctx = w, .input = input, .child = child, .package = package };
    }
};

/// A new system package (`OBJECT_START_VERSION`): `Command::Publish(modules, dependencies)` in
/// system mode (`packages_are_predefined`: the package id is the modules' address, no upgrade
/// cap). The package is `MovePackage::new_initial` (modules serialized at their own version, or
/// version 6 when the protocol's binary format is 6 or less; the initial type origin table; a
/// linkage table of the dependencies by original id at their loaded id and version; Rust's
/// publish fetches them from the epoch's package store, not from this transaction's writes, so
/// an upgrade earlier in the same list is not seen). Then `init_selected_modules`: every module
/// with an `init`, in payload order, in one System-mode PTB (one object runtime), with a
/// one-time witness when `init` takes two parameters, on the transaction's id counter; the
/// events of each init carry (package, module). Any failure panics in Rust ("System Package
/// Publish must succeed").
fn publishSystemPackage(
    a: Allocator,
    s: *store_mod.Store,
    sp: *const SystemPackages,
    bin: *const move_format.BinaryConfig,
    modules: []const []const u8,
    deps: []const types.ObjectID,
    src: sys.Source,
) !Processed {
    const cfg = sp.env.cfg;
    if (modules.len == 0) return error.InvariantViolation;
    var inits: std.ArrayList(movecall.Command) = .empty;
    const ModMap = @FieldType(types.MovePackage, "module_map");
    const LinkMap = @FieldType(types.MovePackage, "linkage_table");
    const ser_version: ?u32 = if ((cfg.move_binary_format_version orelse 0) > 6) null else 6;
    var mods: std.ArrayList(ModMap.Entry) = .empty;
    var origins: std.ArrayList(types.TypeOrigin) = .empty;
    var immediate: std.ArrayList([32]u8) = .empty;
    var self_id: [32]u8 = undefined;
    for (modules, 0..) |bytes, i| {
        const m = switch (try move_format.deserialize(a, bytes, bin)) {
            .ok => |m| m,
            .err => return error.InvariantViolation, // Rust unwraps
        };
        const addr_ = m.selfAddress().*;
        if (i == 0) self_id = addr_;
        const name = m.selfName();
        for (m.function_defs) |fd| if (std.mem.eql(u8, m.identifiers[m.function_handles[fd.function].name], "init")) {
            const n_params = m.signatureAt(m.function_handles[fd.function].parameters).len;
            if (n_params > 2) return error.InvariantViolation; // "init function should have at most 2 parameters"
            try inits.append(a, .{
                .package = addr_,
                .module = name,
                .function = "init",
                .args = if (n_params == 2) &otw_arg else &.{},
            });
            break;
        };
        for (m.module_handles) |mh| {
            const dep = m.address_identifiers[mh.address];
            const seen = for (immediate.items) |x| {
                if (std.mem.eql(u8, &x, &dep)) break true;
            } else false;
            if (!seen) try immediate.append(a, dep);
        }
        for (m.struct_defs) |sd| try origins.append(a, .{ .module_name = .{ .@"0" = name }, .datatype_name = .{ .@"0" = m.identifiers[m.datatype_handles[sd.struct_handle].name] }, .package = .{ .@"0" = .{ .@"0" = addr_ } } });
        for (m.enum_defs) |ed| try origins.append(a, .{ .module_name = .{ .@"0" = name }, .datatype_name = .{ .@"0" = m.identifiers[m.datatype_handles[ed.enum_handle].name] }, .package = .{ .@"0" = .{ .@"0" = addr_ } } });
        try mods.append(a, .{ .key = .{ .@"0" = name }, .value = try move_format.serializeAlloc(a, &m, ser_version orelse m.version) });
    }
    // build_linkage_table: every dependency by its original id; every immediate dependency
    // (other than the package itself) must be among them.
    var links: std.ArrayList(LinkMap.Entry) = .empty;
    for (deps) |d| {
        const raw = src.package(src.ctx, &d.@"0".@"0") orelse return .{ .unsupported = "system package dependency not available" };
        const o = bcs.decode(types.Object, a, raw) catch return error.InvariantViolation;
        const p = switch (o.data) {
            .Package => |p| p,
            .Move => return error.InvariantViolation,
        };
        const info = @import("natives").objrt.packageInfo(a, &p) catch return error.InvariantViolation;
        for (links.items) |l| if (std.mem.eql(u8, &l.key.@"0".@"0", &info.original_id)) return error.InvariantViolation;
        try links.append(a, .{ .key = .{ .@"0" = .{ .@"0" = info.original_id } }, .value = .{ .upgraded_id = p.id, .upgraded_version = p.version } });
    }
    for (immediate.items) |dep| {
        if (std.mem.eql(u8, &dep, &self_id)) continue;
        const found = for (links.items) |l| {
            if (std.mem.eql(u8, &l.key.@"0".@"0", &dep)) break true;
        } else false;
        if (!found) return error.InvariantViolation; // PublishUpgradeMissingDependency: Rust expects success
    }
    const obj: types.Object = .{
        .data = .{ .Package = .{
            .id = .{ .@"0" = .{ .@"0" = self_id } },
            .version = .{ .@"0" = 1 },
            .module_map = ModMap.fromUnsorted(a, mods.items) catch return error.InvariantViolation,
            .type_origin_table = origins.items,
            .linkage_table = try LinkMap.fromUnsorted(a, links.items),
        } },
        .owner = .Immutable,
        .previous_transaction = .{ .@"0" = .{ .@"0" = s.tx_digest } },
        .storage_rebate = 0,
    };
    const bytes = try bcs.encodeAlloc(types.Object, a, &obj);
    try s.createPackage(self_id, bytes);
    if (inits.items.len == 0) return .{ .ok = null };
    const with: WithPackage = .{ .base = src, .id = self_id, .bytes = bytes };
    const ptb: movecall.Ptb = .{ .inputs = &.{}, .commands = inits.items, .ids_created = sp.ids, .fresh_vm = true };
    return switch (try movecall.exec(a, s, sp.env, with.source(), sp.sender, sp.gas, &ptb)) {
        .ok => |e| .{ .ok = e },
        .unsupported => |why| .{ .unsupported = why },
        .aborted => error.InvariantViolation, // "System Package Publish must succeed"
    };
}

/// `Object::new_system_package(modules, version, dependencies, prev_tx)` as BCS:
/// `MovePackage::new_system` (modules deserialized with the protocol's binary config and
/// serialized again at their own version, the initial type origin table, a linkage table of
/// the dependencies at version 0), owned Immutable, storage rebate 0. The object is at
/// `version`: Rust decrements it before the write and `update_version_and_previous_tx`
/// increments it again.
pub fn newSystemPackage(
    a: Allocator,
    bin: *const move_format.BinaryConfig,
    version: u64,
    modules: []const []const u8,
    deps: []const types.ObjectID,
    prev_tx: *const [32]u8,
) ![]const u8 {
    if (modules.len == 0) return error.EmptyPackage;
    const ModMap = @FieldType(types.MovePackage, "module_map");
    const LinkMap = @FieldType(types.MovePackage, "linkage_table");
    var mods: std.ArrayList(ModMap.Entry) = .empty;
    var origins: std.ArrayList(types.TypeOrigin) = .empty;
    var storage_id: [32]u8 = undefined;
    for (modules, 0..) |bytes, i| {
        const m = switch (try move_format.deserialize(a, bytes, bin)) {
            .ok => |m| m,
            .err => return error.BadModule,
        };
        const self_addr = m.selfAddress().*;
        if (i == 0) storage_id = self_addr;
        const name = m.selfName();
        for (m.struct_defs) |sd| try origins.append(a, .{
            .module_name = .{ .@"0" = name },
            .datatype_name = .{ .@"0" = m.identifiers[m.datatype_handles[sd.struct_handle].name] },
            .package = .{ .@"0" = .{ .@"0" = self_addr } },
        });
        for (m.enum_defs) |ed| try origins.append(a, .{
            .module_name = .{ .@"0" = name },
            .datatype_name = .{ .@"0" = m.identifiers[m.datatype_handles[ed.enum_handle].name] },
            .package = .{ .@"0" = .{ .@"0" = self_addr } },
        });
        try mods.append(a, .{ .key = .{ .@"0" = name }, .value = try move_format.serializeAlloc(a, &m, m.version) });
    }
    // BTreeMap::from_iter: a repeated dependency collapses into one entry.
    var links: std.ArrayList(LinkMap.Entry) = .empty;
    for (deps) |d| {
        const seen = for (links.items) |l| {
            if (std.mem.eql(u8, &l.key.@"0".@"0", &d.@"0".@"0")) break true;
        } else false;
        if (!seen) try links.append(a, .{ .key = d, .value = .{ .upgraded_id = d, .upgraded_version = .{ .@"0" = 0 } } });
    }
    const obj: types.Object = .{
        .data = .{ .Package = .{
            .id = .{ .@"0" = .{ .@"0" = storage_id } },
            .version = .{ .@"0" = version },
            // Rust panics on a duplicate module name.
            .module_map = ModMap.fromUnsorted(a, mods.items) catch return error.DuplicateModule,
            .type_origin_table = origins.items,
            .linkage_table = try LinkMap.fromUnsorted(a, links.items),
        } },
        .owner = .Immutable,
        .previous_transaction = .{ .@"0" = .{ .@"0" = prev_tx.* } },
        .storage_rebate = 0,
    };
    return bcs.encodeAlloc(types.Object, a, &obj);
}
