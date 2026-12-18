//! `sui::coin_regulation` at signing (protocol 146): the SeizeAuth rules of
//! `TransactionData::check_seize_auth_inputs` (sui-types transaction.rs) and the FreezeList checks
//! of sui-core authority.rs (`handle_coin_regulation_checks`,
//! `check_seize_auths_for_frozen_addresses`). Signing reads the store's latest FreezeList state;
//! execution stays authoritative. Every check is off unless `enable_coin_regulation`.
const std = @import("std");
const types = @import("types");
const protocol = @import("protocol");
const exec = @import("exec");
const checks = @import("checks.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;
const TypeTag = types.TypeTag;
const fl = exec.freeze_list;
const Fail = checks.Fail;
const Error = checks.Error;
const Loaded = checks.Loaded;
const hex = checks.hex;

fn invalid(arena: Allocator, comptime fmt: []const u8, args: anytype) Allocator.Error!Fail {
    return checks.userInput(arena, "Invalid withdraw reservation: " ++ fmt, args);
}

fn hasId(list: []const Id, id: *const Id) bool {
    for (list) |*x| if (std.mem.eql(u8, x, id)) return true;
    return false;
}

/// `AuthorityPerEpochStore::freeze_list_exists`: the FreezeList was there at the epoch start. It
/// is created by the last transaction of an epoch, so it is live exactly from the next epoch on.
fn listExists(state: anytype) bool {
    return state.latest(&fl.object_id) != null;
}

fn storeOf(state: anytype) fl.Store {
    return .{ .latest = .{ .ctx = state.ctx, .get = state.vtable.latest } };
}

/// `TransactionData::check_seize_auth_inputs`. The caller gates it on `enable_coin_regulation`.
pub fn checkSeizeAuthInputs(arena: Allocator, td: *const types.TransactionDataV1, inputs: []const Loaded, epoch: u64) Error!?Fail {
    var frozen: std.ArrayList(Id) = .empty;
    for (inputs) |*l| {
        if (l.stream_ended) continue;
        const auth = fl.parseSeizeAuth(arena, l.raw) orelse continue;
        if (hasId(frozen.items, &auth.frozen_address))
            return try invalid(arena, "A transaction may have at most one seize auth per frozen address, but has more than one for {s}", .{hex(&auth.frozen_address).s()});
        try frozen.append(arena, auth.frozen_address);
    }
    const pt = checks.ptbOf(td) orelse return null;
    var receiving = false;
    var seizes = false;
    var others = false;
    for (pt.inputs) |*a| switch (a.*) {
        .Object => |o| switch (o) {
            .Receiving => receiving = true,
            .ImmOrOwnedObject => |r| if (checks.isCoinReservation(&r[2].@"0".@"0")) {
                others = true;
            },
            else => {},
        },
        .FundsWithdrawal => |w| if (w.withdraw_from == .FrozenAddress) {
            seizes = true;
        } else {
            others = true;
        },
        .Pure => {},
    };
    if (frozen.items.len > 0 and receiving)
        return try invalid(arena, "A transaction with a seize auth may not have Receiving inputs", .{});
    if (!seizes) return null;
    // has_non_seize_withdrawals
    if (others) return try invalid(arena, "A transaction with a FrozenAddress withdrawal may not declare other withdrawals", .{});
    var seized: std.ArrayList(Id) = .empty;
    for (pt.inputs) |*a| {
        const w = switch (a.*) {
            .FundsWithdrawal => |*w| w,
            else => continue,
        };
        const from = &w.withdraw_from.FrozenAddress.seized_from.@"0";
        const auth_id = &w.withdraw_from.FrozenAddress.seize_auth.@"0".@"0";
        const coin_type = &w.type_arg.Balance;
        if (hasId(seized.items, from))
            return try invalid(arena, "A transaction may have at most one FrozenAddress withdrawal per frozen address, but has more than one from {s}", .{hex(from).s()});
        try seized.append(arena, from.*);
        const l = for (inputs) |*l| {
            if (!l.stream_ended and std.mem.eql(u8, &l.view.id, auth_id)) break l;
        } else return try invalid(arena, "Specified seize auth {s} not found among the tx inputs", .{hex(auth_id).s()});
        if (l.owner != .AddressOwner or !std.mem.eql(u8, &l.owner.AddressOwner.@"0", &td.sender.@"0"))
            return try invalid(arena, "Seize auth {s} is not owned by the transaction sender", .{hex(auth_id).s()});
        const auth = fl.parseSeizeAuth(arena, l.raw) orelse
            return try invalid(arena, "Specified seize auth {s} is not a sui::coin_regulation::SeizeAuth", .{hex(auth_id).s()});
        if (!std.mem.eql(u8, &auth.frozen_address, from))
            return try invalid(arena, "Seize auth {s} is for {s}, not {s}", .{ hex(auth_id).s(), hex(&auth.frozen_address).s(), hex(from).s() });
        if (fl.tagOrder(&auth.coin_type, coin_type) != .eq)
            return try invalid(arena, "Seize auth {s} is for {s}, not {s}", .{ hex(auth_id).s(), try checks.typeTagDisplay(arena, &auth.coin_type), try checks.typeTagDisplay(arena, coin_type) });
        if (epoch <= auth.frozen_epoch)
            return try invalid(arena, "Seize auth {s} is for a freeze in epoch {d}, so it cannot be used before a later epoch", .{ hex(auth_id).s(), auth.frozen_epoch });
    }
    return null;
}

/// `sender_seize_auths` over the loaded inputs.
pub fn senderSeizeAuths(arena: Allocator, td: *const types.TransactionDataV1, inputs: []const Loaded, epoch: u64) Error!fl.SeizeAuths {
    var out: fl.SeizeAuths = .{};
    for (inputs) |*l| if (!l.stream_ended) try fl.addSenderSeizeAuth(arena, &out, &td.sender.@"0", epoch, l.raw);
    return out;
}

/// The address `check_objects` expects to own a non-gas input: the sender, or for an owned coin
/// the sender may seize, the coin's owner.
pub fn expectedOwner(arena: Allocator, td: *const types.TransactionDataV1, auths: *const fl.SeizeAuths, l: *const Loaded) *const Id {
    const owner: *const Id = switch (l.owner) {
        .AddressOwner => |*a| &a.@"0",
        .ConsensusAddressOwner => |*c| &c.owner.@"0",
        else => return &td.sender.@"0",
    };
    return if (fl.seizedCoinAddress(arena, auths, &td.sender.@"0", l.raw) != null) owner else &td.sender.@"0";
}

/// `add_freeze_list_type_reads`: the type reads of the deny list and coin regulation checks share
/// one total.
pub fn addTypeReads(arena: Allocator, cfg: *const protocol.ProtocolConfig, total: *u64, reads: usize) Error!?Fail {
    total.* +|= reads;
    return checkReads(arena, total.*, try cfg.get("max_freeze_list_type_reads"), "coin type");
}

/// `check_freeze_list_reads`.
fn checkReads(arena: Allocator, reads: u64, max: u64, comptime kind: []const u8) Error!?Fail {
    if (reads < max) return null;
    return try checks.userInput(arena, "Size limit exceeded: maximum FreezeList " ++ kind ++ " reads in a transaction is {d}", .{max});
}

/// `has_latest_coin_type_state`: the type left the deny list for the FreezeList.
pub fn isMigrated(arena: Allocator, state: anytype, coin_type: *const TypeTag) Error!bool {
    return fl.hasCoinTypeState(arena, storeOf(state), coin_type) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FreezeListRead => unreachable, // existence only, nothing is decoded
    };
}

fn readFail(arena: Allocator) Allocator.Error!Fail {
    return checks.internal(arena, "FreezeList state does not parse", .{});
}

fn tagLess(_: void, a: TypeTag, b: TypeTag) bool {
    return fl.tagOrder(&a, &b) == .lt;
}

/// Adds `t` to what `sortTypes` makes a `BTreeSet<TypeTag>`, without SUI.
fn addType(arena: Allocator, set: *std.ArrayList(TypeTag), t: TypeTag) Allocator.Error!void {
    if (fl.isSui(&t)) return;
    try set.append(arena, t);
}

/// Sorted, duplicates dropped. A transaction may name thousands of coin types with long names.
fn sortTypes(set: *std.ArrayList(TypeTag)) void {
    std.mem.sort(TypeTag, set.items, {}, tagLess);
    var n: usize = 0;
    for (set.items) |t| {
        if (n > 0 and fl.tagOrder(&set.items[n - 1], &t) == .eq) continue;
        set.items[n] = t;
        n += 1;
    }
    set.items.len = n;
}

/// `BTreeMap<SuiAddress, only_seized>` once `sort` ran.
const Addresses = struct {
    const Entry = struct { address: Id, only_seized: bool };
    list: std.ArrayList(Entry) = .empty,

    fn add(s: *Addresses, arena: Allocator, address: *const Id, seized: bool) Allocator.Error!void {
        // freezing a system object (ObjectID::is_system_object) blocks nothing
        if (std.mem.allEqual(u8, address[0..24], 0)) return;
        try s.list.append(arena, .{ .address = address.*, .only_seized = seized });
    }

    fn addOwner(s: *Addresses, arena: Allocator, owner: *const types.Owner, seized: bool) Allocator.Error!void {
        switch (owner.*) {
            .AddressOwner => |*a| try s.add(arena, &a.@"0", seized),
            .ObjectOwner => |*a| try s.add(arena, &a.@"0", seized),
            .ConsensusAddressOwner => |*c| try s.add(arena, &c.owner.@"0", seized),
            // a party owner fails check_one_object first
            .Shared, .Immutable, .Party => {},
        }
    }

    /// In address order, the entries of one address merged.
    fn sort(s: *Addresses) void {
        std.mem.sort(Entry, s.list.items, {}, less);
        var n: usize = 0;
        for (s.list.items) |e| {
            if (n > 0 and std.mem.eql(u8, &s.list.items[n - 1].address, &e.address)) {
                s.list.items[n - 1].only_seized = s.list.items[n - 1].only_seized and e.only_seized;
                continue;
            }
            s.list.items[n] = e;
            n += 1;
        }
        s.list.items.len = n;
    }

    fn less(_: void, a: Entry, b: Entry) bool {
        return std.mem.order(u8, &a.address, &b.address) == .lt;
    }
};

/// `handle_coin_regulation_checks`: rejects what the FreezeList check of execution would, for the
/// coin types and addresses the inputs prove the transaction touches. `type_reads` carries the
/// reads of the deny list check.
pub fn coinRegulationForSigning(
    arena: Allocator,
    cfg: *const protocol.ProtocolConfig,
    td: *const types.TransactionDataV1,
    epoch: u64,
    state: anytype,
    inputs: []const Loaded,
    recv: []const checks.Receiving,
    recv_objs: []const ?[]const u8,
    withdrawals: []const checks.Withdraw,
    type_reads: *u64,
) Error!?Fail {
    if (!cfg.feature_flags.enable_coin_regulation or !listExists(state)) return null;
    const sender = &td.sender.@"0";
    const auths = try senderSeizeAuths(arena, td, inputs, epoch);
    var addrs: Addresses = .{};
    var coin_types: std.ArrayList(TypeTag) = .empty;
    try addrs.add(arena, sender, false);
    try addrs.add(arena, &td.gas_data.owner.@"0", false);
    for (inputs) |*l| {
        if (l.stream_ended or l.view.is_package) continue;
        const seized = fl.seizedCoinAddress(arena, &auths, sender, l.raw) != null;
        try addrs.add(arena, &l.view.id, seized);
        try addrs.addOwner(arena, &l.owner, seized);
        if (try checks.objCoinType(arena, l.raw)) |t| try addType(arena, &coin_types, t);
    }
    for (recv, recv_objs) |*r, maybe| {
        try addrs.add(arena, &r.id, false);
        const raw = maybe orelse continue;
        // check_receiving_objects: address-owned
        const v = exec.objects.ObjectView.parse(raw) catch return try readFail(arena);
        const owner = @import("bcs").decode(types.Owner, arena, v.ownerBytes()) catch return try readFail(arena);
        try addrs.addOwner(arena, &owner, false);
        if (try checks.objCoinType(arena, raw)) |t| try addType(arena, &coin_types, t);
    }
    for (withdrawals) |*w| {
        try addrs.add(arena, &w.owner, isSeizedFrom(td, &w.owner));
        try addType(arena, &coin_types, w.coin);
    }
    if (coin_types.items.len == 0) return null;
    sortTypes(&coin_types);
    if (try addTypeReads(arena, cfg, type_reads, coin_types.items.len)) |f| return f;
    addrs.sort();

    const store = storeOf(state);
    var with_frozen: std.ArrayList(TypeTag) = .empty;
    for (coin_types.items) |*t| {
        const st = (fl.coinTypeState(arena, store, t) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.FreezeListRead => return try readFail(arena),
        }) orelse continue;
        if (st.paused) return try checks.deniedFail(arena, .{ .pause = try exec.ptb.deny.canonical(arena, t) });
        if (st.num_frozen_addresses > 0) try with_frozen.append(arena, t.*);
    }
    if (with_frozen.items.len == 0) return null;
    if (try checkReads(arena, with_frozen.items.len *| addrs.list.items.len, try cfg.get("max_freeze_list_address_reads"), "address")) |f| return f;
    for (with_frozen.items) |*t| for (addrs.list.items) |*e| {
        // a SeizeAuth lifts a freeze only on an address the transaction only seizes from
        if (e.only_seized and auths.has(&e.address, t)) continue;
        if (try addressFrozen(arena, store, t, &e.address))
            return try checks.deniedFail(arena, .{ .address = .{ .address = e.address, .coin_type = try exec.ptb.deny.canonical(arena, t) } });
    };
    return null;
}

/// A `FrozenAddress` withdrawal names `address` as its source.
fn isSeizedFrom(td: *const types.TransactionDataV1, address: *const Id) bool {
    const pt = checks.ptbOf(td) orelse return false;
    for (pt.inputs) |*a| switch (a.*) {
        .FundsWithdrawal => |*w| switch (w.withdraw_from) {
            .FrozenAddress => |*x| if (std.mem.eql(u8, &x.seized_from.@"0", address)) return true,
            else => {},
        },
        else => {},
    };
    return false;
}

fn addressFrozen(arena: Allocator, store: fl.Store, coin_type: *const TypeTag, address: *const Id) Error!bool {
    return fl.isAddressFrozen(arena, store, coin_type, address) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.FreezeListRead => unreachable, // existence only, nothing is decoded
    };
}

/// `check_seize_auths_for_frozen_addresses` (the vote, after the owned inputs are known live): an
/// address cannot be unfrozen while a SeizeAuth for it exists, so one for an address that is not
/// frozen is an invariant violation.
pub fn seizeAuthsForFrozen(arena: Allocator, cfg: *const protocol.ProtocolConfig, state: anytype, inputs: []const Loaded) Error!?Fail {
    if (!cfg.feature_flags.enable_coin_regulation or !listExists(state)) return null;
    for (inputs) |*l| {
        if (l.stream_ended) continue;
        const auth = fl.parseSeizeAuth(arena, l.raw) orelse continue;
        if (!try addressFrozen(arena, storeOf(state), &auth.coin_type, &auth.frozen_address))
            return try checks.internal(arena, "Execution invariant violated", .{});
    }
    return null;
}

// ---- tests

const testing = std.testing;

/// A `Coin<T>` of the sender; the `T` of every `kind` have a long common prefix and one length.
fn testCoin(a: Allocator, i: usize, kind: usize, pad: []const TypeTag) !Loaded {
    const name = try std.fmt.allocPrint(a, "T{d:0>6}", .{kind});
    const args = try a.alloc(TypeTag, pad.len + 1);
    @memcpy(args[0..pad.len], pad);
    args[pad.len] = .{ .@"struct" = .{ .address = .{ .@"0" = @splat(5) }, .module = .{ .@"0" = "m" }, .name = .{ .@"0" = name }, .type_args = &.{} } };
    const coin_type: TypeTag = .{ .@"struct" = .{ .address = .{ .@"0" = @splat(5) }, .module = .{ .@"0" = "m" }, .name = .{ .@"0" = "T" }, .type_args = args } };
    var id: Id = @splat(0x11);
    std.mem.writeInt(u64, id[0..8], i, .big);
    const owner: types.Owner = .{ .AddressOwner = .{ .@"0" = @splat(0x42) } };
    const raw = try fl.testObject(a, .{ .Coin = coin_type }, 3, &(id ++ [8]u8{ 1, 0, 0, 0, 0, 0, 0, 0 }), owner);
    const v = try exec.objects.ObjectView.parse(raw);
    return .{ .kind = .{ .owned = .{ .id = id, .version = 3, .digest = v.digest() } }, .raw = raw, .view = v, .owner = owner };
}

test "coin types of a wide transaction: counted once, over the read limit in n log n" {
    var ar: std.heap.ArenaAllocator = .init(testing.allocator);
    defer ar.deinit();
    const a = ar.allocator();
    const cfg = try protocol.get(147, .mainnet);
    const limit: usize = @intCast(try cfg.get("max_freeze_list_type_reads"));
    const long: [100]u8 = @splat('a');
    const pad: [8]TypeTag = @splat(.{ .@"struct" = .{ .address = .{ .@"0" = @splat(5) }, .module = .{ .@"0" = &long }, .name = .{ .@"0" = &long }, .type_args = &.{} } });
    const td: types.TransactionDataV1 = .{
        .kind = .{ .ProgrammableTransaction = .{ .inputs = &.{}, .commands = &.{} } },
        .sender = .{ .@"0" = @splat(0x42) },
        .gas_data = .{ .payment = &.{}, .owner = .{ .@"0" = @splat(0x42) }, .price = 1000, .budget = 1 },
        .expiration = .None,
    };
    var ms: @import("state.zig").MapState = .{};
    const list: types.Owner = .{ .Shared = .{ .initial_shared_version = .{ .@"0" = 1 } } };
    try ms.put(a, fl.object_id, 1, try fl.testObject(a, .{ .Other = .{ .address = .{ .@"0" = checks.acc_root }, .module = .{ .@"0" = "m" }, .name = .{ .@"0" = "N" }, .type_args = &.{} } }, 1, &fl.object_id, list));
    const st = ms.state();

    // 60 coins of 20 types
    var few: [60]Loaded = undefined;
    for (&few, 0..) |*l, i| l.* = try testCoin(a, i, (i * 7) % 20, &pad);
    var reads: u64 = 0;
    try testing.expect(try checks.coinDenyForSigning(a, cfg, &td, st, &few, &.{}, &.{}, &reads) == null);
    try testing.expectEqual(@as(u64, 20), reads);
    try testing.expect(try coinRegulationForSigning(a, cfg, &td, 5, st, &few, &.{}, &.{}, &.{}, &reads) == null);
    try testing.expectEqual(@as(u64, 40), reads);

    // a transaction's worth of coins (128 KiB), each of its own type
    const many = try a.alloc(Loaded, 1700);
    for (many, 0..) |*l, i| l.* = try testCoin(a, i, i, &pad);
    const want = try std.fmt.allocPrint(a, "Error checking transaction input objects: Size limit exceeded: maximum FreezeList coin type reads in a transaction is {d}", .{limit});
    reads = 0;
    const f = (try checks.coinDenyForSigning(a, cfg, &td, st, many, &.{}, &.{}, &reads)).?;
    try testing.expectEqualStrings(want, f.message);
    reads = 0;
    const g = (try coinRegulationForSigning(a, cfg, &td, 5, st, many, &.{}, &.{}, &.{}, &reads)).?;
    try testing.expectEqualStrings(want, g.message);
}
