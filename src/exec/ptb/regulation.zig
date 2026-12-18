//! `sui::coin_regulation` pauses, address freezes and seizes on an executed programmable
//! transaction (sui-adapter `execution/{coin_regulation,balance_tracking}.rs`), protocol 146 on
//! (`enable_coin_regulation`).
//!
//! A transaction touches a coin type when an object it read held a nonzero `Balance<T>`, an object
//! it wrote holds one, it split or merged a nonzero `Balance<T>` of an address balance, or it
//! declared a withdrawal of `T`. It fails when a touched type is paused, or when an address it
//! involves (its sender and sponsor, every object it read, wrote, created or deleted, their
//! owners, the address balances it moved) is frozen for a touched type and no SeizeAuth lifts the
//! freeze. SUI cannot be regulated.
//!
//! Rust sums every balance per owner and type; only "is a total nonzero" is ever asked, so this
//! keeps the set of types seen with a nonzero amount.
//!
//! The reads are not charged for gas; `Reads` counts them against two protocol limits.
const std = @import("std");
const types = @import("types");
const protocol = @import("protocol");
const natives = @import("natives");
const freeze_list = @import("../freeze_list.zig");
const deny = @import("deny.zig");
const run = @import("run.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;
const TypeTag = types.TypeTag;
const Kind = types.ExecutionErrorKind;
const objrt = natives.objrt;
const SeizeAuths = freeze_list.SeizeAuths;

/// `AddressBalanceSeizes`: the reservation of each address balance seize, by frozen address.
pub const Seize = struct { address: Id, amount: u128 };

/// What `Context::finish` hands the checks.
pub const Tracking = struct {
    /// `touched_coin_types` and the declared withdrawals' types, in `TypeTag` order.
    touched: []const TypeTag = &.{},
    /// The involved addresses, sorted; empty when nothing is touched (they are not read then).
    addresses: []const Id = &.{},
    seize_auths: SeizeAuths = .{},
    seizes: []const Seize = &.{},
};

/// The non-SUI coin types among `lists`, each once, in `TypeTag` order.
pub fn touchedTypes(arena: Allocator, lists: []const []const TypeTag) Allocator.Error![]const TypeTag {
    var out: std.ArrayList(TypeTag) = .empty;
    for (lists) |l| for (l) |*t| if (!freeze_list.isSui(t)) try out.append(arena, t.*);
    std.mem.sort(TypeTag, out.items, {}, struct {
        fn lt(_: void, a: TypeTag, b: TypeTag) bool {
            return freeze_list.tagOrder(&a, &b) == .lt;
        }
    }.lt);
    var n: usize = 0;
    for (out.items) |t| {
        if (n > 0 and freeze_list.tagOrder(&out.items[n - 1], &t) == .eq) continue;
        out.items[n] = t;
        n += 1;
    }
    return out.items[0..n];
}

/// `add_accumulator_events`, the totals: the `T` of every nonzero `Balance<T>` amount, split or
/// merged. The events are the raw ones, so a withdraw-and-redeposit counts.
pub fn eventTypes(arena: Allocator, events: []const run.AccWrite) Allocator.Error![]const TypeTag {
    var out: std.ArrayList(TypeTag) = .empty;
    for (events) |*e| {
        const t = freeze_list.balanceTypeParam(&e.ty) orelse continue;
        switch (e.value) {
            .Integer => |amount| if (amount != 0) try out.append(arena, t.*),
            else => {},
        }
    }
    return out.items;
}

/// The set of involved addresses (`balance_tracking::finish`).
pub const Addresses = struct {
    set: std.AutoArrayHashMapUnmanaged(Id, void) = .empty,

    pub fn add(s: *Addresses, arena: Allocator, id: Id) Allocator.Error!void {
        try s.set.put(arena, id, {});
    }

    pub fn addAll(s: *Addresses, arena: Allocator, ids: []const Id) Allocator.Error!void {
        for (ids) |id| try s.set.put(arena, id, {});
    }

    /// `Owner::owner_addresses`.
    pub fn addOwner(s: *Addresses, arena: Allocator, owner: *const types.Owner) Allocator.Error!void {
        switch (owner.*) {
            .AddressOwner, .ObjectOwner => |a| try s.add(arena, a.@"0"),
            .ConsensusAddressOwner => |c| try s.add(arena, c.owner.@"0"),
            .Party => |p| for (p.permissions.members) |m| try s.add(arena, m[0].@"0"),
            .Shared, .Immutable => {},
        }
    }

    /// Sorted, without the written `packages` and the system objects: freezing those blocks nothing.
    pub fn finish(s: *Addresses, arena: Allocator, packages: []const run.NewPackage) Allocator.Error![]const Id {
        for (packages) |*p| _ = s.set.swapRemove(p.id);
        var out: std.ArrayList(Id) = .empty;
        for (s.set.keys()) |id| if (!isSystemObject(&id)) try out.append(arena, id);
        std.mem.sort(Id, out.items, {}, objrt.idLess);
        return out.items;
    }
};

/// `ObjectID::is_system_object`: 24 leading zero bytes.
fn isSystemObject(id: *const Id) bool {
    return std.mem.allEqual(u8, id[0..24], 0);
}

/// `FreezeListReads`: one transaction's FreezeList reads, each kind counted before it is made.
pub const Reads = struct {
    max_types: u64,
    max_addresses: u64,
    types: u64 = 0,
    addresses: u64 = 0,

    pub fn init(cfg: *const protocol.ProtocolConfig) Reads {
        return .{
            .max_types = @intCast(cfg.getOpt("max_freeze_list_type_reads") orelse std.math.maxInt(u64)),
            .max_addresses = @intCast(cfg.getOpt("max_freeze_list_address_reads") orelse std.math.maxInt(u64)),
        };
    }

    /// `add_type_reads`: fails when the total reaches the limit.
    fn addTypes(r: *Reads, n: u64) ?Kind {
        r.types +|= n;
        return if (r.types >= r.max_types) limit_error else null;
    }

    /// `add_address_reads`.
    fn addAddresses(r: *Reads, n: u64) ?Kind {
        r.addresses +|= n;
        return if (r.addresses >= r.max_addresses) limit_error else null;
    }

    /// `read_limit_error`: MEMORY_LIMIT_EXCEEDED without a module location.
    const limit_error: Kind = .{ .MovePrimitiveRuntimeError = .{ .@"0" = null } };
};

/// `read_error`.
const read_error: Kind = .InvariantViolation;

fn coinTypeName(arena: Allocator, t: *const TypeTag) Allocator.Error!@FieldType(@FieldType(Kind, "CoinTypeGlobalPause"), "coin_type") {
    return .{ .@"0" = try deny.canonical(arena, t) };
}

fn deniedFor(arena: Allocator, address: Id, t: *const TypeTag) Allocator.Error!Kind {
    return .{ .AddressDeniedForCoin = .{ .address = .{ .@"0" = address }, .coin_type = try coinTypeName(arena, t) } };
}

pub const Unmigrated = union(enum) { ok: []deny.Pair, err: Kind };

/// `remove_migrated_coin_types`: `pairs` (non-SUI coin types and their receiving owners) without
/// the types migrated from the legacy deny list as of `store`'s FreezeList version. The caller
/// loads that version (and so records it in the effects) only when `pairs` is not empty.
pub fn removeMigrated(arena: Allocator, store: freeze_list.Store, pairs: []const deny.Pair, reads: *Reads) Allocator.Error!Unmigrated {
    const tags = try arena.alloc(TypeTag, pairs.len);
    for (pairs, tags) |*p, *t| t.* = p.tag.?;
    const distinct = try touchedTypes(arena, &.{tags});
    if (reads.addTypes(distinct.len)) |e| return .{ .err = e };
    var migrated: std.ArrayList(TypeTag) = .empty;
    for (distinct) |*t| {
        const m = freeze_list.hasCoinTypeState(arena, store, t) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.FreezeListRead => return .{ .err = read_error },
        };
        if (m) try migrated.append(arena, t.*);
    }
    var out: std.ArrayList(deny.Pair) = .empty;
    for (pairs) |p| {
        for (migrated.items) |*t| {
            if (freeze_list.tagOrder(t, &p.tag.?) == .eq) break;
        } else try out.append(arena, p);
    }
    return .{ .ok = out.items };
}

/// `check_touched_types`: every touched type's pause before any frozen address. Null: no failure.
pub fn checkTouched(arena: Allocator, store: freeze_list.Store, t: *const Tracking, reads: *Reads) Allocator.Error!?Kind {
    if (reads.addTypes(t.touched.len)) |e| return e;
    var with_frozen: std.ArrayList(*const TypeTag) = .empty;
    for (t.touched) |*coin_type| {
        const state = (freeze_list.coinTypeState(arena, store, coin_type) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.FreezeListRead => return read_error,
        }) orelse continue;
        if (state.paused) return .{ .CoinTypeGlobalPause = .{ .coin_type = try coinTypeName(arena, coin_type) } };
        if (state.num_frozen_addresses > 0) try with_frozen.append(arena, coin_type);
    }
    if (with_frozen.items.len == 0) return null;
    if (reads.addAddresses(@as(u64, with_frozen.items.len) *| t.addresses.len)) |e| return e;
    for (with_frozen.items) |coin_type| for (t.addresses) |*address| {
        if (t.seize_auths.has(address, coin_type)) continue;
        const frozen = freeze_list.isAddressFrozen(arena, store, coin_type, address) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.FreezeListRead => return read_error,
        };
        if (frozen) return try deniedFor(arena, address.*, coin_type);
    };
    return null;
}

/// `check_address_balance_seizes`: a SeizeAuth's frozen address may have `Balance<T>` Splits only
/// up to what its address balance seize reserves, and none without one.
pub fn checkSeizes(arena: Allocator, seize_auths: *const SeizeAuths, seizes: []const Seize, events: []const run.AccWrite) Allocator.Error!?Kind {
    // `seize_auths` is in address order, as Rust's map of the splits
    for (seize_auths.entries.items) |*auth| {
        var any = false;
        var total: u128 = 0;
        for (events) |*e| {
            if (e.op != .Split or !std.mem.eql(u8, &e.addr, &auth.address)) continue;
            const amount = switch (e.value) {
                .Integer => |x| x,
                else => continue,
            };
            const t = freeze_list.balanceTypeParam(&e.ty) orelse continue;
            if (freeze_list.tagOrder(t, &auth.coin_type) != .eq) continue;
            any = true;
            total +|= amount;
        }
        if (!any) continue;
        const reserved = for (seizes) |s| {
            if (std.mem.eql(u8, &s.address, &auth.address)) break total <= s.amount;
        } else false;
        if (!reserved) return try deniedFor(arena, auth.address, &auth.coin_type);
    }
    return null;
}

// ------------------------------------------------------------------------------------ tests
// coin_regulation_tests.rs and balance_tracking_tests.rs, with fixed addresses.

const testing = std.testing;

const TestList = struct {
    store: freeze_list.TestStore,
    arena: Allocator,

    const version = 7;

    fn init(arena: Allocator) TestList {
        return .{ .store = .{}, .arena = arena };
    }

    /// `regulate`: `t` registered, `paused` as given, and `frozen` addresses frozen.
    fn regulate(l: *TestList, t: *const TypeTag, paused: bool, frozen: []const Id) !void {
        try l.state(t, .{ .paused = paused, .num_frozen_addresses = frozen.len });
        for (frozen) |*a| try l.store.objs.append(l.arena, try freeze_list.testFrozenField(l.arena, t, a, 0, version));
    }

    fn state(l: *TestList, t: *const TypeTag, s: freeze_list.CoinTypeState) !void {
        try l.store.objs.append(l.arena, try freeze_list.testCoinTypeField(l.arena, t, s, version));
    }

    fn check(l: *TestList, touched: []const TypeTag, addresses: []const Id, auths: SeizeAuths, max: [2]u64) !?Kind {
        var reads: Reads = .{ .max_types = max[0], .max_addresses = max[1] };
        const t: Tracking = .{ .touched = try touchedTypes(l.arena, &.{touched}), .addresses = addresses, .seize_auths = auths };
        return checkTouched(l.arena, l.store.at(version), &t, &reads);
    }
};

const no_limits: [2]u64 = .{ std.math.maxInt(u64), std.math.maxInt(u64) };

fn testCoin(comptime name: []const u8, comptime module: []const u8) TypeTag {
    var a: Id = @splat(0);
    a[30] = 0x01;
    a[31] = 0x23;
    return .{ .@"struct" = .{ .address = .{ .@"0" = a }, .module = .{ .@"0" = module }, .name = .{ .@"0" = name }, .type_args = &.{} } };
}

fn addr(b: u8) Id {
    return @splat(b);
}

fn expectPaused(got: ?Kind, comptime name: []const u8) !void {
    try testing.expectEqualStrings(&@as([61]u8, @splat('0')) ++ "123::" ++ name, got.?.CoinTypeGlobalPause.coin_type.@"0");
}

fn expectDenied(got: ?Kind, address: Id, comptime name: []const u8) !void {
    const d = got.?.AddressDeniedForCoin;
    try testing.expectEqualSlices(u8, &address, &d.address.@"0");
    try testing.expectEqualStrings(&@as([61]u8, @splat('0')) ++ "123::" ++ name, d.coin_type.@"0");
}

fn expectLimit(got: ?Kind) !void {
    try testing.expect(got.?.MovePrimitiveRuntimeError.@"0" == null);
}

fn testEvent(arena: Allocator, address: Id, t: TypeTag, op: types.AccumulatorOperation, amount: u64) !run.AccWrite {
    const args = try arena.dupe(TypeTag, &.{t});
    var two: Id = @splat(0);
    two[31] = 2;
    return .{
        .id = @splat(0),
        .addr = address,
        .ty = .{ .@"struct" = .{ .address = .{ .@"0" = two }, .module = .{ .@"0" = "balance" }, .name = .{ .@"0" = "Balance" }, .type_args = args } },
        .op = op,
        .value = .{ .Integer = amount },
    };
}

test "touched types ignore SUI and zero totals" {
    var as = std.heap.ArenaAllocator.init(testing.allocator);
    defer as.deinit();
    const arena = as.allocator();
    const a = testCoin("A", "a");
    const b = testCoin("B", "b");
    const c = testCoin("C", "c");
    const events = [_]run.AccWrite{ try testEvent(arena, addr(1), c, .Split, 0), try testEvent(arena, addr(1), b, .Merge, 2), try testEvent(arena, addr(1), freeze_list.sui_tag, .Split, 5) };
    const got = try touchedTypes(arena, &.{ &.{ freeze_list.sui_tag, b, a }, &.{a}, try eventTypes(arena, &events) });
    try testing.expectEqual(@as(usize, 2), got.len);
    try testing.expect(freeze_list.tagOrder(&got[0], &a) == .eq);
    try testing.expect(freeze_list.tagOrder(&got[1], &b) == .eq);
}

test "pauses and frozen addresses (coin_regulation_tests.rs)" {
    var as = std.heap.ArenaAllocator.init(testing.allocator);
    defer as.deinit();
    const arena = as.allocator();
    const a = testCoin("A", "a");
    const b = testCoin("B", "b");
    const x = addr(1);
    const y = addr(2);
    const z = addr(3);
    { // unregulated_types_pass
        var l: TestList = .init(arena);
        try l.regulate(&b, true, &.{x});
        try testing.expect(try l.check(&.{a}, &.{x}, .{}, no_limits) == null);
    }
    { // paused_type_fails
        var l: TestList = .init(arena);
        try l.regulate(&a, true, &.{});
        try expectPaused(try l.check(&.{a}, &.{x}, .{}, no_limits), "a::A");
    }
    { // pause_is_checked_before_freeze
        var l: TestList = .init(arena);
        try l.regulate(&a, false, &.{x});
        try l.regulate(&b, true, &.{});
        try expectPaused(try l.check(&.{ a, b }, &.{x}, .{}, no_limits), "b::B");
    }
    { // frozen_involved_address_fails
        var l: TestList = .init(arena);
        try l.regulate(&a, false, &.{x});
        try l.regulate(&b, false, &.{y});
        try expectDenied(try l.check(&.{a}, &.{ x, z }, .{}, no_limits), x, "a::A");
        try testing.expect(try l.check(&.{a}, &.{ y, z }, .{}, no_limits) == null);
        try testing.expect(try l.check(&.{b}, &.{ x, z }, .{}, no_limits) == null);
    }
    { // no_frozen_addresses_skips_address_reads
        var l: TestList = .init(arena);
        try l.state(&a, .{ .paused = false, .num_frozen_addresses = 0 });
        try l.store.objs.append(arena, try freeze_list.testFrozenField(arena, &a, &x, 0, TestList.version));
        try testing.expect(try l.check(&.{a}, &.{x}, .{}, no_limits) == null);
    }
    { // seize_exempts_only_its_address_and_type
        var l: TestList = .init(arena);
        try l.regulate(&a, false, &.{ x, y });
        try l.regulate(&b, false, &.{x});
        var auths: SeizeAuths = .{};
        try auths.put(arena, x, a);
        try testing.expect(try l.check(&.{a}, &.{x}, auths, no_limits) == null);
        try expectDenied(try l.check(&.{a}, &.{ x, y }, auths, no_limits), y, "a::A");
        try expectDenied(try l.check(&.{b}, &.{x}, auths, no_limits), x, "b::B");
    }
}

test "FreezeList reads are counted before any is made (coin_regulation_tests.rs)" {
    var as = std.heap.ArenaAllocator.init(testing.allocator);
    defer as.deinit();
    const arena = as.allocator();
    const a = testCoin("A", "a");
    const b = testCoin("B", "b");
    const c = testCoin("C", "c");
    const x = addr(1);
    const y = addr(2);
    const z = addr(3);
    const max = std.math.maxInt(u64);
    {
        var l: TestList = .init(arena);
        try l.regulate(&a, false, &.{x});
        try l.regulate(&b, false, &.{y});
        try l.regulate(&c, false, &.{});
        try expectLimit(try l.check(&.{ a, b, c }, &.{ x, y, z }, .{}, .{ 3, max }));
        try expectLimit(try l.check(&.{ a, b, c }, &.{ x, y, z }, .{}, .{ 4, 6 }));
        try expectDenied(try l.check(&.{ a, b, c }, &.{ x, y, z }, .{}, .{ 4, 7 }), x, "a::A");
    }
    { // type_reads_are_counted_before_any_is_made
        var l: TestList = .init(arena);
        try l.regulate(&a, true, &.{});
        try expectLimit(try l.check(&.{ a, b }, &.{x}, .{}, .{ 2, max }));
        try expectPaused(try l.check(&.{ a, b }, &.{x}, .{}, .{ 3, max }), "a::A");
    }
    // reads_fail_when_each_total_reaches_its_limit
    var reads: Reads = .{ .max_types = 6, .max_addresses = 6 };
    try testing.expect(reads.addTypes(3) == null);
    try testing.expect(reads.addTypes(2) == null);
    try testing.expect(reads.addAddresses(5) == null);
    try expectLimit(reads.addTypes(1));
    try expectLimit(reads.addAddresses(1));
    { // earlier_type_reads_count_only_toward_the_type_limit
        var l: TestList = .init(arena);
        try l.regulate(&a, false, &.{x});
        const t: Tracking = .{ .touched = &.{a}, .addresses = &.{x} };
        var r1: Reads = .{ .max_types = 3, .max_addresses = max, .types = 2 };
        try expectLimit(try checkTouched(arena, l.store.at(TestList.version), &t, &r1));
        var r2: Reads = .{ .max_types = 4, .max_addresses = 2, .types = 2 };
        try expectDenied(try checkTouched(arena, l.store.at(TestList.version), &t, &r2), x, "a::A");
    }
}

test "address balance seize splits are limited by the reservation (coin_regulation_tests.rs)" {
    var as = std.heap.ArenaAllocator.init(testing.allocator);
    defer as.deinit();
    const arena = as.allocator();
    const a = testCoin("A", "a");
    const b = testCoin("B", "b");
    const x = addr(1);
    const y = addr(2);
    var auths: SeizeAuths = .{};
    try auths.put(arena, x, a);
    try auths.put(arena, y, a);
    const seizes = [_]Seize{.{ .address = x, .amount = 10 }};
    const E = struct { address: Id, t: TypeTag, op: types.AccumulatorOperation, amount: u64 };
    const cases = [_]struct { events: []const E, denied: ?Id }{
        .{ .events = &.{}, .denied = null },
        .{ .events = &.{ .{ .address = x, .t = a, .op = .Split, .amount = 4 }, .{ .address = x, .t = a, .op = .Split, .amount = 6 } }, .denied = null },
        .{ .events = &.{ .{ .address = x, .t = a, .op = .Split, .amount = 10 }, .{ .address = x, .t = a, .op = .Merge, .amount = 5 }, .{ .address = x, .t = b, .op = .Split, .amount = 5 } }, .denied = null },
        .{ .events = &.{ .{ .address = x, .t = a, .op = .Split, .amount = 10 }, .{ .address = x, .t = a, .op = .Split, .amount = 1 } }, .denied = x },
        .{ .events = &.{ .{ .address = y, .t = a, .op = .Merge, .amount = 5 }, .{ .address = y, .t = b, .op = .Split, .amount = 5 } }, .denied = null },
        .{ .events = &.{.{ .address = y, .t = a, .op = .Split, .amount = 1 }}, .denied = y },
        .{ .events = &.{.{ .address = y, .t = a, .op = .Split, .amount = 0 }}, .denied = y },
    };
    for (&cases) |*c| {
        const events = try arena.alloc(run.AccWrite, c.events.len);
        for (c.events, events) |e, *o| o.* = try testEvent(arena, e.address, e.t, e.op, e.amount);
        const got = try checkSeizes(arena, &auths, &seizes, events);
        if (c.denied) |d| try expectDenied(got, d, "a::A") else try testing.expect(got == null);
    }
}

test "involved addresses: owners, without packages and system objects (balance_tracking_tests.rs)" {
    var as = std.heap.ArenaAllocator.init(testing.allocator);
    defer as.deinit();
    const arena = as.allocator();
    var s: Addresses = .{};
    var clock: Id = @splat(0);
    clock[31] = 6;
    var framework: Id = @splat(0);
    framework[31] = 2;
    try s.addAll(arena, &.{ clock, addr(9), addr(4) });
    try s.addOwner(arena, &.{ .AddressOwner = .{ .@"0" = framework } });
    try s.addOwner(arena, &.{ .ObjectOwner = .{ .@"0" = addr(5) } });
    try s.addOwner(arena, &.{ .ConsensusAddressOwner = .{ .start_version = .{ .@"0" = 1 }, .owner = .{ .@"0" = addr(3) } } });
    try s.addOwner(arena, &.{ .Shared = .{ .initial_shared_version = .{ .@"0" = 1 } } });
    try s.addOwner(arena, &.Immutable);
    const got = try s.finish(arena, &.{.{ .id = addr(9), .version = 1, .bytes = &.{} }});
    try testing.expectEqual(@as(usize, 3), got.len);
    for (got, [_]u8{ 3, 4, 5 }) |g, w| try testing.expectEqualSlices(u8, &addr(w), &g);
}

test "migrated coin types leave the deny list check" {
    var as = std.heap.ArenaAllocator.init(testing.allocator);
    defer as.deinit();
    const arena = as.allocator();
    const a = testCoin("A", "a");
    const b = testCoin("B", "b");
    var l: TestList = .init(arena);
    try l.regulate(&a, false, &.{});
    var pairs: std.ArrayList(deny.Pair) = .empty;
    for ([_]TypeTag{ b, a, a }, [_]u8{ 1, 1, 2 }) |t, o| try deny.addPair(arena, &pairs, try deny.canonical(arena, &t), addr(o), t);
    var reads: Reads = .{ .max_types = 3, .max_addresses = 1 };
    const got = (try removeMigrated(arena, l.store.at(TestList.version), pairs.items, &reads)).ok;
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expect(freeze_list.tagOrder(&got[0].tag.?, &b) == .eq);
    // two types were read: the third reaches the limit
    try testing.expectEqual(@as(u64, 2), reads.types);
    try expectLimit((try removeMigrated(arena, l.store.at(TestList.version), pairs.items[0..1], &reads)).err);
}
