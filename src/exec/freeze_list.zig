//! The `sui::coin_regulation` FreezeList (`sui-types/src/coin_regulation.rs`), protocol 146 on.
//!
//! The FreezeList is the shared object 0xcf. Its state is in dynamic fields directly on it, so a
//! field's id is a pure function of the coin type (`CoinTypeKey<T>` -> `CoinTypeState`) or of the
//! coin type and an address (`FrozenAddressKey<T>` -> `FrozenAddressState`). The keys are phantom
//! in `T`: it appears only in the key's type tag.
//!
//! Two kinds of reads (`Store`): execution reads a field as of the FreezeList version assigned to
//! the transaction (`read_child_object(0xcf, field, version)`), so a transaction never sees its
//! own FreezeList writes; signing reads the store's latest object. An absent field is "not
//! regulated" / "not frozen"; a field that does not decode is `error.FreezeListRead` (Rust's
//! `SuiError`: an invariant violation in execution, the returned error at signing).
//!
//! A `SeizeAuth<T>` object lifts its frozen address's freeze for `T` for the sender that owns it.
const std = @import("std");
const types = @import("types");
const bcs = @import("bcs");
const hash = @import("hash");
const objects = @import("objects.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;
const TypeTag = types.TypeTag;

/// `SUI_FREEZE_LIST_OBJECT_ID`.
pub const object_id: Id = blk: {
    var a: Id = @splat(0);
    a[31] = 0xcf;
    break :blk a;
};

pub const ReadError = error{ OutOfMemory, FreezeListRead };

pub const CoinTypeState = struct { paused: bool, num_frozen_addresses: u64 };

pub const UnfreezeLock = union(enum) { None, UntilEpoch: u64, Permanent };

pub const FrozenAddressState = struct {
    seize_auths: []const Id,
    frozen_epoch: u64,
    unfreeze_lock: UnfreezeLock,
};

/// The contents of a `SeizeAuth<T>` object and its `T`.
pub const SeizeAuth = struct { coin_type: TypeTag, frozen_address: Id, frozen_epoch: u64 };

/// Where the fields are read from: full `Object` BCS by field id, null when there is none.
pub const Store = union(enum) {
    /// `ObjectStore::get_object` (signing): the store's latest version.
    latest: struct {
        ctx: *const anyopaque,
        get: *const fn (ctx: *const anyopaque, id: *const Id) ?[]const u8,
    },
    /// `RuntimeObjectResolver::read_child_object` (execution): the newest version of the child at
    /// or below `version`, the FreezeList version assigned to the transaction.
    bounded: struct {
        ctx: *anyopaque,
        version: u64,
        read_child: *const fn (ctx: *anyopaque, parent: *const Id, child: *const Id, upper: u64) ReadError!?[]const u8,
    },

    fn read(s: Store, id: *const Id) ReadError!?[]const u8 {
        return switch (s) {
            .latest => |l| l.get(l.ctx, id),
            .bounded => |b| b.read_child(b.ctx, &object_id, id, b.version),
        };
    }
};

// ---- dynamic field ids

/// BCS of `TypeTag::Struct(0x2::coin_regulation::<name><T>)`.
fn keyTypeBytes(arena: Allocator, name: []const u8, coin_type: *const TypeTag) ![]const u8 {
    const args = try arena.alloc(TypeTag, 1);
    args[0] = coin_type.*;
    const t = frameworkStruct("coin_regulation", name, args);
    return bcs.encodeAlloc(TypeTag, arena, &t) catch error.OutOfMemory;
}

/// `derive_dynamic_field_id(0xcf, key_type, key)`.
fn fieldId(key_type: []const u8, key: []const u8) Id {
    var len_le: [8]u8 = undefined;
    std.mem.writeInt(u64, &len_le, key.len, .little);
    return hash.blake2b256(&.{ &[_]u8{0xf0}, &object_id, &len_le, key, key_type });
}

/// `CoinTypeKey::field_id`. The key is an empty Move struct, which has one false `bool` field.
pub fn coinTypeFieldId(arena: Allocator, coin_type: *const TypeTag) !Id {
    return fieldId(try keyTypeBytes(arena, "CoinTypeKey", coin_type), &.{0});
}

/// `FrozenAddressKey::field_id`.
pub fn frozenAddressFieldId(arena: Allocator, coin_type: *const TypeTag, address: *const Id) !Id {
    return fieldId(try keyTypeBytes(arena, "FrozenAddressKey", coin_type), address);
}

// ---- reads

/// `DynamicFieldObject::load_value`: the value bytes of a `Field<K, V>` whose key takes
/// `key_len` bytes.
fn fieldValue(raw: []const u8, key_len: usize) ReadError![]const u8 {
    const v = objects.ObjectView.parse(raw) catch return error.FreezeListRead;
    if (v.is_package) return error.FreezeListRead;
    const c = v.contents();
    if (c.len < 32 + key_len) return error.FreezeListRead;
    return c[32 + key_len ..];
}

fn decodeCoinTypeState(raw: []const u8) ReadError!CoinTypeState {
    const v = try fieldValue(raw, 1);
    var r = bcs.Reader.init(v);
    const paused = r.boolean() catch return error.FreezeListRead;
    const n = r.int(u64) catch return error.FreezeListRead;
    r.finish() catch return error.FreezeListRead;
    return .{ .paused = paused, .num_frozen_addresses = n };
}

fn decodeFrozenAddressState(arena: Allocator, raw: []const u8) ReadError!FrozenAddressState {
    const v = try fieldValue(raw, 32);
    var r = bcs.Reader.init(v);
    const n = r.length() catch return error.FreezeListRead;
    if (n > v.len / 32) return error.FreezeListRead;
    const auths = try arena.alloc(Id, n);
    for (auths) |*a| a.* = (r.bytes(32) catch return error.FreezeListRead)[0..32].*;
    const epoch = r.int(u64) catch return error.FreezeListRead;
    const lock: UnfreezeLock = switch (r.uleb32() catch return error.FreezeListRead) {
        0 => .None,
        1 => .{ .UntilEpoch = r.int(u64) catch return error.FreezeListRead },
        2 => .Permanent,
        else => return error.FreezeListRead,
    };
    r.finish() catch return error.FreezeListRead;
    return .{ .seize_auths = auths, .frozen_epoch = epoch, .unfreeze_lock = lock };
}

/// `get_coin_type_state` / `get_latest_coin_type_state`: null when the FreezeList does not
/// regulate `coin_type`.
pub fn coinTypeState(arena: Allocator, store: Store, coin_type: *const TypeTag) ReadError!?CoinTypeState {
    const id = try coinTypeFieldId(arena, coin_type);
    return try decodeCoinTypeState(try store.read(&id) orelse return null);
}

/// `has_coin_type_state` / `has_latest_coin_type_state`: the type migrated from its `DenyCapV2`,
/// or its `ComplianceCap` froze or paused it. From then on its legacy deny list is ignored.
pub fn hasCoinTypeState(arena: Allocator, store: Store, coin_type: *const TypeTag) ReadError!bool {
    const id = try coinTypeFieldId(arena, coin_type);
    return (try store.read(&id)) != null;
}

/// `is_address_frozen` / `is_latest_address_frozen`.
pub fn isAddressFrozen(arena: Allocator, store: Store, coin_type: *const TypeTag, address: *const Id) ReadError!bool {
    const id = try frozenAddressFieldId(arena, coin_type, address);
    return (try store.read(&id)) != null;
}

/// The per-address state, null when `address` is not frozen for `coin_type`.
pub fn frozenAddressState(arena: Allocator, store: Store, coin_type: *const TypeTag, address: *const Id) ReadError!?FrozenAddressState {
    const id = try frozenAddressFieldId(arena, coin_type, address);
    return try decodeFrozenAddressState(arena, try store.read(&id) orelse return null);
}

// ---- SeizeAuth objects

/// `SeizeAuths`: the `T` of each usable `SeizeAuth<T>` by its frozen address (a BTreeMap, so in
/// address order).
pub const SeizeAuths = struct {
    pub const Entry = struct { address: Id, coin_type: TypeTag };
    entries: std.ArrayList(Entry) = .empty,

    pub fn get(s: *const SeizeAuths, address: *const Id) ?*const TypeTag {
        for (s.entries.items) |*e| if (std.mem.eql(u8, &e.address, address)) return &e.coin_type;
        return null;
    }

    /// `seize_auths.get(address) == Some(coin_type)`.
    pub fn has(s: *const SeizeAuths, address: *const Id, coin_type: *const TypeTag) bool {
        const t = s.get(address) orelse return false;
        return tagOrder(t, coin_type) == .eq;
    }

    /// `BTreeMap::insert`: a later entry for an address replaces the earlier one.
    pub fn put(s: *SeizeAuths, arena: Allocator, address: Id, coin_type: TypeTag) !void {
        var at: usize = 0;
        for (s.entries.items) |*e| switch (std.mem.order(u8, &e.address, &address)) {
            .lt => at += 1,
            .eq => {
                e.coin_type = coin_type;
                return;
            },
            .gt => break,
        };
        try s.entries.insert(arena, at, .{ .address = address, .coin_type = coin_type });
    }
};

/// The object's `MoveObjectType`, null for a package.
fn moveType(arena: Allocator, raw: []const u8) ?types.MoveObjectType_ {
    if (raw.len < 2 or raw[0] != 0) return null;
    var r = bcs.Reader.init(raw[1..]);
    const mt = bcs.decodeFrom(types.MoveObjectType, arena, &r) catch return null;
    return mt.@"0";
}

/// `parse_seize_auth`: the parts of a `SeizeAuth<T>` object (full object BCS), null for any other
/// object. Does not look at the owner.
pub fn parseSeizeAuth(arena: Allocator, raw: []const u8) ?SeizeAuth {
    const st = switch (moveType(arena, raw) orelse return null) {
        .Other => |st| st,
        else => return null,
    };
    if (!isFramework(&st, "coin_regulation", "SeizeAuth") or st.type_args.len != 1) return null;
    const v = objects.ObjectView.parse(raw) catch return null;
    const c = v.contents();
    if (c.len != 32 + 32 + 8) return null;
    return .{ .coin_type = st.type_args[0], .frozen_address = c[32..64].*, .frozen_epoch = std.mem.readInt(u64, c[64..72], .little) };
}

/// `is_seize_auth_for`: `raw` is a `SeizeAuth<T>` for `frozen_address`, where `balance_type` is
/// `Balance<T>`.
pub fn isSeizeAuthFor(arena: Allocator, raw: []const u8, frozen_address: *const Id, balance_type: *const TypeTag) bool {
    const coin_type = balanceTypeParam(balance_type) orelse return false;
    const auth = parseSeizeAuth(arena, raw) orelse return false;
    return std.mem.eql(u8, &auth.frozen_address, frozen_address) and tagOrder(&auth.coin_type, coin_type) == .eq;
}

fn ownerOf(arena: Allocator, raw: []const u8) ?types.Owner {
    const v = objects.ObjectView.parse(raw) catch return null;
    return bcs.decode(types.Owner, arena, v.ownerBytes()) catch null;
}

/// Adds `raw` to `auths` if it is a SeizeAuth that `sender` owns and can use in `epoch` (the loop
/// body of `sender_seize_auths`). Only an address-owned SeizeAuth counts, from the epoch after the
/// freeze it records.
pub fn addSenderSeizeAuth(arena: Allocator, auths: *SeizeAuths, sender: *const Id, epoch: u64, raw: []const u8) !void {
    const auth = parseSeizeAuth(arena, raw) orelse return;
    switch (ownerOf(arena, raw) orelse return) {
        .AddressOwner => |a| if (!std.mem.eql(u8, &a.@"0", sender)) return,
        else => return,
    }
    if (auth.frozen_epoch < epoch) try auths.put(arena, auth.frozen_address, auth.coin_type);
}

/// `sender_seize_auths` over full object BCS.
pub fn senderSeizeAuths(arena: Allocator, sender: *const Id, epoch: u64, inputs: []const []const u8) !SeizeAuths {
    var out: SeizeAuths = .{};
    for (inputs) |raw| try addSenderSeizeAuth(arena, &out, sender, epoch, raw);
    return out;
}

/// `seized_coin_address`: the SeizeAuth address that lets `sender` seize `raw`, a `Coin<T>` it
/// does not own: the coin's owner or its id, whichever has a `SeizeAuth<T>` (the owner first). A
/// shared coin can be seized by its id only.
pub fn seizedCoinAddress(arena: Allocator, auths: *const SeizeAuths, sender: *const Id, raw: []const u8) ?Id {
    if (auths.entries.items.len == 0) return null;
    const owner: ?Id = switch (ownerOf(arena, raw) orelse return null) {
        .AddressOwner => |a| a.@"0",
        .ConsensusAddressOwner => |c| c.owner.@"0",
        .Shared => null,
        .ObjectOwner, .Immutable, .Party => return null,
    };
    if (owner) |o| if (std.mem.eql(u8, &o, sender)) return null;
    const coin_type: TypeTag = switch (moveType(arena, raw) orelse return null) {
        .GasCoin => sui_tag,
        .Coin => |t| t,
        else => return null,
    };
    if (owner) |o| if (auths.has(&o, &coin_type)) return o;
    const id = (objects.ObjectView.parse(raw) catch return null).id;
    return if (auths.has(&id, &coin_type)) id else null;
}

// ---- type tags

fn frameworkStruct(module: []const u8, name: []const u8, args: []const TypeTag) TypeTag {
    var two: Id = @splat(0);
    two[31] = 2;
    return .{ .@"struct" = .{ .address = .{ .@"0" = two }, .module = .{ .@"0" = module }, .name = .{ .@"0" = name }, .type_args = args } };
}

/// `GAS::type_tag()`.
pub const sui_tag: TypeTag = frameworkStruct("sui", "SUI", &.{});

fn isFramework(st: *const types.StructTag, module: []const u8, name: []const u8) bool {
    const a = &st.address.@"0";
    for (a[0..31]) |b| if (b != 0) return false;
    return a[31] == 2 and std.mem.eql(u8, st.module.@"0", module) and std.mem.eql(u8, st.name.@"0", name);
}

/// `GAS::is_gas_type`.
pub fn isSui(t: *const TypeTag) bool {
    return switch (t.*) {
        .@"struct" => |*st| isFramework(st, "sui", "SUI") and st.type_args.len == 0,
        else => false,
    };
}

/// `Balance::maybe_get_balance_type_param`: the `T` of `0x2::balance::Balance<T>`.
pub fn balanceTypeParam(t: *const TypeTag) ?*const TypeTag {
    const st = switch (t.*) {
        .@"struct" => |*s| s,
        else => return null,
    };
    if (!isFramework(st, "balance", "Balance") or st.type_args.len != 1) return null;
    return &st.type_args[0];
}

/// `TypeTag`'s derived `Ord`: the variant, then the payload (a struct's address, module, name and
/// type arguments). The order of every `BTreeSet<TypeTag>` and `BTreeMap<TypeTag, _>`.
pub fn tagOrder(a: *const TypeTag, b: *const TypeTag) std.math.Order {
    const va: u8 = @backingInt(std.meta.activeTag(a.*));
    const vb: u8 = @backingInt(std.meta.activeTag(b.*));
    if (va != vb) return std.math.order(va, vb);
    switch (a.*) {
        .vector => |x| return tagOrder(x, b.vector),
        .@"struct" => |*x| {
            const y = &b.@"struct";
            var o = std.mem.order(u8, &x.address.@"0", &y.address.@"0");
            if (o == .eq) o = std.mem.order(u8, x.module.@"0", y.module.@"0");
            if (o == .eq) o = std.mem.order(u8, x.name.@"0", y.name.@"0");
            if (o != .eq) return o;
            for (0..@min(x.type_args.len, y.type_args.len)) |i| {
                const c = tagOrder(&x.type_args[i], &y.type_args[i]);
                if (c != .eq) return c;
            }
            return std.math.order(x.type_args.len, y.type_args.len);
        },
        else => return .eq,
    }
}

// ---- tests: sui-types `unit_tests/coin_regulation_tests.rs`

const testing = std.testing;

fn tid(n: u64) Id {
    var a: Id = @splat(0);
    std.mem.writeInt(u64, a[24..32], n, .big);
    return a;
}

fn hexId(comptime h: *const [64]u8) Id {
    var a: Id = undefined;
    _ = std.fmt.hexToBytes(&a, h) catch unreachable;
    return a;
}

const alice = tid(0xa11ce);
const balance_of_sui: TypeTag = frameworkStruct("balance", "Balance", &.{sui_tag});

fn testTag(address: u64, module: []const u8, name: []const u8) TypeTag {
    return .{ .@"struct" = .{ .address = .{ .@"0" = tid(address) }, .module = .{ .@"0" = module }, .name = .{ .@"0" = name }, .type_args = &.{} } };
}

/// Test support: a Move object's full BCS.
pub fn testObject(a: Allocator, ty: types.MoveObjectType_, version: u64, contents: []const u8, owner: types.Owner) ![]const u8 {
    const o: types.Object = .{
        .data = .{ .Move = .{ .type_ = .{ .@"0" = ty }, .has_public_transfer = false, .version = .{ .@"0" = version }, .contents = contents } },
        .owner = owner,
        .previous_transaction = .{ .@"0" = .{ .@"0" = @splat(0) } },
        .storage_rebate = 0,
    };
    return bcs.encodeAlloc(types.Object, a, &o);
}

fn u64le(v: u64) [8]u8 {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .little);
    return b;
}

const list_owned: types.Owner = .{ .ObjectOwner = .{ .@"0" = object_id } };

/// Test support: the `CoinTypeKey<T>` field object.
pub fn testCoinTypeField(a: Allocator, coin_type: *const TypeTag, s: CoinTypeState, version: u64) ![]const u8 {
    const fid = try coinTypeFieldId(a, coin_type);
    const c = try std.mem.concat(a, u8, &.{ &fid, &.{ 0, @intFromBool(s.paused) }, &u64le(s.num_frozen_addresses) });
    return testObject(a, .{ .Other = frameworkStruct("dynamic_field", "Field", &.{ .u8, .u8 }).@"struct" }, version, c, list_owned);
}

/// Test support: the `FrozenAddressKey<T>` field object (no SeizeAuth, no lock).
pub fn testFrozenField(a: Allocator, coin_type: *const TypeTag, address: *const Id, frozen_epoch: u64, version: u64) ![]const u8 {
    const fid = try frozenAddressFieldId(a, coin_type, address);
    const c = try std.mem.concat(a, u8, &.{ &fid, address, &.{0}, &u64le(frozen_epoch), &.{0} });
    return testObject(a, .{ .Other = frameworkStruct("dynamic_field", "Field", &.{ .u8, .u8 }).@"struct" }, version, c, list_owned);
}

/// Test support: every version of each child (`VersionedChildren`).
pub const TestStore = struct {
    objs: std.ArrayList([]const u8) = .empty,
    reads: usize = 0,

    fn readChild(ctx: *anyopaque, parent: *const Id, child: *const Id, upper: u64) ReadError!?[]const u8 {
        const s: *TestStore = @ptrCast(@alignCast(ctx));
        s.reads += 1;
        if (!std.mem.eql(u8, parent, &object_id)) return error.FreezeListRead;
        var best: ?[]const u8 = null;
        var best_v: u64 = 0;
        for (s.objs.items) |raw| {
            const k = objects.keyOf(raw) catch return error.FreezeListRead;
            if (!std.mem.eql(u8, &k.id, child) or k.version > upper) continue;
            if (best == null or k.version > best_v) {
                best = raw;
                best_v = k.version;
            }
        }
        return best;
    }

    fn getLatest(ctx: *const anyopaque, child: *const Id) ?[]const u8 {
        const s: *TestStore = @constCast(@ptrCast(@alignCast(ctx)));
        return readChild(s, &object_id, child, std.math.maxInt(u64)) catch null;
    }

    pub fn at(s: *TestStore, version: u64) Store {
        return .{ .bounded = .{ .ctx = s, .version = version, .read_child = readChild } };
    }

    pub fn latest(s: *TestStore) Store {
        return .{ .latest = .{ .ctx = s, .get = getLatest } };
    }
};

test "field ids match Move (dynamic_field::hash_type_and_key)" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    try testing.expectEqual(hexId("5403417134c19ca10f3e25c87f66b61e241d7471e447bc7334559ce79538020f"), try coinTypeFieldId(a, &sui_tag));
    try testing.expectEqual(hexId("295c166562811eb6c40c7d9d2455104541071c60e0b1c86db15a4585b4d2a2db"), try coinTypeFieldId(a, &balance_of_sui));
    try testing.expectEqual(hexId("3dabde2515651a6408d9169ab2e7c44154317e0ee5a24afdec2e01faadd39b19"), try frozenAddressFieldId(a, &sui_tag, &alice));
    try testing.expectEqual(hexId("6a9a31dc32650dbb63cf4ff992edb1aea81462a54709bd50b10296899dbc109b"), try frozenAddressFieldId(a, &balance_of_sui, &alice));
}

test "bounded and latest reads" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const state: CoinTypeState = .{ .paused = true, .num_frozen_addresses = 1 };
    const bob = tid(0xb0b);
    var s: TestStore = .{};
    try s.objs.append(a, try testCoinTypeField(a, &sui_tag, state, 5));
    // FrozenAddressState { seize_auths: [0x5e12e], frozen_epoch: 3, unfreeze_lock: None }
    const fid = try frozenAddressFieldId(a, &sui_tag, &alice);
    const c = try std.mem.concat(a, u8, &.{ &fid, &alice, &.{1}, &tid(0x5e12e), &u64le(3), &.{0} });
    try s.objs.append(a, try testObject(a, .{ .Other = frameworkStruct("dynamic_field", "Field", &.{ .u8, .u8 }).@"struct" }, 5, c, list_owned));
    for ([_]Store{ s.at(5), s.latest() }) |st| {
        try testing.expectEqual(@as(?CoinTypeState, state), try coinTypeState(a, st, &sui_tag));
        try testing.expectEqual(@as(?CoinTypeState, null), try coinTypeState(a, st, &balance_of_sui));
        try testing.expect(try hasCoinTypeState(a, st, &sui_tag));
        try testing.expect(!try hasCoinTypeState(a, st, &balance_of_sui));
        try testing.expect(try isAddressFrozen(a, st, &sui_tag, &alice));
        try testing.expect(!try isAddressFrozen(a, st, &sui_tag, &bob));
        try testing.expect(!try isAddressFrozen(a, st, &balance_of_sui, &alice));
        const f = (try frozenAddressState(a, st, &sui_tag, &alice)).?;
        try testing.expectEqual(@as(u64, 3), f.frozen_epoch);
        try testing.expectEqual(@as(usize, 1), f.seize_auths.len);
        try testing.expectEqual(tid(0x5e12e), f.seize_auths[0]);
        try testing.expect(f.unfreeze_lock == .None);
    }
}

test "bounded reads ignore later versions" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    var s: TestStore = .{};
    try s.objs.append(a, try testCoinTypeField(a, &sui_tag, .{ .paused = false, .num_frozen_addresses = 1 }, 3));
    try s.objs.append(a, try testCoinTypeField(a, &sui_tag, .{ .paused = true, .num_frozen_addresses = 1 }, 7));
    try s.objs.append(a, try testFrozenField(a, &sui_tag, &alice, 7, 7));
    try testing.expect(try coinTypeState(a, s.at(2), &sui_tag) == null);
    try testing.expect(!(try coinTypeState(a, s.at(5), &sui_tag)).?.paused);
    try testing.expect((try coinTypeState(a, s.at(7), &sui_tag)).?.paused);
    try testing.expect(!try isAddressFrozen(a, s.at(5), &sui_tag, &alice));
    try testing.expect(try isAddressFrozen(a, s.at(7), &sui_tag, &alice));
}

test "a field that does not decode is an error, its existence is not" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const fid = try coinTypeFieldId(a, &sui_tag);
    for ([_][]const u8{ &.{ 0, 2 }, &.{ 0, 1 }, &.{0} }) |tail| {
        var s: TestStore = .{};
        try s.objs.append(a, try testObject(a, .{ .Other = frameworkStruct("dynamic_field", "Field", &.{ .u8, .u8 }).@"struct" }, 1, try std.mem.concat(a, u8, &.{ &fid, tail }), list_owned));
        try testing.expectError(error.FreezeListRead, coinTypeState(a, s.latest(), &sui_tag));
        try testing.expect(try hasCoinTypeState(a, s.latest(), &sui_tag));
    }
}

fn seizeAuthObject(a: Allocator, struct_name: []const u8, coin_type: TypeTag, auth_id: Id, frozen: Id, frozen_epoch: u64, owner: types.Owner) ![]const u8 {
    const args = try a.dupe(TypeTag, &.{coin_type});
    const c = try std.mem.concat(a, u8, &.{ &auth_id, &frozen, &u64le(frozen_epoch) });
    return testObject(a, .{ .Other = frameworkStruct("coin_regulation", struct_name, args).@"struct" }, 1, c, owner);
}

fn coinObject(a: Allocator, coin_type: TypeTag, coin_id: Id, owner: types.Owner) ![]const u8 {
    const c = try std.mem.concat(a, u8, &.{ &coin_id, &u64le(10) });
    return testObject(a, if (isSui(&coin_type)) .GasCoin else .{ .Coin = coin_type }, 1, c, owner);
}

fn addressOwner(x: Id) types.Owner {
    return .{ .AddressOwner = .{ .@"0" = x } };
}

fn consensusOwner(x: Id) types.Owner {
    return .{ .ConsensusAddressOwner = .{ .start_version = .{ .@"0" = 1 }, .owner = .{ .@"0" = x } } };
}

test "parse SeizeAuth objects" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const obj = try seizeAuthObject(a, "SeizeAuth", balance_of_sui, tid(0x5e12e), alice, 3, addressOwner(alice));
    const p = parseSeizeAuth(a, obj).?;
    try testing.expect(tagOrder(&p.coin_type, &balance_of_sui) == .eq);
    try testing.expectEqual(alice, p.frozen_address);
    try testing.expectEqual(@as(u64, 3), p.frozen_epoch);
    try testing.expect(parseSeizeAuth(a, try seizeAuthObject(a, "ComplianceCap", sui_tag, tid(0x5e12e), alice, 3, addressOwner(alice))) == null);
    var elsewhere = frameworkStruct("coin_regulation", "SeizeAuth", &.{sui_tag}).@"struct";
    elsewhere.address = .{ .@"0" = tid(0x123) };
    const c: [72]u8 = @splat(1);
    try testing.expect(parseSeizeAuth(a, try testObject(a, .{ .Other = elsewhere }, 1, &c, addressOwner(alice))) == null);
    try testing.expect(parseSeizeAuth(a, try coinObject(a, sui_tag, tid(0xc0), addressOwner(alice))) == null);
    // is_seize_auth_for
    const bb = frameworkStruct("balance", "Balance", &.{balance_of_sui});
    try testing.expect(isSeizeAuthFor(a, obj, &alice, &bb));
    try testing.expect(!isSeizeAuthFor(a, obj, &alice, &balance_of_sui));
    try testing.expect(!isSeizeAuthFor(a, obj, &tid(0xb0b), &bb));
    try testing.expect(!isSeizeAuthFor(a, obj, &alice, &sui_tag));
}

test "sender SeizeAuths are owned by the sender and usable" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const inputs = [_][]const u8{
        try seizeAuthObject(a, "SeizeAuth", sui_tag, tid(1), tid(0xa), 1, addressOwner(alice)),
        try seizeAuthObject(a, "SeizeAuth", sui_tag, tid(2), tid(0xb), 1, consensusOwner(alice)),
        try seizeAuthObject(a, "SeizeAuth", sui_tag, tid(3), tid(0xc), 1, addressOwner(tid(0x0b))),
        try seizeAuthObject(a, "SeizeAuth", sui_tag, tid(4), tid(0xd), 2, addressOwner(alice)),
    };
    const at2 = try senderSeizeAuths(a, &alice, 2, &inputs);
    try testing.expectEqual(@as(usize, 1), at2.entries.items.len);
    try testing.expect(at2.has(&tid(0xa), &sui_tag));
    const at3 = try senderSeizeAuths(a, &alice, 3, &inputs);
    try testing.expectEqual(@as(usize, 2), at3.entries.items.len);
    try testing.expect(at3.has(&tid(0xa), &sui_tag) and at3.has(&tid(0xd), &sui_tag));
}

test "the seized coin address is the owner or the id with a SeizeAuth" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const sender = tid(0x1550e5);
    const frozen = tid(0xb0b);
    const coin_id = tid(0xc01);
    const rc = testTag(0x123, "rc", "RC");
    const other = testTag(0x123, "other", "OTHER");
    var auths: SeizeAuths = .{};
    try auths.put(a, frozen, rc);
    try auths.put(a, coin_id, rc);
    const shared: types.Owner = .{ .Shared = .{ .initial_shared_version = .{ .@"0" = 1 } } };
    for ([_]types.Owner{ addressOwner(frozen), consensusOwner(frozen) }) |o|
        try testing.expectEqual(@as(?Id, frozen), seizedCoinAddress(a, &auths, &sender, try coinObject(a, rc, tid(0xc02), o)));
    for ([_]types.Owner{ addressOwner(alice), shared }) |o|
        try testing.expectEqual(@as(?Id, coin_id), seizedCoinAddress(a, &auths, &sender, try coinObject(a, rc, coin_id, o)));
    try testing.expectEqual(@as(?Id, frozen), seizedCoinAddress(a, &auths, &sender, try coinObject(a, rc, coin_id, addressOwner(frozen))));
    const not_seized = [_][]const u8{
        try coinObject(a, other, tid(0xc03), addressOwner(frozen)),
        try coinObject(a, rc, tid(0xc04), addressOwner(alice)),
        try coinObject(a, rc, tid(0xc05), shared),
        try coinObject(a, rc, coin_id, .{ .ObjectOwner = .{ .@"0" = frozen } }),
        try coinObject(a, rc, coin_id, .Immutable),
        try coinObject(a, rc, coin_id, addressOwner(sender)),
        try coinObject(a, rc, coin_id, consensusOwner(sender)),
        try seizeAuthObject(a, "SeizeAuth", sui_tag, tid(9), frozen, 0, addressOwner(frozen)),
    };
    for (not_seized) |o| try testing.expect(seizedCoinAddress(a, &auths, &sender, o) == null);
}

test "type tag order is the derived Ord of TypeTag" {
    // variant order: u16, u32 and u256 were added last, after Struct
    const order = [_]TypeTag{ .bool, .u8, .u64, .u128, .address, .signer, .{ .vector = &.u8 }, .{ .vector = &.u64 }, testTag(1, "b", "A"), testTag(2, "a", "A"), testTag(2, "a", "B"), testTag(2, "aa", "A"), .u16, .u32, .u256 };
    for (&order, 0..) |*x, i| for (&order, 0..) |*y, j| try testing.expectEqual(std.math.order(i, j), tagOrder(x, y));
    try testing.expectEqual(std.math.Order.lt, tagOrder(&frameworkStruct("a", "S", &.{.u8}), &frameworkStruct("a", "S", &.{ .u8, .bool })));
}
