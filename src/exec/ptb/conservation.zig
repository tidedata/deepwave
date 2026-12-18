//! Per-transaction SUI conservation (docs/PARITY.md G33): sui-execution/latest
//! temporary_store/invariants.rs `InvariantChecker::check_conservation_invariants`, run by
//! execution_engine.rs after the gas charge (`check_consistency` on the bump-only path,
//! `legacy::run_conservation_checks` below gas model 15). Two read-only checks:
//!
//! - `check_sui_conserved` (protocol flag `simple_conservation_checks`, on since 24): the storage
//!   rebate fields of the modified inputs flow into the transaction's storage rebate and
//!   non-refundable fee, and the storage cost into the output objects' rebate fields.
//! - `check_address_balance_changes` (ungated): per (address, type), the net Balance accumulator
//!   change is covered by the transaction's reservation budget, or by PTB-emitted events.
//!
//! The expensive check (`check_sui_conserved_expensive`) runs only with
//! `enable_expensive_checks`, which validators and full nodes leave off; it is not modeled.
//! Genesis and `DevInspect<true>` (`skip_conservation_checks`) do not run these checks.
//!
//! Both checks are cheap: one pass over the modified and written objects, and one over the
//! accumulator events (none on most transactions).
const std = @import("std");
const types = @import("types");
const bcs = @import("bcs");
const gas_mod = @import("../gas.zig");
const inputs_mod = @import("../inputs.zig");
const run = @import("run.zig");

const Allocator = std.mem.Allocator;
const Id = [32]u8;

/// invariants.rs `check_sui_conserved` with `simple_conservation_checks` on: `total_in` and
/// `total_out` are the storage rebates of the modified objects' prior versions and of the
/// written objects. Rust sums in u64 with checked arithmetic (an overflow panics; unreachable
/// with real rebates), u128 here.
pub fn simpleHolds(total_in: u128, total_out: u128, s: gas_mod.GasCostSummary) bool {
    const rebates = @as(u128, s.storage_rebate) + s.non_refundable_storage_fee;
    // storage_cost == 0: an out-of-gas transaction (or one that writes nothing new); what the
    // inputs held is what the outputs hold plus the rebates
    if (s.storage_cost == 0) return total_in == total_out + rebates;
    return total_in == rebates and s.storage_cost == total_out;
}

/// A funds-accumulator key: the address and the BCS bytes of the accumulator type (`Balance<T>`).
pub const Key = struct { addr: Id, ty: []const u8 };

/// `PostExecutionCheckInputs::input_reservations`: a key and its summed budget.
pub const Budget = struct { key: Key, amount: u64 };

fn keyEql(a: Key, b: Key) bool {
    return std.mem.eql(u8, &a.addr, &b.addr) and std.mem.eql(u8, a.ty, b.ty);
}

fn addBudget(arena: Allocator, list: *std.ArrayList(Budget), key: Key, amount: u64) !void {
    for (list.items) |*b| if (keyEql(b.key, key)) {
        b.amount +|= amount;
        return;
    };
    try list.append(arena, .{ .key = key, .amount = amount });
}

fn suiBalanceBytes(arena: Allocator) ![]const u8 {
    const t = try run.suiBalanceTag(arena);
    return bcs.encodeAlloc(types.TypeTag, arena, &t);
}

/// temporary_store.rs `compute_input_reservations` (the budget part): the PTB's
/// `FundsWithdrawal` arguments (owner the sender, the sponsor or the allowance funder; type
/// `Balance<T>`), the whole budget for gas paid from an address balance (not for a gasless
/// transaction, which `enable_gasless` recognizes), and each coin-reservation gas payment entry.
pub fn reservations(arena: Allocator, data: *const types.TransactionDataV1, enable_gasless: bool) ![]const Budget {
    var list: std.ArrayList(Budget) = .empty;
    const gd = &data.gas_data;
    const pt: ?*const types.ProgrammableTransaction = switch (data.kind) {
        .ProgrammableTransaction => |*p| p,
        else => null,
    };
    if (pt) |p| for (p.inputs) |*arg| switch (arg.*) {
        .FundsWithdrawal => |*fw| {
            const owner: Id = switch (fw.withdraw_from) {
                .Sender => data.sender.@"0",
                .Sponsor => gd.owner.@"0",
                .SenderAllowance => |sa| sa.funder.@"0",
                .FrozenAddress => |fa| fa.seized_from.@"0",
            };
            const inner = switch (fw.type_arg) {
                .Balance => |t| t,
            };
            const ty = try balanceOf(arena, inner);
            const amount = switch (fw.reservation) {
                .MaxAmountU64 => |v| v,
            };
            try addBudget(arena, &list, .{ .addr = owner, .ty = try bcs.encodeAlloc(types.TypeTag, arena, &ty) }, amount);
        },
        else => {},
    };
    // is_gas_paid_from_address_balance: an empty payment of a programmable transaction
    const ab_gas = gd.payment.len == 0 and pt != null;
    const gasless = enable_gasless and ab_gas and gd.price == 0;
    if (!gasless and ab_gas) try addBudget(arena, &list, .{ .addr = gd.owner.@"0", .ty = try suiBalanceBytes(arena) }, gd.budget);
    for (gd.payment) |*r| {
        const d = &r[2].@"0".@"0";
        if (!inputs_mod.isCoinReservation(d)) continue;
        try addBudget(arena, &list, .{ .addr = gd.owner.@"0", .ty = try suiBalanceBytes(arena) }, std.mem.readInt(u64, d[0..8], .little));
    }
    return list.items;
}

/// The coin-reservation inputs' part of `compute_input_reservations`: sui-core hands the executor
/// a kind in which each is a sender FundsWithdrawal of its `Balance<t>`
/// (`rewrite_transaction_for_coin_reservations`).
pub fn addCoinReservations(arena: Allocator, budgets: []const Budget, coin: []const Budget) ![]const Budget {
    if (coin.len == 0) return budgets;
    var list: std.ArrayList(Budget) = .empty;
    try list.appendSlice(arena, budgets);
    for (coin) |b| try addBudget(arena, &list, b.key, b.amount);
    return list.items;
}

/// `Balance::type_tag(t)`: `0x2::balance::Balance<t>`.
pub fn balanceOf(arena: Allocator, t: types.TypeTag) !types.TypeTag {
    var two: Id = @splat(0);
    two[31] = 2;
    return .{ .@"struct" = .{ .address = .{ .@"0" = two }, .module = .{ .@"0" = "balance" }, .name = .{ .@"0" = "Balance" }, .type_args = try arena.dupe(types.TypeTag, &.{t}) } };
}

/// `Balance::is_balance_type`.
fn isBalanceType(t: *const types.TypeTag) bool {
    const st = switch (t.*) {
        .@"struct" => |s| s,
        else => return false,
    };
    const a = &st.address.@"0";
    for (a[0..31]) |b| if (b != 0) return false;
    return a[31] == 2 and std.mem.eql(u8, st.module.@"0", "balance") and std.mem.eql(u8, st.name.@"0", "Balance") and st.type_args.len == 1;
}

/// invariants.rs `check_address_balance_changes`. `events` are `execution_results.accumulator_events`
/// in order; those at indices in `[ptb_start, ptb_end)` were emitted by PTB execution (the
/// rest by the gas charger: smash and payment).
pub fn addressBalanceHolds(arena: Allocator, events: []const run.AccWrite, ptb_start: usize, ptb_end: usize, budgets: []const Budget) !bool {
    if (events.len == 0) return true;
    const Net = struct { key: Key, actual: i128 = 0, ptb_split: bool = false, ptb_merge: bool = false };
    var nets: std.ArrayList(Net) = .empty;
    for (events, 0..) |*ev, idx| {
        const amount: i128 = switch (ev.value) {
            .Integer => |v| v,
            // a non-integer change at a Balance type: `assert_invariant!`
            .IntegerTuple, .EventDigest => {
                if (isBalanceType(&ev.ty)) return false;
                continue;
            },
        };
        // an Integer value at another type: `debug_fatal!` (logged in production) and skipped
        if (!isBalanceType(&ev.ty)) continue;
        const ptb = idx >= ptb_start and idx < ptb_end;
        const key: Key = .{ .addr = ev.addr, .ty = try bcs.encodeAlloc(types.TypeTag, arena, &ev.ty) };
        const n = for (nets.items) |*n| {
            if (keyEql(n.key, key)) break n;
        } else blk: {
            try nets.append(arena, .{ .key = key });
            break :blk &nets.items[nets.items.len - 1];
        };
        if (ev.op == .Split) {
            if (ptb) n.ptb_split = true;
            n.actual -= amount;
        } else {
            if (ptb) n.ptb_merge = true;
            n.actual += amount;
        }
    }
    for (nets.items) |n| {
        const budget: ?u64 = for (budgets) |b| {
            if (keyEql(b.key, n.key)) break b.amount;
        } else null;
        if (budget) |b| {
            const withdrawn: u128 = if (n.actual < 0) @intCast(-n.actual) else 0;
            if (withdrawn > b) return false;
        } else if (n.ptb_split) {
            // Move authorized the PTB's Split against the balance: any net is trusted
        } else if (n.ptb_merge) {
            if (n.actual < 0) return false;
        } else return false;
    }
    return true;
}

// ---- tests: each branch of the two checks, against the Rust code's cases

const testing = std.testing;

test "simple conservation: rebates in, cost out, and the no-storage-charge branch" {
    // 100 of input rebate: 99 to the sender, 1 non-refundable; 250 of storage in the outputs
    try testing.expect(simpleHolds(100, 250, .{ .computation_cost = 7, .storage_cost = 250, .storage_rebate = 99, .non_refundable_storage_fee = 1 }));
    // a rebate that came from nowhere (the summary claims more than the inputs held)
    try testing.expect(!simpleHolds(100, 250, .{ .storage_cost = 250, .storage_rebate = 109, .non_refundable_storage_fee = 1 }));
    // storage charged that no output object holds
    try testing.expect(!simpleHolds(100, 240, .{ .storage_cost = 250, .storage_rebate = 99, .non_refundable_storage_fee = 1 }));
    // out of gas: no storage cost, deleted (smashed) coins' rebates go to the summary
    try testing.expect(simpleHolds(300, 200, .{ .storage_rebate = 99, .non_refundable_storage_fee = 1 }));
    try testing.expect(!simpleHolds(300, 201, .{ .storage_rebate = 99, .non_refundable_storage_fee = 1 }));
    // nothing touched at all
    try testing.expect(simpleHolds(0, 0, .{}));
}

fn addr(b: u8) Id {
    return @splat(b);
}

fn suiEvent(arena: Allocator, a: Id, change: i64) !run.AccWrite {
    return run.balanceWrite(arena, a, change);
}

test "address balance changes: reservations, PTB-emitted withdrawals and deposits, runtime events" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const sui_ty = try suiBalanceBytes(a);
    const budgets = [_]Budget{.{ .key = .{ .addr = addr(1), .ty = sui_ty }, .amount = 1000 }};

    // no events
    try testing.expect(try addressBalanceHolds(a, &.{}, 0, 0, &budgets));
    // a reserved key: a runtime withdrawal up to the budget, not past it
    try testing.expect(try addressBalanceHolds(a, &.{try suiEvent(a, addr(1), -1000)}, 0, 0, &budgets));
    try testing.expect(!try addressBalanceHolds(a, &.{try suiEvent(a, addr(1), -1001)}, 0, 0, &budgets));
    // net over the key: a deposit offsets a withdrawal
    try testing.expect(try addressBalanceHolds(a, &.{ try suiEvent(a, addr(1), -1500), try suiEvent(a, addr(1), 600) }, 0, 0, &budgets));
    // an unreserved key with a PTB Split: trusted whatever the net
    try testing.expect(try addressBalanceHolds(a, &.{ try suiEvent(a, addr(2), -5), try suiEvent(a, addr(2), -7) }, 0, 1, &budgets));
    // an unreserved key with only PTB deposits: a runtime withdrawal must not exceed them
    try testing.expect(try addressBalanceHolds(a, &.{ try suiEvent(a, addr(3), 50), try suiEvent(a, addr(3), -50) }, 0, 1, &budgets));
    try testing.expect(!try addressBalanceHolds(a, &.{ try suiEvent(a, addr(3), 50), try suiEvent(a, addr(3), -51) }, 0, 1, &budgets));
    // the same Split emitted by the runtime (outside the PTB range): unauthorized
    try testing.expect(!try addressBalanceHolds(a, &.{try suiEvent(a, addr(2), -5)}, 1, 1, &budgets));
    // and a runtime deposit at an unreserved key: also unauthorized (no reservation, no PTB event)
    try testing.expect(!try addressBalanceHolds(a, &.{try suiEvent(a, addr(2), 5)}, 0, 0, &budgets));
    // an Integer at a non-Balance type is skipped (Rust debug_fatal!, logged in production)
    var other = try suiEvent(a, addr(9), -5);
    other.ty = .u64;
    try testing.expect(try addressBalanceHolds(a, &.{other}, 0, 0, &budgets));
    // a non-integer value at a Balance type: an invariant violation
    var tuple = try suiEvent(a, addr(1), 5);
    tuple.value = .{ .IntegerTuple = .{ 1, 2 } };
    try testing.expect(!try addressBalanceHolds(a, &.{tuple}, 0, 1, &budgets));
    // a non-integer value elsewhere (an event stream head) is out of scope
    tuple.ty = .u64;
    try testing.expect(try addressBalanceHolds(a, &.{tuple}, 0, 0, &budgets));
}

test "input reservations: withdrawals by owner and type, address-balance gas, coin-reservation gas" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const sui_ty = try suiBalanceBytes(a);
    var res_digest: Id = @splat(0xac);
    std.mem.writeInt(u64, res_digest[0..8], 300, .little);
    std.mem.writeInt(u32, res_digest[8..12], 5, .little);
    const sui_inner = (try run.suiBalanceTag(a)).@"struct".type_args[0];
    const inputs = [_]types.CallArg{
        .{ .FundsWithdrawal = .{ .reservation = .{ .MaxAmountU64 = 10 }, .type_arg = .{ .Balance = sui_inner }, .withdraw_from = .Sender } },
        .{ .FundsWithdrawal = .{ .reservation = .{ .MaxAmountU64 = 20 }, .type_arg = .{ .Balance = sui_inner }, .withdraw_from = .Sender } },
        .{ .FundsWithdrawal = .{ .reservation = .{ .MaxAmountU64 = 7 }, .type_arg = .{ .Balance = sui_inner }, .withdraw_from = .Sponsor } },
        .{ .FundsWithdrawal = .{ .reservation = .{ .MaxAmountU64 = std.math.maxInt(u64) }, .type_arg = .{ .Balance = sui_inner }, .withdraw_from = .{ .SenderAllowance = .{ .funder = .{ .@"0" = addr(4) }, .allowance = .{ .@"0" = .{ .@"0" = addr(5) } } } } } },
        .{ .FundsWithdrawal = .{ .reservation = .{ .MaxAmountU64 = 1 }, .type_arg = .{ .Balance = sui_inner }, .withdraw_from = .{ .SenderAllowance = .{ .funder = .{ .@"0" = addr(4) }, .allowance = .{ .@"0" = .{ .@"0" = addr(6) } } } } } },
    };
    const pt: types.ProgrammableTransaction = .{ .inputs = &inputs, .commands = &.{} };
    var data: types.TransactionDataV1 = undefined;
    data.kind = .{ .ProgrammableTransaction = pt };
    data.sender = .{ .@"0" = addr(1) };
    data.gas_data = .{ .payment = &.{}, .owner = .{ .@"0" = addr(2) }, .price = 1000, .budget = 5000 };
    const r = try reservations(a, &data, true);
    try testing.expectEqual(@as(usize, 3), r.len);
    try testing.expectEqual(@as(u64, 30), r[0].amount); // sender: 10 + 20
    try testing.expect(std.mem.eql(u8, r[0].key.ty, sui_ty));
    try testing.expectEqual(@as(u64, 7 + 5000), r[1].amount); // sponsor withdrawal + address-balance gas
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), r[2].amount); // funder, saturating
    // gasless (price 0, `enable_gasless`): no gas budget entry
    data.gas_data.price = 0;
    try testing.expectEqual(@as(u64, 7), (try reservations(a, &data, true))[1].amount);
    // without `enable_gasless` it is address-balance gas
    try testing.expectEqual(@as(u64, 7 + 5000), (try reservations(a, &data, false))[1].amount);
    // a coin payment and a coin-reservation entry: only the reservation's amount
    const Ref = @typeInfo(@FieldType(types.GasData, "payment")).pointer.child;
    const refs = [_]Ref{
        .{ .{ .@"0" = .{ .@"0" = addr(8) } }, .{ .@"0" = 3 }, .{ .@"0" = .{ .@"0" = addr(9) } } },
        .{ .{ .@"0" = .{ .@"0" = addr(8) } }, .{ .@"0" = 0 }, .{ .@"0" = .{ .@"0" = res_digest } } },
    };
    data.gas_data.payment = &refs;
    data.gas_data.price = 1000;
    try testing.expectEqual(@as(u64, 7 + 300), (try reservations(a, &data, true))[1].amount);
}

test "coin-reservation inputs add to the budget of their key, saturating" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const sui_ty = try suiBalanceBytes(a);
    const key: Key = .{ .addr = addr(1), .ty = sui_ty };
    const gas = [_]Budget{.{ .key = key, .amount = 1000 }};
    const events = [_]run.AccWrite{ try suiEvent(a, addr(1), -900), try suiEvent(a, addr(1), -500) };
    // gas from the sender's balance and a spent reservation of 500
    try testing.expect(!try addressBalanceHolds(a, &events, 0, 1, &gas));
    const both = try addCoinReservations(a, &gas, &.{.{ .key = key, .amount = 500 }});
    try testing.expectEqual(@as(usize, 1), both.len);
    try testing.expectEqual(@as(u64, 1500), both[0].amount);
    try testing.expect(try addressBalanceHolds(a, &events, 0, 1, both));
    // `saturating_add` in temporary_store.rs; another owner has its own entry
    const max = try addCoinReservations(a, &gas, &.{ .{ .key = key, .amount = std.math.maxInt(u64) }, .{ .key = .{ .addr = addr(2), .ty = sui_ty }, .amount = 3 } });
    try testing.expectEqual(@as(u64, std.math.maxInt(u64)), max[0].amount);
    try testing.expectEqual(@as(u64, 3), max[1].amount);
    try testing.expectEqual(@as(u64, 1000), gas[0].amount);
}

/// temporary_store.rs `declared_packages` / invariants.rs `check_published_packages`
/// (`harden_linkage_consistency`, on since 136): after a successful execution, the packages the
/// transaction wrote, each as (module count, set of its linkage table's `upgraded_id`s), equal as
/// a multiset what its Publish/Upgrade commands declared (module count, set of dependency ids).
/// A mismatch is an InvariantViolation (`BumpOnlyReason::PublishedPackages` on the bump-only
/// path; the legacy path fails the status and keeps the writes). `written` are the BCS
/// `MovePackage`s written. Unreachable unless the executor itself is wrong: a self-check, kept
/// for parity.
pub fn publishedPackagesMatch(arena: Allocator, pt: *const types.ProgrammableTransaction, written: []const []const u8) !bool {
    var declared: std.ArrayList([]const u8) = .empty;
    for (pt.commands) |*c| switch (c.*) {
        .Publish => |p| try declared.append(arena, try packageKey(arena, p[0].len, p[1])),
        .Upgrade => |u| try declared.append(arena, try packageKey(arena, u[0].len, u[1])),
        else => {},
    };
    if (declared.items.len != written.len) return false;
    const got = try arena.alloc([]const u8, written.len);
    for (written, got) |w, *k| {
        const pkg = bcs.decode(types.MovePackage, arena, w) catch return error.Unsupported;
        const ids = try arena.alloc(types.ObjectID, pkg.linkage_table.entries.len);
        for (pkg.linkage_table.entries, ids) |e, *id| id.* = e.value.upgraded_id;
        k.* = try packageKey(arena, pkg.module_map.entries.len, ids);
    }
    const lt = struct {
        fn f(_: void, x: []const u8, y: []const u8) bool {
            return std.mem.order(u8, x, y) == .lt;
        }
    }.f;
    std.mem.sort([]const u8, declared.items, {}, lt);
    std.mem.sort([]const u8, got, {}, lt);
    for (declared.items, got) |x, y| if (!std.mem.eql(u8, x, y)) return false;
    return true;
}

/// (module count, BTreeSet of ids) as one canonical byte string: count, then the sorted,
/// deduplicated ids.
fn packageKey(arena: Allocator, modules: usize, ids_in: []const types.ObjectID) ![]const u8 {
    const ids = try arena.alloc(Id, ids_in.len);
    for (ids_in, ids) |x, *y| y.* = x.@"0".@"0";
    std.mem.sort(Id, ids, {}, struct {
        fn f(_: void, x: Id, y: Id) bool {
            return std.mem.order(u8, &x, &y) == .lt;
        }
    }.f);
    var out: std.ArrayList(u8) = .empty;
    var n: [8]u8 = undefined;
    std.mem.writeInt(u64, &n, modules, .big);
    try out.appendSlice(arena, &n);
    for (ids, 0..) |id, i| {
        if (i > 0 and std.mem.eql(u8, &id, &ids[i - 1])) continue;
        try out.appendSlice(arena, &id);
    }
    return out.items;
}

test "check_published_packages: written packages against the declared commands" {
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const oid = struct {
        fn f(b: u8) types.ObjectID {
            return .{ .@"0" = .{ .@"0" = @splat(b) } };
        }
    }.f;
    const mods = [_][]const u8{ "m1", "m2" };
    const deps = [_]types.ObjectID{ oid(2), oid(1), oid(2) };
    const cmds = [_]types.Command{.{ .Publish = .{ &mods, &deps } }};
    const pt: types.ProgrammableTransaction = .{ .inputs = &.{}, .commands = &cmds };
    const MM = @FieldType(types.MovePackage, "module_map");
    const LT = @FieldType(types.MovePackage, "linkage_table");
    const mm = [_]MM.Entry{ .{ .key = .{ .@"0" = "a" }, .value = "x" }, .{ .key = .{ .@"0" = "b" }, .value = "y" } };
    const lt = [_]LT.Entry{
        .{ .key = oid(1), .value = .{ .upgraded_id = oid(1), .upgraded_version = .{ .@"0" = 1 } } },
        .{ .key = oid(2), .value = .{ .upgraded_id = oid(2), .upgraded_version = .{ .@"0" = 1 } } },
    };
    var pkg: types.MovePackage = .{ .id = oid(9), .version = .{ .@"0" = 1 }, .module_map = .{ .entries = &mm }, .type_origin_table = &.{}, .linkage_table = .{ .entries = &lt } };
    const good = try bcs.encodeAlloc(types.MovePackage, a, &pkg);
    try testing.expect(try publishedPackagesMatch(a, &pt, &.{good}));
    // nothing written for a declared publish, or an extra package
    try testing.expect(!try publishedPackagesMatch(a, &pt, &.{}));
    try testing.expect(!try publishedPackagesMatch(a, &pt, &.{ good, good }));
    // a module count or a linkage that differs from the declaration
    pkg.module_map = .{ .entries = mm[0..1] };
    try testing.expect(!try publishedPackagesMatch(a, &pt, &.{try bcs.encodeAlloc(types.MovePackage, a, &pkg)}));
    pkg.module_map = .{ .entries = &mm };
    pkg.linkage_table = .{ .entries = lt[0..1] };
    try testing.expect(!try publishedPackagesMatch(a, &pt, &.{try bcs.encodeAlloc(types.MovePackage, a, &pkg)}));
    // no Publish/Upgrade and nothing written
    const none: types.ProgrammableTransaction = .{ .inputs = &.{}, .commands = &.{} };
    try testing.expect(try publishedPackagesMatch(a, &none, &.{}));
}
