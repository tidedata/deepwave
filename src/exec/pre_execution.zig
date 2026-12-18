//! sui-types gas/pre_execution.rs: the MIST a programmable transaction owes before its commands
//! run. Execution settles it first (`charge_pre_execution`), signing checks that the gas budget
//! covers it on top of the minimum budget (`check_pre_execution_charge`).
const std = @import("std");
const protocol = @import("protocol");
const types = @import("types");

/// `pre_execution::charge`.
pub fn charge(kind: *const types.TransactionKind, cfg: *const protocol.ProtocolConfig) u64 {
    const pt = switch (kind.*) {
        .ProgrammableTransaction => |*p| p,
        else => return 0,
    };
    return publishUpgradeCharge(pt, cfg) +| mutableSystemObjectInputCharge(pt, cfg);
}

fn publishUpgradeCharge(pt: *const types.ProgrammableTransaction, cfg: *const protocol.ProtocolConfig) u64 {
    if (!cfg.feature_flags.package_publish_charge) return 0;
    const fixed = cfg.package_publish_charge_fixed orelse 0;
    const per_module = cfg.package_publish_charge_per_module orelse 0;
    const per_dependency = cfg.package_publish_charge_per_dependency orelse 0;
    var total: u64 = 0;
    for (pt.commands) |*c| switch (c.*) {
        inline .Publish, .Upgrade => |*x| {
            total +|= fixed +| @as(u64, x[0].len) *| per_module +| @as(u64, x[1].len) *| per_dependency;
        },
        else => {},
    };
    return total;
}

/// Each exclusively accessed shared input (`is_accessed_exclusively`) of a listed object.
fn mutableSystemObjectInputCharge(pt: *const types.ProgrammableTransaction, cfg: *const protocol.ProtocolConfig) u64 {
    const ids = cfg.mutable_system_object_input_charge_ids orelse return 0;
    const each = cfg.mutable_system_object_input_charge orelse return 0;
    var total: u64 = 0;
    for (pt.inputs) |*a| switch (a.*) {
        .Object => |*o| switch (o.*) {
            .SharedObject => |*s| if (s.mutability == .Mutable) {
                for (ids) |*id| if (std.mem.eql(u8, &id.b, &s.id.@"0".@"0")) {
                    total +|= each;
                    break;
                };
            },
            else => {},
        },
        else => {},
    };
    return total;
}

// ---- tests: sui-types unit_tests/pre_execution_charge_tests.rs at the latest version's values

const testing = std.testing;

fn testInput(last: u8, mutability: types.SharedObjectMutability) types.CallArg {
    var id: [32]u8 = @splat(0);
    id[31] = last;
    return .{ .Object = .{ .SharedObject = .{ .id = .{ .@"0" = .{ .@"0" = id } }, .initial_shared_version = .{ .@"0" = 1 }, .mutability = mutability } } };
}

fn testKind(ins: []const types.CallArg, commands: []const types.Command) types.TransactionKind {
    return .{ .ProgrammableTransaction = .{ .inputs = ins, .commands = commands } };
}

const one_empty_module: types.Command = .{ .Publish = .{ &.{&.{}}, &.{} } };

test "charges configured exclusive mutable system object inputs" {
    const kind = testKind(&.{ testInput(0xcf, .Mutable), testInput(0x06, .Immutable) }, &.{});
    for ([_]struct { u64, u64 }{ .{ 145, 0 }, .{ 146, 250_000_000 }, .{ 147, 250_000_000 } }) |c|
        try testing.expectEqual(c[1], charge(&kind, try protocol.get(c[0], .mainnet)));
    // the accumulator-era list: 0xfa is charged too, a listed object read only is not
    const both = testKind(&.{ testInput(0xfa, .Mutable), testInput(0xcf, .Mutable), testInput(0x05, .Mutable) }, &.{});
    try testing.expectEqual(@as(u64, 500_000_000), charge(&both, try protocol.get(147, .mainnet)));
    const read = testKind(&.{testInput(0xcf, .Immutable)}, &.{});
    try testing.expectEqual(@as(u64, 0), charge(&read, try protocol.get(147, .mainnet)));
}

test "does not charge configured non-exclusive system object inputs" {
    const kind = testKind(&.{testInput(0xcf, .NonExclusiveWrite)}, &.{});
    try testing.expectEqual(@as(u64, 0), charge(&kind, try protocol.get(147, .mainnet)));
}

test "adds the mutable system object input charge to the publish charge" {
    const cfg = try protocol.get(147, .mainnet);
    const kind = testKind(&.{testInput(0xcf, .Mutable)}, &.{one_empty_module});
    try testing.expectEqual(cfg.mutable_system_object_input_charge.? + cfg.package_publish_charge_fixed.? + cfg.package_publish_charge_per_module.?, charge(&kind, cfg));
}

test "does not charge when the mutable system object input charge is disabled" {
    var cfg = (try protocol.get(147, .mainnet)).*;
    const kind = testKind(&.{testInput(0xcf, .Mutable)}, &.{});
    cfg.mutable_system_object_input_charge = null;
    try testing.expectEqual(@as(u64, 0), charge(&kind, &cfg));
}
