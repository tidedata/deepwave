//! Test of serve's `movelayout.Meter` against sui-package-resolver 1.86.1, over the system packages
//! of natives/framework.bin (here because serve does not import natives).
const std = @import("std");
const types = @import("types");
const natives = @import("natives");
const serve = @import("serve");
const movelayout = serve.movelayout;
const resolve = @import("resolve.zig");

const System = struct {
    objects: []const [2][]const u8,

    fn get(ctx: *const anyopaque, id: *const [32]u8) ?[]const u8 {
        const s: *const System = @ptrCast(@alignCast(ctx));
        for (s.objects) |o| if (std.mem.eql(u8, o[0], id)) return o[1];
        return null;
    }
};

test "layout limits: the depth, type nodes, argument depth and work of sui-package-resolver 1.86.1" {
    // tools/truth/rpc-misc layout-limits
    const vectors = @embedFile("vectors/layout-limits-1.86.1.txt");
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const al = arena.allocator();

    const v = natives.framework.snapshot(try natives.framework.load(al), 146).?;
    const objects = try al.alloc([2][]const u8, v.packages.len);
    for (v.packages, objects) |*p, *o| o.* = .{ try al.dupe(u8, &p.id), try natives.framework.packageObjectBcs(al, p, 1, &@splat(0)) };
    const sys: System = .{ .objects = objects };
    // one resolver for every type, as one request has; only its limits change
    var r = movelayout.Resolver.init(al, .{ .ctx = &sys, .get = System.get });

    const max = std.math.maxInt(u64);
    const off: movelayout.RpcLimits = .{ .max_type_argument_depth = max, .max_type_argument_width = max, .max_type_nodes = max, .max_move_value_depth = max, .max_type_resolution_work = max };
    var n: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, vectors, '\n');
    while (lines.next()) |line| : (n += 1) {
        errdefer std.debug.print("{s}\n", .{line});
        var cols = std.mem.splitScalar(u8, line, '\t');
        const tag = (try resolve.parseTypeTag(al, cols.next().?)).?;
        const outcome = cols.next().?;
        r.limits = .{};
        try std.testing.expectEqual(std.mem.eql(u8, outcome, "ok"), (try r.typeLayout(&tag)) != null);
        r.limits = off;
        if (std.mem.eql(u8, outcome, "err")) {
            try std.testing.expect((try r.typeLayout(&tag)) == null);
            continue;
        }
        var m: movelayout.Meter = .{ .r = &r, .lim = off };
        _ = try m.measure(&tag);
        const work = try std.fmt.parseInt(u64, cols.next().?, 10);
        try std.testing.expectEqual(work, m.work);
        // each limit at the smallest value that resolves, and one below it
        inline for (.{ "max_type_resolution_work", "max_move_value_depth", "max_type_nodes", "max_type_argument_depth" }) |name| {
            const least = if (comptime std.mem.eql(u8, name, "max_type_resolution_work")) work else try std.fmt.parseInt(u64, cols.next().?, 10);
            var at: movelayout.Meter = .{ .r = &r, .lim = off };
            @field(at.lim, name) = least;
            _ = try at.measure(&tag);
            if (least > 0) {
                var below: movelayout.Meter = .{ .r = &r, .lim = off };
                @field(below.lim, name) = least - 1;
                try std.testing.expectError(error.Limit, below.measure(&tag));
            }
        }
    }
    try std.testing.expect(n > 150);
}
