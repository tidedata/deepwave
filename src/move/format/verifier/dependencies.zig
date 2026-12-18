//! Linking packages against their dependencies: move-vm-runtime
//! validation/verification/linkage.rs `verify_linkage_and_cyclic_checks_for_publication` over a
//! published package's own modules, and the parts of `verify_linkage_and_cyclic_checks` (a whole
//! linkage, execution version 5: exec ptb/pkgs.zig `verifyLinkage`), with move-bytecode-verifier
//! dependencies.rs `verify_module` and cyclic_dependencies.rs `verify_module`. It runs after every
//! module passed the bytecode verifier.
//!
//! Every failure is a Verification status (MISSING_DEPENDENCY, LOOKUP_FAILED, TYPE_MISMATCH,
//! CYCLIC_MODULE_DEPENDENCY), which the adapter reports as VMVerificationOrDeserializationError,
//! so the first failing code is all a caller needs.
//!
//! Not ported: before execution version 5, the dependency packages' own re-check (stored packages
//! link under the linkage the publish computed, which never downgrades them); and
//! `verify_all_script_visibility_usage` (modules below binary version 5, which the publish binary
//! config does not deserialize).
const std = @import("std");
const ff = @import("../file_format.zig");

const Allocator = std.mem.Allocator;
const CompiledModule = ff.CompiledModule;
const StatusCode = ff.StatusCode;
const Token = ff.Token;

/// Modules by runtime (original) address and name: the package's own modules and those of
/// every package in its linkage.
pub const Resolver = struct {
    ctx: *const anyopaque,
    /// null: no package at `addr` in the linkage, or no such module in it (MISSING_DEPENDENCY).
    find: *const fn (ctx: *const anyopaque, addr: *const [32]u8, name: []const u8) ?*const CompiledModule,

    fn get(r: Resolver, addr: *const [32]u8, name: []const u8) ?*const CompiledModule {
        return r.find(r.ctx, addr, name);
    }
};

fn handleAddr(m: *const CompiledModule, h: ff.ModuleHandle) *const [32]u8 {
    return &m.address_identifiers[h.address];
}

fn handleName(m: *const CompiledModule, h: ff.ModuleHandle) []const u8 {
    return m.identifiers[h.name];
}

/// `pkg`: the package's modules sorted by name (one address). Null when it links. `any_cycle`
/// is the cycle search of execution version 5 (`verifyAcyclic`); off, a cycle counts only when
/// it passes through the module a traversal starts from.
pub fn verifyPackage(arena: Allocator, pkg: []const *const CompiledModule, r: Resolver, any_cycle: bool) Allocator.Error!?StatusCode {
    // verify_package_valid_linkage
    var decls: Declarations = .{ .arena = arena };
    for (pkg) |m| if (try verifyModule(&decls, m, r, null)) |code| return code;
    if (any_cycle) return verifyAcyclic(arena, pkg, r);
    // verify_package_no_cyclic_relationships: the largest module id first; every module a
    // traversal visits is not traversed from again
    const done = try arena.alloc(bool, pkg.len);
    @memset(done, false);
    var i = pkg.len;
    while (i > 0) {
        i -= 1;
        if (done[i]) continue;
        done[i] = true;
        var visited: std.StringHashMapUnmanaged(void) = .empty;
        if (try cyclic(arena, pkg[i], r, &visited)) |code| return code;
        var it = visited.keyIterator();
        while (it.next()) |k| for (pkg, 0..) |m, j| {
            if (std.mem.eql(u8, k.*[0..32], m.selfAddress()) and std.mem.eql(u8, k.*[32..], m.selfName())) done[j] = true;
        };
    }
    return null;
}

/// cyclic_dependencies.rs `verify_module_impl` of execution version 5 from each of `mods`: a
/// module reached while it is still being visited is CYCLIC_MODULE_DEPENDENCY, and a module
/// proved acyclic is not visited again (linkage.rs `acyclic_modules`).
pub fn verifyAcyclic(arena: Allocator, mods: []const *const CompiledModule, r: Resolver) Allocator.Error!?StatusCode {
    const Frame = struct { m: *const CompiledModule, next: usize = 0 };
    // true: being visited; false: acyclic
    var visiting: std.AutoHashMapUnmanaged(*const CompiledModule, bool) = .empty;
    var stack: std.ArrayList(Frame) = .empty;
    for (mods) |root| {
        if (visiting.contains(root)) continue;
        try visiting.put(arena, root, true);
        try stack.append(arena, .{ .m = root });
        while (stack.items.len > 0) {
            const f = &stack.items[stack.items.len - 1];
            const m = f.m;
            if (f.next == m.module_handles.len) {
                visiting.getPtr(m).?.* = false;
                _ = stack.pop();
                continue;
            }
            const hi = f.next;
            f.next += 1;
            if (hi == m.self_module_handle_idx) continue;
            const h = m.module_handles[hi];
            const dep = r.get(handleAddr(m, h), handleName(m, h)) orelse return .MISSING_DEPENDENCY;
            const gop = try visiting.getOrPut(arena, dep);
            if (gop.found_existing) {
                if (gop.value_ptr.*) return .CYCLIC_MODULE_DEPENDENCY;
                continue;
            }
            gop.value_ptr.* = true;
            try stack.append(arena, .{ .m = dep });
        }
    }
    return null;
}

/// cyclic_dependencies.rs `verify_module_impl` before execution version 5: depth-first from each
/// immediate dependency; reaching `m` again is CYCLIC_MODULE_DEPENDENCY.
fn cyclic(arena: Allocator, m: *const CompiledModule, r: Resolver, visited: *std.StringHashMapUnmanaged(void)) Allocator.Error!?StatusCode {
    for (m.module_handles, 0..) |h, hi| {
        if (hi == m.self_module_handle_idx) continue;
        switch (try detect(arena, m, handleAddr(m, h), handleName(m, h), r, visited)) {
            .no => {},
            .cycle => return .CYCLIC_MODULE_DEPENDENCY,
            .missing => return .MISSING_DEPENDENCY,
        }
    }
    return null;
}

fn detect(arena: Allocator, target: *const CompiledModule, addr: *const [32]u8, name: []const u8, r: Resolver, visited: *std.StringHashMapUnmanaged(void)) Allocator.Error!enum { no, cycle, missing } {
    if (std.mem.eql(u8, addr, target.selfAddress()) and std.mem.eql(u8, name, target.selfName())) return .cycle;
    const key = try std.mem.concat(arena, u8, &.{ addr, name });
    if ((try visited.getOrPut(arena, key)).found_existing) return .no;
    const cur = r.get(addr, name) orelse return .missing;
    for (cur.module_handles, 0..) |h, hi| {
        if (hi == cur.self_module_handle_idx) continue;
        switch (try detect(arena, target, handleAddr(cur, h), handleName(cur, h), r, visited)) {
            .no => {},
            else => |x| return x,
        }
    }
    return .no;
}

/// linkage.rs `verify_module_dependencies` then dependencies.rs `verify_module`. With `from`,
/// only what `m` imports from the package at that (original) address.
pub fn verifyModule(decls: *Declarations, m: *const CompiledModule, r: Resolver, from: ?*const [32]u8) Allocator.Error!?StatusCode {
    const self_idx = m.self_module_handle_idx;
    // every immediate dependency resolves (verify_imported_modules is then implied)
    for (m.module_handles, 0..) |h, hi| {
        if (hi == self_idx or !isFrom(m, h, from)) continue;
        _ = r.get(handleAddr(m, h), handleName(m, h)) orelse return .MISSING_DEPENDENCY;
    }
    // verify_imported_structs
    for (m.datatype_handles) |dh| {
        if (dh.module == self_idx) continue;
        const mh = m.module_handles[dh.module];
        if (!isFrom(m, mh, from)) continue;
        const owner = r.get(handleAddr(m, mh), handleName(m, mh)).?;
        const def = (try decls.of(owner)).types.get(m.identifiers[dh.name]) orelse return .LOOKUP_FAILED;
        if (!dh.abilities.isSubset(def.abilities)) return .TYPE_MISMATCH;
        if (dh.type_parameters.len != def.type_parameters.len) return .TYPE_MISMATCH;
        for (dh.type_parameters, def.type_parameters) |l, d| {
            if (l.is_phantom and !d.is_phantom) return .TYPE_MISMATCH;
            if (!d.constraints.isSubset(l.constraints)) return .TYPE_MISMATCH;
        }
    }
    // verify_imported_functions
    for (m.function_handles) |fh| {
        if (fh.module == self_idx) continue;
        const mh = m.module_handles[fh.module];
        if (!isFrom(m, mh, from)) continue;
        const owner = r.get(handleAddr(m, mh), handleName(m, mh)).?;
        const def = callable(try decls.of(owner), owner, m, m.identifiers[fh.name]) orelse return .LOOKUP_FAILED;
        if (fh.type_parameters.len != def.type_parameters.len) return .TYPE_MISMATCH;
        for (fh.type_parameters, def.type_parameters) |l, d| {
            if (!d.isSubset(l)) return .TYPE_MISMATCH;
        }
        if (!sameSignature(m, m.signatures[fh.parameters], owner, owner.signatures[def.parameters])) return .TYPE_MISMATCH;
        if (!sameSignature(m, m.signatures[fh.return_], owner, owner.signatures[def.return_])) return .TYPE_MISMATCH;
    }
    return null;
}

fn isFrom(m: *const CompiledModule, h: ff.ModuleHandle, from: ?*const [32]u8) bool {
    return if (from) |addr| std.mem.eql(u8, handleAddr(m, h), addr) else true;
}

/// dependencies.rs `IndexedModule` of each module imported from, for one verification: what it
/// declares by name, so a lookup does not scan its definitions.
pub const Declarations = struct {
    arena: Allocator,
    modules: std.AutoHashMapUnmanaged(*const CompiledModule, *Module) = .empty,

    const Module = struct {
        /// `datatype_name_to_handle_map`: the structs and enums it defines (enums win a name
        /// clash, as the map's later insert).
        types: std.StringHashMapUnmanaged(*const ff.DatatypeHandle) = .empty,
        /// `function_info_map` (the last definition of a name).
        functions: std.StringHashMapUnmanaged(*const ff.FunctionDefinition) = .empty,
        /// The last module asked about, and whether it is one of the friends.
        caller: ?*const CompiledModule = null,
        friend: bool = false,
    };

    fn of(d: *Declarations, m: *const CompiledModule) Allocator.Error!*Module {
        if (d.modules.get(m)) |x| return x;
        const x = try d.arena.create(Module);
        x.* = .{};
        try x.types.ensureTotalCapacity(d.arena, @intCast(m.struct_defs.len + m.enum_defs.len));
        for (m.struct_defs) |sd| {
            const h = &m.datatype_handles[sd.struct_handle];
            x.types.putAssumeCapacity(m.identifiers[h.name], h);
        }
        for (m.enum_defs) |ed| {
            const h = &m.datatype_handles[ed.enum_handle];
            x.types.putAssumeCapacity(m.identifiers[h.name], h);
        }
        try x.functions.ensureTotalCapacity(d.arena, @intCast(m.function_defs.len));
        for (m.function_defs) |*fd| x.functions.putAssumeCapacity(m.identifiers[m.function_handles[fd.function].name], fd);
        try d.modules.put(d.arena, m, x);
        return x;
    }
};

/// `callable_function_info`: the owner's function `name`, if `caller` may call it (public, or
/// friend and `caller` is one of the owner's friends).
fn callable(decl: *Declarations.Module, owner: *const CompiledModule, caller: *const CompiledModule, name: []const u8) ?*const ff.FunctionHandle {
    const fd = decl.functions.get(name) orelse return null;
    switch (fd.visibility) {
        .Public => {},
        .Private => return null,
        .Friend => {
            if (decl.caller != caller) {
                decl.caller = caller;
                decl.friend = for (owner.friend_decls) |f| {
                    if (std.mem.eql(u8, handleAddr(owner, f), caller.selfAddress()) and std.mem.eql(u8, handleName(owner, f), caller.selfName())) break true;
                } else false;
            }
            if (!decl.friend) return null;
        },
    }
    return &owner.function_handles[fd.function];
}

/// `compare_cross_module_signatures`: same length, each pair `compare_types`.
fn sameSignature(hm: *const CompiledModule, hs: []const Token, dm: *const CompiledModule, ds: []const Token) bool {
    if (hs.len != ds.len) return false;
    for (hs, ds) |a, b| if (!sameType(hm, a, dm, b)) return false;
    return true;
}

/// `compare_types` over two preorder tokens: the same shape node by node, datatypes naming the
/// same module id and name, type parameters the same index.
fn sameType(hm: *const CompiledModule, a: Token, dm: *const CompiledModule, b: Token) bool {
    if (a.len != b.len) return false;
    for (a, b) |x, y| {
        if (x.tag != y.tag) return false;
        switch (x.tag) {
            .TypeParameter => if (x.idx != y.idx) return false,
            .DatatypeInstantiation, .Datatype => {
                if (x.arity != y.arity) return false;
                const xh = hm.datatype_handles[x.idx];
                const yh = dm.datatype_handles[y.idx];
                const xm = hm.module_handles[xh.module];
                const ym = dm.module_handles[yh.module];
                if (!std.mem.eql(u8, handleAddr(hm, xm), handleAddr(dm, ym))) return false;
                if (!std.mem.eql(u8, handleName(hm, xm), handleName(dm, ym))) return false;
                if (!std.mem.eql(u8, hm.identifiers[xh.name], dm.identifiers[yh.name])) return false;
            },
            else => {},
        }
    }
    return true;
}

test "sameType: shapes, datatype names and type parameters" {
    const t = std.testing;
    const addr: [32]u8 = @splat(0);
    const m: CompiledModule = .{
        .version = 7,
        .module_handles = &.{.{ .address = 0, .name = 0 }},
        .datatype_handles = &.{ .{ .module = 0, .name = 1, .abilities = .EMPTY, .type_parameters = &.{} }, .{ .module = 0, .name = 2, .abilities = .EMPTY, .type_parameters = &.{} } },
        .identifiers = &.{ "m", "A", "B" },
        .address_identifiers = &.{addr},
    };
    const va: []const ff.Node = &.{ .{ .tag = .Vector }, .{ .tag = .Datatype, .idx = 0 } };
    const vb: []const ff.Node = &.{ .{ .tag = .Vector }, .{ .tag = .Datatype, .idx = 1 } };
    const p0: []const ff.Node = &.{.{ .tag = .TypeParameter, .idx = 0 }};
    const p1: []const ff.Node = &.{.{ .tag = .TypeParameter, .idx = 1 }};
    try t.expect(sameType(&m, va, &m, va));
    try t.expect(!sameType(&m, va, &m, vb));
    try t.expect(!sameType(&m, p0, &m, p1));
    try t.expect(!sameType(&m, p0, &m, va));
}

test "cycles away from the traversal root: refused from execution version 5 on" {
    const t = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const addr: [32]u8 = @splat(0);
    const mod = struct {
        /// Module `names[0]` importing the modules `names[1..]`.
        fn f(a: Allocator, names: []const []const u8) !*const CompiledModule {
            const handles = try a.alloc(ff.ModuleHandle, names.len);
            for (handles, 0..) |*h, i| h.* = .{ .address = 0, .name = @intCast(i) };
            const m = try a.create(CompiledModule);
            m.* = .{ .version = 7, .module_handles = handles, .identifiers = names, .address_identifiers = &.{addr} };
            return m;
        }
    }.f;
    const Set = struct {
        mods: []const *const CompiledModule,
        fn find(ctx: *const anyopaque, _: *const [32]u8, name: []const u8) ?*const CompiledModule {
            const s: *const @This() = @ptrCast(@alignCast(ctx));
            for (s.mods) |m| if (std.mem.eql(u8, m.selfName(), name)) return m;
            return null;
        }
    };
    const run = struct {
        fn f(a: Allocator, mods: []const *const CompiledModule, any: bool) !?StatusCode {
            const set: Set = .{ .mods = mods };
            return verifyPackage(a, mods, .{ .ctx = &set, .find = Set.find }, any);
        }
    }.f;
    // cyclic_dependencies.rs version 4 compares the cursor with the module it started from;
    // version 5: `if visiting.contains(&dep) { return Err(partial_vm_error!(CYCLIC_MODULE_DEPENDENCY)) }`
    const reached = [_]*const CompiledModule{ try mod(arena, &.{ "a", "b" }), try mod(arena, &.{ "b", "a" }), try mod(arena, &.{ "c", "a" }) };
    try t.expectEqual(@as(?StatusCode, null), try run(arena, &reached, false));
    try t.expectEqual(@as(?StatusCode, .CYCLIC_MODULE_DEPENDENCY), try run(arena, &reached, true));
    for ([_]bool{ false, true }) |any| try t.expectEqual(@as(?StatusCode, .CYCLIC_MODULE_DEPENDENCY), try run(arena, reached[0..2], any));
    const diamond = [_]*const CompiledModule{ try mod(arena, &.{"a"}), try mod(arena, &.{ "b", "a" }), try mod(arena, &.{ "c", "a" }), try mod(arena, &.{ "d", "b", "c", "a" }) };
    for ([_]bool{ false, true }) |any| try t.expectEqual(@as(?StatusCode, null), try run(arena, &diamond, any));
    const open = [_]*const CompiledModule{try mod(arena, &.{ "a", "nope" })};
    for ([_]bool{ false, true }) |any| try t.expectEqual(@as(?StatusCode, .MISSING_DEPENDENCY), try run(arena, &open, any));
}

test "imported functions: public, or friend of the calling module, by the owner's last definition" {
    const t = std.testing;
    var arena_state: std.heap.ArenaAllocator = .init(t.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const addrs = [_][32]u8{ @splat(1), @splat(2) };
    const fh = struct {
        fn f(module: u16, name: u16) ff.FunctionHandle {
            return .{ .module = module, .name = name, .parameters = 0, .return_ = 0, .type_parameters = &.{} };
        }
    }.f;
    const fd = struct {
        fn f(function: u16, visibility: ff.Visibility) ff.FunctionDefinition {
            return .{ .function = function, .visibility = visibility, .is_entry = false, .acquires = &.{}, .code = null };
        }
    }.f;
    const none = [_][]const Token{&.{}};
    const names = [_][]const u8{ "o", "a", "b", "pub", "fri", "pri", "T" };
    const owner: CompiledModule = .{
        .version = 7,
        .module_handles = &.{.{ .address = 0, .name = 0 }},
        .identifiers = &names,
        .address_identifiers = &addrs,
        .signatures = &none,
        .function_handles = &.{ fh(0, 3), fh(0, 4), fh(0, 5) },
        .function_defs = &.{ fd(0, .Public), fd(1, .Friend), fd(2, .Private) },
        .friend_decls = &.{.{ .address = 0, .name = 1 }},
    };
    const find = struct {
        fn f(ctx: *const anyopaque, addr: *const [32]u8, name: []const u8) ?*const CompiledModule {
            const o: *const CompiledModule = @ptrCast(@alignCast(ctx));
            return if (addr[0] == 1 and std.mem.eql(u8, name, "o")) o else null;
        }
    }.f;
    const r: Resolver = .{ .ctx = &owner, .find = find };
    const caller = struct {
        fn f(a: Allocator, addr: u16, self: u16, calls: []const u16) !*const CompiledModule {
            const hs = try a.alloc(ff.FunctionHandle, calls.len);
            for (calls, hs) |c, *h| h.* = fh(1, c);
            const m = try a.create(CompiledModule);
            m.* = .{ .version = 7, .module_handles = try a.dupe(ff.ModuleHandle, &.{ .{ .address = addr, .name = self }, .{ .address = 0, .name = 0 } }), .identifiers = &names, .address_identifiers = &addrs, .signatures = &none, .function_handles = hs };
            return m;
        }
    }.f;
    // `callable_function_info`: `Visibility::Public => true, Visibility::Friend =>
    // self.friend_module_ids.contains(calling_module), Visibility::Private => false`
    const cases = [_]struct { addr: u16, self: u16, calls: []const u16, want: ?StatusCode }{
        .{ .addr = 0, .self = 1, .calls = &.{ 3, 4, 4 }, .want = null },
        .{ .addr = 0, .self = 2, .calls = &.{ 3, 4 }, .want = .LOOKUP_FAILED },
        .{ .addr = 0, .self = 1, .calls = &.{4}, .want = null },
        .{ .addr = 1, .self = 1, .calls = &.{4}, .want = .LOOKUP_FAILED }, // `a` of another package
        .{ .addr = 1, .self = 1, .calls = &.{3}, .want = null },
        .{ .addr = 0, .self = 1, .calls = &.{5}, .want = .LOOKUP_FAILED },
        .{ .addr = 0, .self = 1, .calls = &.{6}, .want = .LOOKUP_FAILED }, // not defined
    };
    var decls: Declarations = .{ .arena = arena };
    for (cases) |c| {
        const m = try caller(arena, c.addr, c.self, c.calls);
        try t.expectEqual(c.want, try verifyModule(&decls, m, r, null));
        try t.expectEqual(c.want, try verifyModule(&decls, m, r, &addrs[0]));
        // nothing of it is imported from the other address
        try t.expectEqual(@as(?StatusCode, null), try verifyModule(&decls, m, r, &addrs[1]));
    }
}
