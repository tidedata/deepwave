//! Annotated Move type layouts. RPC rendering (`json`, `display`) takes the limits of
//! sui-package-resolver (`SyncResolver::type_layout` with render.rs `resolver_limits`, see
//! `Meter`). The validator API and the node's own walks use `SyncResolver::new`, without limits
//! (`Resolver.initUnlimited`).
//!
//! Rust links a type from the packages its tag names. A datatype's fields and their types never
//! change across compatible upgrades, and neither does its defining id, so any package
//! version that contains the datatype gives the same layout. This resolver therefore loads:
//! the struct tag's own address (a defining id, so that version holds the type), and for a
//! datatype handle inside a module either the module's own package or the version its linkage
//! table names (the version it was compiled against, which holds the type). Framework packages
//! not listed in a linkage table are loaded at their own address.
//!
//! Failures where Rust's resolver errors (package or type missing, limits) give `null`.
const std = @import("std");
const Allocator = std.mem.Allocator;
const bcs = @import("bcs");
const types = @import("types");
const mf = @import("move_format");
const ff = mf.file_format;

pub const Layout = union(enum) {
    bool,
    u8,
    u16,
    u32,
    u64,
    u128,
    u256,
    address,
    signer,
    vector: *const Layout,
    @"struct": *const Struct,
    @"enum": *const Enum,
};

/// `MoveStructLayout`: `type_` carries defining ids, as the VM's annotated layout does.
pub const Struct = struct { type_: types.StructTag, fields: []const Field };
pub const Field = struct { name: []const u8, layout: Layout };
/// `MoveEnumLayout`: variants in tag order (`variants[i].tag == i`).
pub const Enum = struct { type_: types.StructTag, variants: []const Variant };
pub const Variant = struct { name: []const u8, tag: u16, fields: []const Field };

/// sui-package-resolver `Limits` as render.rs `resolver_limits` fills them: the largest value of
/// any protocol version, and `DEFAULT_MAX_TYPE_RESOLUTION_WORK`.
pub const RpcLimits = struct {
    max_type_argument_depth: u64 = 16,
    max_type_argument_width: u64 = 32, // max_generic_instantiation_length
    max_type_nodes: u64 = 256,
    max_move_value_depth: u64 = 128,
    max_type_resolution_work: u64 = 10_000,
};

/// Where package objects come from: BCS(Object) of the package stored at `id`, or null.
pub const PackageSource = struct {
    ctx: *const anyopaque,
    get: *const fn (ctx: *const anyopaque, id: *const [32]u8) ?[]const u8,
};

/// The package at `id` among a response's own objects (raw BCS(Object)), as render.rs
/// `RenderPackageStore` takes it with `ObjectSet::get_latest`: a system package upgraded in place
/// is there at both versions, and the highest one wins.
pub fn latestPackage(objects: []const []const u8, id: *const [32]u8) ?[]const u8 {
    var best: ?[]const u8 = null;
    var best_version: u64 = 0;
    for (objects) |raw| {
        // BCS Object: data enum tag 1 = Package, then its id and its version
        if (raw.len < 41 or raw[0] != 1 or !std.mem.eql(u8, raw[1..33], id)) continue;
        const version = std.mem.readInt(u64, raw[33..41], .little);
        if (best != null and version < best_version) continue;
        best = raw;
        best_version = version;
    }
    return best;
}

pub const Error = Allocator.Error;

const LinkEntry = struct { original: [32]u8, upgraded: [32]u8 };
const Origin = struct { module: []const u8, name: []const u8, package: [32]u8 };

const Pkg = struct {
    id: [32]u8,
    modules: []const struct { name: []const u8, bytes: []const u8 },
    origins: []const Origin,
    linkage: []const LinkEntry,
    parsed: std.StringHashMapUnmanaged(?*const ff.CompiledModule) = .empty,
};

/// One resolver per request (single thread); packages and modules parse once per resolver.
pub const Resolver = struct {
    arena: Allocator,
    src: PackageSource,
    limits: ?RpcLimits = .{},
    pkgs: std.AutoHashMapUnmanaged([32]u8, ?*Pkg) = .empty,
    /// RPC layouts by BCS(StructTag): a response holds many values of few types.
    layouts: std.StringHashMapUnmanaged(?Layout) = .empty,

    pub fn init(arena: Allocator, src: PackageSource) Resolver {
        return .{ .arena = arena, .src = src };
    }

    /// Layouts of stored objects of any size.
    pub fn initUnlimited(arena: Allocator, src: PackageSource) Resolver {
        return .{ .arena = arena, .src = src, .limits = null };
    }

    fn package(r: *Resolver, id: *const [32]u8) Error!?*Pkg {
        if (r.pkgs.get(id.*)) |p| return p;
        const p = try r.loadPackage(id);
        try r.pkgs.put(r.arena, id.*, p);
        return p;
    }

    fn loadPackage(r: *Resolver, id: *const [32]u8) Error!?*Pkg {
        const raw = r.src.get(r.src.ctx, id) orelse return null;
        const obj = bcs.decode(types.Object, r.arena, raw) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        const mp = switch (obj.data) {
            .Package => |p| p,
            .Move => return null,
        };
        const p = try r.arena.create(Pkg);
        const mods = try r.arena.alloc(@typeInfo(@TypeOf(p.modules)).pointer.child, mp.module_map.entries.len);
        for (mp.module_map.entries, mods) |e, *m| m.* = .{ .name = e.key.@"0", .bytes = e.value };
        const origins = try r.arena.alloc(Origin, mp.type_origin_table.len);
        for (mp.type_origin_table, origins) |t, *o| o.* = .{ .module = t.module_name.@"0", .name = t.datatype_name.@"0", .package = t.package.@"0".@"0" };
        const links = try r.arena.alloc(LinkEntry, mp.linkage_table.entries.len);
        for (mp.linkage_table.entries, links) |e, *l| l.* = .{ .original = e.key.@"0".@"0", .upgraded = e.value.upgraded_id.@"0".@"0" };
        p.* = .{ .id = id.*, .modules = mods, .origins = origins, .linkage = links };
        return p;
    }

    fn module(r: *Resolver, p: *Pkg, name: []const u8) Error!?*const ff.CompiledModule {
        if (p.parsed.get(name)) |m| return m;
        var found: ?*const ff.CompiledModule = null;
        for (p.modules) |m| if (std.mem.eql(u8, m.name, name)) {
            const cfg: mf.BinaryConfig = .{};
            switch (try mf.deserialize(r.arena, m.bytes, &cfg)) {
                .ok => |cm| {
                    const c = try r.arena.create(ff.CompiledModule);
                    c.* = cm;
                    found = c;
                },
                .err => {},
            }
            break;
        };
        try p.parsed.put(r.arena, name, found);
        return found;
    }

    /// Layout of `tag` (the object or event type). Null where Rust's resolver fails.
    pub fn structLayout(r: *Resolver, tag: *const types.StructTag) Error!?Layout {
        const t: types.TypeTag = .{ .@"struct" = tag.* };
        if (r.limits == null) return r.resolve(&t);
        const key = bcs.encodeAlloc(types.StructTag, r.arena, tag) catch return error.OutOfMemory;
        if (r.layouts.get(key)) |l| return l;
        const l = try r.resolve(&t);
        try r.layouts.put(r.arena, key, l);
        return l;
    }

    /// Layout of any type tag (primitives included).
    pub fn typeLayout(r: *Resolver, tag: *const types.TypeTag) Error!?Layout {
        return r.resolve(tag);
    }

    fn resolve(r: *Resolver, tag: *const types.TypeTag) Error!?Layout {
        return r.resolveLimited(tag) catch |e| switch (e) {
            error.Limit, error.Unresolved => null,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    fn resolveLimited(r: *Resolver, tag: *const types.TypeTag) LayoutError!?Layout {
        if (r.limits) |lim| {
            var m: Meter = .{ .r = r, .lim = lim };
            _ = try m.measure(tag);
        }
        const t = (try r.fromTag(tag)) orelse return null;
        var z: TypeSize = .{};
        return try r.layoutOf(t, &z);
    }

    // ---- resolved types ----

    const Datatype = struct {
        pkg: *Pkg,
        cm: *const ff.CompiledModule,
        module: []const u8,
        name: []const u8,
        is_enum: bool,
        def: u16,
        args: []const *const RType,
    };

    const RType = union(enum) {
        bool,
        u8,
        u16,
        u32,
        u64,
        u128,
        u256,
        address,
        signer,
        vector: *const RType,
        datatype: Datatype,
    };

    fn fromTag(r: *Resolver, tag: *const types.TypeTag) Error!?*const RType {
        const out = try r.arena.create(RType);
        out.* = switch (tag.*) {
            .bool => .bool,
            .u8 => .u8,
            .u16 => .u16,
            .u32 => .u32,
            .u64 => .u64,
            .u128 => .u128,
            .u256 => .u256,
            .address => .address,
            .signer => .signer,
            .vector => |e| .{ .vector = (try r.fromTag(e)) orelse return null },
            .@"struct" => |*s| blk: {
                const args = try r.arena.alloc(*const RType, s.type_args.len);
                for (s.type_args, args) |*a, *o| o.* = (try r.fromTag(a)) orelse return null;
                break :blk .{ .datatype = (try r.datatypeAt(&s.address.@"0", s.module.@"0", s.name.@"0", args)) orelse return null };
            },
        };
        return out;
    }

    /// The datatype `module::name` in the package stored at `pkg_id`.
    fn datatypeAt(r: *Resolver, pkg_id: *const [32]u8, mname: []const u8, name: []const u8, args: []const *const RType) Error!?Datatype {
        const p = (try r.package(pkg_id)) orelse return null;
        const cm = (try r.module(p, mname)) orelse return null;
        const f = findDatatype(cm, name) orelse return null;
        if (f.params.len != args.len) return null;
        return .{ .pkg = p, .cm = cm, .module = mname, .name = name, .is_enum = f.is_enum, .def = f.def, .args = args };
    }

    const Found = struct { is_enum: bool, def: u16, params: []const ff.DatatypeTyParameter };

    fn findDatatype(cm: *const ff.CompiledModule, name: []const u8) ?Found {
        for (cm.struct_defs, 0..) |d, i| {
            const h = cm.datatypeHandleAt(d.struct_handle);
            if (std.mem.eql(u8, cm.identifierAt(h.name), name)) return .{ .is_enum = false, .def = @intCast(i), .params = h.type_parameters };
        }
        for (cm.enum_defs, 0..) |d, i| {
            const h = cm.datatypeHandleAt(d.enum_handle);
            if (std.mem.eql(u8, cm.identifierAt(h.name), name)) return .{ .is_enum = true, .def = @intCast(i), .params = h.type_parameters };
        }
        return null;
    }

    /// The package version a module of `p` links `original` against.
    fn linked(p: *const Pkg, self_addr: *const [32]u8, original: *const [32]u8) [32]u8 {
        if (std.mem.eql(u8, self_addr, original)) return p.id;
        for (p.linkage) |l| if (std.mem.eql(u8, &l.original, original)) return l.upgraded;
        return original.*;
    }

    const LayoutError = Allocator.Error || error{ Limit, Unresolved };

    /// A field's signature token instantiated with the enclosing datatype's arguments.
    fn fromToken(r: *Resolver, d: *const Datatype, t: ff.Token) LayoutError!*const RType {
        const n = t[0];
        const out = try r.arena.create(RType);
        out.* = switch (n.tag) {
            .Bool => .bool,
            .U8 => .u8,
            .U16 => .u16,
            .U32 => .u32,
            .U64 => .u64,
            .U128 => .u128,
            .U256 => .u256,
            .Address => .address,
            .Signer => .signer,
            .Vector => .{ .vector = try r.fromToken(d, t[1..]) },
            .TypeParameter => return if (n.idx < d.args.len) d.args[n.idx] else error.Unresolved,
            .Datatype, .DatatypeInstantiation => blk: {
                const cm = d.cm;
                const h = cm.datatypeHandleAt(n.idx);
                const mh = cm.moduleHandleAt(h.module);
                const addr = &cm.address_identifiers[mh.address];
                const target = linked(d.pkg, cm.selfAddress(), addr);
                var args: []*const RType = &.{};
                if (n.tag == .DatatypeInstantiation) {
                    args = try r.arena.alloc(*const RType, n.arity);
                    var it = ff.ArgIter.init(t);
                    for (args) |*a| a.* = try r.fromToken(d, it.next().?);
                }
                const dt = (try r.datatypeAt(&target, cm.identifierAt(mh.name), cm.identifierAt(h.name), args)) orelse return error.Unresolved;
                break :blk .{ .datatype = dt };
            },
            .Reference, .MutableReference => return error.Unresolved,
        };
        return out;
    }

    fn definingId(d: *const Datatype) [32]u8 {
        for (d.pkg.origins) |o| if (std.mem.eql(u8, o.module, d.module) and std.mem.eql(u8, o.name, d.name)) return o.package;
        return d.pkg.id;
    }

    fn tagOf(r: *Resolver, t: *const RType) Allocator.Error!types.TypeTag {
        return switch (t.*) {
            .bool => .bool,
            .u8 => .u8,
            .u16 => .u16,
            .u32 => .u32,
            .u64 => .u64,
            .u128 => .u128,
            .u256 => .u256,
            .address => .address,
            .signer => .signer,
            .vector => |e| blk: {
                const x = try r.arena.create(types.TypeTag);
                x.* = try r.tagOf(e);
                break :blk .{ .vector = x };
            },
            .datatype => |*d| .{ .@"struct" = try r.structTagOf(d) },
        };
    }

    fn structTagOf(r: *Resolver, d: *const Datatype) Allocator.Error!types.StructTag {
        const args = try r.arena.alloc(types.TypeTag, d.args.len);
        for (d.args, args) |a, *o| o.* = try r.tagOf(a);
        return .{ .address = .{ .@"0" = definingId(d) }, .module = .{ .@"0" = d.module }, .name = .{ .@"0" = d.name }, .type_args = args };
    }

    /// The layout itself (`ResolutionContext::resolve_type_layout`); `Meter` has checked its size.
    fn layoutOf(r: *Resolver, t: *const RType, z: *TypeSize) LayoutError!Layout {
        try z.enter();
        const out: Layout = switch (t.*) {
            .bool => .bool,
            .u8 => .u8,
            .u16 => .u16,
            .u32 => .u32,
            .u64 => .u64,
            .u128 => .u128,
            .u256 => .u256,
            .address => .address,
            .signer => .signer,
            .vector => |e| blk: {
                const el = try r.arena.create(Layout);
                el.* = try r.layoutOf(e, z);
                break :blk .{ .vector = el };
            },
            .datatype => |*d| blk: {
                const tag = try r.structTagOf(d);
                const cm = d.cm;
                if (d.is_enum) {
                    const def = &cm.enum_defs[d.def];
                    const vs = try r.arena.alloc(Variant, def.variants.len);
                    for (def.variants, vs, 0..) |vd, *o, vi| {
                        const fs = try r.arena.alloc(Field, vd.fields.len);
                        for (vd.fields, fs) |fd, *fo| fo.* = .{ .name = cm.identifierAt(fd.name), .layout = try r.layoutOf(try r.fromToken(d, fd.signature), z) };
                        o.* = .{ .name = cm.identifierAt(vd.variant_name), .tag = @intCast(vi), .fields = fs };
                    }
                    const e = try r.arena.create(Enum);
                    e.* = .{ .type_ = tag, .variants = vs };
                    break :blk .{ .@"enum" = e };
                }
                const def = &cm.struct_defs[d.def];
                if (def.native) return error.Unresolved;
                const fs = try r.arena.alloc(Field, def.fields.len);
                for (def.fields, fs) |fd, *fo| fo.* = .{ .name = cm.identifierAt(fd.name), .layout = try r.layoutOf(try r.fromToken(d, fd.signature), z) };
                const s = try r.arena.create(Struct);
                s.* = .{ .type_ = tag, .fields = fs };
                break :blk .{ .@"struct" = s };
            },
        };
        z.depth -= 1;
        return out;
    }
};

/// sui-package-resolver's limits on one `type_layout` call: `ResolutionContext::add_type_tag`
/// (type argument depth and width, tag size, distinct datatypes), then the depth and the cumulative
/// work of `resolve_type_layout`. Work counts every layout node and every type tag node embedded in
/// a layout, constructed or copied, so it depends on how the signatures are written and not only on
/// the layout they give.
pub const Meter = struct {
    r: *Resolver,
    lim: RpcLimits,
    /// Work charged so far (`LayoutBudget`).
    work: u64 = 0,
    defs: std.HashMapUnmanaged(Key, Def, KeyContext, 80) = .empty,

    const Fail = Resolver.LayoutError;
    /// `DatatypeKey`: the package's original id.
    const Key = struct { package: [32]u8, module: []const u8, name: []const u8 };
    const KeyContext = struct {
        pub fn hash(_: KeyContext, k: Key) u64 {
            var h = std.hash.Wyhash.init(0);
            h.update(&k.package);
            h.update(k.module);
            h.update("::");
            h.update(k.name);
            return h.final();
        }
        pub fn eql(_: KeyContext, a: Key, b: Key) bool {
            return std.mem.eql(u8, &a.package, &b.package) and std.mem.eql(u8, a.module, b.module) and std.mem.eql(u8, a.name, b.name);
        }
    };
    const Def = struct {
        pkg: *Pkg,
        cm: *const ff.CompiledModule,
        is_enum: bool,
        def: u16,
        params: []const ff.DatatypeTyParameter,
    };
    /// `ResolvedLayout` without the layout.
    pub const Size = struct { depth: u64 = 1, work: u64 = 1, tag_nodes: u64 = 1 };

    /// What `type_layout(tag)` charges, or the limit it fails on.
    pub fn measure(m: *Meter, tag: *const types.TypeTag) Fail!Size {
        var nodes: u64 = 0;
        try m.addTypeTag(tag, 0, &nodes);
        return m.typeLayout(tag, m.lim.max_move_value_depth);
    }

    /// `LayoutBudget::charge_nodes`.
    fn charge(m: *Meter, n: u64) Fail!void {
        m.work +|= n;
        if (m.work > m.lim.max_type_resolution_work) return error.Limit;
    }

    /// `TagBudget::charge_nodes`.
    fn chargeTag(m: *const Meter, nodes: *u64, n: u64) Fail!void {
        nodes.* +|= n;
        if (nodes.* > m.lim.max_type_nodes) return error.Limit;
    }

    // ---- ResolutionContext: the datatypes a tag reaches ----

    /// `add_type_tag` with `visit_fields` and `visit_phantoms`.
    fn addTypeTag(m: *Meter, tag: *const types.TypeTag, depth: u64, nodes: *u64) Fail!void {
        try m.chargeTag(nodes, 1);
        switch (tag.*) {
            .vector => |e| {
                if (depth >= m.lim.max_type_argument_depth) return error.Limit;
                try m.addTypeTag(e, depth + 1, nodes);
            },
            .@"struct" => |*s| {
                const d = try m.define(&s.address.@"0", s.module.@"0", s.name.@"0");
                if (d.params.len != s.type_args.len) return error.Unresolved;
                if (s.type_args.len > m.lim.max_type_argument_width) return error.Limit;
                for (s.type_args) |*a| {
                    if (depth >= m.lim.max_type_argument_depth) return error.Limit;
                    try m.addTypeTag(a, depth + 1, nodes);
                }
            },
            else => {},
        }
    }

    /// The datatype in the package stored at `id`, added with every datatype its fields reach
    /// (`add_signature`).
    fn define(m: *Meter, id: *const [32]u8, mname: []const u8, name: []const u8) Fail!Def {
        const p = (try m.r.package(id)) orelse return error.Unresolved;
        const cm = (try m.r.module(p, mname)) orelse return error.Unresolved;
        const key: Key = .{ .package = cm.selfAddress().*, .module = mname, .name = name };
        if (m.defs.get(key)) |d| return d;
        const found = Resolver.findDatatype(cm, name) orelse return error.Unresolved;
        const d: Def = .{ .pkg = p, .cm = cm, .is_enum = found.is_enum, .def = found.def, .params = found.params };
        if (m.defs.count() >= m.lim.max_type_nodes) return error.Limit;
        try m.defs.put(m.r.arena, key, d);
        if (d.is_enum) {
            for (cm.enum_defs[d.def].variants) |v| for (v.fields) |f| try m.addSignature(&d, f.signature);
        } else for (cm.struct_defs[d.def].fields) |f| try m.addSignature(&d, f.signature);
        return d;
    }

    fn addSignature(m: *Meter, in: *const Def, sig: ff.Token) Fail!void {
        for (sig) |n| switch (n.tag) {
            .Datatype, .DatatypeInstantiation => {
                const arity: usize = if (n.tag == .Datatype) 0 else n.arity;
                if (arity > m.lim.max_type_argument_width) return error.Limit;
                const d = try m.defineAt(in, n.idx);
                if (d.params.len != arity) return error.Unresolved;
            },
            .Signer, .Reference, .MutableReference => return error.Unresolved,
            else => {},
        };
    }

    fn defineAt(m: *Meter, in: *const Def, handle: u16) Fail!Def {
        const cm = in.cm;
        const h = cm.datatypeHandleAt(handle);
        const mh = cm.moduleHandleAt(h.module);
        const addr = &cm.address_identifiers[mh.address];
        const key: Key = .{ .package = addr.*, .module = cm.identifierAt(mh.name), .name = cm.identifierAt(h.name) };
        if (m.defs.get(key)) |d| return d;
        const target = Resolver.linked(in.pkg, cm.selfAddress(), addr);
        return m.define(&target, key.module, key.name);
    }

    // ---- the sizes of its layout ----

    /// `resolve_type_layout`; `depth` is the meter's remaining depth.
    fn typeLayout(m: *Meter, tag: *const types.TypeTag, depth: u64) Fail!Size {
        if (depth == 0) return error.Limit;
        try m.charge(1);
        switch (tag.*) {
            .signer => return error.Unresolved,
            .vector => |e| return m.vectorOf(try m.typeLayout(e, depth - 1)),
            .@"struct" => |*s| {
                const d = try m.define(&s.address.@"0", s.module.@"0", s.name.@"0");
                try m.charge(1);
                const tag_nodes = try m.r.arena.alloc(u64, s.type_args.len);
                for (s.type_args, tag_nodes) |*a, *n| {
                    n.* = 0;
                    try m.chargeWholeTag(a, n);
                }
                const params = try m.r.arena.alloc(?Size, s.type_args.len);
                for (s.type_args, d.params, params) |*a, p, *o| o.* = if (p.is_phantom) null else try m.typeLayout(a, depth - 1);
                return m.datatypeSignature(&d, tag_nodes, params, depth);
            },
            else => return .{},
        }
    }

    /// `LayoutBudget::charge_tag`, then `canonicalize_type` (a signer fails).
    fn chargeWholeTag(m: *Meter, tag: *const types.TypeTag, nodes: *u64) Fail!void {
        try m.chargeTag(nodes, 1);
        try m.charge(1);
        switch (tag.*) {
            .signer => return error.Unresolved,
            .vector => |e| try m.chargeWholeTag(e, nodes),
            .@"struct" => |*s| for (s.type_args) |*a| try m.chargeWholeTag(a, nodes),
            else => {},
        }
    }

    fn vectorOf(m: *const Meter, e: Size) Fail!Size {
        var nodes: u64 = 0;
        try m.chargeTag(&nodes, e.tag_nodes +| 1);
        return .{ .depth = e.depth + 1, .work = e.work +| 1, .tag_nodes = nodes };
    }

    /// `resolve_datatype_signature`.
    fn datatypeSignature(m: *Meter, d: *const Def, tag_nodes: []const u64, params: []const ?Size, depth: u64) Fail!Size {
        var out: Size = .{ .depth = 0 };
        for (tag_nodes) |n| out.tag_nodes +|= n;
        if (d.is_enum) {
            const variants = d.cm.enum_defs[d.def].variants;
            try m.charge(variants.len);
            out.work +|= variants.len;
            for (variants) |v| for (v.fields) |f| try m.field(d, f.signature, tag_nodes, params, depth, &out);
        } else for (d.cm.struct_defs[d.def].fields) |f| try m.field(d, f.signature, tag_nodes, params, depth, &out);
        out.depth += 1;
        out.work +|= out.tag_nodes;
        return out;
    }

    fn field(m: *Meter, d: *const Def, sig: ff.Token, tag_nodes: []const u64, params: []const ?Size, depth: u64, out: *Size) Fail!void {
        const s = try m.signatureLayout(d, sig, tag_nodes, params, depth - 1);
        out.depth = @max(out.depth, s.depth);
        out.work +|= s.work;
    }

    /// `resolve_signature_layout` of a token of `in`'s module, with the sizes of `in`'s arguments.
    fn signatureLayout(m: *Meter, in: *const Def, sig: ff.Token, tag_nodes: []const u64, params: []const ?Size, depth: u64) Fail!Size {
        if (depth == 0) return error.Limit;
        const n = sig[0];
        if (n.tag == .TypeParameter) {
            const s = (if (n.idx < params.len) params[n.idx] else null) orelse return error.Unresolved;
            try m.charge(s.work);
            if (s.depth > depth) return error.Limit;
            return s;
        }
        try m.charge(1);
        switch (n.tag) {
            .Vector => return m.vectorOf(try m.signatureLayout(in, sig[1..], tag_nodes, params, depth - 1)),
            .Datatype, .DatatypeInstantiation => {
                const d = try m.defineAt(in, n.idx);
                var root: u64 = 0;
                try m.chargeTag(&root, 1);
                const arg_nodes = try m.r.arena.alloc(u64, d.params.len);
                const args = try m.r.arena.alloc(?Size, d.params.len);
                if (d.params.len > 0) {
                    var it = ff.ArgIter.init(sig);
                    for (d.params, arg_nodes, args) |p, *an, *a| {
                        const t = it.next() orelse return error.Unresolved;
                        if (p.is_phantom) {
                            an.* = try m.signatureTag(t, tag_nodes, &root);
                            a.* = null;
                        } else {
                            const s = try m.signatureLayout(in, t, tag_nodes, params, depth - 1);
                            try m.chargeTag(&root, s.tag_nodes);
                            try m.charge(s.tag_nodes);
                            an.* = s.tag_nodes;
                            a.* = s;
                        }
                    }
                }
                try m.charge(1);
                return m.datatypeSignature(&d, arg_nodes, args, depth);
            },
            else => return .{},
        }
    }

    /// `resolve_signature_type_tag`: the node count of a phantom argument's tag.
    fn signatureTag(m: *Meter, sig: ff.Token, tag_nodes: []const u64, root: *u64) Fail!u64 {
        var total: u64 = 0;
        for (sig) |n| {
            const k = if (n.tag != .TypeParameter) 1 else if (n.idx < tag_nodes.len) tag_nodes[n.idx] else return error.Unresolved;
            try m.chargeTag(root, k);
            try m.charge(k);
            total +|= k;
        }
        return total;
    }
};

/// A bound no stored type reaches, so that `layoutOf` always ends (RPC limits are far below it).
const TypeSize = struct {
    depth: u64 = 0,
    nodes: u64 = 0,
    fn enter(z: *TypeSize) error{Limit}!void {
        z.depth += 1;
        z.nodes += 1;
        if (z.depth > 1 << 16 or z.nodes > 1 << 24) return error.Limit;
    }
};

/// `StructTag::from(MoveObjectType)` without allocation for the common cases.
pub fn objectStructTag(arena: Allocator, t: types.MoveObjectType) Allocator.Error!types.StructTag {
    const two: [32]u8 = comptime blk: {
        var a: [32]u8 = @splat(0);
        a[31] = 2;
        break :blk a;
    };
    const three: [32]u8 = comptime blk: {
        var a: [32]u8 = @splat(0);
        a[31] = 3;
        break :blk a;
    };
    const sui_tag: types.TypeTag = .{ .@"struct" = .{ .address = .{ .@"0" = two }, .module = .{ .@"0" = "sui" }, .name = .{ .@"0" = "SUI" }, .type_args = &.{} } };
    const S = struct {
        fn st(addr: [32]u8, m: []const u8, n: []const u8, args: []const types.TypeTag) types.StructTag {
            return .{ .address = .{ .@"0" = addr }, .module = .{ .@"0" = m }, .name = .{ .@"0" = n }, .type_args = args };
        }
    };
    return switch (t.@"0") {
        .Other => |s| s,
        .GasCoin => S.st(two, "coin", "Coin", try arena.dupe(types.TypeTag, &.{sui_tag})),
        .StakedSui => S.st(three, "staking_pool", "StakedSui", &.{}),
        .Coin => |c| S.st(two, "coin", "Coin", try arena.dupe(types.TypeTag, &.{c})),
        .SuiBalanceAccumulatorField, .BalanceAccumulatorField => blk: {
            const inner: types.TypeTag = switch (t.@"0") {
                .BalanceAccumulatorField => |b| b,
                else => sui_tag,
            };
            const bal: types.TypeTag = .{ .@"struct" = S.st(two, "balance", "Balance", try arena.dupe(types.TypeTag, &.{inner})) };
            const key: types.TypeTag = .{ .@"struct" = S.st(two, "accumulator", "Key", try arena.dupe(types.TypeTag, &.{bal})) };
            const val: types.TypeTag = .{ .@"struct" = S.st(two, "accumulator", "U128", &.{}) };
            break :blk S.st(two, "dynamic_field", "Field", try arena.dupe(types.TypeTag, &.{ key, val }));
        },
    };
}

test "latestPackage: the highest version of a system package upgraded in place, in any order" {
    // render.rs `render_prefers_latest_overlay_package_over_cached_package`
    const pkg = struct {
        fn at(id: u8, version: u64) [41]u8 {
            var b: [41]u8 = @splat(0);
            b[0] = 1;
            b[32] = id;
            std.mem.writeInt(u64, b[33..41], version, .little);
            return b;
        }
    };
    const old = pkg.at(1, 5);
    const new = pkg.at(1, 6);
    const other = pkg.at(2, 9);
    var move = pkg.at(1, 7); // a Move object, not a package
    move[0] = 0;
    const id: [32]u8 = old[1..33].*;
    try std.testing.expectEqual(@as(?[]const u8, &new), latestPackage(&.{ &old, &other, &new, &move }, &id));
    try std.testing.expectEqual(@as(?[]const u8, &new), latestPackage(&.{ &new, &move, &old }, &id));
    try std.testing.expect(latestPackage(&.{&other}, &id) == null);
}

test "a type whose argument doubles at each level of its fields meets the work limit, phantom or not" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const none = struct {
        fn get(_: *const anyopaque, _: *const [32]u8) ?[]const u8 {
            return null;
        }
    }.get;
    const depth = 40;
    const addr: [32]u8 = @splat(0x42);
    for ([_]bool{ false, true }) |phantom| {
        // struct Pair<T, U> { f: T, f: U }, D0<T> { f: D1<Pair<T, T>> }, .., the last { f: T } (or
        // { f: u8 } when T is phantom)
        const param: ff.Node = .{ .tag = .TypeParameter, .idx = 0 };
        const one = try a.dupe(ff.DatatypeTyParameter, &.{.{ .constraints = .EMPTY, .is_phantom = phantom }});
        var ids: [3 + depth][]const u8 = undefined;
        ids[0..3].* = .{ "m", "f", "Pair" };
        var handles: [1 + depth]ff.DatatypeHandle = undefined;
        var defs: [1 + depth]ff.StructDefinition = undefined;
        handles[0] = .{ .module = 0, .name = 2, .abilities = .EMPTY, .type_parameters = &.{ .{ .constraints = .EMPTY, .is_phantom = false }, .{ .constraints = .EMPTY, .is_phantom = false } } };
        defs[0] = .{ .struct_handle = 0, .native = false, .fields = &.{ .{ .name = 1, .signature = &.{param} }, .{ .name = 1, .signature = &.{.{ .tag = .TypeParameter, .idx = 1 }} } } };
        for (0..depth) |i| {
            ids[3 + i] = try std.fmt.allocPrint(a, "D{d}", .{i});
            handles[1 + i] = .{ .module = 0, .name = @intCast(3 + i), .abilities = .EMPTY, .type_parameters = one };
            const sig: []const ff.Node = if (i + 1 < depth) &.{
                .{ .tag = .DatatypeInstantiation, .arity = 1, .idx = @intCast(2 + i) },
                .{ .tag = .DatatypeInstantiation, .arity = 2, .idx = 0 },
                param,
                param,
            } else if (phantom) &.{.{ .tag = .U8 }} else &.{param};
            defs[1 + i] = .{ .struct_handle = @intCast(1 + i), .native = false, .fields = try a.dupe(ff.FieldDefinition, &.{.{ .name = 1, .signature = try a.dupe(ff.Node, sig) }}) };
        }
        const cm: ff.CompiledModule = .{ .version = 7, .module_handles = &.{.{ .address = 0, .name = 0 }}, .datatype_handles = &handles, .identifiers = &ids, .address_identifiers = &.{addr}, .struct_defs = &defs };
        var pkg: Pkg = .{ .id = addr, .modules = &.{}, .origins = &.{}, .linkage = &.{} };
        try pkg.parsed.put(a, "m", &cm);
        var r = Resolver.init(a, .{ .ctx = &addr, .get = none });
        try r.pkgs.put(a, addr, &pkg);
        const tag = struct {
            fn at(x: [32]u8, name: []const u8) types.TypeTag {
                return .{ .@"struct" = .{ .address = .{ .@"0" = x }, .module = .{ .@"0" = "m" }, .name = .{ .@"0" = name }, .type_args = &.{.u8} } };
            }
        }.at;
        const before = arena_state.queryCapacity();
        try std.testing.expect((try r.typeLayout(&tag(addr, "D0"))) == null);
        try std.testing.expect(arena_state.queryCapacity() - before < 1 << 20);
        // the last levels alone are small
        try std.testing.expect((try r.typeLayout(&tag(addr, ids[3 + depth - 4]))) != null);
    }
}
