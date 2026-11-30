//! What Sui's adapter runs on one module at publish (execution path): the Move bytecode verifier
//! (`verify_module_with_config_metered`), function signatures by name, the native check, then
//! `sui_verify_module_metered` with the same meter (1.83.1).
const std = @import("std");
const ff = @import("../file_format.zig");
const c = @import("common.zig");
const cfgm = @import("cfg.zig");
const mc = @import("module_checks.zig");
const cp = @import("code_passes.zig");
const rs = @import("refsafety.zig");
const rx = @import("regex_refsafety.zig");
const sui = @import("sui.zig");
const check_bounds = @import("../check_bounds.zig");

const Allocator = std.mem.Allocator;
const CompiledModule = ff.CompiledModule;

pub const Config = c.Config;
pub const Meter = c.Meter;
pub const SuiError = sui.SuiError;

/// Native functions the VM links, as "addr64::module::function".
pub const Natives = std.StringHashMapUnmanaged(void);

pub const MoveError = struct { err: ff.PartialVmError, loc: ff.Location };

pub const Result = struct {
    move: ?MoveError = null,
    /// Only meaningful when `move` is null.
    sui: ?SuiError = null,
    meter: Meter = .{},
};

/// `arena` holds module-lifetime data (ability cache, messages); `scratch` is reset per function.
pub fn verifyModule(arena: Allocator, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, natives: ?*const Natives) Allocator.Error!Result {
    var r: Result = .{};
    r.meter.enterScope(.Module);
    try verifyInto(arena, scratch, cfg, m, natives, &r.meter, &r);
    return r;
}

/// `verifyModule` charging `meter`, whose module scope the caller has entered (the signing path
/// shares one meter across a transaction's packages). `Result.meter` is left unused.
pub fn verifyModuleMetered(arena: Allocator, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, natives: ?*const Natives, meter: *Meter) Allocator.Error!Result {
    var r: Result = .{};
    try verifyInto(arena, scratch, cfg, m, natives, meter, &r);
    return r;
}

fn verifyInto(arena: Allocator, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, natives: ?*const Natives, meter: *Meter, r: *Result) Allocator.Error!void {
    if (try check_bounds.verifyModule(arena, m, cfg.deprecate_global_storage_ops)) |e| {
        r.move = .{ .err = e, .loc = .undefined };
        return;
    }
    // only index the module once the bounds check has passed (a caller may hand in a module
    // from deserializeNoCheckBounds)
    const self_name = m.identifiers[m.module_handles[m.self_module_handle_idx].name];
    var ctx: c.Ctx = .{};
    moveVerify(&ctx, arena, scratch, cfg, m, natives, meter) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Vm => {
            r.move = .{ .err = ctx.err, .loc = .{ .module = self_name } };
            return;
        },
    };
    r.sui = sui.verify(arena, scratch, &ctx, cfg, m, meter) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        // A Rust panic/unwrap path: report as an invariant violation.
        error.Vm => SuiError{ .kind = .InvariantViolation, .msg = "zui: unexpected verifier state" },
    };
}

fn moveVerify(ctx: *c.Ctx, arena: Allocator, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, natives: ?*const Natives, meter: *Meter) c.E!void {
    var cache = c.AbilityCache.init(arena, m);
    try upToCodeUnits(ctx, arena, cfg, m, &cache, meter);
    try codeUnits(ctx, arena, scratch, cfg, m, &cache, meter, null);
    // verify_module_function_signature_by_name for every function: only entry functions of
    // modules below VERSION_5 have checks (legacy_script_signature_checks). Binary configs up to
    // protocol 44 deserialize those versions.
    if (m.version < ff.VERSION_5) try legacyScriptSignatures(ctx, m);
    if (natives) |n| try checkNatives(ctx, arena, m, n);
}

/// `verify_module_with_config_metered_up_to_code_units` after the bounds check.
fn upToCodeUnits(ctx: *c.Ctx, arena: Allocator, cfg: *const Config, m: *const CompiledModule, cache: *c.AbilityCache, meter: *Meter) c.E!void {
    try mc.limits(ctx, arena, cfg, m);
    try mc.duplication(ctx, arena, m);
    try mc.signatures(ctx, arena, m, cache, meter);
    try mc.instructionConsistency(ctx, cfg, m);
    try mc.constants(ctx, m);
    try mc.friends(ctx, m);
    try mc.abilityFieldRequirements(ctx, m, cache, meter);
    try mc.recursiveDataDefs(ctx, arena, m);
    try mc.instantiationLoops(ctx, arena, m);
}

/// One function's run of the regex reference-safety sanity check, as `regexTrace` records it:
/// the function's verdict (`major`: null when it verified) and what its regex meter's function
/// scope was charged.
pub const RegexTrace = struct {
    fidx: u16,
    major: ?ff.StatusCode,
    units: u128,
    adds: u64,
    hash: u64,
};

const TraceSink = struct { arena: Allocator, list: *std.ArrayList(RegexTrace) };

/// code_unit_verifier `verify_module`. With `sanity_check_with_regex_reference_safety` set
/// (signing), the regex sanity check gets its own `BoundMeter` for the module, with that limit
/// for function, module and package; its module scope is entered with the module's name.
/// `trace` (the corpus suite) records each function instead, on an unbounded regex meter.
fn codeUnits(ctx: *c.Ctx, arena: Allocator, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, cache: *c.AbilityCache, meter: *Meter, trace: ?TraceSink) c.E!void {
    var regex_meter: ?Meter = null;
    if (trace != null) {
        regex_meter = .{ .trace = true };
    } else if (cfg.sanity_check_with_regex_reference_safety) |lim| {
        regex_meter = .{ .kind = .bound, .max_fun = lim, .max_mod = lim, .max_pkg = lim };
    }
    if (regex_meter) |*x| x.enterScope(.Module);
    var name_def: std.AutoHashMapUnmanaged(u16, u16) = .empty;
    for (m.function_defs, 0..) |fd, i| try name_def.put(arena, m.function_handles[fd.function].name, @intCast(i));
    var total_back_edges: usize = 0;
    for (m.function_defs, 0..) |*fd, i| {
        const fidx: u16 = @intCast(i);
        const rmeter: ?*Meter = if (regex_meter) |*x| x else null;
        total_back_edges += verifyFunction(ctx, scratch, cfg, m, fidx, fd, cache, &name_def, meter, rmeter) catch |e| {
            if (e == error.Vm) {
                if (trace) |t| try t.list.append(t.arena, .{ .fidx = fidx, .major = ctx.err.major, .units = rmeter.?.fun, .adds = rmeter.?.fun_adds, .hash = rmeter.?.fun_hash });
                ctx.atIndex(.FunctionDefinition, fidx);
            }
            return e;
        };
        if (trace) |t| try t.list.append(t.arena, .{ .fidx = fidx, .major = null, .units = rmeter.?.fun, .adds = rmeter.?.fun_adds, .hash = rmeter.?.fun_hash });
    }
    if (cfg.max_back_edges_per_module) |lim| if (total_back_edges > lim) return ctx.status(.TOO_MANY_BACK_EDGES);
}

/// code_unit_verifier `verify_function`. `regex_meter` is the regex sanity check's meter (null
/// when the config has no sanity check).
fn verifyFunction(ctx: *c.Ctx, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, fidx: u16, fd: *const ff.FunctionDefinition, cache: *c.AbilityCache, name_def: *const std.AutoHashMapUnmanaged(u16, u16), meter: *Meter, regex_meter: ?*Meter) c.E!usize {
    meter.enterScope(.Function);
    meter.fun_name = m.identifiers[m.function_handles[fd.function].name];
    if (regex_meter) |x| x.enterScope(.Function);
    const code = &(fd.code orelse return 0);
    _ = scratch.reset(.retain_capacity);
    const a = scratch.allocator();
    if (m.version <= ff.VERSION_5) {
        try cfgm.verifyV5(ctx, a, cfg, fidx, code.code);
    } else {
        try cfgm.verifyFallthrough(ctx, fidx, code.code);
    }
    const g = try cfgm.Cfg.init(a, code.code, code.jump_tables);
    if (m.version > ff.VERSION_5) try cfgm.verifyReducibility(ctx, a, cfg, fidx, &g);
    if (cfg.max_basic_blocks) |lim| if (g.numBlocks() > lim)
        return ctx.fail(ff.PartialVmError.new(.TOO_MANY_BASIC_BLOCKS).atCodeOffset(fidx, 0));
    if (cfg.max_back_edges_per_function) |lim| if (g.num_back_edges > lim)
        return ctx.fail(ff.PartialVmError.new(.TOO_MANY_BACK_EDGES).atCodeOffset(fidx, 0));
    const fh = &m.function_handles[fd.function];
    const f: cp.Fn = .{
        .m = m,
        .fidx = fidx,
        .code = code,
        .params = m.signatures[fh.parameters],
        .ret = m.signatures[fh.return_],
        .locals = m.signatures[code.locals],
        .tparams = fh.type_parameters,
        .g = &g,
    };
    try cp.stackUsage(ctx, cfg, &f);
    try cp.typeSafety(ctx, a, cfg, &f, cache, meter);
    try cp.localsSafety(ctx, a, &f, cache, meter);
    if (cfg.disallow_jump_orphans) try cp.jumpTableUsage(ctx, a, &f);
    if (cfg.switch_to_regex_reference_safety) {
        // not used by any Sui config
        try rx.verify(ctx, a, cfg, &f, meter);
    } else try referenceSafetyWithOptionalRegexSanityCheck(ctx, a, cfg, &f, name_def, meter, regex_meter);
    try cp.acquires(ctx, a, cfg, m, fidx);
    try meter.transfer(ctx, .Function, .Module, 1.0);
    // a trip here is the BoundMeter's CONSTRAINT_NOT_SATISFIED as it is (not a timeout)
    if (regex_meter) |x| try x.transfer(ctx, .Function, .Module, 1.0);
    return g.num_back_edges;
}

/// code_unit_verifier `reference_safety_with_optional_regex_sanity_check`: the classic
/// reference safety pass, then (unless it failed on complexity) the regex pass on its own meter.
/// The regex pass failing on complexity is PROGRAM_TOO_COMPLEX; failing where the classic pass
/// accepts is REFERENCE_SAFETY_INCONSISTENT. Both carry a message only in Rust debug builds
/// (`partial_vm_error_with_debug_message!`), so none here.
fn referenceSafetyWithOptionalRegexSanityCheck(ctx: *c.Ctx, a: Allocator, cfg: *const Config, f: *const cp.Fn, name_def: *const std.AutoHashMapUnmanaged(u16, u16), meter: *Meter, regex_meter: ?*Meter) c.E!void {
    var classic: ?ff.PartialVmError = null;
    rs.verify(ctx, a, cfg, f, name_def, meter) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Vm => classic = ctx.err,
    };
    if (classic) |e| if (e.major == .CONSTRAINT_NOT_SATISFIED or e.major == .PROGRAM_TOO_COMPLEX) return ctx.fail(e);
    if (cfg.sanity_check_with_regex_reference_safety != null) if (regex_meter) |x| {
        var rctx: c.Ctx = .{};
        var regex_ok = true;
        rx.verify(&rctx, a, cfg, f, x) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Vm => {
                if (rctx.err.major == .CONSTRAINT_NOT_SATISFIED or rctx.err.major == .PROGRAM_TOO_COMPLEX)
                    return ctx.status(.PROGRAM_TOO_COMPLEX);
                regex_ok = false;
            },
        };
        // the regex check is strictly more permissive: regex err ==> classic err
        if (!regex_ok and classic == null) return ctx.status(.REFERENCE_SAFETY_INCONSISTENT);
    };
    if (classic) |e| return ctx.fail(e);
}

/// The regex sanity check over one module, as the corpus suite (move-regex) compares it with
/// Rust: the module checks up to code units, then `verify_function` for each function in order
/// until one fails, with an unbounded main meter and an unbounded, tracing regex meter (the
/// config's `sanity_check_with_regex_reference_safety` must be set). Each function's verdict
/// and regex meter charges go to `out`. Returns the error of the checks before code units.
pub fn regexTrace(arena: Allocator, scratch: *std.heap.ArenaAllocator, cfg: *const Config, m: *const CompiledModule, out: *std.ArrayList(RegexTrace)) Allocator.Error!?ff.PartialVmError {
    if (try check_bounds.verifyModule(arena, m, cfg.deprecate_global_storage_ops)) |e| return e;
    var ctx: c.Ctx = .{};
    var meter: Meter = .{};
    var cache = c.AbilityCache.init(arena, m);
    upToCodeUnits(&ctx, arena, cfg, m, &cache, &meter) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Vm => return ctx.err,
    };
    codeUnits(&ctx, arena, scratch, cfg, m, &cache, &meter, .{ .arena = arena, .list = out }) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Vm => {},
    };
    return null;
}

/// move-bytecode-verifier `legacy_script_signature_checks` on every entry function (modules
/// below VERSION_5): `signer` (`&signer` at VERSION_1) arguments first, the rest valid constant
/// types, no return values.
fn legacyScriptSignatures(ctx: *c.Ctx, m: *const CompiledModule) c.E!void {
    for (m.function_defs, 0..) |fd, i| {
        if (!fd.is_entry) continue;
        const fh = m.function_handles[fd.function];
        const params = m.signatures[fh.parameters];
        var k: usize = 0;
        while (k < params.len) : (k += 1) {
            const t = params[k];
            const lead = if (m.version <= ff.VERSION_1)
                t.len == 2 and t[0].tag == .Reference and t[1].tag == .Signer
            else
                t[0].tag == .Signer;
            if (!lead) break;
        }
        var ok = m.signatures[fh.return_].len == 0;
        for (params[k..]) |t| if (!mc.validForConstant(t)) {
            ok = false;
        };
        if (!ok) return ctx.fail(ff.PartialVmError.new(.INVALID_MAIN_FUNCTION_SIGNATURE).atIndex(.FunctionDefinition, @intCast(i)));
    }
}

/// move-vm-runtime `check_natives` against Sui's native function table.
fn checkNatives(ctx: *c.Ctx, arena: Allocator, m: *const CompiledModule, natives: *const Natives) c.E!void {
    var buf: std.ArrayList(u8) = .empty;
    var n: u16 = 0;
    for (m.function_defs) |fd| {
        if (fd.code != null) continue;
        const fh = m.function_handles[fd.function];
        const mh = m.module_handles[fh.module];
        buf.clearRetainingCapacity();
        try buf.print(arena, "{x}::{s}::{s}", .{ &m.address_identifiers[mh.address], m.identifiers[mh.name], m.identifiers[fh.name] });
        if (!natives.contains(buf.items)) return ctx.fail(ff.verificationError(.MISSING_DEPENDENCY, .FunctionHandle, n));
        n += 1;
    }
    for (m.struct_defs, 0..) |sd, i| if (sd.native) return ctx.fail(ff.verificationError(.MISSING_DEPENDENCY, .FunctionHandle, @intCast(i)));
}

test {
    std.testing.refAllDecls(@This());
}
