//! Wesolowski VDF over imaginary quadratic class groups, exactly as fastcrypto-vdf (da61cd4) runs
//! it for Sui's `sui::vdf` natives: `DefaultVDF::new(DISCRIMINANT_3072, iterations).verify` and
//! `QuadraticForm::hash_to_group_with_default_parameters(msg, DISCRIMINANT_3072)`.
//!
//! The port is literal, operation by operation, because verify compares the result of the
//! windowed two-scalar multiplication with the caller's output form by (a, b, c) equality, and
//! inputs are only checked to have discriminant D (not to be reduced or positive definite):
//! - forms are BCS of three byte vectors, each a big-endian two's-complement integer
//!   (num-bigint `from_signed_bytes_be` / `to_signed_bytes_be`);
//! - composition is NUCOMP (Jacobson and van der Poorten, Algorithm 1) and doubling NUDPL
//!   (Algorithm 2) with the partial xgcd bound floor(|D|^(1/4)), then chiavdf normalize/reduce;
//! - num-bigint semantics: `/` and `div_rem` truncate, `mod_floor`/`div_floor` floor, `>>` on a
//!   negative value rounds toward minus infinity (std.math.big's shiftRight does the same);
//! - the Fiat-Shamir challenge is `hash_prime(bcs(input, output, iterations, D), 33, [0, 263])`
//!   with num-prime's BPSW test (Miller-Rabin base 2 as num-prime loops it, strong Lucas with
//!   Selfridge parameters; deterministic Miller-Rabin under 2^64, as num-prime's is_prime64);
//! - `WindowedScalarMultiplier<256, 5>`: cache[i] = cache[i-1] + input for i < 256, then
//!   `multi_scalar_mul` over (r, input; challenge, proof) with windows 8 and 5;
//! - hash_to_group: ChaCha8Rng (rand_chacha 0.3) seeded with SHA-256(msg), 17-byte odd samples
//!   (each consumes 5 keystream words, as rand_core's `fill_via_u32_chunks`), two distinct
//!   primes with (D/p) = 1, modular square roots (including the i32 shifts of the p = 1 mod 8
//!   branch), CRT, b -= a when b is even.
//!
//! Where Rust would panic (a division by zero, a negative exponent; process abort under
//! panic = abort) the result is `rust_panic`. None is reachable from forms of discriminant D
//! that verify, nor from hash_to_input except through the 2^-32 branch noted above.
//!
//! Memory: one workspace of reused big integers plus 147 cached forms per call, freed on return
//! (about 0.3 MB for D3072); no growth with the number of operations.
const std = @import("std");
const bcs = @import("bcs");

const Int = std.math.big.int.Managed;
const Limb = std.math.big.Limb;
const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const ChaCha8 = std.crypto.stream.chacha.ChaCha8With64BitNonce;
const FfUint = std.crypto.ff.Uint(320);
const FfMod = std.crypto.ff.Modulus(320);
const Fe = FfMod.Fe;

const E = error{ OutOfMemory, RustPanic };

pub const VerifyResult = union(enum) {
    /// A form failed to BCS-decode: the native aborts INVALID_INPUT (0).
    invalid_input,
    /// `vdf.verify(..).is_ok()`.
    ok: bool,
    rust_panic,
};

pub const HashResult = union(enum) {
    invalid_input,
    /// BCS of the form, allocated with the caller's allocator.
    ok: []u8,
    rust_panic,
};

/// |DISCRIMINANT_3072| (fastcrypto-vdf `discriminant.rs`, from seed [1, 2, 3]), big-endian.
const d3072_mag = hexBytes("b3cd5c2784c0740ad02836f8f6b7f9bb07baea3ee0182877b3431e849ba8fc9feb72b6050d5806c382af2972245cfbd8e796a2010ea8a600799e6790c2d42791e6d5ebe607e7775234ea356467e6496020555e8209c2ed1048cf1e00c280780fb0666d78fbbd73326c68f521072f93fd4a708aa3346c6c01d4ce361938e24250b7dac01f4b0f8ea3bc739d2431aefb14dcab7f2fe1c1287ff269a76e36737151d8bc0640db9143915cc97bbdd2de53cfc5bfcc9f5a01e696e7792458f5cc8e4dcdd3e29e16a3e6bfa135a9c6ccdb937803c8e7b8ebc75d8128e61798438580ef438692663867e8322483ff63586c2a1fbbb942b1f00ffdf11c228d3cef24bf4040dd632553b8d00cb3b8b1e2b63371e68d76f204065adefda0cf8711720ec270346de2f1be1d4f841dc39c116c23542d2a85a9d6c9e825b57b04cc7c7f42913a56a1cdf080903240c1ed525f4d1c0e4f0a803681927a1b44fa081644a5b1913f07bbe79f1b29259f178677cc54f35fef566309c7847040e5cd27772332114baf");
/// floor(|D|^(1/4)) = `discriminant().abs().nth_root(4)`, the partial xgcd bound of every form
/// in the group.
const limit_mag = hexBytes("ea5b802ccbbc609bf15b7d072177417737d6c8de4d46d88696ec990f1c5eb24f62fae6ce67147e7a56fdfb7c428d32dfb005c0e2f4cf47dae96b56f1a0a35f74e72a036658ad3322e817f6ddde133828eb48420dd8aa14ae042fa8fba1e72266");

fn hexBytes(comptime h: []const u8) [h.len / 2]u8 {
    @setEvalBranchQuota(100_000);
    var out: [h.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, h) catch unreachable;
    return out;
}

// ---- big integer helpers (num-bigint semantics) -----------------------------------------------

fn isNeg(x: *const Int) bool {
    return !x.isPositive() and !x.eqlZero();
}

fn neg(x: *Int) void {
    if (!x.eqlZero()) x.negate();
}

fn eq(x: *const Int, y: *const Int) bool {
    return x.order(y.*) == .eq;
}

fn bitAt(x: *const Int, i: usize) bool {
    const lb = @bitSizeOf(Limb);
    if (i / lb >= x.len()) return false;
    return (x.limbs[i / lb] >> @intCast(i % lb)) & 1 != 0;
}

fn trailingZeros(x: *const Int) usize {
    var n: usize = 0;
    for (x.limbs[0..x.len()]) |l| {
        if (l != 0) return n + @ctz(l);
        n += @bitSizeOf(Limb);
    }
    return n;
}

/// x = sign * magnitude(big-endian bytes).
fn setMagBE(x: *Int, mag: []const u8, positive: bool) Allocator.Error!void {
    const lb = @sizeOf(Limb);
    const n = @max(1, (mag.len + lb - 1) / lb);
    try x.ensureCapacity(n);
    @memset(x.limbs[0..n], 0);
    for (mag, 0..) |byte, i| {
        const p = mag.len - 1 - i;
        x.limbs[p / lb] |= @as(Limb, byte) << @intCast((p % lb) * 8);
    }
    x.setMetadata(positive, n);
    x.normalize(n);
    if (x.eqlZero()) x.setSign(true);
}

/// Minimal big-endian magnitude (zero is one 0x00 byte, as BigUint::to_bytes_be).
fn magLen(x: *const Int) usize {
    return @max(1, (x.bitCountAbs() + 7) / 8);
}

fn writeMagBE(x: *const Int, out: []u8) void {
    const lb = @sizeOf(Limb);
    for (out, 0..) |*o, i| {
        const p = out.len - 1 - i;
        o.* = if (p / lb < x.len()) @truncate(x.limbs[p / lb] >> @intCast((p % lb) * 8)) else 0;
    }
}

/// num-bigint `twos_complement_be`.
fn twosComplementBE(b: []u8) void {
    var carry = true;
    var i = b.len;
    while (i > 0) {
        i -= 1;
        b[i] = ~b[i];
        if (carry) {
            b[i] +%= 1;
            carry = b[i] == 0;
        }
    }
}

/// `BigInt::from_signed_bytes_be`.
fn setSignedBE(gpa: Allocator, x: *Int, bytes: []const u8) Allocator.Error!void {
    if (bytes.len == 0) return x.set(0);
    if (bytes[0] <= 0x7f) return setMagBE(x, bytes, true);
    const mag = try gpa.dupe(u8, bytes);
    defer gpa.free(mag);
    twosComplementBE(mag);
    try setMagBE(x, mag, false);
}

/// `bcs::to_bytes(&x.to_signed_bytes_be())`: ULEB128 length then the bytes.
fn appendSignedBcs(gpa: Allocator, list: *std.ArrayList(u8), x: *const Int) Allocator.Error!void {
    const n = magLen(x);
    const negative = isNeg(x);
    const lb = @sizeOf(Limb);
    const p = n - 1;
    const first: u8 = if (p / lb < x.len()) @truncate(x.limbs[p / lb] >> @intCast((p % lb) * 8)) else 0;
    // -2^(8n-1) keeps its n bytes (0x80 00 ..).
    const exact_min = negative and first == 0x80 and powerOfTwo(x);
    const ext: usize = @intFromBool(first > 0x7f and !exact_min);
    const total = n + ext;
    var len_buf: [5]u8 = undefined;
    try list.appendSlice(gpa, ulebEncode(&len_buf, @intCast(total)));
    const start = list.items.len;
    try list.appendNTimes(gpa, 0, total);
    writeMagBE(x, list.items[start + ext ..]);
    if (negative) twosComplementBE(list.items[start..]);
}

fn powerOfTwo(x: *const Int) bool {
    var ones: usize = 0;
    for (x.limbs[0..x.len()]) |l| ones += @popCount(l);
    return ones == 1;
}

fn ulebEncode(buf: *[5]u8, v: u32) []const u8 {
    var x = v;
    var n: usize = 0;
    while (true) {
        const b: u8 = @truncate(x & 0x7f);
        x >>= 7;
        if (x == 0) {
            buf[n] = b;
            return buf[0 .. n + 1];
        }
        buf[n] = b | 0x80;
        n += 1;
    }
}

// ---- workspace --------------------------------------------------------------------------------

const n_tmp = 56;
// Slot ranges: 0..34 the caller (compose, double, hash_to_input), 35..36 junk quotient /
// remainder of the division helpers, 37..45 extended gcd, 46..49 partial xgcd and reduce,
// 50..55 jacobi.
const J0 = 35;
const J1 = 36;

const Ws = struct {
    gpa: Allocator,
    t: [n_tmp]Int,
    d: Int,
    limit: Int,

    fn init(gpa: Allocator) Allocator.Error!Ws {
        var ws: Ws = .{ .gpa = gpa, .t = undefined, .d = undefined, .limit = undefined };
        var k: usize = 0;
        errdefer for (ws.t[0..k]) |*x| x.deinit();
        while (k < n_tmp) : (k += 1) ws.t[k] = try Int.init(gpa);
        ws.d = try Int.init(gpa);
        errdefer ws.d.deinit();
        try setMagBE(&ws.d, &d3072_mag, false);
        ws.limit = try Int.init(gpa);
        errdefer ws.limit.deinit();
        try setMagBE(&ws.limit, &limit_mag, true);
        return ws;
    }

    fn deinit(ws: *Ws) void {
        for (&ws.t) |*x| x.deinit();
        ws.d.deinit();
        ws.limit.deinit();
    }

    /// q = a / b, truncated.
    fn tdiv(ws: *Ws, q: *Int, a: *const Int, b: *const Int) E!void {
        if (b.eqlZero()) return error.RustPanic;
        try q.divTrunc(&ws.t[J1], a, b);
    }

    /// r = a mod_floor b.
    fn modFloor(ws: *Ws, r: *Int, a: *const Int, b: *const Int) E!void {
        if (b.eqlZero()) return error.RustPanic;
        try ws.t[J0].divFloor(r, a, b);
    }

    /// q = a div_floor b.
    fn divFloor(ws: *Ws, q: *Int, a: *const Int, b: *const Int) E!void {
        if (b.eqlZero()) return error.RustPanic;
        try q.divFloor(&ws.t[J1], a, b);
    }
};

const Form = struct {
    a: Int,
    b: Int,
    c: Int,

    fn init(gpa: Allocator) Allocator.Error!Form {
        var a = try Int.init(gpa);
        errdefer a.deinit();
        var b = try Int.init(gpa);
        errdefer b.deinit();
        const c = try Int.init(gpa);
        return .{ .a = a, .b = b, .c = c };
    }

    fn deinit(f: *Form) void {
        f.a.deinit();
        f.b.deinit();
        f.c.deinit();
    }

    fn copy(f: *Form, o: *const Form) Allocator.Error!void {
        try f.a.copy(o.a.toConst());
        try f.b.copy(o.b.toConst());
        try f.c.copy(o.c.toConst());
    }

    fn eql(x: *const Form, y: *const Form) bool {
        return eq(&x.a, &y.a) and eq(&x.b, &y.b) and eq(&x.c, &y.c);
    }

    /// `bcs::from_bytes::<QuadraticForm>`: three byte vectors, nothing after them.
    fn parse(f: *Form, gpa: Allocator, bytes: []const u8) Allocator.Error!bool {
        var r = bcs.Reader.init(bytes);
        inline for (.{ &f.a, &f.b, &f.c }) |x| {
            const n = r.length() catch return false;
            const s = r.bytes(n) catch return false;
            try setSignedBE(gpa, x, s);
        }
        return r.remaining() == 0;
    }

    fn appendBcs(f: *const Form, gpa: Allocator, list: *std.ArrayList(u8)) Allocator.Error!void {
        try appendSignedBcs(gpa, list, &f.a);
        try appendSignedBcs(gpa, list, &f.b);
        try appendSignedBcs(gpa, list, &f.c);
    }
};

// ---- extended gcd (math/extended_gcd.rs) ------------------------------------------------------

const EeaOut = struct { gcd: *Int, x: ?*Int, y: *Int, adiv: *Int, bdiv: *Int };

/// `extended_euclidean_algorithm(a, b, compute_x)`: gcd = x * a + y * b with gcd >= 0, and
/// a / gcd, b / gcd. Outputs must not alias the inputs.
fn eea(ws: *Ws, a: *const Int, b: *const Int, out: EeaOut) E!void {
    const s0 = &ws.t[37];
    const s1 = &ws.t[38];
    const t0 = &ws.t[39];
    const t1 = &ws.t[40];
    const r0 = &ws.t[41];
    const r1 = &ws.t[42];
    const q = &ws.t[43];
    const rp = &ws.t[44];
    const tmp = &ws.t[45];
    try s0.set(0);
    try s1.set(1);
    try t0.set(1);
    try t1.set(0);
    try r0.copy(a.toConst());
    try r1.copy(b.toConst());
    const cx = out.x != null;
    while (!r0.eqlZero()) {
        try q.divTrunc(rp, r1, r0);
        r1.swap(r0);
        r0.swap(rp);
        s0.swap(s1);
        try tmp.mul(q, s1);
        try s0.sub(s0, tmp);
        if (cx) {
            t0.swap(t1);
            try tmp.mul(q, t1);
            try t0.sub(t0, tmp);
        }
    }
    try withSign(out.adiv, s0, a);
    const negate = isNeg(r1);
    try out.gcd.copy(r1.toConst());
    if (negate) neg(out.gcd);
    try out.y.copy(s1.toConst());
    if (negate) neg(out.y);
    if (out.x) |x| {
        try x.copy(t1.toConst());
        if (negate) neg(x);
        try withSign(out.bdiv, t0, b);
    } else {
        try ws.tdiv(out.bdiv, b, out.gcd);
    }
}

/// `BigInt::from_biguint(sign_of.sign(), value.magnitude())`.
fn withSign(out: *Int, value: *const Int, sign_of: *const Int) Allocator.Error!void {
    if (sign_of.eqlZero()) return out.set(0);
    try out.copy(value.toConst());
    out.abs();
    if (!sign_of.isPositive()) neg(out);
}

/// `partial_xgcd(bx, by, limit)`, in place; returns `iterated`.
fn partialXgcd(ws: *Ws, bx: *Int, by: *Int, x: *Int, y: *Int) E!bool {
    const q = &ws.t[46];
    const r = &ws.t[47];
    const tmp = &ws.t[48];
    try x.set(1);
    try y.set(0);
    var iterated = false;
    var odd = false;
    while (by.orderAbs(ws.limit) == .gt and !bx.eqlZero()) {
        try q.divTrunc(r, by, bx);
        by.swap(bx);
        bx.swap(r);
        x.swap(y);
        try tmp.mul(q, y);
        try x.sub(x, tmp);
        odd = !odd;
        iterated = true;
    }
    if (odd) {
        neg(by);
        neg(y);
    }
    return iterated;
}

// ---- reduction (class_group/reduction.rs) -----------------------------------------------------

fn incShr(x: *Int) Allocator.Error!void {
    if (x.isOdd()) try x.addScalar(x, 1);
    try x.shiftRight(x, 1);
}

fn reduce(ws: *Ws, f: *Form) E!void {
    const r = &ws.t[46];
    const ra = &ws.t[47];
    const tmp = &ws.t[48];
    // normalize
    const ord = f.b.orderAbs(f.a);
    const normal = ord == .lt or (ord == .eq and !isNeg(&f.b));
    if (!normal) {
        try ws.divFloor(r, &f.b, &f.a);
        try incShr(r);
        neg(r);
        try ra.mul(r, &f.a);
        try f.b.add(&f.b, ra);
        try tmp.mul(&f.b, r);
        try f.c.add(&f.c, tmp);
        try f.b.add(&f.b, ra);
    }
    while (true) {
        const o = f.a.order(f.c);
        if (o == .lt or (o == .eq and !isNeg(&f.b))) break;
        const s = r;
        const cs = ra;
        try ws.divFloor(s, &f.b, &f.c);
        try incShr(s);
        try cs.mul(&f.c, s);
        f.a.swap(&f.c);
        neg(&f.b);
        try f.b.add(&f.b, cs);
        try tmp.mul(&f.b, s);
        try f.c.add(&f.c, tmp);
        try f.b.add(&f.b, cs);
    }
}

// ---- composition and doubling (class_group/mod.rs) --------------------------------------------

/// out = lhs + rhs (`lhs.compose(rhs)`); out must not alias lhs or rhs.
fn compose(ws: *Ws, out: *Form, lhs: *const Form, rhs: *const Form) E!void {
    const T = &ws.t;
    var uu1 = &lhs.a;
    var v1 = &lhs.b;
    var w1 = &lhs.c;
    var uu2 = &rhs.a;
    var v2 = &rhs.b;
    var w2 = &rhs.c;
    // 1.
    if (w1.order(w2.*) == .lt) {
        std.mem.swap(*const Int, &uu1, &uu2);
        std.mem.swap(*const Int, &v1, &v2);
        std.mem.swap(*const Int, &w1, &w2);
    }
    const s = &T[0];
    const m = &T[1];
    try s.add(v1, v2);
    try s.shiftRight(s, 1);
    try m.sub(v2, s);
    // 2.
    const f = &T[2];
    const bz = &T[3];
    const cz = &T[4];
    const cy_cap = &T[5];
    const by_cap = &T[6];
    try eea(ws, uu2, uu1, .{ .gcd = f, .x = bz, .y = cz, .adiv = cy_cap, .bdiv = by_cap });
    const q = &T[7];
    const r = &T[8];
    if (f.eqlZero()) return error.RustPanic;
    try q.divTrunc(r, s, f);
    const g = &T[9];
    const bx_cap = &T[10];
    const dy_cap = &T[11];
    if (r.eqlZero()) {
        try g.copy(f.toConst());
        try bx_cap.mul(m, bz);
        try dy_cap.copy(q.toConst());
    } else {
        // 3.
        const ey = &T[12];
        const h = &T[13];
        try eea(ws, f, s, .{ .gcd = g, .x = null, .y = ey, .adiv = h, .bdiv = dy_cap });
        // 4.
        const t1 = &T[14];
        const t2 = &T[15];
        const t3 = &T[16];
        const l = &T[17];
        try ws.modFloor(t1, w1, h);
        try t2.mul(bz, t1);
        try ws.modFloor(t1, w2, h);
        try t3.mul(cz, t1);
        try t2.add(t2, t3);
        try t3.mul(ey, t2);
        try ws.modFloor(l, t3, h);
        try ws.tdiv(t1, m, h);
        try bx_cap.mul(bz, t1);
        try t2.mul(l, by_cap);
        try bx_cap.add(bx_cap, t2);
        try t1.mul(by_cap, h);
        by_cap.swap(t1);
        try t1.mul(cy_cap, h);
        cy_cap.swap(t1);
    }
    // 5.
    const bx = &T[18];
    const by = &T[19];
    const x = &T[20];
    const y = &T[21];
    try ws.modFloor(bx, bx_cap, by_cap);
    try by.copy(by_cap.toConst());
    const iterated = try partialXgcd(ws, bx, by, x, y);
    const t1 = &T[22];
    const t2 = &T[23];
    const cx = &T[24];
    const dx = &T[25];
    if (!iterated) {
        // 6.
        const qq = &T[26];
        try qq.mul(cy_cap, bx);
        try t1.sub(qq, m);
        try ws.tdiv(cx, t1, by_cap);
        try t1.mul(bx, dy_cap);
        try t1.sub(t1, w2);
        try ws.tdiv(dx, t1, by_cap);
        try out.a.mul(by, cy_cap);
        try t1.shiftLeft(qq, 1);
        try out.b.sub(v2, t1);
        try t1.mul(bx, cx);
        try t2.mul(g, dx);
        try out.c.sub(t1, t2);
    } else {
        // 7.
        const q1 = &T[26];
        const q2 = &T[27];
        const q3 = &T[28];
        const q4 = &T[29];
        const dy = &T[30];
        const cy = &T[31];
        try t1.mul(cy_cap, bx);
        try t2.mul(m, x);
        try t1.sub(t1, t2);
        try ws.tdiv(cx, t1, by_cap);
        try q1.mul(by, cx);
        try q2.add(q1, m);
        try t1.mul(dy_cap, bx);
        try t2.mul(w2, x);
        try t1.sub(t1, t2);
        try ws.tdiv(dx, t1, by_cap);
        try q3.mul(y, dx);
        try q4.add(q3, dy_cap);
        try ws.tdiv(dy, q4, x);
        if (!bz.eqlZero()) {
            try ws.tdiv(cy, q2, bx);
        } else {
            try t1.mul(cx, dy);
            try t1.sub(t1, w1);
            try ws.tdiv(cy, t1, dx);
        }
        // u3 = by * cy - g * y * dy
        try t1.mul(by, cy);
        try t2.mul(g, y);
        try t2.mul(t2, dy);
        try out.a.sub(t1, t2);
        // v3 = g * (q3 + q4) - q1 - q2
        try t1.add(q3, q4);
        try t2.mul(g, t1);
        try t2.sub(t2, q1);
        try out.b.sub(t2, q2);
        // w3 = bx * cx - g * x * dx
        try t1.mul(bx, cx);
        try t2.mul(g, x);
        try t2.mul(t2, dx);
        try out.c.sub(t1, t2);
    }
    try reduce(ws, out);
}

/// out = 2 * f (`Doubling::double`); out must not alias f.
fn double(ws: *Ws, out: *Form, f: *const Form) E!void {
    const T = &ws.t;
    const g = &T[0];
    const ey = &T[1];
    const by_cap = &T[2];
    const dy_cap = &T[3];
    try eea(ws, &f.a, &f.b, .{ .gcd = g, .x = null, .y = ey, .adiv = by_cap, .bdiv = dy_cap });
    const bx = &T[4];
    const by = &T[5];
    const x = &T[6];
    const y = &T[7];
    const t1 = &T[8];
    const t2 = &T[9];
    const dx = &T[10];
    try t1.mul(ey, &f.c);
    try ws.modFloor(bx, t1, by_cap);
    try by.copy(by_cap.toConst());
    const iterated = try partialXgcd(ws, bx, by, x, y);
    try out.a.mul(by, by);
    try out.c.mul(bx, bx);
    try t1.mul(by, bx);
    neg(t1);
    try out.b.shiftLeft(t1, 1);
    if (!iterated) {
        try t1.mul(bx, dy_cap);
        try t1.sub(t1, &f.c);
        try ws.tdiv(dx, t1, by_cap);
        try out.b.add(&out.b, &f.b);
        try t1.mul(g, dx);
        try out.c.sub(&out.c, t1);
    } else {
        const q1 = &T[11];
        const dy = &T[12];
        try t1.mul(bx, dy_cap);
        try t2.mul(&f.c, x);
        try t1.sub(t1, t2);
        try ws.tdiv(dx, t1, by_cap);
        try q1.mul(dx, y);
        try dy.add(q1, dy_cap);
        try t1.add(dy, q1);
        try t2.mul(g, t1);
        try out.b.add(&out.b, t2);
        try ws.tdiv(dy, dy, x);
        try t1.mul(g, y);
        try t1.mul(t1, dy);
        try out.a.sub(&out.a, t1);
        try t1.mul(g, x);
        try t1.mul(t1, dx);
        try out.c.sub(&out.c, t1);
    }
    try reduce(ws, out);
}

/// `QuadraticForm::from_a_b_and_discriminant`; false is InvalidInput.
fn fromAB(ws: *Ws, out: *Form, a: *const Int, b: *const Int) E!bool {
    if (!a.isPositive() or a.eqlZero()) return false;
    const num = &ws.t[J0 - 2];
    const den = &ws.t[J0 - 1];
    try num.mul(b, b);
    try num.sub(num, &ws.d);
    try den.shiftLeft(a, 2);
    try out.c.divTrunc(&ws.t[J1], num, den);
    if (!ws.t[J1].eqlZero()) return false;
    try out.a.copy(a.toConst());
    try out.b.copy(b.toConst());
    return true;
}

/// `is_in_group(D)`: b^2 - 4ac == D.
fn inGroup(ws: *Ws, f: *const Form) Allocator.Error!bool {
    const t1 = &ws.t[0];
    const t2 = &ws.t[1];
    try t1.mul(&f.b, &f.b);
    try t2.mul(&f.a, &f.c);
    try t2.shiftLeft(t2, 2);
    try t1.sub(t1, t2);
    return eq(t1, &ws.d);
}

// ---- primality (num-prime 0.5 `is_prime(x, bpsw)`) --------------------------------------------

const small_mr_bases = [_]u64{ 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 };

fn mulMod64(a: u64, b: u64, n: u64) u64 {
    return @intCast((@as(u128, a) * b) % n);
}

fn powMod64(b0: u64, e0: u64, n: u64) u64 {
    var r: u64 = 1 % n;
    var b = b0 % n;
    var e = e0;
    while (e != 0) : (e >>= 1) {
        if (e & 1 != 0) r = mulMod64(r, b, n);
        b = mulMod64(b, b, n);
    }
    return r;
}

/// Deterministic primality below 2^64 (num-prime `is_prime64`).
fn isPrime64(n: u64) bool {
    if (n < 2) return false;
    for (small_mr_bases) |p| {
        if (n == p) return true;
        if (n % p == 0) return false;
    }
    var d = n - 1;
    var s: u6 = 0;
    while (d & 1 == 0) : (s += 1) d >>= 1;
    outer: for (small_mr_bases) |a| {
        var x = powMod64(a, d, n);
        if (x == 1 or x == n - 1) continue;
        var i: u6 = 1;
        while (i < s) : (i += 1) {
            x = mulMod64(x, x, n);
            if (x == n - 1) continue :outer;
        }
        return false;
    }
    return true;
}

fn jacobi64(a0: u64, n0: u64) i8 {
    var a = a0 % n0;
    var n = n0;
    var t: i8 = 1;
    while (a != 0) {
        while (a & 1 == 0) {
            a >>= 1;
            const r = n & 7;
            if (r == 3 or r == 5) t = -t;
        }
        std.mem.swap(u64, &a, &n);
        if (a & 3 == 3 and n & 3 == 3) t = -t;
        a %= n;
    }
    return if (n == 1) t else 0;
}

/// Jacobi (a / n) for a small signed a and an odd n > 2^64 (so n > |a|).
fn jacobiSmall(a: i64, n: FfUint) i8 {
    var t: i8 = 1;
    var m = @abs(a);
    var nb: [40]u8 = undefined;
    n.toBytes(&nb, .little) catch unreachable;
    const n_mod8 = nb[0] & 7;
    if (a < 0 and n_mod8 & 3 == 3) t = -t;
    if (m == 0) return 0;
    while (m & 1 == 0) {
        m >>= 1;
        if (n_mod8 == 3 or n_mod8 == 5) t = -t;
    }
    if (m == 1) return t;
    var q = n;
    const r: u64 = @intCast(q.divRemPublic(@intCast(m)) catch unreachable);
    if (m & 3 == 3 and n_mod8 & 3 == 3) t = -t;
    return t * jacobi64(r, m);
}

fn feSmall(m: FfMod, v: i64) Fe {
    const x = Fe.fromPrimitive(u64, m, @abs(v)) catch unreachable;
    return if (v < 0) m.sub(m.zero, x) else x;
}

fn powFe(m: FfMod, b: Fe, e: FfUint) Fe {
    if (e.isZero()) return m.one();
    var eb: [40]u8 = undefined;
    e.toBytes(&eb, .big) catch unreachable;
    return m.powWithEncodedPublicExponent(b, &eb, .big) catch unreachable;
}

/// `is_sprp(2)` as num-prime loops it (`shift` squarings, then `x == 1`).
fn sprp2(m: FfMod, n: FfUint) bool {
    var nm1 = n;
    _ = nm1.subWithOverflow(FfUint.fromPrimitive(u8, 1) catch unreachable);
    const shift = nm1.trailingZeroBitsPublic();
    var u = nm1;
    u.shiftRightPublic(shift);
    const one = m.one();
    const mone = m.sub(m.zero, one);
    var x = powFe(m, feSmall(m, 2), u);
    if (x.eql(one) or x.eql(mone)) return true;
    for (0..shift) |_| {
        const y = m.sq(x);
        if (y.eql(one)) return false;
        if (y.eql(mone)) return true;
        x = y;
    }
    return x.eql(one);
}

/// Strong Lucas probable prime with Selfridge parameters (num-prime `is_slprp(None, None)`).
fn slprp(gpa: Allocator, m: FfMod, n: FfUint, n_be: []const u8) Allocator.Error!bool {
    var d: i64 = 5;
    while (true) : (d = if (d > 0) -(d + 2) else -d + 2) {
        if (d == 13 and try isSquare(gpa, n_be)) return false;
        const j = jacobiSmall(d, n);
        if (j == 0) return false; // |d| < n, so gcd(d, n) > 1
        if (j == -1) break;
    }
    const q = @divExact(1 - d, 4);
    const P = m.one();
    const Q = feSmall(m, q);
    const D = feSmall(m, d);
    var inv2 = n; // (n + 1) / 2
    _ = inv2.addWithOverflow(FfUint.fromPrimitive(u8, 1) catch unreachable);
    inv2.shiftRightPublic(1);
    var inv2b: [40]u8 = undefined;
    inv2.toBytes(&inv2b, .big) catch unreachable;
    const half = Fe.fromBytes(m, &inv2b, .big) catch unreachable;
    // n + 1 = d * 2^s
    var np1 = n;
    _ = np1.addWithOverflow(FfUint.fromPrimitive(u8, 1) catch unreachable);
    const s = np1.trailingZeroBitsPublic();
    var k = np1;
    k.shiftRightPublic(s);
    var kb: [40]u8 = undefined;
    k.toBytes(&kb, .big) catch unreachable;
    const bits = k.bitLenPublic();
    var U = P;
    var V = P;
    var Qk = Q;
    var i: usize = bits - 1;
    while (i > 0) {
        i -= 1;
        U = m.mul(U, V);
        V = m.sub(m.sq(V), m.add(Qk, Qk));
        Qk = m.sq(Qk);
        const bit = (kb[39 - i / 8] >> @intCast(i % 8)) & 1;
        if (bit != 0) {
            const nu = m.mul(m.add(m.mul(P, U), V), half);
            const nv = m.mul(m.add(m.mul(D, U), m.mul(P, V)), half);
            U = nu;
            V = nv;
            Qk = m.mul(Qk, Q);
        }
    }
    if (U.isZero() or V.isZero()) return true;
    var r: usize = 1;
    while (r < s) : (r += 1) {
        V = m.sub(m.sq(V), m.add(Qk, Qk));
        if (V.isZero()) return true;
        Qk = m.sq(Qk);
    }
    return false;
}

fn isSquare(gpa: Allocator, n_be: []const u8) Allocator.Error!bool {
    var n = try Int.init(gpa);
    defer n.deinit();
    var r = try Int.init(gpa);
    defer r.deinit();
    try setMagBE(&n, n_be, true);
    r.sqrt(&n) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => unreachable, // n >= 0
    };
    try r.mul(&r, &r);
    return eq(&r, &n);
}

/// num-prime `is_prime(x, Some(PrimalityTestConfig::bpsw())).probably()` for x >= 0 given
/// big-endian (at most 40 bytes).
fn isProbablePrime(gpa: Allocator, be_in: []const u8) Allocator.Error!bool {
    var be = be_in;
    while (be.len > 0 and be[0] == 0) be = be[1..];
    if (be.len == 0) return false;
    if (be[be.len - 1] & 1 == 0) return be.len == 1 and be[0] == 2;
    if (be.len <= 8) return isPrime64(std.mem.readVarInt(u64, be, .big));
    const n = FfUint.fromBytes(be, .big) catch unreachable;
    const m = FfMod.fromUint(n) catch unreachable;
    if (!sprp2(m, n)) return false;
    return slprp(gpa, m, n, be);
}

// ---- Wesolowski verify (vdf/wesolowski.rs) ----------------------------------------------------

pub const test_vectors = @import("vdf_test_vectors.zig");

const challenge_len = 33;

/// `hash_prime(seed, 33, &[0, 263])`.
fn hashPrime(gpa: Allocator, seed: []u8) Allocator.Error![challenge_len]u8 {
    while (true) {
        var blob: [challenge_len]u8 = undefined;
        var len: usize = 0;
        while (len < challenge_len) {
            var i = seed.len;
            while (i > 0) {
                i -= 1;
                seed[i] +%= 1;
                if (seed[i] != 0) break;
            }
            var h: [32]u8 = undefined;
            Sha256.hash(seed, &h, .{});
            const n = @min(32, challenge_len - len);
            @memcpy(blob[len..][0..n], h[0..n]);
            len += n;
        }
        blob[0] |= 0x80;
        blob[challenge_len - 1] |= 1;
        if (try isProbablePrime(gpa, &blob)) return blob;
    }
}

/// Little-endian bytes as BigUint::to_bytes_le (at least one byte).
fn leMinimal(buf: []u8) []const u8 {
    var n = buf.len;
    while (n > 1 and buf[n - 1] == 0) n -= 1;
    return buf[0..n];
}

fn testBit(bytes: []const u8, index: usize) bool {
    if (index >= 8 * bytes.len) return false;
    return (bytes[index >> 3] >> @intCast(index & 7)) & 1 != 0;
}

/// integer_utils `get_bits_from_bytes(bytes, start, end)`: bits [start, end), little-endian.
fn getBits(bytes: []const u8, start: usize, end: usize) usize {
    var r: usize = 0;
    var i = start;
    while (i < end) : (i += 1) {
        if (testBit(bytes, i)) r |= @as(usize, 1) << @intCast(i - start);
    }
    return r;
}

/// `bcs::from_bytes::<QuadraticForm>` of input, proof and output (in the native's order), then
/// `DefaultVDF::new(DISCRIMINANT_3072, iterations).verify(input, output, proof).is_ok()`.
pub fn verifyBcs(gpa: Allocator, input: []const u8, output: []const u8, proof: []const u8, iterations: u64) Allocator.Error!VerifyResult {
    return verifyInner(gpa, input, output, proof, iterations) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.RustPanic => .rust_panic,
    };
}

fn verifyInner(gpa: Allocator, input_b: []const u8, output_b: []const u8, proof_b: []const u8, iterations: u64) E!VerifyResult {
    var ws = try Ws.init(gpa);
    defer ws.deinit();
    var input = try Form.init(gpa);
    defer input.deinit();
    var output = try Form.init(gpa);
    defer output.deinit();
    var proof = try Form.init(gpa);
    defer proof.deinit();
    if (!try input.parse(gpa, input_b)) return .invalid_input;
    if (!try proof.parse(gpa, proof_b)) return .invalid_input;
    if (!try output.parse(gpa, output_b)) return .invalid_input;
    if (!try inGroup(&ws, &input) or !try inGroup(&ws, &output) or !try inGroup(&ws, &proof))
        return .{ .ok = false };

    // Fiat-Shamir: bcs(&(input, output, iterations, discriminant)).
    var seed: std.ArrayList(u8) = .empty;
    defer seed.deinit(gpa);
    try input.appendBcs(gpa, &seed);
    try output.appendBcs(gpa, &seed);
    var itb: [8]u8 = undefined;
    std.mem.writeInt(u64, &itb, iterations, .little);
    try seed.appendSlice(gpa, &itb);
    try appendSignedBcs(gpa, &seed, &ws.d);
    const challenge = try hashPrime(gpa, seed.items);

    // r = 2^iterations mod challenge.
    const cu = FfUint.fromBytes(&challenge, .big) catch unreachable;
    const cm = FfMod.fromUint(cu) catch unreachable;
    var r_le_buf: [40]u8 = undefined;
    if (iterations == 0) {
        @memset(&r_le_buf, 0);
        r_le_buf[0] = 1;
    } else {
        var eb: [8]u8 = undefined;
        std.mem.writeInt(u64, &eb, iterations, .big);
        const r = cm.powWithEncodedPublicExponent(feSmall(cm, 2), &eb, .big) catch unreachable;
        r.toBytes(&r_le_buf, .little) catch unreachable;
    }
    var c_le_buf: [challenge_len]u8 = undefined;
    for (&c_le_buf, 0..) |*o, i| o.* = challenge[challenge_len - 1 - i];
    const scalars = [2][]const u8{ leMinimal(&r_le_buf), leMinimal(&c_le_buf) };

    // WindowedScalarMultiplier<256, 5>::new(input, zero): cache[i] = cache[i - 1] + input; only
    // cache[0], cache[1] = input and cache[128..256] are read by two_scalar_mul.
    var forms: std.ArrayList(Form) = .empty;
    defer {
        for (forms.items) |*f| f.deinit();
        forms.deinit(gpa);
    }
    const n_forms = 1 + 2 + 128 + 16 + 1;
    try forms.ensureTotalCapacityPrecise(gpa, n_forms);
    for (0..n_forms) |_| forms.appendAssumeCapacity(try Form.init(gpa));
    const zero = &forms.items[0];
    const ping = forms.items[1..3];
    const hi = forms.items[3..131];
    const pm = forms.items[131..147];
    const tmp = &forms.items[147];
    {
        const one = &ws.t[J0 - 3];
        try one.set(1);
        if (!try fromAB(&ws, zero, one, one)) return error.RustPanic;
    }
    var prev: *const Form = &input;
    for (2..256) |i| {
        const dst: *Form = if (i >= 128) &hi[i - 128] else &ping[i & 1];
        try compose(&ws, dst, prev, &input);
        prev = dst;
    }
    // compute_multiples(proof, 5): 16 * proof, 17 * proof, .., 31 * proof.
    try pm[0].copy(&proof);
    for (1..5) |_| {
        try double(&ws, tmp, &pm[0]);
        std.mem.swap(Form, tmp, &pm[0]);
    }
    for (1..16) |k| try compose(&ws, &pm[k], &pm[k - 1], &proof);

    // multi_scalar_mul([r, challenge], [input, proof], {0: cache[128..256]}, 5, zero)
    const wsz = [2]usize{ 8, 5 };
    const elems = [2]*const Form{ &input, &proof };
    var result = &ping[0];
    try result.copy(zero);
    var spare = tmp;
    var is_zero = true;
    var in_window = [2]bool{ false, false };
    var idx_in = [2]usize{ 0, 0 };
    var pidx = [2]usize{ 0, 0 };
    const scalar_size = @max(scalars[0].len, scalars[1].len);
    var bit = scalar_size * 8;
    while (bit > 0) {
        bit -= 1;
        if (!is_zero) {
            try double(&ws, spare, result);
            std.mem.swap(*Form, &spare, &result);
        }
        for (0..2) |i| {
            var add: ?*const Form = null;
            if (in_window[i]) {
                idx_in[i] += 1;
                if (idx_in[i] == wsz[i]) {
                    add = if (i == 0) &hi[pidx[0]] else &pm[pidx[1]];
                    in_window[i] = false;
                }
            } else if (testBit(scalars[i], bit)) {
                if (bit >= wsz[i] - 1) {
                    in_window[i] = true;
                    idx_in[i] = 1;
                    pidx[i] = getBits(scalars[i], bit + 1 - wsz[i], bit);
                } else {
                    add = elems[i];
                }
            }
            if (add) |e| {
                if (is_zero) {
                    is_zero = false;
                    try result.copy(e);
                } else {
                    try compose(&ws, spare, result, e);
                    std.mem.swap(*Form, &spare, &result);
                }
            }
        }
    }
    return .{ .ok = result.eql(&output) };
}

// ---- hash_to_group (class_group/hash.rs) ------------------------------------------------------

/// rand_chacha 0.3 `ChaCha8Rng::from_seed(key)` read through `fill_bytes`.
const Rng = struct {
    key: [32]u8,
    counter: u64 = 0,
    buf: [64]u8 = undefined,
    pos: usize = 64,

    fn take(r: *Rng, out: []u8) void {
        for (out) |*b| {
            if (r.pos == 64) {
                ChaCha8.stream(&r.buf, r.counter, r.key, @splat(0));
                r.counter += 1;
                r.pos = 0;
            }
            b.* = r.buf[r.pos];
            r.pos += 1;
        }
    }

    /// `sample_odd_number(17, rng)` as little-endian bytes: fill_bytes of 17 bytes consumes five
    /// u32 words.
    fn sampleOdd17(r: *Rng) [17]u8 {
        var w: [20]u8 = undefined;
        r.take(&w);
        var o = w[0..17].*;
        o[0] |= 1;
        return o;
    }
};

const small_primes = [_]u8{ 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97 };

/// fastcrypto `jacobi(a, m)` for m > 0 odd (a literal port).
fn jacobiInt(ws: *Ws, a: *const Int, m: *const Int) E!i8 {
    const A = &ws.t[50];
    const M = &ws.t[51];
    const q = &ws.t[52];
    const r = &ws.t[53];
    try ws.modFloor(A, a, m);
    try M.copy(m.toConst());
    M.abs();
    var t = true;
    var m_1 = bitAt(M, 1);
    while (!A.eqlZero()) {
        const tz = trailingZeros(A);
        if (tz != 0) try A.shiftRight(A, tz);
        const a_1 = bitAt(A, 1);
        if (((tz & 1 == 1) and (m_1 != bitAt(M, 2))) != (m_1 and a_1)) t = !t;
        m_1 = a_1;
        A.swap(M);
        try q.divTrunc(r, A, M);
        A.swap(r);
    }
    try q.set(1);
    if (eq(M, q)) return if (t) 1 else -1;
    return 0;
}

fn intToFe(m: FfMod, x: *const Int) Fe {
    var b: [40]u8 = undefined;
    writeMagBE(x, &b);
    return Fe.fromBytes(m, &b, .big) catch unreachable;
}

fn feToInt(x: *Int, fe: Fe) Allocator.Error!void {
    var b: [40]u8 = undefined;
    fe.toBytes(&b, .big) catch unreachable;
    try setMagBE(x, &b, true);
}

fn uintOfInt(x: *const Int) FfUint {
    var b: [40]u8 = undefined;
    writeMagBE(x, &b);
    return FfUint.fromBytes(&b, .big) catch unreachable;
}

/// `1 << k` as a Rust i32 literal under release (no overflow checks): the shift amount is
/// masked to 5 bits.
fn i32Shl(k: u64) i64 {
    const v: i32 = @bitCast(@as(u32, 1) << @intCast(k & 31));
    return v;
}

fn powSmallExp(m: FfMod, b: Fe, e: i64) E!Fe {
    if (e < 0) return error.RustPanic; // num-bigint: negative exponent panics
    return powFe(m, b, FfUint.fromPrimitive(u64, @intCast(e)) catch unreachable);
}

/// `modular_square_root(a, p, false)` for a != 0 and an odd prime p < 2^136; null is
/// InvalidInput. The p = 5 mod 8 branch leaves its result unreduced in Rust; it is reduced
/// here, which the CRT step (a mod_floor p first) cannot tell apart.
fn modularSqrt(ws: *Ws, out: *Int, a: *const Int, p: *const Int) E!bool {
    const ar = &ws.t[20];
    try ws.modFloor(ar, a, p);
    const pu = uintOfInt(p);
    const m = FfMod.fromUint(pu) catch return false;
    const A = intToFe(m, ar);
    const one_u = FfUint.fromPrimitive(u8, 1) catch unreachable;
    switch (p.limbs[0] & 7) {
        3, 7 => {
            var e = pu;
            _ = e.addWithOverflow(one_u);
            e.shiftRightPublic(2);
            try feToInt(out, powFe(m, A, e));
        },
        5 => {
            var e = pu;
            _ = e.addWithOverflow(FfUint.fromPrimitive(u8, 3) catch unreachable);
            e.shiftRightPublic(3);
            var x = powFe(m, A, e);
            if (!m.sq(x).eql(A)) {
                var e2 = pu;
                _ = e2.subWithOverflow(one_u);
                e2.shiftRightPublic(2);
                x = m.mul(x, powFe(m, feSmall(m, 2), e2));
            }
            try feToInt(out, x);
        },
        1 => {
            // d = 2, 3, .. until (d / p) = -1; d >= p is InvalidInput.
            var d: u64 = 2;
            while (jacobiSmallInt(d, pu) != -1) {
                d += 1;
                if (pu.compare(FfUint.fromPrimitive(u64, d) catch unreachable) != .gt) return false;
            }
            var pm1 = pu;
            _ = pm1.subWithOverflow(one_u);
            const s: u64 = pm1.trailingZeroBitsPublic();
            var t = pm1;
            t.shiftRightPublic(@intCast(s));
            const a_t = powFe(m, A, t);
            const d_t = powFe(m, feSmall(m, @intCast(d)), t);
            const pm1_fe = m.sub(m.zero, m.one());
            var mm: i64 = 0;
            var i: u64 = 0;
            while (i < s) : (i += 1) {
                const e = i32Shl(s - 1 - i);
                const base = m.mul(a_t, try powSmallExp(m, d_t, mm));
                const lhs = try powSmallExp(m, base, e);
                if (lhs.eql(pm1_fe)) mm += i32Shl(i);
            }
            var t1 = t;
            _ = t1.addWithOverflow(one_u);
            t1.shiftRightPublic(1);
            const x = m.mul(powFe(m, A, t1), try powSmallExp(m, d_t, mm >> 1));
            try feToInt(out, x);
        },
        else => return false,
    }
    return true;
}

/// Jacobi (d / p) for small d >= 0 and odd p (any size up to the Uint capacity).
fn jacobiSmallInt(d: u64, p: FfUint) i8 {
    if (p.bitLenPublic() <= 64) {
        var b: [40]u8 = undefined;
        p.toBytes(&b, .little) catch unreachable;
        return jacobi64(d, std.mem.readInt(u64, b[0..8], .little));
    }
    return jacobiSmall(@intCast(d), p);
}

/// `QuadraticForm::hash_to_group_with_default_parameters(message, &DISCRIMINANT_3072)`, BCS.
pub fn hashToInputBcs(gpa: Allocator, out_alloc: Allocator, message: []const u8) Allocator.Error!HashResult {
    return hashInner(gpa, out_alloc, message) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.RustPanic => .rust_panic,
    };
}

fn hashInner(gpa: Allocator, out_alloc: Allocator, message: []const u8) E!HashResult {
    var ws = try Ws.init(gpa);
    defer ws.deinit();
    var key: [32]u8 = undefined;
    Sha256.hash(message, &key, .{});
    var rng: Rng = .{ .key = key };
    var chosen: [2][17]u8 = undefined;
    const factor = [2]*Int{ &ws.t[0], &ws.t[1] };
    const root = [2]*Int{ &ws.t[2], &ws.t[3] };
    for (0..2) |k| {
        while (true) {
            const le = rng.sampleOdd17();
            if (k == 1 and std.mem.eql(u8, &le, &chosen[0])) continue;
            var be: [17]u8 = undefined;
            for (&be, 0..) |*o, i| o.* = le[16 - i];
            var divisible = false;
            for (small_primes) |p| {
                var rem: u32 = 0;
                for (be) |byte| rem = (rem * 256 + byte) % p;
                if (rem == 0) {
                    divisible = true;
                    break;
                }
            }
            if (divisible) continue;
            try setMagBE(factor[k], &be, true);
            if (try jacobiInt(&ws, &ws.d, factor[k]) == 1 and try isProbablePrime(gpa, &be)) {
                chosen[k] = le;
                break;
            }
        }
        if (!try modularSqrt(&ws, root[k], &ws.d, factor[k])) return .invalid_input;
    }
    // a = p0 * p1; b = CRT(roots); b -= a when b is even.
    const a = &ws.t[4];
    const b = &ws.t[5];
    try a.mul(factor[0], factor[1]);
    if (!try crt2(&ws, b, root[0], factor[0], root[1], factor[1])) return error.RustPanic;
    if (b.isEven()) try b.sub(b, a);
    var form = try Form.init(gpa);
    defer form.deinit();
    if (!try fromAB(&ws, &form, a, b)) return .invalid_input;
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try form.appendBcs(gpa, &list);
    return .{ .ok = try out_alloc.dupe(u8, list.items) };
}

/// crt.rs `solve_simple_congruence_equation_system(a, p, b, q)`; false is an error (Rust's
/// caller `expect`s it, a panic).
fn crt2(ws: *Ws, out: *Int, a: *const Int, p: *const Int, b: *const Int, q: *const Int) E!bool {
    if (!p.isPositive() or p.eqlZero() or !q.isPositive() or q.eqlZero()) return false;
    const g = &ws.t[6];
    const x = &ws.t[7];
    const y = &ws.t[8];
    const ad = &ws.t[9];
    const bd = &ws.t[10];
    try eea(ws, p, q, .{ .gcd = g, .x = x, .y = y, .adiv = ad, .bdiv = bd });
    const one = &ws.t[11];
    try one.set(1);
    if (!eq(g, one)) return false;
    const am = &ws.t[12];
    const bm = &ws.t[13];
    const t1 = &ws.t[14];
    const t2 = &ws.t[15];
    try ws.modFloor(am, a, p);
    try ws.modFloor(bm, b, q);
    try t1.mul(am, y);
    try t1.mul(t1, q);
    try t2.mul(bm, x);
    try t2.mul(t2, p);
    try out.add(t1, t2);
    if (isNeg(out)) {
        try t1.mul(p, q);
        try out.add(out, t1);
    }
    return true;
}

// ---- tests (sui-framework tests/crypto/vdf_tests.move) ----------------------------------------

fn hexAlloc(a: Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

test "vdf: signed big-endian round trip (num-bigint to_signed_bytes_be)" {
    const gpa = std.testing.allocator;
    var x = try Int.init(gpa);
    defer x.deinit();
    const cases = [_][]const u8{ "00", "7f", "0080", "80", "ff", "ff7f", "8000", "00ff", "0100" };
    for (cases) |h| {
        const b = try hexAlloc(gpa, h);
        defer gpa.free(b);
        try setSignedBE(gpa, &x, b);
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(gpa);
        try appendSignedBcs(gpa, &list, &x);
        try std.testing.expectEqual(@as(usize, b.len), list.items[0]);
        try std.testing.expectEqualSlices(u8, b, list.items[1..]);
    }
    // Redundant sign bytes are not canonical: 0x00 0x01 decodes to 1 and re-encodes as 0x01.
    try setSignedBE(gpa, &x, &.{ 0x00, 0x01 });
    var list: std.ArrayList(u8) = .empty;
    defer list.deinit(gpa);
    try appendSignedBcs(gpa, &list, &x);
    try std.testing.expectEqualSlices(u8, &.{ 1, 1 }, list.items);
}

test "vdf: primality helpers" {
    try std.testing.expect(isPrime64(18446744073709551557));
    try std.testing.expect(!isPrime64(18446744073709551559));
    const gpa = std.testing.allocator;
    // 2^89 - 1 (prime), 2^89 + 1 (composite), 2^127 - 1 (prime), a Carmichael-free composite.
    var buf: [16]u8 = undefined;
    std.mem.writeInt(u128, &buf, (1 << 89) - 1, .big);
    try std.testing.expect(try isProbablePrime(gpa, &buf));
    std.mem.writeInt(u128, &buf, (1 << 89) + 1, .big);
    try std.testing.expect(!try isProbablePrime(gpa, &buf));
    std.mem.writeInt(u128, &buf, (1 << 127) - 1, .big);
    try std.testing.expect(try isProbablePrime(gpa, &buf));
    std.mem.writeInt(u128, &buf, ((1 << 61) - 1) * ((1 << 61) - 1), .big);
    try std.testing.expect(!try isProbablePrime(gpa, &buf));
}

test "vdf: hash_to_input and verify (sui::vdf_tests)" {
    const gpa = std.testing.allocator;
    const tv = test_vectors;
    {
        const r = try hashToInputBcs(gpa, gpa, "seed");
        const got = r.ok;
        defer gpa.free(got);
        const want = try hexAlloc(gpa, tv.seed_expected);
        defer gpa.free(want);
        try std.testing.expectEqualSlices(u8, want, got);
    }
    const seed = try hexAlloc(gpa, tv.input_seed);
    defer gpa.free(seed);
    const input = try hexAlloc(gpa, tv.input);
    defer gpa.free(input);
    {
        const r = try hashToInputBcs(gpa, gpa, seed);
        defer gpa.free(r.ok);
        try std.testing.expectEqualSlices(u8, input, r.ok);
    }
    const output = try hexAlloc(gpa, tv.output);
    defer gpa.free(output);
    const proof = try hexAlloc(gpa, tv.proof);
    defer gpa.free(proof);
    const output101 = try hexAlloc(gpa, tv.output_101);
    defer gpa.free(output101);
    const proof101 = try hexAlloc(gpa, tv.proof_101);
    defer gpa.free(proof101);
    try std.testing.expectEqual(VerifyResult{ .ok = true }, try verifyBcs(gpa, input, output, proof, 100));
    try std.testing.expectEqual(VerifyResult{ .ok = false }, try verifyBcs(gpa, input, output101, proof101, 100));
    try std.testing.expectEqual(VerifyResult{ .ok = true }, try verifyBcs(gpa, input, output101, proof101, 101));
    try std.testing.expectEqual(VerifyResult{ .ok = false }, try verifyBcs(gpa, input, output, proof, 101));
    const iwg = try hexAlloc(gpa, tv.input_wg);
    defer gpa.free(iwg);
    const owg = try hexAlloc(gpa, tv.output_wg);
    defer gpa.free(owg);
    const pwg = try hexAlloc(gpa, tv.proof_wg);
    defer gpa.free(pwg);
    try std.testing.expectEqual(VerifyResult{ .ok = false }, try verifyBcs(gpa, iwg, owg, pwg, 100));
    const bad = [_]u8{ 0xab, 0xcd };
    try std.testing.expectEqual(VerifyResult.invalid_input, try verifyBcs(gpa, &bad, output, proof, 100));
    try std.testing.expectEqual(VerifyResult.invalid_input, try verifyBcs(gpa, input, &bad, proof, 100));
    try std.testing.expectEqual(VerifyResult.invalid_input, try verifyBcs(gpa, input, output, &bad, 100));
    // Trailing bytes after the third vector are a BCS error.
    const trail = try std.mem.concat(gpa, u8, &[_][]const u8{ input, &[_]u8{0} });
    defer gpa.free(trail);
    try std.testing.expectEqual(VerifyResult.invalid_input, try verifyBcs(gpa, trail, output, proof, 100));
}
