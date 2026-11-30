//! ML-DSA-65 verification (FIPS 204 ML-DSA.Verify, empty context), written for speed: the
//! steps and every decoding rule are mldsa-native's `crypto_sign_verify` (the code behind
//! fastcrypto-pq), so the verdict is the same for every input.
//!
//! - Keccak runs four lanes at once (Keccak-f[1600] over @Vector(4, u64)): the 30 SHAKE128
//!   streams of ExpandA, and tr = H(pk) on one lane while the others sample. Each entry of A
//!   is multiplied into its row's accumulator as soon as it is sampled: no matrix in memory.
//! - c * t1 is computed directly from c's 49 signed positions (shifted copies of t1), so only
//!   z is transformed forward and only A z backward: 11 NTTs instead of 18.
//! - The NTTs work on @Vector(8, i32) with Montgomery multiplication (even and odd lanes as
//!   64-bit products, vpmuldq on AVX2) and no reduction between layers (the reference bounds);
//!   the three layers of length 4, 2 and 1 are done inside vectors with shuffles.
//! - Everything lives in the frame (about 20 KB); nothing allocates.
//!
//! On Zen 2 and other AVX2 x86-64 CPUs it runs as the AVX2 kernel object through core/cpu.zig dispatch.
const std = @import("std");
const keccak = @import("hash").keccak;

pub const pk_len = 1952;
pub const sig_len = 3309;

const q: i32 = 8380417;
const qinv: i32 = 58728449; // q^-1 mod 2^32
const N = 256;
const K = 6;
const L = 5;
const tau = 49;
const beta = 196;
const gamma1: i32 = 1 << 19;
const gamma2: i32 = (q - 1) / 32;
const omega = 55;
const ctilde_len = 48;
const polyz_bytes = 640;
const polyt1_bytes = 320;
const polyw1_bytes = 128;
const shake128_rate = 168;
const shake256_rate = 136;

const V = @Vector(8, i32);
const V4 = @Vector(4, u64);

const Poly = [N / 8]V;

inline fn coeffs(p: *Poly) *[N]i32 {
    return @ptrCast(p);
}

inline fn splat(x: i32) V {
    return @splat(x);
}

// ---- arithmetic -------------------------------------------------------------------------------

const V4i = @Vector(4, i64);

/// Sign-extends the low 32 bits of each 64-bit lane (the operand form of vpmuldq).
inline fn sx32(x: V4i) V4i {
    return (x << @splat(32)) >> @splat(32);
}

/// mldsa-native `montgomery_reduce(a * b)`: a * b * 2^-32 mod q, |result| < q for
/// |a * b| < 2^31 q. Even and odd lanes are multiplied separately as 64-bit products (vpmuldq
/// on AVX2); the low halves of p - t q are zero, so the high halves are the results.
inline fn montMul(a: V, b: V) V {
    const av: V4i = @bitCast(a);
    const bv: V4i = @bitCast(b);
    const p0 = sx32(av) * sx32(bv);
    const p1 = (av >> @splat(32)) * (bv >> @splat(32));
    const g0 = sx32(sx32(p0) * @as(V4i, @splat(qinv))) * @as(V4i, @splat(q));
    const g1 = sx32(sx32(p1) * @as(V4i, @splat(qinv))) * @as(V4i, @splat(q));
    const r0 = (p0 - g0) >> @splat(32);
    const r1 = (p1 - g1) & @as(V4i, @splat(@as(i64, @bitCast(@as(u64, 0xffffffff00000000)))));
    return @bitCast((r0 & @as(V4i, @splat(0xffffffff))) | r1);
}

/// `reduce32`: a representative of a mod q in [-6283009, 6283008].
inline fn reduce32(a: V) V {
    const t = (a +% splat(1 << 22)) >> @splat(23);
    return a -% t *% splat(q);
}

/// `caddq`: a + q if a < 0.
inline fn caddq(a: V) V {
    return a +% ((a >> @splat(31)) & splat(q));
}

// ---- NTT --------------------------------------------------------------------------------------

/// mldsa-native `zetas`: 2^32 * 1753^brv8(i) mod q, centred; zetas[0] is not used.
const zetas: [N]i32 = blk: {
    @setEvalBranchQuota(2_000_000);
    var z: [N]i32 = undefined;
    const mont: u64 = (@as(u64, 1) << 32) % @as(u64, q);
    for (0..N) |i| {
        const e = @bitReverse(@as(u8, @intCast(i)));
        var r: u64 = 1;
        for (0..e) |_| r = r * 1753 % @as(u64, q);
        var v: i64 = @intCast(mont * r % @as(u64, q));
        if (v > (q - 1) / 2) v -= q;
        z[i] = @intCast(v);
    }
    z[0] = 0;
    break :blk z;
};

/// Zeta vectors of the in-vector layers, per pair of vectors (16 coefficients).
const zv4: [16]V = blk: {
    var t: [16]V = undefined;
    for (0..16) |m| {
        var a: [8]i32 = undefined;
        for (0..8) |e| a[e] = zetas[32 + 2 * m + e / 4];
        t[m] = a;
    }
    break :blk t;
};
const zv2: [16]V = blk: {
    var t: [16]V = undefined;
    for (0..16) |m| {
        var a: [8]i32 = undefined;
        for (0..8) |e| a[e] = zetas[64 + 4 * m + e / 2];
        t[m] = a;
    }
    break :blk t;
};
const zv1: [16]V = blk: {
    var t: [16]V = undefined;
    for (0..16) |m| {
        var a: [8]i32 = undefined;
        for (0..8) |e| a[e] = zetas[128 + 8 * m + e];
        t[m] = a;
    }
    break :blk t;
};
/// The same for the inverse transform: -zetas[...] in the order invntt_tomont takes them.
const izv1: [16]V = blk: {
    var t: [16]V = undefined;
    for (0..16) |m| {
        var a: [8]i32 = undefined;
        for (0..8) |e| a[e] = -zetas[255 - (8 * m + e)];
        t[m] = a;
    }
    break :blk t;
};
const izv2: [16]V = blk: {
    var t: [16]V = undefined;
    for (0..16) |m| {
        var a: [8]i32 = undefined;
        for (0..8) |e| a[e] = -zetas[127 - (4 * m + e / 2)];
        t[m] = a;
    }
    break :blk t;
};
const izv4: [16]V = blk: {
    var t: [16]V = undefined;
    for (0..16) |m| {
        var a: [8]i32 = undefined;
        for (0..8) |e| a[e] = -zetas[63 - (2 * m + e / 4)];
        t[m] = a;
    }
    break :blk t;
};

// Shuffle masks: `lo`/`hi` gather the two halves of each butterfly from a pair of vectors,
// `back0`/`back1` put the results where they came from.
const S = struct { lo: @Vector(8, i32), hi: @Vector(8, i32), back0: @Vector(8, i32), back1: @Vector(8, i32) };
const s4: S = .{
    .lo = .{ 0, 1, 2, 3, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 2), ~@as(i32, 3) },
    .hi = .{ 4, 5, 6, 7, ~@as(i32, 4), ~@as(i32, 5), ~@as(i32, 6), ~@as(i32, 7) },
    .back0 = .{ 0, 1, 2, 3, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 2), ~@as(i32, 3) },
    .back1 = .{ 4, 5, 6, 7, ~@as(i32, 4), ~@as(i32, 5), ~@as(i32, 6), ~@as(i32, 7) },
};
const s2: S = .{
    .lo = .{ 0, 1, 4, 5, ~@as(i32, 0), ~@as(i32, 1), ~@as(i32, 4), ~@as(i32, 5) },
    .hi = .{ 2, 3, 6, 7, ~@as(i32, 2), ~@as(i32, 3), ~@as(i32, 6), ~@as(i32, 7) },
    .back0 = .{ 0, 1, ~@as(i32, 0), ~@as(i32, 1), 2, 3, ~@as(i32, 2), ~@as(i32, 3) },
    .back1 = .{ 4, 5, ~@as(i32, 4), ~@as(i32, 5), 6, 7, ~@as(i32, 6), ~@as(i32, 7) },
};
const s1: S = .{
    .lo = .{ 0, 2, 4, 6, ~@as(i32, 0), ~@as(i32, 2), ~@as(i32, 4), ~@as(i32, 6) },
    .hi = .{ 1, 3, 5, 7, ~@as(i32, 1), ~@as(i32, 3), ~@as(i32, 5), ~@as(i32, 7) },
    .back0 = .{ 0, ~@as(i32, 0), 1, ~@as(i32, 1), 2, ~@as(i32, 2), 3, ~@as(i32, 3) },
    .back1 = .{ 4, ~@as(i32, 4), 5, ~@as(i32, 5), 6, ~@as(i32, 6), 7, ~@as(i32, 7) },
};

inline fn fwdInVector(a: *Poly, comptime s: S, comptime zv: [16]V) void {
    @setEvalBranchQuota(100_000);
    inline for (0..16) |m| {
        const x = a[2 * m];
        const y = a[2 * m + 1];
        const lo = @shuffle(i32, x, y, s.lo);
        const hi = @shuffle(i32, x, y, s.hi);
        const t = montMul(zv[m], hi);
        const nlo = lo +% t;
        const nhi = lo -% t;
        a[2 * m] = @shuffle(i32, nlo, nhi, s.back0);
        a[2 * m + 1] = @shuffle(i32, nlo, nhi, s.back1);
    }
}

inline fn invInVector(a: *Poly, comptime s: S, comptime zv: [16]V) void {
    @setEvalBranchQuota(100_000);
    inline for (0..16) |m| {
        const x = a[2 * m];
        const y = a[2 * m + 1];
        const lo = @shuffle(i32, x, y, s.lo);
        const hi = @shuffle(i32, x, y, s.hi);
        const nlo = lo +% hi;
        const nhi = montMul(zv[m], lo -% hi);
        a[2 * m] = @shuffle(i32, nlo, nhi, s.back0);
        a[2 * m + 1] = @shuffle(i32, nlo, nhi, s.back1);
    }
}

/// mldsa-native `ntt`: |input| < q gives |output| < 9q.
fn ntt(a: *Poly) void {
    @setEvalBranchQuota(100_000);
    comptime var k: usize = 0;
    inline for (.{ 16, 8, 4, 2, 1 }) |lv| {
        comptime var start: usize = 0;
        inline while (start < N / 8) : (start += 2 * lv) {
            k += 1;
            const z = splat(zetas[k]);
            inline for (start..start + lv) |j| {
                const t = montMul(z, a[j + lv]);
                a[j + lv] = a[j] -% t;
                a[j] = a[j] +% t;
            }
        }
    }
    fwdInVector(a, s4, zv4);
    fwdInVector(a, s2, zv2);
    fwdInVector(a, s1, zv1);
}

/// mldsa-native `invntt_tomont`: |input| < q gives |output| < q.
fn invntt(a: *Poly) void {
    @setEvalBranchQuota(100_000);
    invInVector(a, s1, izv1);
    invInVector(a, s2, izv2);
    invInVector(a, s4, izv4);
    comptime var k: usize = 32;
    inline for (.{ 1, 2, 4, 8, 16 }) |lv| {
        comptime var start: usize = 0;
        inline while (start < N / 8) : (start += 2 * lv) {
            k -= 1;
            const z = splat(-zetas[k]);
            inline for (start..start + lv) |j| {
                const t = a[j];
                a[j] = t +% a[j + lv];
                a[j + lv] = montMul(z, t -% a[j + lv]);
            }
        }
    }
    const f = splat(41978); // 2^64 / 256 mod q
    for (a) |*v| v.* = montMul(f, v.*);
}

// ---- Keccak -----------------------------------------------------------------------------------

const rc = [24]u64{
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};
const rho = [25]u6{ 0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14 };

inline fn rotl4(x: V4, comptime r: u6) V4 {
    if (r == 0) return x;
    return (x << @splat(r)) | (x >> @splat(@as(u6, @intCast(64 - @as(u7, r)))));
}

/// Four Keccak-f[1600] permutations at once, lane m of every word being state m.
fn permute4(a: *[25]V4) void {
    @setEvalBranchQuota(100_000);
    var s = a.*;
    inline for (0..24) |round| {
        var c: [5]V4 = undefined;
        inline for (0..5) |x| c[x] = s[x] ^ s[x + 5] ^ s[x + 10] ^ s[x + 15] ^ s[x + 20];
        var d: [5]V4 = undefined;
        inline for (0..5) |x| d[x] = c[(x + 4) % 5] ^ rotl4(c[(x + 1) % 5], 1);
        var n: [25]V4 = undefined;
        inline for (0..5) |yo| {
            var br: [5]V4 = undefined;
            inline for (0..5) |X| {
                const sx = (3 * yo + X) % 5;
                br[X] = rotl4(s[sx + 5 * X] ^ d[sx], rho[sx + 5 * X]);
            }
            inline for (0..5) |X| n[X + 5 * yo] = br[X] ^ (~br[(X + 1) % 5] & br[(X + 2) % 5]);
        }
        s = n;
        s[0] ^= @as(V4, @splat(rc[round]));
    }
    a.* = s;
}

const Shake256 = struct {
    st: [25]u64 = @splat(0),
    pos: usize = 0,

    inline fn bytes(s: *Shake256) *[200]u8 {
        return @ptrCast(&s.st);
    }

    fn update(s: *Shake256, data: []const u8) void {
        var in = data;
        if (s.pos > 0) {
            const n = @min(shake256_rate - s.pos, in.len);
            for (in[0..n], s.bytes()[s.pos..][0..n]) |x, *y| y.* ^= x;
            s.pos += n;
            in = in[n..];
            if (s.pos < shake256_rate) return;
            keccak.permute(&s.st);
            s.pos = 0;
        }
        if (in.len >= shake256_rate) {
            const nb = in.len / shake256_rate;
            keccak.absorb(&s.st, in.ptr, shake256_rate / 8, nb);
            in = in[nb * shake256_rate ..];
        }
        for (in, s.bytes()[0..in.len]) |x, *y| y.* ^= x;
        s.pos = in.len;
    }

    /// Pads, permutes and returns the first output block.
    fn finish(s: *Shake256) *const [shake256_rate]u8 {
        s.bytes()[s.pos] ^= 0x1f;
        s.bytes()[shake256_rate - 1] ^= 0x80;
        keccak.permute(&s.st);
        return s.bytes()[0..shake256_rate];
    }

    fn next(s: *Shake256) *const [shake256_rate]u8 {
        keccak.permute(&s.st);
        return s.bytes()[0..shake256_rate];
    }
};

// ---- encodings --------------------------------------------------------------------------------

/// `polyz_unpack` (gamma1 = 2^19) and `polyvecl_chknorm(gamma1 - beta)`: false when a
/// coefficient is out of bound.
fn unpackZ(r: *Poly, a: *const [polyz_bytes]u8) bool {
    const c = coeffs(r);
    for (0..N / 2) |i| {
        const b = a[5 * i ..][0..5];
        const x0: i32 = @intCast((@as(u32, b[0]) | @as(u32, b[1]) << 8 | @as(u32, b[2]) << 16) & 0xfffff);
        const x1: i32 = @intCast((@as(u32, b[2]) >> 4 | @as(u32, b[3]) << 4 | @as(u32, b[4]) << 12) & 0xfffff);
        c[2 * i] = gamma1 - x0;
        c[2 * i + 1] = gamma1 - x1;
    }
    const bound = splat(gamma1 - beta);
    var bad: @Vector(8, bool) = @splat(false);
    for (r) |v| bad = bad | (@abs(v) >= @as(@Vector(8, u32), @bitCast(bound)));
    return !@reduce(.Or, bad);
}

/// `unpack_sig`'s hint rules: the switch-over points `b[omega + i]` non-decreasing and at
/// most omega, indices strictly increasing inside a polynomial, unused slots zero.
fn hintsValid(h: *const [omega + K]u8) bool {
    var k: usize = 0;
    for (0..K) |i| {
        const end = h[omega + i];
        if (end < k or end > omega) return false;
        var j = k;
        while (j < end) : (j += 1) {
            if (j > k and h[j] <= h[j - 1]) return false;
        }
        k = end;
    }
    for (h[k..omega]) |b| if (b != 0) return false;
    return true;
}

/// `decompose` for gamma2 = (q - 1) / 32: the high part a1 and the sign of the low part
/// (a0 > 0), for a in [0, q).
inline fn decomposeV(a: V) struct { a1: V, pos: @Vector(8, bool) } {
    var a1 = (a +% splat(127)) >> @splat(7);
    a1 = ((a1 *% splat(1025) +% splat(1 << 21)) >> @splat(22)) & splat(15);
    var a0 = a -% a1 *% splat(2 * gamma2);
    a0 -%= ((splat((q - 1) / 2) -% a0) >> @splat(31)) & splat(q);
    return .{ .a1 = a1, .pos = a0 > splat(0) };
}

/// `poly_challenge`: SampleInBall over all of c~ (FIPS 204), returned as its tau nonzero
/// positions with their signs.
const Sparse = struct { pos: [tau]u16, neg: [tau]bool };

fn challenge(out: *Sparse, ctilde: *const [ctilde_len]u8) void {
    var sh: Shake256 = .{};
    sh.update(ctilde);
    var buf = sh.finish();
    var signs = std.mem.readInt(u64, buf[0..8], .little);
    var pos: usize = 8;
    var cc: [N]i8 = @splat(0);
    for (N - tau..N) |i| {
        var b: usize = undefined;
        while (true) {
            if (pos >= shake256_rate) {
                buf = sh.next();
                pos = 0;
            }
            b = buf[pos];
            pos += 1;
            if (b <= i) break;
        }
        cc[i] = cc[b];
        cc[b] = 1 - 2 * @as(i8, @intCast(signs & 1));
        signs >>= 1;
    }
    var k: usize = 0;
    for (cc, 0..) |x, i| {
        if (x == 0) continue;
        out.pos[k] = @intCast(i);
        out.neg[k] = x < 0;
        k += 1;
    }
    std.debug.assert(k == tau);
}

// ---- verification -----------------------------------------------------------------------------

/// `rej_uniform` over one SHAKE128 block: candidates of 3 bytes (23 bits), kept below q.
/// Eight at a time while all eight are kept (a rejection has probability 2^-10).
inline fn sampleBlock(c: *[N]i32, n0: usize, blk: *const [shake128_rate + 8]u8) usize {
    const mask = comptime blk: {
        var m: [32]i32 = undefined;
        for (0..8) |i| {
            for (0..3) |j| m[4 * i + j] = 3 * i + j;
            m[4 * i + 3] = -1;
        }
        break :blk m;
    };
    const zero: @Vector(32, u8) = @splat(0);
    var n = n0;
    var g: usize = 0;
    while (g < shake128_rate / 24) : (g += 1) {
        if (n >= N) break;
        const raw: @Vector(32, u8) = blk[24 * g ..][0..32].*;
        const w: @Vector(8, u32) = @bitCast(@shuffle(u8, raw, zero, mask));
        const t: V = @bitCast(w & @as(@Vector(8, u32), @splat(0x7fffff)));
        if (n + 8 <= N and @reduce(.And, t < splat(q))) {
            c[n..][0..8].* = t;
            n += 8;
            continue;
        }
        const ta: [8]i32 = t;
        for (ta) |x| {
            if (x < q and n < N) {
                c[n] = x;
                n += 1;
            }
        }
    }
    return n;
}

/// ExpandA and tr = H(pk, 64) on four Keccak lanes. Lane jobs: the 30 SHAKE128 streams of A
/// (each entry is multiplied into its row's accumulator as soon as it is sampled:
/// acc[i] = sum_j A[i][j] * zh[j], Montgomery products, |acc| < 5q) and the 15-block SHAKE256
/// absorption of pk, which runs on lane 0 while the other three sample A.
fn expandAndTr(acc: *[K]Poly, pk: *const [pk_len]u8, zh: *const [L]Poly, tr: *[64]u8) void {
    const tr_blocks = pk_len / shake256_rate + 1; // 14 whole blocks and the padded tail
    const Kind = enum { idle, a, tr };
    for (acc) |*p| p.* = @splat(splat(0));
    var rho_w: [4]u64 = undefined;
    for (0..4) |w| rho_w[w] = std.mem.readInt(u64, pk[8 * w ..][0..8], .little);
    var tail: [shake256_rate]u8 = @splat(0);
    @memcpy(tail[0 .. pk_len % shake256_rate], pk[(tr_blocks - 1) * shake256_rate ..]);
    tail[pk_len % shake256_rate] ^= 0x1f;
    tail[shake256_rate - 1] ^= 0x80;

    var st: [25]V4 = @splat(@splat(0));
    const words: *[25][4]u64 = @ptrCast(&st);
    var a: [4]Poly = undefined;
    var kind: [4]Kind = .{ .tr, .a, .a, .a };
    var job: [4]usize = .{ 0, 0, 1, 2 }; // A entry, or the next pk block for the tr lane
    var ctr: [4]usize = .{ 0, 0, 0, 0 };
    var next_a: usize = 3;
    var blk: [shake128_rate + 8]u8 = @splat(0);

    const startA = struct {
        fn f(ws: *[25][4]u64, m: usize, idx: usize, rw: *const [4]u64) void {
            for (0..25) |w| ws[w][m] = 0;
            for (0..4) |w| ws[w][m] = rw[w];
            ws[4][m] = @as(u64, idx % L) | @as(u64, idx / L) << 8 | 0x1f << 16;
            ws[shake128_rate / 8 - 1][m] = @as(u64, 0x80) << 56;
        }
    }.f;
    const xorBlock = struct {
        fn f(ws: *[25][4]u64, m: usize, b: *const [shake256_rate]u8) void {
            for (0..shake256_rate / 8) |w| ws[w][m] ^= std.mem.readInt(u64, b[8 * w ..][0..8], .little);
        }
    }.f;
    for (1..4) |m| startA(words, m, job[m], &rho_w);
    xorBlock(words, 0, pk[0..shake256_rate]);
    job[0] = 1;

    while (true) {
        permute4(&st);
        var active = false;
        for (0..4) |m| {
            switch (kind[m]) {
                .idle => continue,
                .tr => {
                    if (job[0] == tr_blocks) {
                        for (0..8) |w| std.mem.writeInt(u64, tr[8 * w ..][0..8], words[w][0], .little);
                        kind[0] = .idle;
                    } else {
                        const b = job[0];
                        xorBlock(words, 0, if (b == tr_blocks - 1) &tail else pk[b * shake256_rate ..][0..shake256_rate]);
                        job[0] = b + 1;
                        active = true;
                        continue;
                    }
                },
                .a => {
                    for (0..shake128_rate / 8) |w| std.mem.writeInt(u64, blk[8 * w ..][0..8], words[w][m], .little);
                    ctr[m] = sampleBlock(coeffs(&a[m]), ctr[m], &blk);
                    if (ctr[m] < N) {
                        active = true;
                        continue;
                    }
                    const idx = job[m];
                    const row = &acc[idx / L];
                    for (row, &a[m], &zh[idx % L]) |*r, av, zv| r.* +%= montMul(av, zv);
                    kind[m] = .idle;
                },
            }
            // the lane is free: the next entry of A
            if (next_a < K * L) {
                kind[m] = .a;
                job[m] = next_a;
                ctr[m] = 0;
                startA(words, m, next_a, &rho_w);
                next_a += 1;
                active = true;
            }
        }
        if (!active) break;
    }
}

/// c * t1 * 2^13 in the normal domain, c sparse: t1 negacyclically shifted by each position of
/// c, added or subtracted. ext = (-t1, t1), so ext[256 - p + n] is the coefficient that lands
/// on n. |result| < tau * 1023 * 2^13 < 2^29.
fn sparseTimesT1(out: *Poly, c: *const Sparse, t1: *const [polyt1_bytes]u8) void {
    var ext: [2 * N]i32 align(32) = undefined;
    for (0..N / 4) |i| {
        const w = std.mem.readInt(u40, t1[5 * i ..][0..5], .little);
        inline for (0..4) |e| {
            const v: i32 = @intCast((w >> (10 * e)) & 0x3ff);
            ext[N + 4 * i + e] = v;
            ext[4 * i + e] = -v;
        }
    }
    var r: Poly = @splat(splat(0));
    for (c.pos, c.neg) |p, ng| {
        const base = ext[N - @as(usize, p) ..];
        if (ng) {
            for (&r, 0..) |*v, j| v.* -%= @as(V, base[8 * j ..][0..8].*);
        } else {
            for (&r, 0..) |*v, j| v.* +%= @as(V, base[8 * j ..][0..8].*);
        }
    }
    for (&r) |*v| v.* <<= @splat(13);
    out.* = r;
}

/// ML-DSA.Verify(pk, msg, sig) with the empty context, as mldsa-native's
/// `crypto_sign_verify` (pure, ctx = "").
pub fn verify(pk: *const [pk_len]u8, msg: []const u8, sig: *const [sig_len]u8) bool {
    const ctilde = sig[0..ctilde_len];
    const hint = sig[ctilde_len + L * polyz_bytes ..][0 .. omega + K];
    if (!hintsValid(hint)) return false;

    var zh: [L]Poly = undefined;
    for (&zh, 0..) |*p, j| {
        if (!unpackZ(p, sig[ctilde_len + j * polyz_bytes ..][0..polyz_bytes])) return false;
    }

    for (&zh) |*p| ntt(p);
    var acc: [K]Poly = undefined;
    var tr: [64]u8 = undefined;
    expandAndTr(&acc, pk, &zh, &tr);

    // mu = H(tr || 0 || 0 || msg, 64)
    var sm: Shake256 = .{};
    sm.update(&tr);
    sm.update(&.{ 0, 0 });
    sm.update(msg);
    const mu = sm.finish()[0..64].*;

    var c: Sparse = undefined;
    challenge(&c, ctilde);

    var w1: [K * polyw1_bytes]u8 = undefined;
    var hk: usize = 0;
    for (0..K) |i| {
        const w = &acc[i];
        for (w) |*v| v.* = reduce32(v.*);
        invntt(w);
        var ct: Poly = undefined;
        sparseTimesT1(&ct, &c, pk[32 + i * polyt1_bytes ..][0..polyt1_bytes]);
        // use_hint, then w1 packing (4 bits per coefficient)
        var hi: [N]u8 = undefined;
        var pos_bits: [N / 8]u8 = undefined;
        for (w, ct, 0..) |v, cv, b| {
            const d = decomposeV(caddq(reduce32(v -% cv)));
            const a1: @Vector(8, u8) = @intCast(d.a1);
            hi[8 * b ..][0..8].* = a1;
            pos_bits[b] = @bitCast(d.pos);
        }
        const end = hint[omega + i];
        while (hk < end) : (hk += 1) {
            const j = hint[hk];
            const up = (pos_bits[j / 8] >> @intCast(j % 8)) & 1 == 1;
            hi[j] = if (up) (hi[j] + 1) & 15 else (hi[j] -% 1) & 15;
        }
        const out = w1[i * polyw1_bytes ..][0..polyw1_bytes];
        for (0..polyw1_bytes) |bb| out[bb] = hi[2 * bb] | hi[2 * bb + 1] << 4;
    }

    var sc: Shake256 = .{};
    sc.update(&mu);
    sc.update(&w1);
    const c2 = sc.finish();
    return std.mem.eql(u8, ctilde, c2[0..ctilde_len]);
}

// ---- tests ------------------------------------------------------------------------------------

test "zetas match mldsa-native" {
    try std.testing.expectEqual(@as(i32, 25847), zetas[1]);
    try std.testing.expectEqual(@as(i32, -2608894), zetas[2]);
    try std.testing.expectEqual(@as(i32, -518909), zetas[3]);
    try std.testing.expectEqual(@as(i32, 237124), zetas[4]);
}

fn nttRef(a: *[N]i32) void {
    var k: usize = 0;
    var len: usize = 128;
    while (len > 0) : (len >>= 1) {
        var start: usize = 0;
        while (start < N) : (start += 2 * len) {
            k += 1;
            const z: i64 = zetas[k];
            for (start..start + len) |j| {
                const t = montRef(z * a[j + len]);
                a[j + len] = a[j] - t;
                a[j] = a[j] + t;
            }
        }
    }
}

fn invnttRef(a: *[N]i32) void {
    var k: usize = 256;
    var len: usize = 1;
    while (len < N) : (len <<= 1) {
        var start: usize = 0;
        while (start < N) : (start += 2 * len) {
            k -= 1;
            const z: i64 = -zetas[k];
            for (start..start + len) |j| {
                const t = a[j];
                a[j] = t + a[j + len];
                a[j + len] = t - a[j + len];
                a[j + len] = montRef(z * a[j + len]);
            }
        }
    }
    for (a) |*x| x.* = montRef(@as(i64, 41978) * x.*);
}

fn montRef(a: i64) i32 {
    const t: i32 = @as(i32, @truncate(a)) *% qinv;
    return @intCast((a - @as(i64, t) * q) >> 32);
}

test "vector NTT equals the reference loops" {
    var prng = std.Random.DefaultPrng.init(42);
    const r = prng.random();
    for (0..20) |_| {
        var p: Poly = undefined;
        const c = coeffs(&p);
        for (c) |*x| x.* = r.intRangeAtMost(i32, -q + 1, q - 1);
        var ref = c.*;
        ntt(&p);
        nttRef(&ref);
        try std.testing.expectEqualSlices(i32, &ref, coeffs(&p));
        for (c, &ref) |*x, *y| {
            x.* = @mod(x.*, q);
            y.* = x.*;
        }
        invntt(&p);
        invnttRef(&ref);
        try std.testing.expectEqualSlices(i32, &ref, coeffs(&p));
    }
}
