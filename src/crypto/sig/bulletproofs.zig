//! Bulletproofs range-proof verification over ristretto255, exactly as fastcrypto
//! (`bulletproofs::RangeProof`, da61cd4 / 0a26327, identical) runs dalek's bulletproofs 5.0.0:
//! `RangeProof::from_bytes` (format) and `verify_multiple_with_rng` with fastcrypto's Pedersen
//! generators (B = H = hash_to_group("fastcrypto-blinding-gen-01"), B_blinding = the ristretto
//! basepoint), the `BulletproofGens::new(64, 128)` generator chains, and the Merlin transcript
//! `Transcript::new(b"") ++ append_message(b"DST", dst)`.
//!
//! Verification is the single multiscalar check of dalek (`mega_check`). dalek weighs the
//! polynomial-commitment part of it with a random scalar c; here c is SHA-512 of every input
//! (proof, commitments, bit length, dst) reduced mod l. A proof Rust accepts satisfies both
//! parts, so it is accepted here; a proof that fails either part is rejected by both except
//! with negligible probability (c is unpredictable before the proof is fixed). Verdicts are
//! therefore equal, and deepwave's is deterministic.
//!
//! Memory: the generators are built lazily per party (party j's 64 G and 64 H points, the
//! first time a batch of more than j values is verified) into a static table, as dalek's
//! `GENS` is built once per process. A verification needs at most 2 * 1024 + 2 * 10 + 6 + 128
//! points and scalars in caller scratch (`scratchLen`), constant for the protocol's
//! `max_bulletproofs_total_bits`.
const std = @import("std");
const hash = @import("hash");
const ed = @import("ed25519.zig");
const rst = @import("ristretto255.zig");
const merlin = @import("merlin.zig");

const Point = ed.Point;
const ProjNiels = ed.ProjNiels;
const Ristretto = rst.Ristretto;
const sc = std.crypto.ecc.Edwards25519.scalar;
const Scalar = sc.Scalar;
const Shake256 = std.crypto.hash.sha3.Shake256;

pub const gens_capacity = 64;
pub const party_capacity = 128;

/// `RangeProof::serialized_size(total_bits)`: four points, three scalars and an inner-product
/// proof of 2 * log2(next_power_of_two(total_bits)) + 2 elements.
pub fn serializedSize(total_bits: u64) u64 {
    const np = std.math.ceilPowerOfTwo(u64, @max(total_bits, 1)) catch return std.math.maxInt(u64);
    return 32 * (2 * @as(u64, std.math.log2_int(u64, np)) + 9);
}

/// A parsed `RangeProof` (points still compressed, as dalek keeps them).
pub const Proof = struct {
    bytes: []const u8,
    lg_n: usize,
    t_x: Scalar,
    t_x_blinding: Scalar,
    e_blinding: Scalar,
    a: Scalar,
    b: Scalar,

    fn pt(p: *const Proof, i: usize) *const [32]u8 {
        return p.bytes[32 * i ..][0..32];
    }
    fn A(p: *const Proof) *const [32]u8 {
        return p.pt(0);
    }
    fn S(p: *const Proof) *const [32]u8 {
        return p.pt(1);
    }
    fn T1(p: *const Proof) *const [32]u8 {
        return p.pt(2);
    }
    fn T2(p: *const Proof) *const [32]u8 {
        return p.pt(3);
    }
    fn L(p: *const Proof, i: usize) *const [32]u8 {
        return p.pt(7 + 2 * i);
    }
    fn R(p: *const Proof, i: usize) *const [32]u8 {
        return p.pt(7 + 2 * i + 1);
    }
};

fn canonical(b: *const [32]u8) ?Scalar {
    sc.rejectNonCanonical(b.*) catch return null;
    return Scalar.fromBytes(b.*);
}

/// `RangeProof::from_bytes` (dalek, then `InnerProductProof::from_bytes`): null on any
/// FormatError.
pub fn parse(bytes: []const u8) ?Proof {
    if (bytes.len % 32 != 0 or bytes.len < 7 * 32) return null;
    const ipp = bytes.len / 32 - 7;
    if (ipp < 2 or (ipp - 2) % 2 != 0) return null;
    const lg_n = (ipp - 2) / 2;
    if (lg_n >= 32) return null;
    const ab = 7 + 2 * lg_n;
    return .{
        .bytes = bytes,
        .lg_n = lg_n,
        .t_x = canonical(bytes[4 * 32 ..][0..32]) orelse return null,
        .t_x_blinding = canonical(bytes[5 * 32 ..][0..32]) orelse return null,
        .e_blinding = canonical(bytes[6 * 32 ..][0..32]) orelse return null,
        .a = canonical(bytes[ab * 32 ..][0..32]) orelse return null,
        .b = canonical(bytes[(ab + 1) * 32 ..][0..32]) orelse return null,
    };
}

// ---- generators ------------------------------------------------------------------------------

const Gens = struct {
    g: [party_capacity][gens_capacity]ProjNiels,
    h: [party_capacity][gens_capacity]ProjNiels,
};
var gens: Gens = undefined;
var gens_ready = std.atomic.Value(usize).init(0);
var gens_mu: std.atomic.Mutex = .unlocked;

/// fastcrypto `pedersen::H`.
var value_base_once = std.atomic.Value(bool).init(false);
var value_base: ProjNiels = undefined;
var value_base_mu: std.atomic.Mutex = .unlocked;

fn valueBase() ProjNiels {
    if (value_base_once.load(.acquire)) return value_base;
    while (!value_base_mu.tryLock()) std.atomic.spinLoopHint();
    defer value_base_mu.unlock();
    if (!value_base_once.load(.monotonic)) {
        value_base = Ristretto.hashToGroup("fastcrypto-blinding-gen-01").p.toProjNiels();
        value_base_once.store(true, .release);
    }
    return value_base;
}

/// dalek `GeneratorsChain::new(label)`: SHAKE256("GeneratorsChain" || label), 64 bytes per point.
fn chain(label: *const [5]u8, out: *[gens_capacity]ProjNiels) void {
    var shake = Shake256.init(.{});
    shake.update("GeneratorsChain");
    shake.update(label);
    for (out) |*o| {
        var u: [64]u8 = undefined;
        shake.squeeze(&u);
        o.* = Ristretto.fromUniform(&u).p.toProjNiels();
    }
}

/// Parties 0..m of `BulletproofGens::new(64, 128)` (m <= 128).
fn ensureParties(m: usize) void {
    if (gens_ready.load(.acquire) >= m) return;
    while (!gens_mu.tryLock()) std.atomic.spinLoopHint();
    defer gens_mu.unlock();
    var have = gens_ready.load(.monotonic);
    while (have < m) : (have += 1) {
        var label: [5]u8 = .{ 'G', 0, 0, 0, 0 };
        std.mem.writeInt(u32, label[1..5], @intCast(have), .little);
        chain(&label, &gens.g[have]);
        label[0] = 'H';
        chain(&label, &gens.h[have]);
        gens_ready.store(have + 1, .release);
    }
}

// ---- verification ----------------------------------------------------------------------------

/// Points and scalars of one check: 4 + 2 lg(nm) + 2 + 2 nm + m.
pub fn termsFor(n: usize, m: usize) usize {
    const nm = n * m;
    return 4 + 2 * std.math.log2_int(usize, @max(nm, 1)) + 2 + 2 * nm + m;
}

/// Scratch bytes `verify` needs for a batch of `m` values of `n` bits.
pub fn scratchLen(n: usize, m: usize) usize {
    const t = termsFor(n, m);
    return t * (@sizeOf(ProjNiels) + 32 + digitsPer) + @alignOf(ProjNiels);
}

fn challenge(t: *merlin.Transcript, label: []const u8) Scalar {
    var buf: [64]u8 = undefined;
    t.challengeBytes(label, &buf);
    return wide(buf);
}

/// dalek `Scalar::from_bytes_mod_order_wide`. Not std's `Scalar.fromBytes64`: that reduces only
/// the low 5 limbs (280 bits) of the 64 bytes; `scalar.reduce64` reduces all 10.
fn wide(b: [64]u8) Scalar {
    return Scalar.fromBytes(sc.reduce64(b));
}

fn isZeroPoint(b: *const [32]u8) bool {
    return std.mem.allEqual(u8, b, 0);
}

fn neg(x: Scalar) Scalar {
    return Scalar.fromBytes(sc.neg(x.toBytes()));
}

fn sumOfPowers(x: Scalar, k: usize) Scalar {
    var acc = Scalar.fromBytes(sc.zero);
    var p = Scalar.fromBytes(one_bytes);
    for (0..k) |_| {
        acc = acc.add(p);
        p = p.mul(x);
    }
    return acc;
}

const one_bytes: [32]u8 = .{1} ++ @as([31]u8, @splat(0));

fn smallScalar(v: u64) Scalar {
    var b: [32]u8 = @splat(0);
    std.mem.writeInt(u64, b[0..8], v, .little);
    return Scalar.fromBytes(b);
}

/// `RangeProof::verify_batch(commitments, range, dst)`: `commitments` are canonical ristretto
/// encodings (fastcrypto decoded them; `to_dalek` re-encodes them to the same bytes), `n` the
/// range in bits. `scratch`: at least `scratchLen(n, commitments.len)` bytes.
pub fn verify(proof: *const Proof, commitments: []const [32]u8, n: usize, dst: []const u8, scratch: []u8) bool {
    const m = commitments.len;
    if (n != 8 and n != 16 and n != 32 and n != 64) return false; // InvalidBitsize
    if (m > party_capacity) return false; // fastcrypto would build new generators; not reachable under the cap
    const nm = n * m;
    const lg_n = proof.lg_n;
    if (lg_n >= 32 or nm != (@as(usize, 1) << @intCast(lg_n))) return false;

    var t = merlin.Transcript.init("");
    t.appendMessage("DST", dst);
    // rangeproof_domain_sep
    t.appendMessage("dom-sep", "rangeproof v1");
    t.appendU64("n", n);
    t.appendU64("m", m);
    for (commitments) |*v| t.appendMessage("V", v);
    if (isZeroPoint(proof.A()) or isZeroPoint(proof.S())) return false;
    t.appendMessage("A", proof.A());
    t.appendMessage("S", proof.S());
    const y = challenge(&t, "y");
    const z = challenge(&t, "z");
    const zz = z.mul(z);
    const minus_z = neg(z);
    if (isZeroPoint(proof.T1()) or isZeroPoint(proof.T2())) return false;
    t.appendMessage("T_1", proof.T1());
    t.appendMessage("T_2", proof.T2());
    const x = challenge(&t, "x");
    t.appendMessage("t_x", &proof.t_x.toBytes());
    t.appendMessage("t_x_blinding", &proof.t_x_blinding.toBytes());
    t.appendMessage("e_blinding", &proof.e_blinding.toBytes());
    const w = challenge(&t, "w");

    const c = batchWeight(proof.bytes, commitments, n, dst);

    // verification_scalars(nm)
    t.appendMessage("dom-sep", "ipp v1");
    t.appendU64("n", nm);
    var u_sq: [32]Scalar = undefined;
    var u_inv_sq: [32]Scalar = undefined;
    var allinv = Scalar.fromBytes(one_bytes);
    for (0..lg_n) |i| {
        if (isZeroPoint(proof.L(i)) or isZeroPoint(proof.R(i))) return false;
        t.appendMessage("L", proof.L(i));
        t.appendMessage("R", proof.R(i));
        const u = challenge(&t, "u");
        const ui = u.invert();
        allinv = allinv.mul(ui);
        u_sq[i] = u.mul(u);
        u_inv_sq[i] = ui.mul(ui);
    }

    // scratch: terms points (ProjNiels), scalars, digits
    const terms = termsFor(n, m);
    if (scratch.len < scratchLen(n, m)) @panic("bulletproofs: scratch smaller than scratchLen");
    const base = std.mem.alignForward(usize, @intFromPtr(scratch.ptr), @alignOf(ProjNiels)) - @intFromPtr(scratch.ptr);
    const pts: []ProjNiels = @as([*]ProjNiels, @ptrCast(@alignCast(scratch.ptr + base)))[0..terms];
    const scs: [][32]u8 = @as([*][32]u8, @ptrCast(scratch.ptr + base + terms * @sizeOf(ProjNiels)))[0..terms];
    const digits: []i8 = @as([*]i8, @ptrCast(scratch.ptr + base + terms * (@sizeOf(ProjNiels) + 32)))[0 .. terms * digitsPer];

    var k: usize = 0;
    const put = struct {
        fn f(p: []ProjNiels, s: [][32]u8, idx: *usize, pt: ProjNiels, scalar: Scalar) void {
            p[idx.*] = pt;
            s[idx.*] = scalar.toBytes();
            idx.* += 1;
        }
    }.f;
    const dec = struct {
        fn f(b: *const [32]u8) ?ProjNiels {
            const r = Ristretto.decode(b) orelse return null;
            return r.p.toProjNiels();
        }
    }.f;
    put(pts, scs, &k, dec(proof.A()) orelse return false, Scalar.fromBytes(one_bytes));
    put(pts, scs, &k, dec(proof.S()) orelse return false, x);
    put(pts, scs, &k, dec(proof.T1()) orelse return false, c.mul(x));
    put(pts, scs, &k, dec(proof.T2()) orelse return false, c.mul(x).mul(x));
    for (0..lg_n) |i| put(pts, scs, &k, dec(proof.L(i)) orelse return false, u_sq[i]);
    for (0..lg_n) |i| put(pts, scs, &k, dec(proof.R(i)) orelse return false, u_inv_sq[i]);
    // B_blinding: -e_blinding - c * t_x_blinding
    put(pts, scs, &k, ed.basepoint.toProjNiels(), neg(proof.e_blinding.add(c.mul(proof.t_x_blinding))));
    // B: w * (t_x - a b) + c * (delta(n, m, y, z) - t_x)
    const ab = proof.a.mul(proof.b);
    const sum_y = sumOfPowers(y, nm);
    const sum_2 = smallScalar(@as(u64, std.math.maxInt(u64)) >> @intCast(64 - n)); // 2^n - 1
    const sum_z = sumOfPowers(z, m);
    const delta = z.add(neg(zz)).mul(sum_y).add(neg(zz.mul(z).mul(sum_2).mul(sum_z)));
    put(pts, scs, &k, valueBase(), w.mul(proof.t_x.add(neg(ab))).add(c.mul(delta.add(neg(proof.t_x)))));

    // s_i (inductively) is kept in the scalar slots of the H terms until they are written.
    ensureParties(m);
    const s_start = k;
    const s_store = scs[s_start + nm ..][0..nm];
    s_store[0] = allinv.toBytes();
    for (1..nm) |i| {
        const lg_i = std.math.log2_int(usize, i);
        const kk = @as(usize, 1) << @intCast(lg_i);
        s_store[i] = Scalar.fromBytes(s_store[i - kk]).mul(u_sq[(lg_n - 1) - lg_i]).toBytes();
    }
    const minus_a = neg(proof.a);
    for (0..nm) |i| {
        const s_i = Scalar.fromBytes(s_store[i]);
        pts[k] = gens.g[i / n][i % n];
        scs[k] = minus_z.add(minus_a.mul(s_i)).toBytes();
        k += 1;
    }
    // h_i = z + y^-i (zz z^(i/n) 2^(i%n) - b s_{nm-1-i}). Reverse s in place, then slot i holds
    // s_{nm-1-i} and is read just before h_i overwrites it.
    const y_inv = y.invert();
    const minus_b = neg(proof.b);
    var half: usize = 0;
    while (half < nm / 2) : (half += 1) {
        const lo = half;
        const hi = nm - 1 - half;
        const s_lo = Scalar.fromBytes(s_store[lo]);
        const s_hi = Scalar.fromBytes(s_store[hi]);
        s_store[lo] = s_hi.toBytes(); // h_lo uses s[hi]
        s_store[hi] = s_lo.toBytes(); // h_hi uses s[lo]
    }
    var y_pow = Scalar.fromBytes(one_bytes);
    var z_pow = Scalar.fromBytes(one_bytes);
    for (0..nm) |i| {
        if (i > 0 and i % n == 0) z_pow = z_pow.mul(z);
        const two_pow = pow2(i % n);
        const s_inv_i = Scalar.fromBytes(s_store[i]);
        const h_i = z.add(y_pow.mul(zz.mul(z_pow.mul(two_pow)).add(minus_b.mul(s_inv_i))));
        pts[k] = gens.h[i / n][i % n];
        scs[k] = h_i.toBytes();
        k += 1;
        y_pow = y_pow.mul(y_inv);
    }
    // V_j: c zz z^j
    var zj = Scalar.fromBytes(one_bytes);
    for (commitments) |*v| {
        put(pts, scs, &k, dec(v) orelse return false, c.mul(zz).mul(zj));
        zj = zj.mul(z);
    }
    std.debug.assert(k == terms);
    const r = msm(pts[0..k], scs[0..k], digits);
    return (Ristretto{ .p = r }).isIdentity();
}

fn pow2(i: usize) Scalar {
    var b: [32]u8 = @splat(0);
    b[i / 8] = @as(u8, 1) << @intCast(i % 8);
    return Scalar.fromBytes(b);
}

/// The batching weight (dalek: `Scalar::random(rng)`), bound to every input.
fn batchWeight(proof: []const u8, commitments: []const [32]u8, n: usize, dst: []const u8) Scalar {
    var h = hash.Sha512.init();
    h.update("zui/bulletproofs/batch-weight/v1");
    var len: [8]u8 = undefined;
    std.mem.writeInt(u64, &len, proof.len, .little);
    h.update(&len);
    h.update(proof);
    std.mem.writeInt(u64, &len, commitments.len, .little);
    h.update(&len);
    for (commitments) |*v| h.update(v);
    std.mem.writeInt(u64, &len, n, .little);
    h.update(&len);
    h.update(dst);
    var d: [64]u8 = undefined;
    h.final(&d);
    return wide(d);
}

// ---- multiscalar multiplication (Pippenger, signed radix 2^w, variable time) ------------------

const max_w = 8;
/// Signed digits per scalar: ceil(256 / w) + 1 for the smallest window used (w = 5).
const digitsPer = 256 / 5 + 2;

fn windowFor(n: usize) u4 {
    if (n < 64) return 5;
    if (n < 500) return 6;
    if (n < 800) return 7;
    return 8;
}

/// sum scalars[i] * points[i]. `digits`: points.len * digitsPer bytes.
pub fn msm(points: []const ProjNiels, scalars: []const [32]u8, digits: []i8) Point {
    const w = windowFor(points.len);
    const radix: i32 = @as(i32, 1) << w;
    const half: i32 = radix >> 1;
    const nd: usize = (256 + @as(usize, w) - 1) / w + 1;
    std.debug.assert(nd <= digitsPer);
    for (scalars, 0..) |*s, i| {
        const v = std.mem.readInt(u256, s, .little);
        var carry: i32 = 0;
        for (0..nd) |j| {
            const shift = j * w;
            const bits: i32 = if (shift >= 256) 0 else @intCast((v >> @intCast(shift)) & @as(u256, @intCast(radix - 1)));
            var d = bits + carry;
            carry = 0;
            if (d >= half) {
                d -= radix;
                carry = 1;
            }
            digits[i * digitsPer + j] = @intCast(d);
        }
    }
    var buckets: [1 << (max_w - 1)]Point = undefined;
    const nb: usize = @intCast(half);
    var acc = Point.identity;
    var j: usize = nd;
    while (j > 0) {
        j -= 1;
        for (0..w) |_| acc = acc.dbl();
        @memset(buckets[0..nb], Point.identity);
        for (points, 0..) |*p, i| {
            const d = digits[i * digitsPer + j];
            if (d > 0) {
                const b: usize = @intCast(d - 1);
                buckets[b] = buckets[b].addNiels(p.*).toExtended();
            } else if (d < 0) {
                const b: usize = @intCast(-@as(i32, d) - 1);
                buckets[b] = buckets[b].subNiels(p.*).toExtended();
            }
        }
        var running = Point.identity;
        var sum = Point.identity;
        var b = nb;
        while (b > 0) {
            b -= 1;
            running = running.add(buckets[b]);
            sum = sum.add(running);
        }
        acc = acc.add(sum);
    }
    return acc;
}

test "msm agrees with double-and-add" {
    var pts: [70]ProjNiels = undefined;
    var raw: [70]Point = undefined;
    var scs: [70][32]u8 = undefined;
    var digits: [70 * digitsPer]i8 = undefined;
    var prng = std.Random.DefaultPrng.init(42);
    const rand = prng.random();
    for (0..70) |i| {
        var u: [64]u8 = undefined;
        rand.bytes(&u);
        raw[i] = Ristretto.fromUniform(&u).p;
        pts[i] = raw[i].toProjNiels();
        var sb: [64]u8 = undefined;
        rand.bytes(&sb);
        scs[i] = sc.reduce64(sb);
    }
    for (&[_]usize{ 1, 3, 70 }) |n| {
        var want = Point.identity;
        for (0..n) |i| want = want.add(ed.mulCT(raw[i], &scs[i]));
        const got = msm(pts[0..n], scs[0..n], &digits);
        try std.testing.expect((Ristretto{ .p = got }).eql(.{ .p = want }));
    }
}

test "serialized size" {
    try std.testing.expectEqual(@as(u64, 928), serializedSize(1024));
    try std.testing.expectEqual(@as(u64, 864), serializedSize(512));
    try std.testing.expectEqual(@as(u64, 32 * 15), serializedSize(8));
}

/// fastcrypto `bulletproofs.rs` regression vector: 8 values of 32 bits, dst "test".
pub const regression = struct {
    pub const proof_hex = "e27e1f3db57f05833973ec4b3e9def2b660ef256e42be0ca2747d47ff1ccdb30e65730ffed8175c640a8bfaa6d8840baa74130b439e9270dcbb0ce041801040a00d0d7dcdcd088f6bb63320ec2c1c2db4b5634ec7b477c2685a390a76658a679809d44e5a62481597a843a0d93953ebc9dc0b4640a02408111e7ad82da6c7460334eb71999b7758f27ea76f76b5335b21398574525e04b1d609eca69080f250cd573edf050ca9cb0d152d493037b2f46b0d2a8db005ec2bb13cfc67829fd220c989e3e3b4ba93bd798ff45892f69b279bc3311ed19ab396c8ce7a81d314ef10ef6b7ce7d0d323ae8e03c69e38bc3dfc88f4930d69adc8661e577f7bcd10c7b3d0c2dd337a9149a90ef961b0ac7f39b43a9658698036bb94ec2fa30de9058c16e20a6a88b60adf0af37e01f90a51bf3353256f4ec10d862b1870b58dd4f0cea255891878a36e54ebbfc126d271e54459abcd74b1b05512e43ae8cd8df88d96159ae6e0b0dda3e0da88c8aad392d264e34c9cc40464d3cb24f39a25373104ff03cb45050dc9d65d5909a07bbbee45e875d48aa3e1355d7356a97d7d8a37fa88355b0115b8eeda7e2dbae17c4259b9a75d93830e9934781275e771263313824bb4f8439f882fba97f4bb8f5159a22640181d155f8ca342055654325a6d6ae25460d4075e595f8eb1cde6afd95a0c1eec6edcfc60c666501bfbb38098faec118672f622a484e848e1fc523bf6b09f4f03324ae2bc66f9eeffa4d9fd86392c1602b4d1e3fafd9db0f5d263cfdc98f7d65ad4cd6d765e7c151d7cd528839f4d6b8bd481203e7e5c3fcfa114f86bd71240b8a4e7efa760f6691d2d23120957d258915379a2bf98c4bb3c011e704ebdeb463dd53bbd3e6ca01a1dc070e4064b73e4d690a76ced51e0b0562783409c8c8cdff0864f7636641481562aaeb1c2c962ecd2a5e3e2b376ee5f0b1bcad29f0e3cd292144455c63b708154bca4f80d337f06bfe5f520750afaf6d2fa78e400a6bbf1625e8b262ea24539237fd365b4dd1fdc9644b2752bf6e6c0aa3bdd8332ebf9f34c32176e4fea97a5a185dd267e11f6283e20dce2a83e4fc1e1e848d6e1b3174564aa3b5eb9c523f35f1274b54da5a2a6d7905";
    pub const commitments_hex = [_][]const u8{
        "3864fd028e266349c38e76d2b3361e1a197084247dd9c7413c061bcbd2026634",
        "0e95477497ebd8390b70fde21813ad0f060d2b5fe8ee300f045d5dc4941fd431",
        "74a2b02427dd95fbe2e0fdc7c1fb046ad1bfec0cb7777581ccc2bc3fcb81462f",
        "d65e1514458c92150f02ef24d9524490f26bdbba9302e7e06056007576bf8e44",
        "a27f94f3d348cb67237a0e86beba42a20d6cd36b63ce7421e5a8fd2043f7727e",
        "00f28f68b3dad813674a578644391e4faa272a6d29522eb38e1773c72cfed145",
        "6afc2e4d5d9924b8359a25cefe49a04ea8b1cab5b03c17d535a69b4603350e52",
        "d0983791c005d212e98659c181e72f187680f2675b163dc817d8dc41d03b3c7c",
    };
};

test "fastcrypto regression proof (8 x 32 bits, dst \"test\")" {
    const proof_hex = regression.proof_hex;
    var proof_bytes: [proof_hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&proof_bytes, proof_hex);
    const cs_hex = regression.commitments_hex;
    var cs: [8][32]u8 = undefined;
    for (cs_hex, &cs) |hx, *o| _ = try std.fmt.hexToBytes(o, hx);
    const scratch = try std.testing.allocator.alloc(u8, scratchLen(32, 8));
    defer std.testing.allocator.free(scratch);
    const p = parse(&proof_bytes) orelse return error.Parse;
    try std.testing.expect(verify(&p, &cs, 32, "test", scratch));
    try std.testing.expect(!verify(&p, &cs, 32, "tesu", scratch));
    try std.testing.expect(!verify(&p, &cs, 16, "test", scratch));
    var cs2 = cs;
    std.mem.swap([32]u8, &cs2[0], &cs2[1]);
    try std.testing.expect(!verify(&p, &cs2, 32, "test", scratch));
}

