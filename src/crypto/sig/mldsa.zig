//! ML-DSA-65 (FIPS 204) verification as fastcrypto-pq `MLDSA65PublicKey::verify` does it
//! (fastcrypto da61cd4 / 0a26327, mysten-mldsa-native-rs 0.2.0 over mldsa-native): pure ML-DSA
//! with the empty context string, so the signed message is `0x00 || 0x00 || msg`.
//!
//! Parsing is length-only, as in the wrapper: `VerifyingKey::from_bytes` and
//! `Signature::from_bytes` accept exactly 1952 and 3309 bytes and decode nothing else. Every
//! decoding rule of the signature (the z norm bound, the hint encoding: switch-over points
//! increasing and at most omega, indices strictly increasing inside a polynomial, zero padding)
//! is part of verification and fails it as InvalidSignature, the one error fastcrypto maps
//! every verify failure to.
//!
//! Verification is mldsa_verify.zig (vectorized, constant memory, no allocation); Zig's
//! std.crypto.sign.mldsa.MLDSA65 stays as `verifyStd`, the differential reference of the unit
//! tests. Both are checked against Wycheproof's ML-DSA-65 verify set and Mysten's verdicts by
//! the sig-vectors suite (op `mldsa65_verify`, tools/truth/crypto-sig `mldsavec`).
const std = @import("std");
const verdict = @import("verdict.zig");
const Verdict = verdict.Verdict;
const cpu = @import("core").cpu;
pub const fast = @import("mldsa_verify.zig");

pub const MlDsa65 = std.crypto.sign.mldsa.MLDSA65;

pub const pk_len = 1952;
pub const sig_len = 3309;

comptime {
    std.debug.assert(MlDsa65.PublicKey.encoded_length == pk_len);
    std.debug.assert(MlDsa65.Signature.encoded_length == sig_len);
}

/// `MLDSA65PublicKey::from_bytes`: exact length only.
pub fn pkValid(pk: []const u8) bool {
    return pk.len == pk_len;
}

/// `MLDSA65PublicKey::from_bytes(pk)`, `MLDSA65Signature::from_bytes(sig)`, then
/// `verify(msg, sig)`, with fastcrypto's error per stage.
pub fn verifySlices(pk: []const u8, msg: []const u8, sig: []const u8) Verdict {
    if (pk.len != pk_len) return .{ .invalid = .pk_invalid_input };
    if (sig.len != sig_len) return .{ .invalid = .sig_invalid_input };
    return if (verify(pk[0..pk_len], msg, sig[0..sig_len])) .valid else .{ .invalid = .verify_invalid_signature };
}

/// FIPS 204 ML-DSA.Verify(pk, msg, sig, ctx = ""): mldsa_verify.zig, runtime dispatched on
/// x86-64 (the AVX2 kernel object runs its vector code at full width).
pub fn verify(pk: *const [pk_len]u8, msg: []const u8, sig: *const [sig_len]u8) bool {
    return cpu.call("mldsa65_verify", fast.verify, .{ pk, msg, sig });
}

/// The same check through Zig's std.crypto.sign.mldsa (the differential reference).
pub noinline fn verifyStd(pk: *const [pk_len]u8, msg: []const u8, sig: *const [sig_len]u8) bool {
    // Signature decoding first: it is cheap, and a malformed signature then skips ExpandA.
    const s = MlDsa65.Signature.fromBytes(sig.*) catch return false;
    const key = MlDsa65.PublicKey.fromBytes(pk.*) catch return false;
    s.verify(msg, key) catch return false;
    return true;
}

test "ML-DSA-65 verify: valid, wrong message, wrong key, malformed lengths" {
    const kp = try MlDsa65.KeyPair.generateDeterministic(@splat(7));
    const other = try MlDsa65.KeyPair.generateDeterministic(@splat(8));
    const msg = "sui intent digest 0123456789abcdef";
    const s = try kp.sign(msg, null);
    const sb = s.toBytes();
    const pkb = kp.public_key.toBytes();
    try std.testing.expect(verifySlices(&pkb, msg, &sb) == .valid);
    try std.testing.expectEqualStrings("verify:InvalidSignature", verifySlices(&pkb, "other", &sb).truthName());
    const opk = other.public_key.toBytes();
    try std.testing.expectEqualStrings("verify:InvalidSignature", verifySlices(&opk, msg, &sb).truthName());
    try std.testing.expectEqualStrings("pk:InvalidInput", verifySlices(pkb[0..100], msg, &sb).truthName());
    try std.testing.expectEqualStrings("sig:InvalidInput", verifySlices(&pkb, msg, sb[0 .. sig_len - 1]).truthName());
    // A hint byte past omega: a decoding failure inside verify.
    var bad = sb;
    bad[sig_len - 1] = 0xff;
    try std.testing.expect(verifySlices(&pkb, msg, &bad) != .valid);
}

test "mldsa_verify agrees with std on valid, tampered and malformed signatures" {
    var prng = std.Random.DefaultPrng.init(0x65);
    const r = prng.random();
    var agree: usize = 0;
    for (0..12) |kidx| {
        var seed: [32]u8 = undefined;
        r.bytes(&seed);
        const kp = try MlDsa65.KeyPair.generateDeterministic(seed);
        const pkb = kp.public_key.toBytes();
        var msg: [97]u8 = undefined;
        r.bytes(&msg);
        const mlen = r.uintLessThan(usize, msg.len + 1);
        const sb = (try kp.sign(msg[0..mlen], null)).toBytes();
        try std.testing.expect(fast.verify(&pkb, msg[0..mlen], &sb));
        try std.testing.expect(verifyStd(&pkb, msg[0..mlen], &sb));
        for (0..60) |t| {
            var s2 = sb;
            var p2 = pkb;
            switch (t % 6) {
                0 => s2[r.uintLessThan(usize, 48)] ^= @as(u8, 1) << r.int(u3),
                1 => s2[48 + r.uintLessThan(usize, 3200)] ^= @as(u8, 1) << r.int(u3),
                2 => s2[3248 + r.uintLessThan(usize, 61)] = r.int(u8),
                3 => s2[3248 + 55 + r.uintLessThan(usize, 6)] +%= 1,
                4 => p2[r.uintLessThan(usize, pk_len)] ^= @as(u8, 1) << r.int(u3),
                else => {
                    // a z coefficient at the norm bound (gamma1 - beta) or one inside it
                    const j = r.uintLessThan(usize, 128 * 5);
                    const v: u32 = if (r.boolean()) (1 << 19) - ((1 << 19) - 196) else (1 << 19) - ((1 << 19) - 197);
                    const off = 48 + (j / 128) * 640 + 5 * (j % 128);
                    s2[off] = @truncate(v);
                    s2[off + 1] = @truncate(v >> 8);
                    s2[off + 2] = (s2[off + 2] & 0xf0) | @as(u8, @truncate(v >> 16));
                },
            }
            const want = verifyStd(&p2, msg[0..mlen], &s2);
            const got = fast.verify(&p2, msg[0..mlen], &s2);
            if (want != got) {
                std.debug.print("mldsa disagreement: key {d} case {d} std {} fast {}\n", .{ kidx, t, want, got });
                return error.TestUnexpectedResult;
            }
            agree += 1;
        }
    }
    try std.testing.expect(agree == 12 * 60);
}
