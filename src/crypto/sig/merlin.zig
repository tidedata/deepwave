//! Merlin transcripts (merlin 3.0.0): STROBE-128 over Keccak-f[1600], as dalek's bulletproofs
//! (5.0.0) and fastcrypto's range proofs use them. Only what a verifier needs: append_message,
//! append_u64 and challenge_bytes. No allocation; the state is 200 bytes.
const std = @import("std");
const KeccakF = std.crypto.core.keccak.KeccakF(1600);

const strobe_r: u8 = 166;
const flag_i: u8 = 1;
const flag_a: u8 = 1 << 1;
const flag_c: u8 = 1 << 2;
const flag_m: u8 = 1 << 4;
const flag_k: u8 = 1 << 5;

const Strobe128 = struct {
    st: [200]u8,
    pos: u8 = 0,
    pos_begin: u8 = 0,
    cur_flags: u8 = 0,

    fn f1600(st: *[200]u8) void {
        var k = KeccakF.init(st.*);
        k.permute();
        k.extractBytes(st);
    }

    fn init(protocol_label: []const u8) Strobe128 {
        var st: [200]u8 = @splat(0);
        st[0..6].* = .{ 1, strobe_r + 2, 1, 0, 1, 96 };
        st[6..18].* = "STROBEv1.0.2".*;
        f1600(&st);
        var s: Strobe128 = .{ .st = st };
        s.metaAd(protocol_label, false);
        return s;
    }

    fn runF(s: *Strobe128) void {
        s.st[s.pos] ^= s.pos_begin;
        s.st[s.pos + 1] ^= 0x04;
        s.st[strobe_r + 1] ^= 0x80;
        f1600(&s.st);
        s.pos = 0;
        s.pos_begin = 0;
    }

    fn absorb(s: *Strobe128, data: []const u8) void {
        for (data) |b| {
            s.st[s.pos] ^= b;
            s.pos += 1;
            if (s.pos == strobe_r) s.runF();
        }
    }

    fn squeeze(s: *Strobe128, out: []u8) void {
        for (out) |*b| {
            b.* = s.st[s.pos];
            s.st[s.pos] = 0;
            s.pos += 1;
            if (s.pos == strobe_r) s.runF();
        }
    }

    fn beginOp(s: *Strobe128, flags: u8, more: bool) void {
        if (more) {
            std.debug.assert(s.cur_flags == flags);
            return;
        }
        const old_begin = s.pos_begin;
        s.pos_begin = s.pos + 1;
        s.cur_flags = flags;
        s.absorb(&.{ old_begin, flags });
        const force_f = (flags & (flag_c | flag_k)) != 0;
        if (force_f and s.pos != 0) s.runF();
    }

    fn metaAd(s: *Strobe128, data: []const u8, more: bool) void {
        s.beginOp(flag_m | flag_a, more);
        s.absorb(data);
    }

    fn ad(s: *Strobe128, data: []const u8, more: bool) void {
        s.beginOp(flag_a, more);
        s.absorb(data);
    }

    fn prf(s: *Strobe128, out: []u8, more: bool) void {
        s.beginOp(flag_i | flag_a | flag_c, more);
        s.squeeze(out);
    }
};

pub const Transcript = struct {
    strobe: Strobe128,

    /// `Transcript::new(label)`.
    pub fn init(label: []const u8) Transcript {
        var t: Transcript = .{ .strobe = Strobe128.init("Merlin v1.0") };
        t.appendMessage("dom-sep", label);
        return t;
    }

    pub fn appendMessage(t: *Transcript, label: []const u8, message: []const u8) void {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(message.len), .little);
        t.strobe.metaAd(label, false);
        t.strobe.metaAd(&len, true);
        t.strobe.ad(message, false);
    }

    pub fn appendU64(t: *Transcript, label: []const u8, x: u64) void {
        var b: [8]u8 = undefined;
        std.mem.writeInt(u64, &b, x, .little);
        t.appendMessage(label, &b);
    }

    pub fn challengeBytes(t: *Transcript, label: []const u8, out: []u8) void {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(out.len), .little);
        t.strobe.metaAd(label, false);
        t.strobe.metaAd(&len, true);
        t.strobe.prf(out, false);
    }
};

test "merlin 3.0 conformance vectors" {
    // merlin src/transcript.rs `equivalence_simple`.
    var t = Transcript.init("test protocol");
    t.appendMessage("some label", "some data");
    var ch: [32]u8 = undefined;
    t.challengeBytes("challenge", &ch);
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, "d5a21972d0d5fe320c0d263fac7fffb8145aa640af6e9bca177c03c7efcf0615");
    try std.testing.expectEqualSlices(u8, &want, &ch);
}
