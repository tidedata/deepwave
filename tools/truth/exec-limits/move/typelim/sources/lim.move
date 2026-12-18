// zui-truth-exec-limits: functions whose instantiated signature passes 128 type nodes
// and objects whose runtime layout is at or past `max_type_to_layout_nodes` (512).
module typelim::lim;

public struct Q<phantom A, phantom B, phantom C, phantom D, phantom E, phantom F, phantom G, phantom H, phantom I, phantom J> has copy, drop, store {}

public struct TOK has drop {}

public fun ok(): u64 { 1 }

// &Q<T x 10>: 2 + 10|T| nodes
public fun by_ref<T>(_: &Q<T, T, T, T, T, T, T, T, T, T>) { abort 7 }

// Q<T x 10>: 1 + 10|T| nodes
public fun ret<T>(): Q<T, T, T, T, T, T, T, T, T, T> { abort 7 }

// Q<T x 9, X>: 1 + 9|T| + |X| nodes
public fun ret9<T, X>(): Q<T, T, T, T, T, T, T, T, T, X> { abort 7 }

// 33 layout nodes
public struct B has store { f0: u64, f1: u64, f2: u64, f3: u64, f4: u64, f5: u64, f6: u64, f7: u64, f8: u64, f9: u64, f10: u64, f11: u64, f12: u64, f13: u64, f14: u64, f15: u64, f16: u64, f17: u64, f18: u64, f19: u64, f20: u64, f21: u64, f22: u64, f23: u64, f24: u64, f25: u64, f26: u64, f27: u64, f28: u64, f29: u64, f30: u64, f31: u64 }

fun b(): B { B { f0: 0, f1: 0, f2: 0, f3: 0, f4: 0, f5: 0, f6: 0, f7: 0, f8: 0, f9: 0, f10: 0, f11: 0, f12: 0, f13: 0, f14: 0, f15: 0, f16: 0, f17: 0, f18: 0, f19: 0, f20: 0, f21: 0, f22: 0, f23: 0, f24: 0, f25: 0, f26: 0, f27: 0, f28: 0, f29: 0, f30: 0, f31: 0 } }

public enum E has store { X, Y(u64), Z(u64, u64) }

// 533 layout nodes
public struct OverC has store { b0: B, b1: B, b2: B, b3: B, b4: B, b5: B, b6: B, b7: B, b8: B, b9: B, b10: B, b11: B, b12: B, b13: B, b14: B, b15: B }
public struct Over has key { id: UID, c: OverC }
public fun over(to: address, ctx: &mut TxContext) {
    transfer::transfer(Over { id: object::new(ctx), c: OverC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), b15: b() } }, to)
}
public fun share_over(ctx: &mut TxContext) {
    transfer::share_object(Over { id: object::new(ctx), c: OverC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), b15: b() } })
}

// 512 layout nodes
public struct AtC has store { b0: B, b1: B, b2: B, b3: B, b4: B, b5: B, b6: B, b7: B, b8: B, b9: B, b10: B, b11: B, b12: B, b13: B, b14: B, u0: u64, u1: u64, u2: u64, u3: u64, u4: u64, u5: u64, u6: u64, u7: u64, u8: u64, u9: u64, u10: u64, u11: u64 }
public struct At has key { id: UID, c: AtC }
public fun at(to: address, ctx: &mut TxContext) {
    transfer::transfer(At { id: object::new(ctx), c: AtC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, u6: 0, u7: 0, u8: 0, u9: 0, u10: 0, u11: 0 } }, to)
}
public fun share_at(ctx: &mut TxContext) {
    transfer::share_object(At { id: object::new(ctx), c: AtC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, u6: 0, u7: 0, u8: 0, u9: 0, u10: 0, u11: 0 } })
}

// 513 layout nodes
public struct PastC has store { b0: B, b1: B, b2: B, b3: B, b4: B, b5: B, b6: B, b7: B, b8: B, b9: B, b10: B, b11: B, b12: B, b13: B, b14: B, u0: u64, u1: u64, u2: u64, u3: u64, u4: u64, u5: u64, u6: u64, u7: u64, u8: u64, u9: u64, u10: u64, u11: u64, u12: u64 }
public struct Past has key { id: UID, c: PastC }
public fun past(to: address, ctx: &mut TxContext) {
    transfer::transfer(Past { id: object::new(ctx), c: PastC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, u6: 0, u7: 0, u8: 0, u9: 0, u10: 0, u11: 0, u12: 0 } }, to)
}
public fun share_past(ctx: &mut TxContext) {
    transfer::share_object(Past { id: object::new(ctx), c: PastC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, u6: 0, u7: 0, u8: 0, u9: 0, u10: 0, u11: 0, u12: 0 } })
}

// 512 layout nodes
public struct EnumAtC has store { b0: B, b1: B, b2: B, b3: B, b4: B, b5: B, b6: B, b7: B, b8: B, b9: B, b10: B, b11: B, b12: B, b13: B, b14: B, u0: u64, u1: u64, u2: u64, u3: u64, u4: u64, e: E }
public struct EnumAt has key { id: UID, c: EnumAtC }
public fun enumat(to: address, ctx: &mut TxContext) {
    transfer::transfer(EnumAt { id: object::new(ctx), c: EnumAtC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, e: E::Y(3) } }, to)
}
public fun share_enumat(ctx: &mut TxContext) {
    transfer::share_object(EnumAt { id: object::new(ctx), c: EnumAtC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, e: E::Y(3) } })
}

// 513 layout nodes
public struct EnumPastC has store { b0: B, b1: B, b2: B, b3: B, b4: B, b5: B, b6: B, b7: B, b8: B, b9: B, b10: B, b11: B, b12: B, b13: B, b14: B, u0: u64, u1: u64, u2: u64, u3: u64, u4: u64, u5: u64, e: E }
public struct EnumPast has key { id: UID, c: EnumPastC }
public fun enumpast(to: address, ctx: &mut TxContext) {
    transfer::transfer(EnumPast { id: object::new(ctx), c: EnumPastC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, e: E::Y(3) } }, to)
}
public fun share_enumpast(ctx: &mut TxContext) {
    transfer::share_object(EnumPast { id: object::new(ctx), c: EnumPastC { b0: b(), b1: b(), b2: b(), b3: b(), b4: b(), b5: b(), b6: b(), b7: b(), b8: b(), b9: b(), b10: b(), b11: b(), b12: b(), b13: b(), b14: b(), u0: 0, u1: 0, u2: 0, u3: 0, u4: 0, u5: 0, e: E::Y(3) } })
}
