//# init --addresses v0=0x0 v1=0x0 w=0x0 big=0x0 bigi=0x0 --accounts A

//# publish --upgradeable --sender A
module v0::m {
    use sui::event;
    public struct E has copy, drop { x: u64 }
    public fun pad() {}
    public fun emit_n(n: u64) { let mut i = 0; while (i < n) { event::emit(E { x: i }); i = i + 1 } }
    public entry fun emit_g<T>(n: u64) { emit_n(n) }
}

//# programmable --sender A --inputs 600
//> 0: v0::m::emit_n(Input(0));
//> 1: v0::m::emit_n(Input(0));

//# programmable --sender A --inputs 512
//> 0: v0::m::emit_n(Input(0));
//> 1: v0::m::emit_n(Input(0));

//# programmable --sender A --inputs 1024 1
//> 0: v0::m::emit_n(Input(0));
//> 1: v0::m::pad();
//> 2: v0::m::emit_g<u8>(Input(1));

//# programmable --sender A --inputs 1025
//> 0: v0::m::emit_n(Input(0));

//# programmable --sender A --inputs 1025 1
//> 0: v0::m::emit_n(Input(1));
//> 1: v0::m::emit_n(Input(0));

//# programmable --sender A --inputs 1024 1
//> 0: v0::m::emit_n(Input(1));
//> 1: v0::m::emit_n(Input(0));

//# upgrade --package v0 --upgrade-capability 1,1 --sender A
module v1::m {
    use sui::event;
    public struct E has copy, drop { x: u64 }
    public fun pad() {}
    public fun emit_n(n: u64) { let mut i = 0; while (i < n) { event::emit(E { x: i }); i = i + 1 } }
    public entry fun emit_g<T>(n: u64) { emit_n(n) }
    public fun extra() {}
}

//# programmable --sender A --inputs 600
//> 0: v1::m::emit_n(Input(0));
//> 1: v1::m::emit_n(Input(0));

//# publish --sender A --dependencies v0
module w::a {
    public struct F has copy, drop { x: u64 }
    fun init(_: &mut TxContext) { let mut i = 0; while (i < 700) { sui::event::emit(F { x: i }); i = i + 1 } }
}
module w::b {
    public struct F has copy, drop { x: u64 }
    fun init(_: &mut TxContext) { let mut i = 0; while (i < 700) { sui::event::emit(F { x: i }); i = i + 1 } }
}

//# publish --sender A
module big::m {
    use sui::event;
    public enum X1 has copy, drop, store { B(u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8) }
    public enum X2 has copy, drop, store { V1(X1, X1, X1), V2(X1, X1, X1), V3(X1, X1, X1) }
    public enum X3 has copy, drop, store { X2(X2, X2, X2), U64(u64) }
    public enum X4 has copy, drop, store { X2(X3, X3, X3), U64(u64) }
    public struct W<T: copy + drop + store> has copy, drop, store { t: vector<T>, n: u64 }
    public struct Ok has copy, drop { n: u64 }
    public fun wrapped() { event::emit(W<X4> { t: vector[], n: 0 }) }
    public fun wrapped3() { event::emit(W<X3> { t: vector[], n: 0 }) }
    public fun generic<T: copy + drop + store>() { event::emit(W<T> { t: vector[], n: 0 }) }
    public fun direct() { event::emit(X4::U64(0)) }
    public fun ok_then_big() { event::emit(Ok { n: 1 }); event::emit(X4::U64(0)) }
    public fun many_big() { let mut i = 0; while (i < 1000) { event::emit(X4::U64(i)); i = i + 1 } }
    public fun abort_after() { event::emit(X4::U64(0)); abort 7 }
    public fun many_ok() { let mut i = 0; while (i < 100) { event::emit(Ok { n: i }); i = i + 1 } }
}

//# programmable --sender A
//> 0: big::m::wrapped();

//# programmable --sender A
//> 0: big::m::wrapped3();

//# programmable --sender A
//> 0: big::m::generic<big::m::X4>();

//# programmable --sender A
//> 0: big::m::generic<big::m::X3>();

//# programmable --sender A
//> 0: big::m::ok_then_big();

//# programmable --sender A
//> 0: big::m::abort_after();

//# programmable --sender A
//> 0: big::m::many_ok();
//> 1: big::m::many_big();

//# programmable --sender A
//> 0: big::m::direct();
//> 1: big::m::many_ok();

//# publish --sender A
module bigi::i {
    public enum X1 has copy, drop, store { B(u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8, u8) }
    public enum X2 has copy, drop, store { V1(X1, X1, X1), V2(X1, X1, X1), V3(X1, X1, X1) }
    public enum X3 has copy, drop, store { X2(X2, X2, X2), U64(u64) }
    public enum X4 has copy, drop, store { X2(X3, X3, X3), U64(u64) }
    fun init(_: &mut TxContext) { sui::event::emit(X4::U64(0)) }
}
