//# init --addresses p=0x0 q=0x0 r=0x0 v0=0x0 v1=0x0 v2=0x0 --accounts A

//# publish --sender A
module p::a {
    public fun boom() { abort 3 }
    fun init(_: &mut TxContext) { boom() }
}

//# publish --sender A
module q::a {
    fun init(_: &mut TxContext) { let mut x = 1u64; while (x > 0) { x = x * 2 } }
}

//# publish --upgradeable --sender A
module v0::a { public fun boom() { abort 3 } public fun arith(x: u64): u64 { x - 1 } }

//# upgrade --package v0 --upgrade-capability 3,1 --sender A
module v1::a { public fun boom() { abort 3 } public fun arith(x: u64): u64 { x - 1 } }
module v1::b { fun init(_: &mut TxContext) { v1::a::arith(0); } }

//# upgrade --package v0 --upgrade-capability 3,1 --sender A
module v1::a { public fun boom() { abort 3 } public fun arith(x: u64): u64 { x - 1 } public fun more() {} }
module v1::b { public struct E has copy, drop { x: u64 } fun init(_: &mut TxContext) { let mut i = 0; while (i < 3) { sui::event::emit(E { x: i }); i = i + 1 } } }

//# upgrade --package v1 --upgrade-capability 3,1 --sender A
module v2::a { public fun boom() { abort 3 } public fun arith(x: u64): u64 { x - 1 } public fun more() {} }
module v2::b { public struct E has copy, drop { x: u64 } fun init(_: &mut TxContext) { let mut i = 0; while (i < 3) { sui::event::emit(E { x: i }); i = i + 1 } } }
module v2::c { fun init(_: &mut TxContext) { v2::a::boom() } }
module v2::d { public struct E has copy, drop { x: u64 } fun init(_: &mut TxContext) { let mut i = 0; while (i < 1025) { sui::event::emit(E { x: i }); i = i + 1 } } }

//# upgrade --package v1 --upgrade-capability 3,1 --sender A
module v2::a { public fun boom() { abort 3 } public fun arith(x: u64): u64 { x - 1 } public fun more() {} }
module v2::b { public struct E has copy, drop { x: u64 } fun init(_: &mut TxContext) { let mut i = 0; while (i < 3) { sui::event::emit(E { x: i }); i = i + 1 } } }
module v2::c { public struct E has copy, drop { x: u64 } fun init(_: &mut TxContext) { let mut i = 0; while (i < 1000) { sui::event::emit(E { x: i }); i = i + 1 } } }
module v2::d { public struct E has copy, drop { x: u64 } fun init(_: &mut TxContext) { let mut i = 0; while (i < 1000) { sui::event::emit(E { x: i }); i = i + 1 } } }

//# programmable --sender A --inputs 0
//> 0: v1::a::arith(Input(0));

//# programmable --sender A --inputs 0
//> 0: v1::a::boom();
