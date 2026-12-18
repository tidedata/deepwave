//# init --addresses rb=0x0 --accounts A B

//# publish --sender A
module rb::m {
    use sui::balance::{Self, Balance, Supply};
    public struct T<phantom A, phantom B> has drop {}
    public struct S<phantom A> has store { b0: Balance<T<A, u8>>, s0: Supply<T<A, u8>>, b1: Balance<T<A, u16>>, s1: Supply<T<A, u16>>, b2: Balance<T<A, u32>>, s2: Supply<T<A, u32>>, b3: Balance<T<A, u64>>, s3: Supply<T<A, u64>>, b4: Balance<T<A, u128>>, s4: Supply<T<A, u128>>, b5: Balance<T<A, u256>>, s5: Supply<T<A, u256>>, b6: Balance<T<A, bool>>, s6: Supply<T<A, bool>>, b7: Balance<T<A, address>>, s7: Supply<T<A, address>>, b8: Balance<T<A, vector<u8>>>, s8: Supply<T<A, vector<u8>>>, b9: Balance<T<A, vector<u16>>>, s9: Supply<T<A, vector<u16>>>, }
    public struct Wide<phantom A> has key, store { id: UID, f0: S<T<A, u8>>, f1: S<T<A, u16>>, f2: S<T<A, u32>>, f3: S<T<A, u64>>, f4: S<T<A, u128>> }
    fun mk<A>(): S<A> {
        let mut s0 = balance::create_supply(T<A, u8> {}); let b0 = s0.increase_supply(1);
        let mut s1 = balance::create_supply(T<A, u16> {}); let b1 = s1.increase_supply(1);
        let mut s2 = balance::create_supply(T<A, u32> {}); let b2 = s2.increase_supply(1);
        let mut s3 = balance::create_supply(T<A, u64> {}); let b3 = s3.increase_supply(1);
        let mut s4 = balance::create_supply(T<A, u128> {}); let b4 = s4.increase_supply(1);
        let mut s5 = balance::create_supply(T<A, u256> {}); let b5 = s5.increase_supply(1);
        let mut s6 = balance::create_supply(T<A, bool> {}); let b6 = s6.increase_supply(1);
        let mut s7 = balance::create_supply(T<A, address> {}); let b7 = s7.increase_supply(1);
        let mut s8 = balance::create_supply(T<A, vector<u8>> {}); let b8 = s8.increase_supply(1);
        let mut s9 = balance::create_supply(T<A, vector<u16>> {}); let b9 = s9.increase_supply(1);
        S { b0, s0, b1, s1, b2, s2, b3, s3, b4, s4, b5, s5, b6, s6, b7, s7, b8, s8, b9, s9 }
    }
    public fun one<A>(t: address, ctx: &mut TxContext) {
        transfer::public_transfer(Wide<A> { id: object::new(ctx), f0: mk<T<A, u8>>(), f1: mk<T<A, u16>>(), f2: mk<T<A, u32>>(), f3: mk<T<A, u64>>(), f4: mk<T<A, u128>>() }, t)
    }
    public fun ten<A>(t: address, ctx: &mut TxContext) { one<T<A, u8>>(t, ctx); one<T<A, u16>>(t, ctx); one<T<A, u32>>(t, ctx); one<T<A, u64>>(t, ctx); one<T<A, u128>>(t, ctx); one<T<A, u256>>(t, ctx); one<T<A, bool>>(t, ctx); one<T<A, address>>(t, ctx); one<T<A, vector<u8>>>(t, ctx); one<T<A, vector<u16>>>(t, ctx); }
    public fun hundred<A>(t: address, ctx: &mut TxContext) { ten<T<A, u8>>(t, ctx); ten<T<A, u16>>(t, ctx); ten<T<A, u32>>(t, ctx); ten<T<A, u64>>(t, ctx); ten<T<A, u128>>(t, ctx); ten<T<A, u256>>(t, ctx); ten<T<A, bool>>(t, ctx); ten<T<A, address>>(t, ctx); ten<T<A, vector<u8>>>(t, ctx); ten<T<A, vector<u16>>>(t, ctx); }
}

//# programmable --sender A --inputs @B --gas-budget 50000000000
//> 0: rb::m::ten<u8>(Input(0));

//# programmable --sender A --inputs @B --gas-budget 50000000000
//> 0: rb::m::hundred<u8>(Input(0));
//> 1: rb::m::hundred<u16>(Input(0));
//> 2: rb::m::hundred<u32>(Input(0));
//> 3: rb::m::hundred<u64>(Input(0));
//> 4: rb::m::hundred<u128>(Input(0));
//> 5: rb::m::hundred<u256>(Input(0));
//> 6: rb::m::hundred<bool>(Input(0));
//> 7: rb::m::hundred<address>(Input(0));
//> 8: rb::m::hundred<vector<u8>>(Input(0));
//> 9: rb::m::hundred<vector<u16>>(Input(0));
//> 10: rb::m::hundred<vector<u32>>(Input(0));
//> 11: rb::m::hundred<vector<u64>>(Input(0));
//> 12: rb::m::hundred<vector<u128>>(Input(0));
//> 13: rb::m::hundred<vector<u256>>(Input(0));
//> 14: rb::m::hundred<vector<bool>>(Input(0));
//> 15: rb::m::hundred<vector<address>>(Input(0));
//> 16: rb::m::hundred<vector<vector<u32>>>(Input(0));
//> 17: rb::m::hundred<vector<vector<u64>>>(Input(0));
