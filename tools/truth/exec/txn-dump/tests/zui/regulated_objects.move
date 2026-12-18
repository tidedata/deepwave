//# init --addresses rb=0x0 --accounts A B C

//# publish --sender A
module rb::m {
    use sui::balance::{Self, Balance, Supply};
    use sui::coin::{Self, Coin, TreasuryCap};
    use sui::dynamic_field as df;
    use sui::dynamic_object_field as dof;
    use sui::coin_registry::{Self, CoinRegistry};
    use sui::coin_regulation::{ComplianceCap, FreezeList};

    public struct K<phantom A> has key { id: UID }
    public struct T<phantom A, phantom B> has drop {}
    public struct CapKey<phantom A>() has copy, drop, store;
    public struct TreasuryKey<phantom A>() has copy, drop, store;
    public struct Hub has key { id: UID }
    public struct Box<phantom A> has key, store { id: UID, b: Balance<A> }
    public struct Sink<phantom A> has key { id: UID, s: Supply<A>, b: Balance<A> }
    public enum E<phantom A> has store { None, One(Balance<A>), Many { x: u8, v: vector<Balance<A>> } }
    public struct Deep<phantom A> has key, store { id: UID, e: vector<E<A>>, o: Option<Coin<A>>, n: u64 }
    public struct Wrap<W: key + store> has key, store { id: UID, w: W, n: u64 }
    public struct Parent has key { id: UID, n: u64 }

    public fun hub(ctx: &mut TxContext) { transfer::transfer(Hub { id: object::new(ctx) }, ctx.sender()) }
    public fun setup<A>(hub: &mut Hub, registry: &mut CoinRegistry, ctx: &mut TxContext) {
        let (mut init, treasury) = coin_registry::new_currency<K<A>>(registry, 9, b"K".to_string(), b"K".to_string(), b"K".to_string(), b"".to_string(), ctx);
        let cap = init.make_compliance_regulated(true, ctx);
        init.finalize_and_delete_metadata_cap(ctx);
        df::add(&mut hub.id, CapKey<A>(), cap);
        df::add(&mut hub.id, TreasuryKey<A>(), treasury);
    }
    fun mint<A>(hub: &mut Hub, n: u64): Balance<K<A>> {
        let t: &mut TreasuryCap<K<A>> = df::borrow_mut(&mut hub.id, TreasuryKey<A>());
        t.mint_balance(n)
    }
    public fun freeze_addr<A>(hub: &mut Hub, list: &mut FreezeList, a: address, ctx: &mut TxContext) {
        let cap: &mut ComplianceCap<K<A>> = df::borrow_mut(&mut hub.id, CapKey<A>());
        list.freeze_address(cap, a, ctx);
    }
    public fun unfreeze_addr<A>(hub: &mut Hub, list: &mut FreezeList, a: address, ctx: &mut TxContext) {
        let cap: &mut ComplianceCap<K<A>> = df::borrow_mut(&mut hub.id, CapKey<A>());
        list.unfreeze_address(cap, a, ctx);
    }
    public fun pause<A>(hub: &mut Hub, list: &mut FreezeList, ctx: &mut TxContext) {
        let cap: &mut ComplianceCap<K<A>> = df::borrow_mut(&mut hub.id, CapKey<A>());
        list.enable_global_pause(cap, ctx);
    }
    public fun box<A>(hub: &mut Hub, n: u64, to: address, ctx: &mut TxContext) {
        let b = mint<A>(hub, n);
        transfer::public_transfer(Box { id: object::new(ctx), b }, to)
    }
    public fun wrapped<A>(hub: &mut Hub, n: u64, to: address, ctx: &mut TxContext) {
        let b = mint<A>(hub, n);
        let w = Box { id: object::new(ctx), b };
        transfer::public_transfer(Wrap { id: object::new(ctx), w, n: 0 }, to)
    }
    public fun deep<A>(hub: &mut Hub, kind: u64, n: u64, to: address, ctx: &mut TxContext) {
        let id = object::new(ctx);
        let mut e = vector[E::None];
        let mut o = option::none();
        if (kind == 1) e.push_back(E::One(mint<A>(hub, n)))
        else if (kind == 2) e.push_back(E::Many { x: 3, v: vector[balance::zero(), mint<A>(hub, n)] })
        else if (kind == 3) o.fill(coin::from_balance(mint<A>(hub, n), ctx));
        transfer::public_transfer(Deep { id, e, o, n: 0 }, to)
    }
    public fun parent<A>(hub: &mut Hub, n: u64, to: address, ctx: &mut TxContext) {
        let mut p = Parent { id: object::new(ctx), n: 0 };
        df::add(&mut p.id, 1u8, mint<A>(hub, n));
        dof::add(&mut p.id, 2u8, Box { id: object::new(ctx), b: mint<A>(hub, n) });
        df::add(&mut p.id, 3u8, Box { id: object::new(ctx), b: mint<A>(hub, n) });
        transfer::transfer(p, to)
    }
    public fun poke_deep<A>(d: &mut Deep<A>) { d.n = d.n + 1 }
    public fun poke_wrap<A>(d: &mut Wrap<Box<A>>) { d.n = d.n + 1 }
    public fun read_deep<A>(d: &Deep<A>): u64 { d.n }
    public fun poke_box<A>(b: &mut Box<A>) { let x = b.b.withdraw_all(); b.b.join(x); }
    public fun poke_parent(p: &mut Parent) { p.n = p.n + 1 }
    public fun borrow_df<A>(p: &Parent): u64 { df::borrow<u8, Balance<K<A>>>(&p.id, 1).value() }
    public fun borrow_dof<A>(p: &Parent): u64 { dof::borrow<u8, Box<K<A>>>(&p.id, 2).b.value() }
    public fun borrow_dfo<A>(p: &Parent): u64 { df::borrow<u8, Box<K<A>>>(&p.id, 3).b.value() }
    public fun has_df(p: &Parent): bool { df::exists(&p.id, 1u8) }
    public fun has_df_typed<A>(p: &Parent): bool { df::exists_with_type<u8, Balance<K<A>>>(&p.id, 1) }
    public fun has_dof_typed<A>(p: &Parent): bool { dof::exists_with_type<u8, Box<K<A>>>(&p.id, 2) }
    public fun id_dof(p: &Parent): bool { dof::id(&p.id, 2u8).is_some() }
    public fun freeze_boxed<A>(hub: &mut Hub, list: &mut FreezeList, w: &Wrap<Box<K<A>>>, ctx: &mut TxContext) { freeze_addr<A>(hub, list, w.w.id.to_address(), ctx) }
    public fun drop_wrap<A>(w: Wrap<Box<A>>, ctx: &mut TxContext) { let Wrap { id, w, n: _ } = w; id.delete(); transfer::public_transfer(w, ctx.sender()) }
    public fun take_df<A>(p: &mut Parent, ctx: &mut TxContext) { let b: Balance<K<A>> = df::remove(&mut p.id, 1u8); transfer::public_transfer(Box { id: object::new(ctx), b }, ctx.sender()) }

    public struct Multi<phantom A> has key, store { id: UID, v: vector<UID>, m: Option<UID>, b: Balance<A> }
    public fun multi<A>(hub: &mut Hub, n: u64, to: address, ctx: &mut TxContext) {
        let b = mint<A>(hub, n);
        transfer::public_transfer(Multi { id: object::new(ctx), v: vector[object::new(ctx), object::new(ctx)], m: option::some(object::new(ctx)), b }, to)
    }
    public fun freeze_multi<A>(hub: &mut Hub, list: &mut FreezeList, w: &Multi<K<A>>, k: u64, ctx: &mut TxContext) {
        let a = if (k < 2) w.v[k].to_address() else w.m.borrow().to_address();
        freeze_addr<A>(hub, list, a, ctx)
    }
    public fun drop_uid<A>(w: &mut Multi<A>) { w.v.pop_back().delete() }
    public fun touch_multi<A>(_: &Multi<A>) {}

    // many coin types, none of them regulated
    public fun one<A, B>(mode: u64, to: address, ctx: &mut TxContext) {
        let mut s = balance::create_supply(T<A, B> {});
        let mut b = s.increase_supply(5);
        if (mode == 1) transfer::public_transfer(coin::from_balance(b.split(4), ctx), to)
        else if (mode == 2) b.split(4).send_funds(to);
        transfer::transfer(Sink { id: object::new(ctx), s, b }, to)
    }
    public fun ten<A>(m: u64, t: address, ctx: &mut TxContext) {
        one<A, u8>(m, t, ctx); one<A, u16>(m, t, ctx); one<A, u32>(m, t, ctx); one<A, u64>(m, t, ctx); one<A, u128>(m, t, ctx);
        one<A, u256>(m, t, ctx); one<A, bool>(m, t, ctx); one<A, address>(m, t, ctx); one<A, vector<u8>>(m, t, ctx); one<A, vector<u16>>(m, t, ctx);
    }
    public fun hundred<A>(m: u64, t: address, ctx: &mut TxContext) {
        ten<T<A, u8>>(m, t, ctx); ten<T<A, u16>>(m, t, ctx); ten<T<A, u32>>(m, t, ctx); ten<T<A, u64>>(m, t, ctx); ten<T<A, u128>>(m, t, ctx);
        ten<T<A, u256>>(m, t, ctx); ten<T<A, bool>>(m, t, ctx); ten<T<A, address>>(m, t, ctx); ten<T<A, vector<u8>>>(m, t, ctx); ten<T<A, vector<u16>>>(m, t, ctx);
    }
    // `n` boxes of two types with an owner each, and `pad` more objects of one owner
    public fun spread(hub: &mut Hub, n: u64, pad: u64, ctx: &mut TxContext) {
        let mut i = 0;
        let base = 0xabcdef0000000000000000000000000000000000000000000000000000000000u256;
        while (i < n) {
            let b = mint<u8>(hub, 1);
            transfer::public_transfer(Box { id: object::new(ctx), b }, sui::address::from_u256(base + (i as u256)));
            i = i + 1
        };
        let b = mint<u16>(hub, 1);
        transfer::public_transfer(Box { id: object::new(ctx), b }, ctx.sender());
        let mut j = 0;
        while (j < pad) { let b = mint<u16>(hub, 1); transfer::public_transfer(Box { id: object::new(ctx), b }, ctx.sender()); j = j + 1 };
    }
}

//# run rb::m::hub --sender A

//# run rb::m::setup --type-args u8 --args object(2,0) object(0xc) --sender A

//# run rb::m::setup --type-args u16 --args object(2,0) object(0xc) --sender A

//# run rb::m::deep --type-args u8 --args object(2,0) 0 0 @B --sender A

//# run rb::m::deep --type-args u8 --args object(2,0) 1 7 @B --sender A

//# run rb::m::deep --type-args u8 --args object(2,0) 2 7 @B --sender A

//# run rb::m::deep --type-args u8 --args object(2,0) 2 0 @B --sender A

//# run rb::m::deep --type-args u8 --args object(2,0) 3 7 @B --sender A

//# run rb::m::deep --type-args u8 --args object(2,0) 3 0 @B --sender A

//# run rb::m::wrapped --type-args u8 --args object(2,0) 7 @B --sender A

//# run rb::m::wrapped --type-args u16 --args object(2,0) 7 @B --sender A

//# programmable --sender A --inputs object(2,0) 7 @C
//> 0: rb::m::parent<u8>(Input(0), Input(1), Input(2));

//# view-object 13,0

//# programmable --sender B --inputs object(5,0) object(6,0) object(8,0)
//> 0: rb::m::poke_deep<rb::m::K<u8>>(Input(0));
//> 1: rb::m::poke_deep<rb::m::K<u8>>(Input(1));
//> 2: rb::m::poke_deep<rb::m::K<u8>>(Input(2));

//# run rb::m::freeze_addr --type-args u8 --args object(2,0) object(0xcf) @B --sender A

//# run rb::m::poke_deep --type-args rb::m::K<u8> --args object(5,0) --sender B

//# run rb::m::poke_deep --type-args rb::m::K<u8> --args object(6,0) --sender B

//# run rb::m::poke_deep --type-args rb::m::K<u8> --args object(7,0) --sender B

//# run rb::m::poke_deep --type-args rb::m::K<u8> --args object(8,0) --sender B

//# run rb::m::poke_deep --type-args rb::m::K<u8> --args object(9,0) --sender B

//# run rb::m::poke_deep --type-args rb::m::K<u8> --args object(10,0) --sender B

//# run rb::m::read_deep --type-args rb::m::K<u8> --args object(6,0) --sender B

//# run rb::m::read_deep --type-args rb::m::K<u8> --args object(7,0) --sender B

//# run rb::m::freeze_addr --type-args u8 --args object(2,0) object(0xcf) @C --sender A

//# programmable --sender A --inputs object(2,0) 7 @B
//> 0: rb::m::box<u8>(Input(0), Input(1), Input(2));

//# programmable --sender A --inputs object(2,0) 0 @B
//> 0: rb::m::box<u8>(Input(0), Input(1), Input(2));

//# programmable --sender A --inputs object(2,0) 5 @B
//> 0: rb::m::box<u16>(Input(0), Input(1), Input(2));
//> 1: rb::m::deep<u16>(Input(0), Input(1), Input(1), Input(2));

//# run rb::m::unfreeze_addr --type-args u8 --args object(2,0) object(0xcf) @B --sender A

//# programmable --sender A --inputs 0 @B
//> 0: rb::m::hundred<u8>(Input(0), Input(1));
//> 1: rb::m::hundred<u16>(Input(0), Input(1));
//> 2: rb::m::hundred<u32>(Input(0), Input(1));
//> 3: rb::m::hundred<u64>(Input(0), Input(1));
//> 4: rb::m::hundred<u128>(Input(0), Input(1));
//> 5: rb::m::hundred<u256>(Input(0), Input(1));
//> 6: rb::m::hundred<bool>(Input(0), Input(1));
//> 7: rb::m::hundred<address>(Input(0), Input(1));
//> 8: rb::m::hundred<vector<u8>>(Input(0), Input(1));
//> 9: rb::m::hundred<vector<u16>>(Input(0), Input(1));

//# programmable --sender A --inputs 0 @B
//> 0: rb::m::hundred<u8>(Input(0), Input(1));
//> 1: rb::m::hundred<u16>(Input(0), Input(1));
//> 2: rb::m::hundred<u32>(Input(0), Input(1));
//> 3: rb::m::hundred<u64>(Input(0), Input(1));
//> 4: rb::m::hundred<u128>(Input(0), Input(1));
//> 5: rb::m::hundred<u256>(Input(0), Input(1));
//> 6: rb::m::hundred<bool>(Input(0), Input(1));
//> 7: rb::m::hundred<address>(Input(0), Input(1));
//> 8: rb::m::hundred<vector<u8>>(Input(0), Input(1));
//> 9: rb::m::ten<u8>(Input(0), Input(1));
//> 10: rb::m::ten<u16>(Input(0), Input(1));
//> 11: rb::m::ten<u32>(Input(0), Input(1));
//> 12: rb::m::ten<u64>(Input(0), Input(1));
//> 13: rb::m::ten<u128>(Input(0), Input(1));
//> 14: rb::m::ten<u256>(Input(0), Input(1));
//> 15: rb::m::ten<bool>(Input(0), Input(1));
//> 16: rb::m::ten<address>(Input(0), Input(1));
//> 17: rb::m::ten<vector<u8>>(Input(0), Input(1));
//> 18: rb::m::one<u8,u8>(Input(0), Input(1));
//> 19: rb::m::one<u8,u16>(Input(0), Input(1));
//> 20: rb::m::one<u8,u32>(Input(0), Input(1));
//> 21: rb::m::one<u8,u64>(Input(0), Input(1));
//> 22: rb::m::one<u8,u128>(Input(0), Input(1));
//> 23: rb::m::one<u8,u256>(Input(0), Input(1));
//> 24: rb::m::one<u8,bool>(Input(0), Input(1));
//> 25: rb::m::one<u8,address>(Input(0), Input(1));
//> 26: rb::m::one<bool,u8>(Input(0), Input(1));

//# programmable --sender A --inputs 1 @B
//> 0: rb::m::hundred<u8>(Input(0), Input(1));
//> 1: rb::m::hundred<u16>(Input(0), Input(1));
//> 2: rb::m::hundred<u32>(Input(0), Input(1));
//> 3: rb::m::hundred<u64>(Input(0), Input(1));
//> 4: rb::m::hundred<u128>(Input(0), Input(1));

//# programmable --sender A --inputs 1 @B 0
//> 0: rb::m::hundred<u8>(Input(0), Input(1));
//> 1: rb::m::hundred<u16>(Input(0), Input(1));
//> 2: rb::m::hundred<u32>(Input(0), Input(1));
//> 3: rb::m::hundred<u64>(Input(0), Input(1));
//> 4: rb::m::ten<u128>(Input(0), Input(1));
//> 5: rb::m::hundred<u256>(Input(2), Input(1));
//> 6: rb::m::ten<bool>(Input(2), Input(1));

//# programmable --sender A --inputs 2 @B
//> 0: rb::m::hundred<u8>(Input(0), Input(1));
//> 1: rb::m::hundred<u16>(Input(0), Input(1));
//> 2: rb::m::hundred<u32>(Input(0), Input(1));
//> 3: rb::m::hundred<u64>(Input(0), Input(1));
//> 4: rb::m::hundred<u128>(Input(0), Input(1));
//> 5: rb::m::hundred<u256>(Input(0), Input(1));
//> 6: rb::m::hundred<bool>(Input(0), Input(1));
//> 7: rb::m::hundred<address>(Input(0), Input(1));
//> 8: rb::m::hundred<vector<u8>>(Input(0), Input(1));
//> 9: rb::m::hundred<vector<u16>>(Input(0), Input(1));

//# run rb::m::freeze_addr --type-args u16 --args object(2,0) object(0xcf) @C --sender A

//# run rb::m::spread --args object(2,0) 1000 0 --sender A

//# run rb::m::spread --args object(2,0) 1020 450 --sender A

//# run rb::m::spread --args object(2,0) 1020 451 --sender A

//# run rb::m::spread --args object(2,0) 1020 452 --sender A

//# run rb::m::wrapped --type-args u8 --args object(2,0) 7 @A --sender A

//# run rb::m::freeze_boxed --type-args u8 --args object(2,0) object(0xcf) object(40,0) --sender A

//# run rb::m::poke_wrap --type-args rb::m::K<u8> --args object(40,0) --sender A

//# run rb::m::drop_wrap --type-args rb::m::K<u8> --args object(40,0) --sender A

//# run rb::m::poke_parent --args object(13,0) --sender C

//# run rb::m::has_df --args object(13,0) --sender C

//# run rb::m::has_df_typed --type-args u8 --args object(13,0) --sender C

//# run rb::m::has_df_typed --type-args u16 --args object(13,0) --sender C

//# run rb::m::has_dof_typed --type-args u8 --args object(13,0) --sender C

//# run rb::m::id_dof --args object(13,0) --sender C

//# run rb::m::borrow_df --type-args u8 --args object(13,0) --sender C

//# run rb::m::borrow_dof --type-args u8 --args object(13,0) --sender C

//# run rb::m::borrow_dfo --type-args u8 --args object(13,0) --sender C

//# run rb::m::take_df --type-args u8 --args object(13,0) --sender C

//# run rb::m::multi --type-args u16 --args object(2,0) 7 @A --sender A

//# run rb::m::freeze_multi --type-args u16 --args object(2,0) object(0xcf) object(54,0) 1 --sender A

//# run rb::m::touch_multi --type-args rb::m::K<u16> --args object(54,0) --sender A

//# run rb::m::drop_uid --type-args rb::m::K<u16> --args object(54,0) --sender A

//# run rb::m::multi --type-args u16 --args object(2,0) 7 @A --sender A

//# run rb::m::freeze_multi --type-args u16 --args object(2,0) object(0xcf) object(58,0) 2 --sender A

//# run rb::m::touch_multi --type-args rb::m::K<u16> --args object(58,0) --sender A

//# programmable --sender A --inputs object(2,0) object(0xcf)
//> 0: rb::m::pause<u16>(Input(0), Input(1));

//# run rb::m::touch_multi --type-args rb::m::K<u16> --args object(58,0) --sender A

//# programmable --sender A --inputs object(2,0) 5 @B
//> 0: rb::m::box<u8>(Input(0), Input(1), Input(2));
//> 1: rb::m::box<u16>(Input(0), Input(1), Input(2));
