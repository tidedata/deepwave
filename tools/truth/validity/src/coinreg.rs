//! Suite `coinreg` (feature `sui_186`): `sui::coin_regulation` at signing, protocol 146 (sui-core
//! authority.rs `handle_vote_transaction`): `SenderSignedData::validity_check`,
//! `pre_object_load_checks` (funds), `check_transaction_input` (the SeizeAuth rules, seized coins),
//! `handle_coin_deny_list_checks` with the migrated types, `handle_coin_regulation_checks`, then
//! `check_seize_auths_for_frozen_addresses`. The last three are private to `AuthorityState`; they
//! are copied here word for word over the public sui-types functions they call, with the epoch
//! store's getters passed in.
//!
//! The cases follow sui-core `unit_tests/coin_regulation_tests.rs`, sui-transaction-checks
//! `unit_tests/check_objects_tests.rs` and sui-types `unit_tests/balance_withdraw_tests.rs`.
//!
//! Line: `id  pv  chain  epoch  rgp  committee  chain_id(hex)  objects  SenderSignedData(hex)
//! max_type_reads,max_address_reads (empty: the protocol's)  verdict`.

use crate::common::{Out, verdict};
use crate::signing::*;
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use sui_config::verifier_signing_config::VerifierSigningConfig;
use sui_core::accumulators::funds_read::AccountFundsRead;
use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
use sui_types::accumulator_root::AccumulatorObjId;
use sui_types::balance::Balance;
use sui_types::base_types::{ObjectID, SuiAddress};
use sui_types::coin_regulation::{
    CoinTypeKey, CoinTypeState, FrozenAddressKey, FrozenAddressState, SeizeAuth, UnfreezeLock, coin_type_name, get_latest_coin_type_state,
    has_latest_coin_type_state, is_latest_address_frozen, parse_seize_auth, seized_coin_address, sender_seize_auths,
};
use sui_types::coin_reservation::{BorrowedCoinReservationResolver, ParsedObjectRefWithdrawal};
use sui_types::collection_types::VecSet;
use sui_types::crypto::{AccountKeyPair, get_key_pair_from_rng};
use sui_types::digests::TransactionDigest;
use sui_types::error::{SuiErrorKind, SuiResult, UserInputError};
use sui_types::gas_coin::GAS;
use sui_types::id::UID;
use sui_types::in_memory_storage::InMemoryStorage;
use sui_types::metrics::BytecodeVerifierMetrics;
use sui_types::object::{Object, Owner};
use sui_types::storage::ObjectStore;
use sui_types::transaction::{
    Argument, CallArg, CheckedInputObjects, Command, FundsWithdrawalArg, InputObjects, ObjectArg, ObjectReadResult, ProgrammableTransaction,
    ReceivingObjectReadResult, ReceivingObjectReadResultKind, ReceivingObjects, SenderSignedData, Transaction, TransactionData, TransactionDataAPI,
    TransactionExpiration, TxValidityCheckContext, WithdrawFrom, get_gasless_allowed_token_types,
};
use sui_types::{SUI_DENY_LIST_OBJECT_ID, SUI_FREEZE_LIST_OBJECT_ID, TypeTag};

const PV: u64 = 146;
const EPOCH: u64 = 1000;
const RGP: u64 = 1000;

type Declared = BTreeMap<AccumulatorObjId, (u64, TypeTag, SuiAddress)>;

fn check_freeze_list_reads(reads: u64, max_reads: u64, kind: &str) -> SuiResult<()> {
    if reads >= max_reads {
        return Err(UserInputError::SizeLimitExceeded { limit: format!("maximum FreezeList {kind} reads in a transaction"), value: max_reads.to_string() }.into());
    }
    Ok(())
}

fn add_freeze_list_type_reads(cfg: &ProtocolConfig, total: &mut u64, reads: usize) -> SuiResult<()> {
    *total = total.saturating_add(reads as u64);
    check_freeze_list_reads(*total, cfg.max_freeze_list_type_reads(), "coin type")
}

fn handle_coin_deny_list_checks(
    cfg: &ProtocolConfig,
    tx_data: &TransactionData,
    checked_input_objects: &CheckedInputObjects,
    receiving_objects: &ReceivingObjects,
    declared_withdrawals: &Declared,
    store: &InMemoryStorage,
    freeze_list_type_reads: &mut u64,
) -> SuiResult<()> {
    let funds_withdrawals = declared_withdrawals
        .values()
        .filter_map(|(_, type_tag, funder)| Balance::maybe_get_balance_type_param(type_tag).map(|ty| (*funder, ty.to_canonical_string(false))))
        .collect::<BTreeSet<_>>();
    // coin_deny_list_v1_enabled: the flag and the deny list state at epoch start
    if cfg.enable_coin_deny_list() && store.get_object(&SUI_DENY_LIST_OBJECT_ID).is_some() {
        sui_types::deny_list_v1::check_coin_deny_list_v1(tx_data.sender(), checked_input_objects, receiving_objects, funds_withdrawals.clone(), store)?;
    }
    if cfg.enable_coin_deny_list_v2() {
        let coin_types: BTreeMap<String, TypeTag> = checked_input_objects
            .inner()
            .iter_objects()
            .chain(receiving_objects.iter_objects())
            .filter_map(|object| object.coin_type_maybe())
            .chain(declared_withdrawals.values().filter_map(|(_, type_tag, _)| Balance::maybe_get_balance_type_param(type_tag)))
            .filter(|coin_type| !GAS::is_gas_type(coin_type))
            .map(|coin_type| (coin_type_name(&coin_type), coin_type))
            .collect();
        let check_migrated = cfg.enable_coin_regulation();
        if check_migrated {
            add_freeze_list_type_reads(cfg, freeze_list_type_reads, coin_types.len())?;
        }
        let is_migrated: &dyn Fn(&str) -> SuiResult<bool> = if check_migrated {
            &|name: &str| match coin_types.get(name) {
                Some(coin_type) => has_latest_coin_type_state(store, coin_type),
                None => Ok(false),
            }
        } else {
            &|_: &str| Ok(false)
        };
        sui_types::deny_list_v2::check_coin_deny_list_v2_during_signing(
            tx_data.sender(),
            checked_input_objects,
            receiving_objects,
            funds_withdrawals,
            store,
            is_migrated,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_coin_regulation_checks(
    cfg: &ProtocolConfig,
    epoch: u64,
    tx_data: &TransactionData,
    checked_input_objects: &CheckedInputObjects,
    receiving_objects: &ReceivingObjects,
    declared_withdrawals: &Declared,
    store: &InMemoryStorage,
    freeze_list_type_reads: &mut u64,
) -> SuiResult<()> {
    if !cfg.enable_coin_regulation() || store.get_object(&SUI_FREEZE_LIST_OBJECT_ID).is_none() {
        return Ok(());
    }
    let sender = tx_data.sender();
    let seize_auths = sender_seize_auths(sender, epoch, checked_input_objects.inner().iter_objects());
    let mut addresses = BTreeMap::<SuiAddress, bool>::new();
    let mut add = |address: SuiAddress, seized: bool| {
        *addresses.entry(address).or_insert(true) &= seized;
    };
    add(sender, false);
    add(tx_data.gas_owner(), false);
    for object in checked_input_objects.inner().iter_objects() {
        if object.is_package() {
            continue;
        }
        let seized = seized_coin_address(&seize_auths, sender, object).is_some();
        let id_and_owners = std::iter::once(object.id().into()).chain(object.owner().owner_addresses());
        for address in id_and_owners {
            add(address, seized);
        }
    }
    for receiving in receiving_objects.iter() {
        add(receiving.object_ref.0.into(), false);
        if let Some(object) = receiving.object.as_object() {
            for owner in object.owner().owner_addresses() {
                add(owner, false);
            }
        }
    }
    let seized_from: BTreeSet<SuiAddress> = tx_data
        .kind()
        .get_funds_withdrawals()
        .filter_map(|withdrawal| match &withdrawal.withdraw_from {
            WithdrawFrom::FrozenAddress { seized_from, .. } => Some(*seized_from),
            _ => None,
        })
        .collect();
    let mut coin_types = BTreeSet::new();
    coin_types.extend(checked_input_objects.inner().iter_objects().chain(receiving_objects.iter_objects()).filter_map(|object| object.coin_type_maybe()));
    for (_, balance_type, funder) in declared_withdrawals.values() {
        add(*funder, seized_from.contains(funder));
        coin_types.extend(Balance::maybe_get_balance_type_param(balance_type));
    }
    coin_types.retain(|coin_type| !GAS::is_gas_type(coin_type));
    addresses.retain(|a, _| !ObjectID::from(*a).is_system_object());
    if coin_types.is_empty() {
        return Ok(());
    }

    add_freeze_list_type_reads(cfg, freeze_list_type_reads, coin_types.len())?;
    let mut with_frozen_addresses = vec![];
    for coin_type in coin_types {
        let Some(state) = get_latest_coin_type_state(store, &coin_type)? else {
            continue;
        };
        if state.paused {
            return Err(UserInputError::CoinTypeGlobalPause { coin_type: coin_type_name(&coin_type) }.into());
        }
        if state.num_frozen_addresses > 0 {
            with_frozen_addresses.push(coin_type);
        }
    }
    if with_frozen_addresses.is_empty() {
        return Ok(());
    }
    check_freeze_list_reads(with_frozen_addresses.len().saturating_mul(addresses.len()) as u64, cfg.max_freeze_list_address_reads(), "address")?;
    for coin_type in with_frozen_addresses {
        for (address, only_seized) in &addresses {
            if *only_seized && seize_auths.get(address).is_some_and(|t| *t == coin_type) {
                continue;
            }
            if is_latest_address_frozen(store, &coin_type, *address)? {
                return Err(UserInputError::AddressDeniedForCoin { address: *address, coin_type: coin_type_name(&coin_type) }.into());
            }
        }
    }
    Ok(())
}

fn check_seize_auths_for_frozen_addresses(cfg: &ProtocolConfig, checked_input_objects: &CheckedInputObjects, store: &InMemoryStorage) -> SuiResult<()> {
    if !cfg.enable_coin_regulation() || store.get_object(&SUI_FREEZE_LIST_OBJECT_ID).is_none() {
        return Ok(());
    }
    for object in checked_input_objects.inner().iter_objects() {
        let Some((coin_type, frozen, _)) = parse_seize_auth(object) else {
            continue;
        };
        if !is_latest_address_frozen(store, coin_type, frozen)? {
            return Err(SuiErrorKind::ExecutionInvariantViolation.into());
        }
    }
    Ok(())
}

fn vote_checks(cfg: &ProtocolConfig, ssd: &SenderSignedData, store: &InMemoryStorage) -> SuiResult<()> {
    let ctx = TxValidityCheckContext { config: cfg, epoch: EPOCH, chain_identifier: chain_id(), reference_gas_price: RGP, committee_size: 4 };
    ssd.validity_check(&ctx)?;
    let tx = &ssd.intent_message().value;
    let kinds = tx.input_objects()?;
    let recv_refs = tx.receiving_objects();

    // pre_object_load_checks (empty transaction deny config)
    let resolver = BorrowedCoinReservationResolver::new(store);
    let declared = tx.process_funds_withdrawals_for_signing(chain_id(), &resolver)?;
    let funds = Funds(store);
    funds.check_amounts_available(&declared)?;
    if cfg.gasless_verify_remaining_balance() && tx.is_gasless_transaction() {
        funds.check_remaining_amounts_after_withdrawal(&declared, &get_gasless_allowed_token_types(cfg))?;
    }

    // read_objects_for_signing
    let reads = kinds
        .iter()
        .map(|k| ObjectReadResult::new(*k, store.get_object(&k.object_id()).unwrap_or_else(|| panic!("case input {} missing", k.object_id())).clone().into()))
        .collect();
    let recv: ReceivingObjects = recv_refs
        .iter()
        .map(|r| ReceivingObjectReadResult::new(*r, ReceivingObjectReadResultKind::Object(store.get_object(&r.0).expect("case receiving object missing").clone())))
        .collect::<Vec<_>>()
        .into();
    let metrics = Arc::new(BytecodeVerifierMetrics::new(&prometheus::Registry::new()));
    let checked =
        sui_transaction_checks::check_transaction_input(cfg, RGP, EPOCH, tx, InputObjects::new(reads), &recv, &metrics, &VerifierSigningConfig::default())?;

    let mut type_reads = 0;
    handle_coin_deny_list_checks(cfg, tx, &checked, &recv, &declared, store, &mut type_reads)?;
    handle_coin_regulation_checks(cfg, EPOCH, tx, &checked, &recv, &declared, store, &mut type_reads)?;
    check_seize_auths_for_frozen_addresses(cfg, &checked, store)
}

// ---- case objects

const RC: &str = "0x123::rc::RC";
const RC2: &str = "0x456::rc::RC<0x2::sui::SUI, vector<u8>>";
const SUI: &str = "0x2::sui::SUI";

/// The FreezeList object and its fields: `(type, paused, frozen addresses)`.
fn list(entries: &[(&str, bool, &[SuiAddress])]) -> Vec<Object> {
    let mut out = vec![move_obj(
        fw_struct("coin_regulation", "FreezeList", vec![]),
        7,
        SUI_FREEZE_LIST_OBJECT_ID.to_vec(),
        Owner::Shared { initial_shared_version: v(4) },
    )];
    out.extend(fields(entries));
    out
}

fn fields(entries: &[(&str, bool, &[SuiAddress])]) -> Vec<Object> {
    let obj = |m| Object::new_move(m, Owner::ObjectOwner(SUI_FREEZE_LIST_OBJECT_ID.into()), TransactionDigest::genesis_marker());
    let mut out = vec![];
    for (t, paused, frozen) in entries {
        let t = tag(t);
        let state = CoinTypeState { paused: *paused, num_frozen_addresses: frozen.len() as u64 };
        out.push(obj(CoinTypeKey::field(&t).into_field(state).unwrap().into_move_object_unsafe_for_testing(v(7)).unwrap()));
        for a in *frozen {
            let state = FrozenAddressState { seize_auths: VecSet { contents: vec![] }, frozen_epoch: 0, unfreeze_lock: UnfreezeLock::None };
            out.push(obj(FrozenAddressKey::field(&t, *a).into_field(state).unwrap().into_move_object_unsafe_for_testing(v(7)).unwrap()));
        }
    }
    out
}

fn seize_auth(id: ObjectID, coin_type: &str, frozen: SuiAddress, frozen_epoch: u64, owner: Owner) -> Object {
    let auth = SeizeAuth { id: UID::new(id), frozen_address: frozen, frozen_epoch };
    move_obj(SeizeAuth::type_(tag(coin_type)), 5, bcs::to_bytes(&auth).unwrap(), owner)
}

fn wd_frozen(amount: u64, t: &str, from: SuiAddress, auth: ObjectID) -> CallArg {
    CallArg::FundsWithdrawal(FundsWithdrawalArg::balance_from_frozen_address(amount, tag(t), from, auth))
}

fn receiving(o: &Object) -> CallArg {
    CallArg::Object(ObjectArg::Receiving(o.compute_object_reference()))
}

struct Gen {
    out: Out,
    kp: AccountKeyPair,
    sponsor_kp: AccountKeyPair,
    sender: SuiAddress,
    sponsor: SuiAddress,
}

impl Gen {
    fn gas(&self) -> Object {
        gas_coin(oid(0xee), 10_000_000_000, self.sender)
    }

    fn data(&self, inputs: Vec<CallArg>, commands: Vec<Command>) -> TransactionData {
        TransactionData::new_programmable(self.sender, vec![self.gas().compute_object_reference()], ProgrammableTransaction { inputs, commands }, 5_000_000_000, RGP)
    }

    /// Transfers the first input to `to`.
    fn transfer(&self, objs: &[&Object], to: SuiAddress) -> TransactionData {
        let mut inputs: Vec<CallArg> = objs.iter().map(|o| owned(o)).collect();
        inputs.push(CallArg::Pure(bcs::to_bytes(&to).unwrap()));
        let to = Argument::Input(objs.len() as u16);
        self.data(inputs, vec![Command::TransferObjects(vec![Argument::Input(0)], to)])
    }

    fn emit(&mut self, id: &str, objs: &[&[Object]], data: TransactionData) {
        self.emit_at(id, PV, None, objs, data)
    }

    fn emit_at(&mut self, id: &str, pv: u64, limits: Option<(u64, u64)>, objs: &[&[Object]], data: TransactionData) {
        let mut objs: Vec<Object> = objs.concat();
        objs.push(self.gas());
        for k in data.input_objects().unwrap_or_default() {
            if let sui_types::transaction::InputObjectKind::MovePackage(pid) = k
                && !objs.iter().any(|o| o.id() == pid)
            {
                let pkg = sui_types::move_package::MovePackage::new(pid, v(1), BTreeMap::new(), 100_000, vec![], BTreeMap::new()).unwrap();
                objs.push(Object::new_from_package(pkg, TransactionDigest::genesis_marker()));
            }
        }
        let mut cfg = ProtocolConfig::get_for_version(ProtocolVersion::new(pv), Chain::Mainnet);
        if let Some((types, addresses)) = limits {
            cfg.set_max_freeze_list_type_reads_for_testing(types);
            cfg.set_max_freeze_list_address_reads_for_testing(addresses);
        }
        let mut keys: Vec<&dyn sui_types::crypto::Signer<sui_types::crypto::Signature>> = vec![&self.kp];
        if data.gas_data().owner == self.sponsor {
            keys.push(&self.sponsor_kp);
        }
        let ssd = Transaction::from_data_and_signer(data, keys).into_data();
        let store = InMemoryStorage::new(objs.clone());
        let r = vote_checks(&cfg, &ssd, &store);
        eprintln!("{id}: {}", verdict(&r, |_| None));
        self.out.push(&[
            id.to_string(),
            pv.to_string(),
            "mainnet".to_string(),
            EPOCH.to_string(),
            RGP.to_string(),
            "4".to_string(),
            hex::encode(chain_id().as_bytes()),
            objs.iter().map(|o| hex::encode(bcs::to_bytes(o).unwrap())).collect::<Vec<_>>().join(","),
            hex::encode(bcs::to_bytes(&ssd).unwrap()),
            limits.map(|(t, a)| format!("{t},{a}")).unwrap_or_default(),
            verdict(&r, |_| None),
        ]);
    }
}

pub fn run(out_path: &str) -> anyhow::Result<()> {
    let mut rng = StdRng::from_seed([11; 32]);
    let (sender, kp): (SuiAddress, AccountKeyPair) = get_key_pair_from_rng(&mut rng);
    let (sponsor, sponsor_kp): (SuiAddress, AccountKeyPair) = get_key_pair_from_rng(&mut rng);
    let mut g = Gen {
        out: Out::new(
            "zui-truth-validity coinreg: Mysten sui 1.86.1 (mainnet protocol configs) signing-time sui::coin_regulation checks\n\
             fields: id pv chain epoch rgp committee chain_id objects ssd max_type_reads,max_address_reads verdict",
        ),
        kp,
        sponsor_kp,
        sender,
        sponsor,
    };
    let mine = Owner::AddressOwner(sender);
    let user = addr(0x99);
    let users = Owner::AddressOwner(user);
    let other = addr(0x98);
    let rc = coin(RC, oid(1), 1_000, mine.clone());
    let rc2 = coin(RC2, oid(2), 1_000, mine.clone());
    let plain = coin("0x77::plain::PLAIN", oid(3), 1_000, mine.clone());
    let idle = || Command::MakeMoveVec(Some(sui_types::type_input::TypeInput::U8), vec![]);

    // ---- frozen addresses and pauses
    let t = g.transfer(&[&rc], user);
    g.emit("coin/not-regulated", &[&list(&[]), &[rc.clone()]], t.clone());
    g.emit("coin/regulated", &[&list(&[(RC, false, &[])]), &[rc.clone()]], t.clone());
    g.emit("coin/other-frozen", &[&list(&[(RC, false, &[other])]), &[rc.clone()]], t.clone());
    g.emit("coin/recipient-frozen", &[&list(&[(RC, false, &[user])]), &[rc.clone()]], t.clone());
    g.emit("coin/sender-frozen", &[&list(&[(RC, false, &[sender])]), &[rc.clone()]], t.clone());
    g.emit("coin/sender-frozen-no-list", &[&fields(&[(RC, false, &[sender])]), &[rc.clone()]], t.clone());
    g.emit_at("coin/sender-frozen-145", 145, None, &[&list(&[(RC, false, &[sender])]), &[rc.clone()]], t.clone());
    g.emit_at("coin/sender-frozen-147", 147, None, &[&list(&[(RC, false, &[sender])]), &[rc.clone()]], t.clone());
    g.emit("coin/sender-frozen-other-type", &[&list(&[(RC2, false, &[sender])]), &[rc.clone()]], t.clone());
    g.emit("coin/id-frozen", &[&list(&[(RC, false, &[oid(1).into()])]), &[rc.clone()]], t.clone());
    g.emit("coin/gas-coin-id-frozen", &[&list(&[(RC, false, &[oid(0xee).into()])]), &[rc.clone()]], t.clone());
    g.emit("coin/paused", &[&list(&[(RC, true, &[])]), &[rc.clone()]], t.clone());
    g.emit("coin/paused-and-frozen", &[&list(&[(RC, true, &[sender])]), &[rc.clone()]], t.clone());
    g.emit("coin/paused-no-list", &[&fields(&[(RC, true, &[])]), &[rc.clone()]], t);
    let t = g.transfer(&[&plain], user);
    g.emit("coin/unregulated-type", &[&list(&[(RC, true, &[sender])]), &[plain.clone()]], t);
    let t = g.transfer(&[&rc2, &rc], user);
    g.emit("coin/two-types-frozen", &[&list(&[(RC, false, &[sender]), (RC2, false, &[sender])]), &[rc.clone(), rc2.clone()]], t.clone());
    g.emit("coin/two-types-second-frozen", &[&list(&[(RC, false, &[other]), (RC2, false, &[sender])]), &[rc.clone(), rc2.clone()]], t.clone());
    g.emit("coin/two-types-second-paused", &[&list(&[(RC, false, &[sender]), (RC2, true, &[])]), &[rc.clone(), rc2.clone()]], t);
    {
        // TypeTag order, not type name order: u64 < a struct
        let odd = coin("u64", oid(4), 1, mine.clone());
        let t = g.transfer(&[&rc, &odd], user);
        g.emit("coin/type-tag-order", &[&list(&[(RC, true, &[]), ("u64", true, &[])]), &[rc.clone(), odd]], t);
    }
    {
        // a frozen system object blocks nothing
        let t = g.data(
            vec![
                CallArg::Object(ObjectArg::SharedObject { id: SUI_FREEZE_LIST_OBJECT_ID, initial_shared_version: v(4), mutability: sui_types::transaction::SharedObjectMutability::Mutable }),
                owned(&rc),
            ],
            vec![idle()],
        );
        let objs = list(&[(RC, false, &[SUI_FREEZE_LIST_OBJECT_ID.into()])]);
        g.emit("coin/system-object-frozen", &[&objs, &[rc.clone()]], t.clone());
        // the FreezeList is a mutable input from protocol 146 on
        g.emit_at("list/mutable-input-145", 145, None, &[&objs, &[rc.clone()]], t);
    }
    {
        let gas = gas_coin(oid(0xed), 10_000_000_000, sponsor);
        let t = TransactionData::new_programmable_allow_sponsor(
            sender,
            vec![gas.compute_object_reference()],
            ProgrammableTransaction { inputs: vec![owned(&rc)], commands: vec![idle()] },
            5_000_000_000,
            RGP,
            sponsor,
        );
        g.emit("sponsor/frozen", &[&list(&[(RC, false, &[sponsor])]), &[rc.clone(), gas.clone()]], t.clone());
        g.emit("sponsor/not-frozen", &[&list(&[(RC, false, &[other])]), &[rc.clone(), gas]], t);
    }
    {
        let c = coin(RC, oid(5), 9, Owner::ConsensusAddressOwner { start_version: v(3), owner: sender });
        let t = g.data(vec![shared(&c, 3)], vec![idle()]);
        g.emit("consensus/sender-frozen", &[&list(&[(RC, false, &[sender])]), &[c.clone()]], t.clone());
        g.emit("consensus/id-frozen", &[&list(&[(RC, false, &[oid(5).into()])]), &[c]], t);
        let c = coin(RC, oid(5), 9, Owner::Shared { initial_shared_version: v(3) });
        let t = g.data(vec![shared(&c, 3)], vec![idle()]);
        g.emit("shared/id-frozen", &[&list(&[(RC, false, &[oid(5).into()])]), &[c]], t);
    }
    {
        // receiving: the object's id and its owner
        let parent = plain.clone();
        let child = coin(RC, oid(6), 9, Owner::AddressOwner(oid(3).into()));
        let t = g.data(vec![owned(&parent), receiving(&child)], vec![idle()]);
        let objs = [parent, child];
        g.emit("receiving/clear", &[&list(&[(RC, false, &[other])]), &objs], t.clone());
        g.emit("receiving/parent-frozen", &[&list(&[(RC, false, &[oid(3).into()])]), &objs], t.clone());
        g.emit("receiving/id-frozen", &[&list(&[(RC, false, &[oid(6).into()])]), &objs], t.clone());
        g.emit("receiving/paused", &[&list(&[(RC, true, &[])]), &objs], t);
    }

    // ---- address balances
    let redeem = |n: u16| call("balance", "redeem_funds", RC, vec![Argument::Input(n)]);
    {
        let t = g.data(vec![wd(RC, 5)], vec![redeem(0)]);
        g.emit("funds/sender-frozen", &[&list(&[(RC, false, &[sender])]), &[account(sender, RC, 100)]], t.clone());
        g.emit("funds/paused", &[&list(&[(RC, true, &[])]), &[account(sender, RC, 100)]], t.clone());
        g.emit("funds/clear", &[&list(&[(RC, false, &[other])]), &[account(sender, RC, 100)]], t);
        let t = g.data(vec![wd(SUI, 5)], vec![idle()]);
        g.emit("funds/sui-never-regulated", &[&list(&[(SUI, true, &[sender])]), &[account(sender, SUI, 100)]], t);
    }

    // ---- FreezeList read limits (reads >= max fails)
    {
        let t = g.transfer(&[&rc], user);
        let objs = list(&[(RC, false, &[other])]);
        for (id, types, addresses) in [("limit/type-2", 2, 5000), ("limit/type-3", 3, 5000), ("limit/type-1", 1, 5000), ("limit/address-3", 1000, 3), ("limit/address-4", 1000, 4)] {
            g.emit_at(id, PV, Some((types, addresses)), &[&objs, &[rc.clone()]], t.clone());
        }
        g.emit_at("limit/no-list-type-1", PV, Some((1, 1)), &[&[rc.clone()]], t);
    }

    // ---- the deny list of a migrated type no longer applies
    {
        let mut deny = vec![];
        deny_v2(&mut deny, RC, oid(0xc0), None, vec![(sender, setting(0, Some(true), None))]);
        let t = g.transfer(&[&rc], user);
        g.emit("migrated/denied-legacy", &[&list(&[]), &[rc.clone()], &deny], t.clone());
        g.emit("migrated/denied-migrated", &[&list(&[(RC, false, &[])]), &[rc.clone()], &deny], t.clone());
        g.emit("migrated/no-list-object", &[&fields(&[(RC, false, &[])]), &[rc.clone()], &deny], t.clone());
        g.emit_at("migrated/denied-145", 145, None, &[&list(&[(RC, false, &[])]), &[rc.clone()], &deny], t.clone());
        let mut deny = vec![];
        deny_v1(&mut deny, vec![(sender, 1)], vec![(RC, vec![sender])]);
        g.emit("migrated/deny-list-v1-still-applies", &[&list(&[(RC, false, &[])]), &[rc.clone()], &deny], t);
        let mut deny = vec![];
        deny_v2(&mut deny, RC, oid(0xc0), None, vec![(sender, setting(0, Some(true), None))]);
        deny_v2(&mut deny, RC2, oid(0xc1), None, vec![(sender, setting(0, Some(true), None))]);
        let t = g.transfer(&[&rc, &rc2], user);
        g.emit("migrated/one-of-two", &[&list(&[(RC, false, &[])]), &[rc.clone(), rc2.clone()], &deny], t);
    }

    // ---- seizing a frozen address's balance
    let auth = seize_auth(oid(0x30), RC, user, EPOCH - 1, mine.clone());
    let frozen_user = list(&[(RC, false, &[user])]);
    let bal = account(user, RC, 100);
    let seize = |g: &Gen, extra: Vec<CallArg>| {
        let mut inputs = vec![wd_frozen(5, RC, user, oid(0x30))];
        inputs.extend(extra);
        g.data(inputs, vec![redeem(0)])
    };
    {
        let t = seize(&g, vec![owned(&auth)]);
        g.emit("seize/ok", &[&frozen_user, &[auth.clone(), bal.clone()]], t.clone());
        g.emit_at("seize/ok-147", 147, None, &[&frozen_user, &[auth.clone(), bal.clone()]], t.clone());
        g.emit_at("seize/145", 145, None, &[&frozen_user, &[auth.clone(), bal.clone()]], t.clone());
        g.emit("seize/short", &[&frozen_user, &[auth.clone(), account(user, RC, 4)]], t.clone());
        g.emit("seize/not-frozen", &[&list(&[(RC, false, &[other])]), &[auth.clone(), bal.clone()]], t.clone());
        g.emit("seize/no-list", &[&[auth.clone(), bal.clone()]], t.clone());
        g.emit("seize/paused", &[&list(&[(RC, true, &[user])]), &[auth.clone(), bal.clone()]], t);
        let t = seize(&g, vec![]);
        g.emit("seize/auth-not-an-input", &[&frozen_user, &[auth.clone(), bal.clone()]], t);
        for (id, a) in [
            ("seize/auth-same-epoch", seize_auth(oid(0x30), RC, user, EPOCH, mine.clone())),
            ("seize/auth-later-epoch", seize_auth(oid(0x30), RC, user, EPOCH + 1, mine.clone())),
            ("seize/auth-other-address", seize_auth(oid(0x30), RC, other, EPOCH - 1, mine.clone())),
            ("seize/auth-other-type", seize_auth(oid(0x30), RC2, user, EPOCH - 1, mine.clone())),
            ("seize/auth-other-owner", seize_auth(oid(0x30), RC, user, EPOCH - 1, users.clone())),
            ("seize/auth-immutable", seize_auth(oid(0x30), RC, user, EPOCH - 1, Owner::Immutable)),
            ("seize/auth-not-a-seize-auth", coin(RC, oid(0x30), 1, mine.clone())),
        ] {
            let t = seize(&g, vec![owned(&a)]);
            g.emit(id, &[&frozen_user, &[a, bal.clone()]], t);
        }
        let consensus = seize_auth(oid(0x30), RC, user, EPOCH - 1, Owner::ConsensusAddressOwner { start_version: v(3), owner: sender });
        let t = seize(&g, vec![shared(&consensus, 3)]);
        g.emit("seize/auth-consensus-owned", &[&frozen_user, &[consensus, bal.clone()]], t);

        let t = seize(&g, vec![owned(&auth), wd(RC, 1)]);
        g.emit("seize/with-own-withdrawal", &[&frozen_user, &[auth.clone(), bal.clone(), account(sender, RC, 100)]], t);
        let t = seize(&g, vec![owned(&auth), wd_frozen(1, RC, user, oid(0x30))]);
        g.emit("seize/twice", &[&frozen_user, &[auth.clone(), bal.clone()]], t);
        let reservation = {
            let account_id = account(sender, RC, 100).id();
            ParsedObjectRefWithdrawal::new(account_id, EPOCH, 5).encode(v(0), chain_id())
        };
        let t = seize(&g, vec![owned(&auth), CallArg::Object(ObjectArg::ImmOrOwnedObject(reservation))]);
        g.emit("seize/with-coin-reservation", &[&frozen_user, &[auth.clone(), bal.clone(), account(sender, RC, 100)]], t);

        let auth2 = seize_auth(oid(0x31), RC2, user, EPOCH - 1, mine.clone());
        let t = seize(&g, vec![owned(&auth), owned(&auth2)]);
        g.emit("seize/two-auths-one-address", &[&frozen_user, &[auth.clone(), auth2, bal.clone()]], t);
        let auth2 = seize_auth(oid(0x31), RC2, other, EPOCH - 1, mine.clone());
        let t = g.data(vec![wd_frozen(5, RC, user, oid(0x30)), wd_frozen(5, RC2, other, oid(0x31)), owned(&auth), owned(&auth2)], vec![redeem(0)]);
        g.emit(
            "seize/two-addresses",
            &[&list(&[(RC, false, &[user]), (RC2, false, &[other])]), &[auth.clone(), auth2.clone(), bal.clone(), account(other, RC2, 100)]],
            t.clone(),
        );
        g.emit(
            "seize/two-addresses-one-frozen-for-both",
            &[&list(&[(RC, false, &[user, other]), (RC2, false, &[other])]), &[auth.clone(), auth2, bal.clone(), account(other, RC2, 100)]],
            t,
        );
        // the sender's own balance, frozen: a SeizeAuth does not exempt its sender
        let own = seize_auth(oid(0x30), RC, sender, EPOCH - 1, mine.clone());
        let t = g.data(vec![wd_frozen(5, RC, sender, oid(0x30)), owned(&own)], vec![redeem(0)]);
        g.emit("seize/own-address", &[&list(&[(RC, false, &[sender])]), &[own, account(sender, RC, 100)]], t);
        // gas from the sender's address balance is not another withdrawal
        let mut t = seize(&g, vec![owned(&auth)]);
        t.gas_data_mut().payment = vec![];
        *t.expiration_mut_for_testing() =
            TransactionExpiration::ValidDuring { min_epoch: Some(EPOCH), max_epoch: Some(EPOCH), min_timestamp: None, max_timestamp: None, chain: chain_id(), nonce: 1 };
        g.emit("seize/address-balance-gas", &[&frozen_user, &[auth.clone(), bal.clone(), account(sender, SUI, 50_000_000_000)]], t);
    }
    {
        // SeizeAuth inputs without a seize
        let t = g.data(vec![owned(&auth)], vec![idle()]);
        g.emit("auth/alone", &[&frozen_user, &[auth.clone()]], t.clone());
        g.emit("auth/alone-not-frozen", &[&list(&[]), &[auth.clone()]], t.clone());
        g.emit("auth/alone-not-frozen-no-list", &[&[auth.clone()]], t.clone());
        g.emit_at("auth/alone-not-frozen-145", 145, None, &[&list(&[]), &[auth.clone()]], t);
        let child = coin(RC, oid(6), 9, Owner::AddressOwner(oid(0x30).into()));
        let t = g.data(vec![owned(&auth), receiving(&child)], vec![idle()]);
        g.emit("auth/with-receiving", &[&frozen_user, &[auth.clone(), child.clone()]], t.clone());
        g.emit_at("auth/with-receiving-145", 145, None, &[&frozen_user, &[auth.clone(), child]], t);
        let imm = seize_auth(oid(0x31), RC2, user, EPOCH - 1, Owner::Immutable);
        let t = g.data(vec![owned(&auth), owned(&imm)], vec![idle()]);
        g.emit("auth/two-for-one-address", &[&frozen_user, &[auth.clone(), imm]], t);
    }

    // ---- seizing a coin object
    let uc = coin(RC, oid(0x40), 50, users.clone());
    let take = |g: &Gen, auths: &[&Object], c: CallArg| {
        let mut inputs = vec![c, CallArg::Pure(bcs::to_bytes(&g.sender).unwrap())];
        inputs.extend(auths.iter().map(|a| owned(a)));
        g.data(inputs, vec![Command::TransferObjects(vec![Argument::Input(0)], Argument::Input(1))])
    };
    {
        let t = take(&g, &[], owned(&uc));
        g.emit("take/no-auth", &[&frozen_user, &[uc.clone()]], t);
        let t = take(&g, &[&auth], owned(&uc));
        g.emit("take/ok", &[&frozen_user, &[uc.clone(), auth.clone()]], t.clone());
        g.emit_at("take/145", 145, None, &[&frozen_user, &[uc.clone(), auth.clone()]], t.clone());
        g.emit("take/id-also-frozen", &[&list(&[(RC, false, &[user, oid(0x40).into()])]), &[uc.clone(), auth.clone()]], t.clone());
        g.emit("take/sender-frozen", &[&list(&[(RC, false, &[user, sender])]), &[uc.clone(), auth.clone()]], t);
        for (id, a) in [
            ("take/auth-same-epoch", seize_auth(oid(0x30), RC, user, EPOCH, mine.clone())),
            ("take/auth-other-address", seize_auth(oid(0x30), RC, other, EPOCH - 1, mine.clone())),
            ("take/auth-other-type", seize_auth(oid(0x30), RC2, user, EPOCH - 1, mine.clone())),
            ("take/auth-immutable", seize_auth(oid(0x30), RC, user, EPOCH - 1, Owner::Immutable)),
        ] {
            let t = take(&g, &[&a], owned(&uc));
            g.emit(id, &[&frozen_user, &[uc.clone(), a]], t);
        }
        let by_id = seize_auth(oid(0x32), RC, oid(0x40).into(), EPOCH - 1, mine.clone());
        let both = list(&[(RC, false, &[user, oid(0x40).into()])]);
        let t = take(&g, &[&by_id], owned(&uc));
        g.emit("take/by-id", &[&list(&[(RC, false, &[oid(0x40).into()])]), &[uc.clone(), by_id.clone()]], t.clone());
        g.emit("take/by-id-owner-frozen", &[&both, &[uc.clone(), by_id.clone()]], t);
        let t = take(&g, &[&by_id, &auth], owned(&uc));
        g.emit("take/by-id-and-owner", &[&both, &[uc.clone(), by_id.clone(), auth.clone()]], t);

        let cc = coin(RC, oid(0x40), 50, Owner::ConsensusAddressOwner { start_version: v(3), owner: user });
        let t = take(&g, &[], shared(&cc, 3));
        g.emit("take/consensus-no-auth", &[&frozen_user, &[cc.clone()]], t);
        let t = take(&g, &[&auth], shared(&cc, 3));
        g.emit("take/consensus-ok", &[&frozen_user, &[cc.clone(), auth.clone()]], t);
        let sc = coin(RC, oid(0x40), 50, Owner::Shared { initial_shared_version: v(3) });
        let t = take(&g, &[&by_id], shared(&sc, 3));
        g.emit("take/shared-by-id", &[&list(&[(RC, false, &[oid(0x40).into()])]), &[sc.clone(), by_id.clone()]], t);

        // not a coin: a SeizeAuth covers coins only
        let thing = move_obj(fw_struct("coin", "TreasuryCap", vec![tag(RC)]), 5, [oid(0x41).to_vec(), vec![0; 8]].concat(), users.clone());
        let t = take(&g, &[&auth], owned(&thing));
        g.emit("take/not-a-coin", &[&frozen_user, &[thing, auth.clone()]], t);

        // a gas coin is checked against the gas owner, never seized
        let sui_auth = seize_auth(oid(0x33), SUI, user, EPOCH - 1, mine.clone());
        let ug = gas_coin(oid(0x42), 10_000_000_000, user);
        let mut t = g.data(vec![owned(&sui_auth)], vec![idle()]);
        t.gas_data_mut().payment = vec![ug.compute_object_reference()];
        g.emit("take/gas-payment", &[&list(&[(SUI, false, &[user])]), &[ug.clone(), sui_auth.clone()]], t);
        let t = take(&g, &[&sui_auth], owned(&ug));
        g.emit("take/sui-coin", &[&list(&[(SUI, false, &[user])]), &[ug, sui_auth]], t);

        // a second, unseized coin of the same owner's id keeps the owner checked
        let parented = coin(RC, oid(0x43), 1, users.clone());
        let t = {
            let mut t = take(&g, &[&auth], owned(&uc));
            if let sui_types::transaction::TransactionKind::ProgrammableTransaction(pt) = t.kind_mut() {
                pt.inputs.push(owned(&parented));
            }
            t
        };
        g.emit("take/two-coins", &[&frozen_user, &[uc, parented, auth]], t);
    }

    g.out.write(out_path)
}
