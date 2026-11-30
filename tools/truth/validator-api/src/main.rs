//! zui-truth-valapi: golden vectors for the validator gRPC service `sui.validator.Validator`
//! (docs/PARITY.md G25-G27), answered by Mysten's own `AuthorityServer` (sui-core
//! `ValidatorService`, mock consensus that executes what it is given, as sui-core's
//! submit_transaction_tests do) over its real TLS gRPC transport, called with sui-core's
//! `NetworkAuthorityClient`.
//!
//!   zui-truth-valapi <out.txt.zst>
//!   zui-truth-valapi probe <validator.yaml>...   (localnet: tools/validator/valapi-localnet.sh)
//!
//! The file holds the authority's state (key, executed transactions with their objects,
//! checkpoint 0) so deepwave can rebuild the same stores, then one line per call:
//!   case <name> <method> <request hex> ok <response hex>
//!   case <name> <method> <request hex> err <grpc code> <details hex or -> <message>
//! Responses are re-encoded with Mysten's codec (prost for Raw*, BCS otherwise), which is what
//! the server sent. `typed` lines are Mysten's own conversions of typed responses the mock
//! consensus cannot reach (ping finalized, rejected, expired; a ping position in a real block;
//! errors raised by the consensus status cache), encoded the same way.
//!
//! Built against tools/sui: mainnet-v1.83.1 or the 1.84 release tree (run.sh does both).

use std::collections::HashSet;
use std::io::Write;
use std::time::Duration;

use consensus_core::BlockStatus;
use consensus_types::block::BlockRef;
use prost::Message as _;
use rand::{SeedableRng, rngs::StdRng};
use sui_core::authority::test_authority_builder::TestAuthorityBuilder;
use sui_core::authority_client::NetworkAuthorityClient;
use sui_core::authority_server::AuthorityServer;
use sui_core::consensus_test_utils::make_consensus_adapter_for_test;
use sui_types::base_types::{ObjectID, ObjectRef, SuiAddress};
use sui_types::crypto::{
    AccountKeyPair, KeypairTraits, ToFromBytes, get_key_pair_from_rng,
};
use sui_types::digests::{TransactionDigest, TransactionEffectsDigest};
use sui_types::effects::TransactionEffectsAPI;
use sui_types::error::{SuiError, SuiErrorKind};
use sui_types::messages_checkpoint::{CheckpointRequest, CheckpointRequestV2};
use sui_types::messages_consensus::ConsensusPosition;
use sui_types::messages_grpc::{
    ExecutedData, LayoutGenerationOption, ObjectInfoRequest, ObjectInfoRequestKind,
    RawSubmitTxRequest, RawSubmitTxResponse, RawSubmitTxResult, RawValidatorHealthRequest, RawWaitForEffectsRequest,
    RawWaitForEffectsResponse, SubmitTxResult, SubmitTxType, SystemStateRequest,
    TransactionInfoRequest, WaitForEffectsResponse,
};
use sui_types::object::Object;
use sui_types::storage::ObjectStore;
use sui_types::transaction::{Transaction, TransactionData};

struct Out {
    lines: Vec<String>,
}

impl Out {
    fn push(&mut self, fields: &[String]) {
        for f in fields {
            assert!(!f.contains('\t') && !f.contains('\n'), "unescaped field {f:?}");
        }
        self.lines.push(fields.join("\t"));
    }
    fn case(&mut self, name: &str, method: &str, req: &[u8], verdict: String) {
        eprintln!("{name}: {}", &verdict[..verdict.len().min(160)]);
        self.push(&[
            "case".into(),
            name.into(),
            method.into(),
            hex::encode(req),
            verdict,
        ]);
    }
}

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}

fn ok(bytes: Vec<u8>) -> String {
    format!("ok {}", hex::encode(bytes))
}

fn status(s: &tonic::Status) -> String {
    let d = s.details();
    format!(
        "err {} {} {}",
        s.code() as i32,
        if d.is_empty() { "-".to_string() } else { hex::encode(d) },
        esc(s.message())
    )
}

fn sui_status(e: SuiError) -> String {
    status(&tonic::Status::from(e))
}

fn verdict<T>(r: Result<tonic::Response<T>, tonic::Status>, enc: impl Fn(T) -> Vec<u8>) -> String {
    match r {
        Ok(v) => ok(enc(v.into_inner())),
        Err(s) => status(&s),
    }
}

fn prost_bytes<M: prost::Message>(m: M) -> Vec<u8> {
    m.encode_to_vec()
}

fn bcs_bytes<T: serde::Serialize>(m: T) -> Vec<u8> {
    bcs::to_bytes(&m).unwrap()
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let rt = tokio::runtime::Runtime::new()?;
    if args.get(1).map(String::as_str) == Some("probe") {
        return rt.block_on(probe(&args[2..]));
    }
    let [_, out_path] = args.as_slice() else {
        anyhow::bail!("usage: zui-truth-valapi <out.txt.zst> | zui-truth-valapi probe <validator.yaml>...");
    };
    let lines = rt.block_on(run())?;
    let mut text = lines.join("\n");
    text.push('\n');
    let z = zstd::encode_all(text.as_bytes(), 19)?;
    std::fs::File::create(out_path)?.write_all(&z)?;
    eprintln!("{out_path}: {} lines, {} bytes ({} compressed)", lines.len(), text.len(), z.len());
    Ok(())
}

async fn run() -> anyhow::Result<Vec<String>> {
    let mut out = Out { lines: vec![] };
    out.lines.push(format!(
        "# zui-truth-valapi: Mysten AuthorityServer (sui-core) answering sui.validator.Validator, protocol max {}",
        sui_protocol_config::ProtocolVersion::MAX.as_u64()
    ));

    let mut rng = StdRng::from_seed([7u8; 32]);
    let (sender, sender_kp): (SuiAddress, AccountKeyPair) = get_key_pair_from_rng(&mut rng);
    let recipient = SuiAddress::from(ObjectID::from_hex_literal("0xcafe")?);
    let gas = |b: &str| Object::with_id_owner_gas_for_testing(ObjectID::from_hex_literal(b).unwrap(), sender, 50_000_000_000);
    let starting = vec![gas("0xa1"), gas("0xa2"), gas("0xa3")];

    // the gas coins are genesis objects (as on a localnet), so the genesis transaction's
    // effects name every object the store starts with
    let network = sui_swarm_config::network_config_builder::ConfigBuilder::new_with_temp_dir()
        .with_objects(starting.clone())
        .build();
    let genesis_objects: std::collections::HashMap<(ObjectID, u64), Object> =
        network.genesis.objects().iter().map(|o| ((o.id(), o.version().value()), o.clone())).collect();
    // genesis rewrites the coins (version, previous transaction): refer to them as stored
    let refs: Vec<ObjectRef> = starting
        .iter()
        .map(|o| network.genesis.objects().iter().find(|g| g.id() == o.id()).expect("coin in genesis").compute_object_reference())
        .collect();
    let state = TestAuthorityBuilder::new()
        .with_network_config(&network, 0)
        // as sui-node does at startup (lib.rs `insert_genesis_checkpoint`)
        .insert_genesis_checkpoint()
        .build()
        .await;
    let receivers = (0..32)
        .map(|_| {
            let (tx, rx) = tokio::sync::oneshot::channel();
            tx.send(BlockStatus::Sequenced(BlockRef::MIN)).ok();
            rx
        })
        .collect();
    let adapter = make_consensus_adapter_for_test(state.clone(), HashSet::new(), true, receivers);
    let server = AuthorityServer::new_for_test_with_consensus_adapter(state.clone(), adapter);
    let handle = server.spawn_for_test().await?;
    let client = NetworkAuthorityClient::connect(
        handle.address(),
        state.config.network_key_pair().public().to_owned(),
    )
    .await?;
    let mut c = client.get_client_for_testing()?;
    if std::env::var_os("ZUI_VALAPI_HEADERS").is_some() {
        match c.validator_health(RawValidatorHealthRequest {}).await {
            Ok(r) => show_headers("health-ok", r.metadata()),
            Err(s) => show_headers("health-err", s.metadata()),
        }
        match c.submit_transaction(RawSubmitTxRequest { transactions: vec![], submit_type: SubmitTxType::Ping as i32 }).await {
            Ok(r) => show_headers("ping-ok", r.metadata()),
            Err(s) => show_headers("ping-err", s.metadata()),
        }
        match c.submit_transaction(RawSubmitTxRequest { transactions: vec![], submit_type: SubmitTxType::Default as i32 }).await {
            Ok(r) => show_headers("empty-submit-ok", r.metadata()),
            Err(s) => {
                show_headers("empty-submit-err", s.metadata());
                println!("status {:?} {:?}", s.code(), s.message());
            }
        }
        std::process::exit(0);
    }
    let epoch = state.epoch_store_for_testing().epoch();
    let rgp = state.reference_gas_price_for_testing()?;

    // ---- two executed transactions: a split-transfer and a pay-all that deletes a coin
    let sign = |d: TransactionData| Transaction::from_data_and_signer(d, vec![&sender_kp]);
    let tx1 = sign(TransactionData::new_transfer_sui(recipient, sender, Some(1000), refs[0], 100_000_000, rgp));
    let tx2 = sign(TransactionData::new_pay_all_sui(sender, vec![refs[1]], recipient, refs[2], 100_000_000, rgp));
    for tx in [&tx1, &tx2] {
        let req = RawSubmitTxRequest { transactions: vec![bcs::to_bytes(tx)?.into()], submit_type: SubmitTxType::Default as i32 };
        c.submit_transaction(req).await?;
        let wreq = RawWaitForEffectsRequest {
            transaction_digest: Some(bcs::to_bytes(tx.digest())?.into()),
            consensus_position: None,
            include_details: false,
            ping_type: None,
        };
        let r = tokio::time::timeout(Duration::from_secs(30), c.wait_for_effects(wreq)).await??;
        let w: WaitForEffectsResponse = r.into_inner().try_into()?;
        anyhow::ensure!(matches!(w, WaitForEffectsResponse::Executed { .. }), "not executed");
    }

    // ---- state: authority key, executed transactions (genesis included), checkpoint 0
    out.push(&[
        "authority".into(),
        // the genesis committee's own key (a key outside the committee is no validator:
        // every submit answers ValidatorHaltedAtEpochEnd)
        hex::encode(state.config.protocol_key_pair().copy().private().as_bytes()),
        hex::encode(state.name.as_ref()),
        epoch.to_string(),
    ]);
    let ckpt_store = state.get_checkpoint_store();
    let ckpt0 = ckpt_store.get_checkpoint_by_sequence_number(0)?.expect("checkpoint 0");
    let contents0 = ckpt_store.get_checkpoint_contents(&ckpt0.content_digest)?.expect("contents 0");
    out.push(&[
        "checkpoint".into(),
        "0".into(),
        hex::encode(bcs::to_bytes(ckpt0.inner())?),
        hex::encode(bcs::to_bytes(&contents0)?),
    ]);
    let mut digests: Vec<TransactionDigest> = contents0.iter().map(|d| d.transaction).collect();
    digests.push(*tx1.digest());
    digests.push(*tx2.digest());
    let cache = state.get_transaction_cache_reader();
    let objects = state.get_object_store();
    for d in &digests {
        let t = cache.get_transaction_block(d).expect("transaction");
        let fx = cache.get_executed_effects(d).expect("effects");
        let events = if fx.events_digest().is_some() {
            hex::encode(bcs::to_bytes(&state.get_transaction_events(d)?)?)
        } else {
            "-".into()
        };
        let written: Vec<String> = fx
            .all_changed_objects()
            .iter()
            .map(|(r, _, _)| {
                let o = genesis_objects
                    .get(&(r.0, r.1.value()))
                    .cloned()
                    .or_else(|| objects.get_object_by_key(&r.0, r.1))
                    .unwrap_or_else(|| panic!("written object {} v{} of {d}", r.0, r.1.value()));
                hex::encode(bcs::to_bytes(&o).unwrap())
            })
            .collect();
        let mut removed: Vec<String> = vec![];
        for (kind, refs) in [(1, fx.deleted()), (2, fx.wrapped())] {
            for r in refs {
                removed.push(format!("{}:{}:{}", hex::encode(r.0), r.1.value(), kind));
            }
        }
        out.push(&[
            "tx".into(),
            hex::encode(d.inner()),
            hex::encode(bcs::to_bytes(t.data())?),
            hex::encode(bcs::to_bytes(t.data().transaction_data())?),
            hex::encode(bcs::to_bytes(&fx)?),
            events,
            if written.is_empty() { "-".into() } else { written.join(",") },
            if removed.is_empty() { "-".into() } else { removed.join(",") },
        ]);
    }

    // ---- SubmitTransaction: ping and request validation
    let submit = |txs: Vec<Vec<u8>>, t: i32| RawSubmitTxRequest { transactions: txs.into_iter().map(Into::into).collect(), submit_type: t };
    let ping = SubmitTxType::Ping as i32;
    let junk = || vec![0xffu8, 0xff, 0xff];
    let max_block = state.epoch_store_for_testing().protocol_config().max_num_transactions_in_block() as usize;
    let max_bundle = state.epoch_store_for_testing().protocol_config().max_soft_bundle_size() as usize;
    for (name, req) in [
        ("submit/ping", submit(vec![], ping)),
        ("submit/ping-with-tx", submit(vec![bcs::to_bytes(&tx1)?], ping)),
        ("submit/ping-with-junk", submit(vec![junk(), junk()], ping)),
        ("submit/default-empty", submit(vec![], SubmitTxType::Default as i32)),
        ("submit/bundle-empty", submit(vec![], SubmitTxType::SoftBundle as i32)),
        ("submit/unknown-type", submit(vec![], 7)),
        ("submit/unknown-type-negative", submit(vec![junk()], -1)),
        ("submit/too-many", submit(vec![junk(); max_block + 1], SubmitTxType::Default as i32)),
        ("submit/bundle-too-many", submit(vec![junk(); max_bundle + 1], SubmitTxType::SoftBundle as i32)),
        ("submit/junk", submit(vec![junk()], SubmitTxType::Default as i32)),
    ] {
        let bytes = req.encode_to_vec();
        let v = verdict(c.submit_transaction(req).await, prost_bytes::<RawSubmitTxResponse>);
        out.case(name, "SubmitTransaction", &bytes, v);
    }

    // ---- WaitForEffects: the ping forms and request validation
    let pos = ConsensusPosition::ping(epoch, BlockRef::MIN);
    let wait = |digest: Option<Vec<u8>>, pos: Option<Vec<u8>>, details: bool, ping: Option<i32>| RawWaitForEffectsRequest {
        transaction_digest: digest.map(Into::into),
        consensus_position: pos.map(Into::into),
        include_details: details,
        ping_type: ping,
    };
    for (name, req) in [
        ("wait/ping-no-position", wait(None, None, false, Some(0))),
        ("wait/ping-unknown-type", wait(None, Some(bcs::to_bytes(&pos)?), false, Some(5))),
        ("wait/no-digest", wait(None, None, false, None)),
        // never finalized (the mock consensus has no handler): ping_response's 10 s timeout
        ("wait/ping-timeout", wait(None, Some(bcs::to_bytes(&pos)?), true, Some(0))),
    ] {
        let bytes = req.encode_to_vec();
        let v = verdict(c.wait_for_effects(req).await, prost_bytes::<RawWaitForEffectsResponse>);
        out.case(name, "WaitForEffects", &bytes, v);
    }

    // ---- ObjectInfo
    let gas1 = refs[0].0;
    let oi = |id: ObjectID, layout: bool, version: Option<u64>| ObjectInfoRequest {
        object_id: id,
        generate_layout: if layout { LayoutGenerationOption::Generate } else { LayoutGenerationOption::None },
        request_kind: match version {
            Some(v) => ObjectInfoRequestKind::PastObjectInfoDebug(v.into()),
            None => ObjectInfoRequestKind::LatestObjectInfo,
        },
    };
    let id = |s: &str| ObjectID::from_hex_literal(s).unwrap();
    for (name, req) in [
        ("object/gas-latest", oi(gas1, false, None)),
        ("object/gas-latest-layout", oi(gas1, true, None)),
        ("object/gas-past", oi(gas1, false, Some(refs[0].1.value()))),
        ("object/gas-past-layout", oi(gas1, true, Some(refs[0].1.value()))),
        ("object/gas-missing-version", oi(gas1, false, Some(refs[0].1.value() + 100))),
        ("object/deleted-latest", oi(refs[1].0, false, None)),
        ("object/deleted-latest-layout", oi(refs[1].0, true, None)),
        ("object/unknown", oi(id("0xdead"), false, None)),
        ("object/unknown-layout", oi(id("0xdead"), true, None)),
        ("object/system-state-layout", oi(id("0x5"), true, None)),
        ("object/clock-layout", oi(id("0x6"), true, None)),
        ("object/package-layout", oi(id("0x1"), true, None)),
    ] {
        let bytes = bcs::to_bytes(&req)?;
        let v = verdict(c.object_info(req).await, bcs_bytes);
        out.case(name, "ObjectInfo", &bytes, v);
    }

    // ---- TransactionInfo
    for (name, d) in [
        ("txinfo/genesis", digests[0]),
        ("txinfo/transfer", *tx1.digest()),
        ("txinfo/pay-all", *tx2.digest()),
        ("txinfo/unknown", TransactionDigest::new([0x42; 32])),
    ] {
        let req = TransactionInfoRequest { transaction_digest: d };
        let bytes = bcs::to_bytes(&req)?;
        let v = verdict(c.transaction_info(req).await, bcs_bytes);
        out.case(name, "TransactionInfo", &bytes, v);
    }

    // ---- Checkpoint, CheckpointV2
    for (name, seq, content) in [
        ("checkpoint/latest", None, true),
        ("checkpoint/latest-no-content", None, false),
        ("checkpoint/0", Some(0), true),
        ("checkpoint/0-no-content", Some(0), false),
        ("checkpoint/missing", Some(5), true),
    ] {
        let req = CheckpointRequest { sequence_number: seq, request_content: content };
        let bytes = bcs::to_bytes(&req)?;
        let v = verdict(c.checkpoint(req).await, bcs_bytes);
        out.case(name, "Checkpoint", &bytes, v);
    }
    for (name, seq, content, certified) in [
        ("checkpoint-v2/latest", None, true, true),
        ("checkpoint-v2/0", Some(0), false, true),
        ("checkpoint-v2/missing", Some(9), true, true),
        ("checkpoint-v2/pending-latest", None, true, false),
        ("checkpoint-v2/pending-0", Some(0), true, false),
    ] {
        let req = CheckpointRequestV2 { sequence_number: seq, request_content: content, certified };
        let bytes = bcs::to_bytes(&req)?;
        let v = verdict(c.checkpoint_v2(req).await, bcs_bytes);
        out.case(name, "CheckpointV2", &bytes, v);
    }

    // ---- GetSystemStateObject, ValidatorHealth
    for unused in [false, true] {
        let req = SystemStateRequest { _unused: unused };
        let bytes = bcs::to_bytes(&req)?;
        let v = verdict(c.get_system_state_object(req).await, bcs_bytes);
        out.case(&format!("system-state/{unused}"), "GetSystemStateObject", &bytes, v);
    }
    {
        let req = RawValidatorHealthRequest {};
        let bytes = req.encode_to_vec();
        let v = verdict(c.validator_health(req).await, prost_bytes);
        out.case("health", "ValidatorHealth", &bytes, v);
    }

    // ---- typed: Mysten's conversions of what the mock consensus cannot produce
    let typed = |out: &mut Out, name: &str, v: String| {
        eprintln!("{name}: {}", &v[..v.len().min(160)]);
        out.push(&["typed".into(), name.into(), v]);
    };
    let wait_raw = |w: WaitForEffectsResponse| -> String {
        let raw: RawWaitForEffectsResponse = w.try_into().unwrap();
        ok(raw.encode_to_vec())
    };
    typed(&mut out, "wait/ping-finalized-details", wait_raw(WaitForEffectsResponse::Executed {
        effects_digest: TransactionEffectsDigest::ZERO,
        details: Some(Box::new(ExecutedData::default())),
    }));
    typed(&mut out, "wait/ping-finalized", wait_raw(WaitForEffectsResponse::Executed {
        effects_digest: TransactionEffectsDigest::ZERO,
        details: None,
    }));
    typed(&mut out, "wait/ping-rejected", wait_raw(WaitForEffectsResponse::Rejected { error: None }));
    typed(&mut out, "wait/ping-expired", wait_raw(WaitForEffectsResponse::Expired { epoch: 3, round: Some(17) }));
    let block = BlockRef::new(12, consensus_config::AuthorityIndex::new_for_test(3), consensus_types::block::BlockDigest([9; 32]));
    // authority_server.rs builds the response the same way: each result through
    // `RawSubmitTxResult::try_from`
    let sub = RawSubmitTxResponse {
        results: vec![RawSubmitTxResult::try_from(SubmitTxResult::Submitted { consensus_position: ConsensusPosition::ping(7, block) })?],
    };
    typed(&mut out, "submit/ping-position", ok(sub.encode_to_vec()));
    typed(&mut out, "error/consensus-lagging", sui_status(SuiErrorKind::ValidatorConsensusLagging { round: 900, last_committed_round: 100 }.into()));
    typed(&mut out, "error/epoch-ended", sui_status(SuiErrorKind::EpochEnded(4).into()));
    typed(&mut out, "error/timeout", sui_status(SuiErrorKind::TimeoutError.into()));
    typed(&mut out, "error/halted", sui_status(SuiErrorKind::ValidatorHaltedAtEpochEnd.into()));
    typed(&mut out, "error/wait-outer-timeout", status(&tonic::Status::internal("Timeout waiting for effects")));

    drop(handle);
    Ok(out.lines)
}

// ------------------------------------------------------------------ response headers

/// ZUI_VALAPI_HEADERS=1: the response headers sui-network's validator server stack sends (as
/// tonic's client hands them back, in wire order; `date` masked), one line per call.
fn show_headers(case: &str, md: &tonic::metadata::MetadataMap) {
    let h = md.clone().into_headers();
    let parts: Vec<String> = h
        .iter()
        .map(|(k, v)| {
            let v = if k.as_str() == "date" { "<date>".to_string() } else { String::from_utf8_lossy(v.as_bytes()).into_owned() };
            format!("{k}: {v}")
        })
        .collect();
    println!("headers {case} | {}", parts.join(" | "));
}

// ------------------------------------------------------------------ probe (localnet proof)

/// One call's outcome as text: `ok <hex>` or `err <code> <details> <message>`.
async fn probe_one(path: &str) -> anyhow::Result<Vec<(String, bool, String)>> {
    use sui_config::Config as _;
    let cfg = sui_config::NodeConfig::load(path)?;
    let client = NetworkAuthorityClient::connect(&cfg.network_address, cfg.network_key_pair().public().to_owned()).await?;
    let mut c = client.get_client_for_testing()?;
    // (name, comparable across seats, verdict)
    let mut v: Vec<(String, bool, String)> = vec![];

    // ping: Submitted at PING_TRANSACTION_INDEX, then finalized (Executed ZERO, default details)
    let r = c.submit_transaction(RawSubmitTxRequest { transactions: vec![], submit_type: SubmitTxType::Ping as i32 }).await;
    let mut pos_bytes = None;
    let shape = match &r {
        Ok(resp) => {
            let resp = resp.get_ref().clone();
            match resp.results.first().and_then(|x| x.inner.clone()) {
                Some(sui_types::messages_grpc::RawValidatorSubmitStatus::Submitted(p)) => {
                    let pos: ConsensusPosition = p.as_ref().try_into()?;
                    pos_bytes = Some(p.clone());
                    format!("ok submitted n={} index={} epoch={}", resp.results.len(), pos.index, pos.epoch)
                }
                other => format!("ok unexpected {other:?}"),
            }
        }
        Err(s) => status(s),
    };
    v.push(("submit/ping (shape)".into(), true, shape));
    if let Some(p) = pos_bytes {
        let w = RawWaitForEffectsRequest { transaction_digest: None, consensus_position: Some(p), include_details: true, ping_type: Some(0) };
        v.push(("wait/ping".into(), true, verdict(c.wait_for_effects(w).await, prost_bytes::<RawWaitForEffectsResponse>)));
    }
    // request validation
    let junk: Vec<u8> = vec![0xff, 0xff, 0xff];
    for (name, txs, t) in [
        ("submit/ping-with-tx", vec![junk.clone()], SubmitTxType::Ping as i32),
        ("submit/default-empty", vec![], SubmitTxType::Default as i32),
        ("submit/unknown-type", vec![], 7),
        ("submit/junk", vec![junk.clone()], SubmitTxType::Default as i32),
    ] {
        let req = RawSubmitTxRequest { transactions: txs.into_iter().map(Into::into).collect(), submit_type: t };
        v.push((name.into(), true, verdict(c.submit_transaction(req).await, prost_bytes::<RawSubmitTxResponse>)));
    }
    for (name, ping, digest) in [("wait/ping-no-position", Some(0), None), ("wait/no-digest", None, None), ("wait/ping-unknown-type", Some(5), None::<Vec<u8>>)] {
        let req = RawWaitForEffectsRequest { transaction_digest: digest.map(Into::into), consensus_position: None, include_details: false, ping_type: ping };
        v.push((name.into(), true, verdict(c.wait_for_effects(req).await, prost_bytes::<RawWaitForEffectsResponse>)));
    }
    // health: the 1.84 shape (field values are per seat)
    let h = c.validator_health(RawValidatorHealthRequest {}).await;
    // not compared: a 1.84 seat adds staggering_active (tag 5), which these types drop
    v.push(("health (shape)".into(), false, match h {
        Ok(r) => {
            let r = r.into_inner();
            format!("ok fields pending={} inflight={} round={} ckpt={}", r.pending_certificates.is_some(), r.inflight_consensus_messages.is_some(), r.consensus_round.is_some(), r.checkpoint_sequence.is_some())
        }
        Err(s) => status(&s),
    }));
    // reads: checkpoint 0 (both forms), genesis transaction, a package and a missing object
    for (name, seq) in [("checkpoint/0", Some(0u64)), ("checkpoint/missing", Some(u64::MAX))] {
        let req = CheckpointRequest { sequence_number: seq, request_content: true };
        v.push((name.into(), true, verdict(c.checkpoint(req).await, bcs_bytes)));
    }
    let ck0 = c.checkpoint_v2(CheckpointRequestV2 { sequence_number: Some(0), request_content: true, certified: true }).await;
    v.push(("checkpoint-v2/0".into(), true, verdict(ck0, bcs_bytes)));
    let ck0 = c.checkpoint(CheckpointRequest { sequence_number: Some(0), request_content: true }).await?.into_inner();
    if let Some(contents) = ck0.contents {
        let d = contents.iter().next().map(|x| x.transaction).unwrap();
        let r = c.transaction_info(TransactionInfoRequest { transaction_digest: d }).await;
        v.push(("txinfo/genesis (transaction, effects)".into(), true, match r {
            Ok(r) => {
                let r = r.into_inner();
                match r.status {
                    sui_types::messages_grpc::TransactionStatus::Executed(cert, fx, ev) => format!(
                        "ok tx={} cert={} effects={} events={}",
                        hex::encode(bcs::to_bytes(&r.transaction)?),
                        cert.is_some(),
                        hex::encode(bcs::to_bytes(fx.data())?),
                        hex::encode(bcs::to_bytes(&ev)?)
                    ),
                    other => format!("ok unexpected {other:?}"),
                }
            }
            Err(s) => status(&s),
        }));
    }
    let id = |s: &str| ObjectID::from_hex_literal(s).unwrap();
    for (name, oid, layout) in [("object/0x1-layout", id("0x1"), true), ("object/0x6-layout (layout only)", id("0x6"), true), ("object/unknown", id("0xdead"), false)] {
        let req = ObjectInfoRequest {
            object_id: oid,
            generate_layout: if layout { LayoutGenerationOption::Generate } else { LayoutGenerationOption::None },
            request_kind: ObjectInfoRequestKind::LatestObjectInfo,
        };
        let r = c.object_info(req).await;
        let text = if name.contains("layout only") {
            match r {
                Ok(r) => format!("ok layout={}", hex::encode(bcs::to_bytes(&r.into_inner().layout)?)),
                Err(s) => status(&s),
            }
        } else {
            verdict(r, bcs_bytes)
        };
        v.push((name.into(), true, text));
    }
    v.push(("system-state".into(), true, verdict(c.get_system_state_object(SystemStateRequest { _unused: false }).await, bcs_bytes)));
    Ok(v)
}

/// Calls every validator in `paths` (validator.yaml of each seat; the first is the reference,
/// normally a Mysten sui-node) and compares each comparable answer with the reference's.
async fn probe(paths: &[String]) -> anyhow::Result<()> {
    anyhow::ensure!(!paths.is_empty(), "usage: zui-truth-valapi probe <reference validator.yaml> <validator.yaml>...");
    let mut all = vec![];
    for p in paths {
        let r = probe_one(p).await?;
        for (name, _, v) in &r {
            println!("{p}\t{name}\t{}", &v[..v.len().min(200)]);
        }
        all.push(r);
    }
    let mut diffs = 0;
    for (i, r) in all.iter().enumerate().skip(1) {
        for (name, cmp, v) in r {
            if !cmp {
                continue;
            }
            match all[0].iter().find(|x| &x.0 == name) {
                Some((_, _, w)) if w == v => println!("SAME\t{}\t{name}", paths[i]),
                Some((_, _, w)) => {
                    diffs += 1;
                    println!("DIFF\t{}\t{name}\n  reference: {}\n  this:      {}", paths[i], &w[..w.len().min(400)], &v[..v.len().min(400)]);
                }
                None => {
                    diffs += 1;
                    println!("DIFF\t{}\t{name}: reference has no answer", paths[i]);
                }
            }
        }
    }
    println!("probe: {} validators, {diffs} differences", paths.len());
    anyhow::ensure!(diffs == 0, "{diffs} differences");
    Ok(())
}
