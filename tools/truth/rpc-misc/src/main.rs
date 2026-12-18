//! `zui-rpc-misc-truth effects|protocol-config|reflection|verifysig|layout-limits ...`: expected values for deepwave's tests, made
//! by Mysten's own code. README.md lists the commands and the files they write.

use anyhow::{Context, Result, bail};
use nonempty::nonempty;
use prost::Message;
use sui_rpc::field::{FieldMask, FieldMaskTree, FieldMaskUtil};
use sui_rpc::merge::Merge;
use sui_rpc::proto::sui::rpc::v2 as proto;

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("effects") => effects(),
        Some("reflection") => reflection(args.get(2).context("usage: reflection <dir with .body files>")?),
        Some("verifysig") => verifysig(args.get(2).context("usage: verifysig <pinned-proofs.json>")?),
        Some("protocol-config") => protocol_config(args.get(2).context("usage: protocol-config <version> > FILE")?.parse()?),
        Some("layout-limits") => layout_limits(),
        _ => bail!("usage: zui-rpc-misc-truth effects | layout-limits | reflection <dir> | verifysig <pinned-proofs.json> | protocol-config <version>"),
    }
}

// ------------------------------------------------------------------------------------------
// effects: `name \t BCS(TransactionEffects) \t proto TransactionEffects`

fn effects() -> Result<()> {
    use sui_types::base_types::{ObjectID, SequenceNumber, SuiAddress};
    use sui_types::digests::{Digest, ObjectDigest, TransactionDigest};
    use sui_types::effects::*;
    use sui_types::execution_status::{ExecutionErrorKind, ExecutionFailure, ExecutionStatus};
    use sui_types::gas::GasCostSummary;

    let id = |b: u8| ObjectID::from_single_byte(b);
    let build = |status: ExecutionStatus,
                 unchanged: Vec<(ObjectID, UnchangedConsensusKind)>,
                 changed: Vec<(ObjectID, EffectsObjectChange)>| {
        TransactionEffects::new_from_execution_v2(
            status,
            5,
            GasCostSummary::default(),
            unchanged,
            TransactionDigest::new([9; 32]),
            SequenceNumber::from_u64(8),
            changed.into_iter().collect(),
            None,
            None,
            vec![],
        )
    };
    let print = |name: &str, fx: &TransactionEffects, mask: &str| {
        let tree = FieldMaskTree::from(FieldMask::from_str(mask));
        let m = proto::TransactionEffects::merge_from(fx, &tree);
        println!("{name}\t{mask}\t{}\t{}", hex::encode(bcs::to_bytes(fx).unwrap()), hex::encode(m.encode_to_vec()));
    };

    // rpc_proto_conversions.rs `accumulator_write_changed_object_round_trips_through_sdk`, with
    // fixed ids and digests
    let address = AccumulatorAddress::new(
        SuiAddress::from(id(0x22)),
        "0x2::balance::Balance<0x2::sui::SUI>".parse().unwrap(),
    );
    let values = [
        AccumulatorValue::Integer(u64::MAX),
        AccumulatorValue::IntegerTuple(7, u64::MAX),
        AccumulatorValue::EventDigest(nonempty![(0, Digest::new([1; 32])), (3, Digest::new([2; 32]))]),
    ];
    let mut changed = vec![];
    for (i, value) in values.into_iter().enumerate() {
        for (j, operation) in [AccumulatorOperation::Merge, AccumulatorOperation::Split].into_iter().enumerate() {
            changed.push((
                id((0x40 + i * 2 + j) as u8),
                EffectsObjectChange::new_from_accumulator_write(AccumulatorWriteV1 {
                    address: address.clone(),
                    operation,
                    value: value.clone(),
                }),
            ));
        }
    }
    print("accumulator-writes", &build(ExecutionStatus::Success, vec![], changed), "changed_objects");

    let v = SequenceNumber::from_u64(7);
    let unchanged = vec![
        (id(0x31), UnchangedConsensusKind::ReadOnlyRoot((v, ObjectDigest::MIN))),
        (id(0x32), UnchangedConsensusKind::MutateConsensusStreamEnded(v)),
        (id(0x33), UnchangedConsensusKind::ReadConsensusStreamEnded(v)),
        (id(0x34), UnchangedConsensusKind::Cancelled(v)),
        (id(0x35), UnchangedConsensusKind::PerEpochConfig),
    ];
    print("unchanged-consensus", &build(ExecutionStatus::Success, unchanged, vec![]), "unchanged_consensus_objects");
    // the objects `annotate_effects_object_types` finds at those versions
    for b in [0x31u8, 0x32, 0x33, 0x34] {
        let o = sui_types::object::Object::with_id_owner_version_for_testing(
            id(b),
            v,
            sui_types::object::Owner::Shared { initial_shared_version: v },
        );
        println!("object\t{b:02x}\t{}\t", hex::encode(bcs::to_bytes(&o).unwrap()));
    }

    let expired = ExecutionStatus::Failure(ExecutionFailure {
        error: ExecutionErrorKind::TransactionExpired,
        command: None,
    });
    print("transaction-expired", &build(expired, vec![], vec![]), "status");
    Ok(())
}

// ------------------------------------------------------------------------------------------
// protocol-config: get_epoch.rs `protocol_config_to_proto` of mainnet's config at `version`

fn protocol_config(version: u64) -> Result<()> {
    use std::io::Write;
    use sui_protocol_config::{Chain, ProtocolConfig, ProtocolVersion};
    let config = ProtocolConfig::get_for_version(ProtocolVersion::new(version), Chain::Mainnet);
    let m = sui_rpc_api::grpc::v2::protocol_config_to_proto(config);
    std::io::stdout().write_all(&m.encode_to_vec())?;
    Ok(())
}

// ------------------------------------------------------------------------------------------
// reflection: every `.body` in `dir` that starts with a reply is asked again (its
// `original_request`), and rewritten with what 1.86.1 answers (same trailers)

#[tokio::main]
async fn reflection(dir: &str) -> Result<()> {
    use http_body_util::{BodyExt, Full};
    use tower::ServiceExt;

    // sui-rpc-api lib.rs `built_in_file_descriptor_sets`, in order
    let sets: [&[u8]; 5] = [
        sui_rpc::proto::google::protobuf::FILE_DESCRIPTOR_SET,
        sui_rpc::proto::google::rpc::FILE_DESCRIPTOR_SET,
        sui_rpc::proto::sui::rpc::v2::FILE_DESCRIPTOR_SET,
        sui_rpc::proto::sui::rpc::v2alpha::FILE_DESCRIPTOR_SET,
        tonic_health::pb::FILE_DESCRIPTOR_SET,
    ];
    let mut paths: Vec<_> = std::fs::read_dir(dir)?.map(|e| e.unwrap().path()).collect();
    paths.sort();
    for p in paths {
        let name = p.file_stem().unwrap().to_string_lossy().into_owned();
        let old = std::fs::read(&p)?;
        // health replies and error endings are not reflection replies
        if !(name.starts_with("sym-") || name.starts_with("file-")) || old.first() != Some(&0) {
            continue;
        }
        let n = u32::from_be_bytes(old[1..5].try_into()?) as usize;
        let reply = tonic_reflection::pb::v1::ServerReflectionResponse::decode(&old[5..5 + n])?;
        let req = reply.original_request.context("original_request")?.encode_to_vec();
        let mut body = vec![0u8];
        body.extend_from_slice(&(req.len() as u32).to_be_bytes());
        body.extend_from_slice(&req);

        let alpha = name.starts_with("sym-alpha");
        let mut b = tonic_reflection::server::Builder::configure();
        for s in sets {
            b = b.register_encoded_file_descriptor_set(s);
        }
        let uri = format!(
            "http://x/grpc.reflection.{}.ServerReflection/ServerReflectionInfo",
            if alpha { "v1alpha" } else { "v1" }
        );
        let http_req = http::Request::post(uri)
            .header("content-type", "application/grpc")
            .body(Full::new(bytes::Bytes::from(body)))?;
        let resp = if alpha {
            b.build_v1alpha()?.oneshot(http_req).await.unwrap()
        } else {
            b.build_v1()?.oneshot(http_req).await.unwrap()
        };
        let got = resp.into_body().collect().await.map_err(|e| anyhow::anyhow!("{e}"))?.to_bytes();
        let mut out = got.to_vec();
        out.extend_from_slice(&old[5 + n..]);
        println!("{name}: {} -> {} bytes{}", old.len(), out.len(), if old == out { " (same)" } else { "" });
        std::fs::write(&p, out)?;
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// verifysig: `name \t chain \t epoch \t delta \t VerifySignatureRequest \t
// VerifySignatureResponse` (hex), the steps of signature_verification_service.rs after the
// request checks

fn verifysig(proofs: &str) -> Result<()> {
    use sui_crypto::ed25519::Ed25519PrivateKey;
    use sui_crypto::zklogin::{ZkLoginCircuitMode, ZkloginVerifier};
    use sui_crypto::{SuiSigner, Verifier};
    use sui_sdk_types as sdk;
    use sui_types::signature::{AuthenticatorTrait, GenericSignature};

    let j: serde_json::Value = serde_json::from_slice(&std::fs::read(proofs)?)?;
    let v1: sdk::ZkLoginInputs = serde_json::from_value(j["v1"].clone())?;
    let v2: sdk::ZkLoginInputs = serde_json::from_value(j["v2"].clone())?;
    let jwks: Vec<sdk::ActiveJwk> = [
        ("https://oauth.sui.io", "sui-key-id", "v1_jwk"),
        ("https://jwt-tester.mystenlabs.com", "sui-key-id-8192", "v2_jwk"),
    ]
    .into_iter()
    .map(|(iss, kid, k)| sdk::ActiveJwk {
        jwk_id: sdk::JwkId { iss: iss.into(), kid: kid.into() },
        jwk: serde_json::from_value(j[k].clone()).unwrap(),
        epoch: 1,
    })
    .collect();

    // sui-crypto zklogin/tests.rs `test_eph_key` and message
    let key = Ed25519PrivateKey::new([
        155, 244, 154, 106, 7, 85, 249, 83, 129, 31, 206, 18, 95, 38, 131, 213, 4, 41, 195, 187, 73, 224, 116, 20,
        126, 0, 137, 165, 46, 174, 21, 95,
    ]);
    let message = sdk::PersonalMessage(b"zklogin v2 test".into());
    let sdk::UserSignature::Simple(simple) = key.sign_personal_message(&message)? else { bail!("simple") };
    let digest = message.signing_digest();
    let zk = |inputs: &sdk::ZkLoginInputs, max_epoch| sdk::ZkLoginAuthenticator {
        inputs: inputs.clone(),
        max_epoch,
        signature: simple.clone(),
    };
    let single = |a: sdk::ZkLoginAuthenticator| sdk::UserSignature::ZkLogin(Box::new(a));
    let zk_pk = sdk::MultisigMemberPublicKey::ZkLogin(v1.public_identifier().clone());
    let ed_pk = sdk::MultisigMemberPublicKey::Ed25519(key.public_key());
    let ed_sig = match &simple {
        sdk::SimpleSignature::Ed25519 { signature, .. } => sdk::MultisigMemberSignature::Ed25519(*signature),
        _ => bail!("ed25519"),
    };
    let committee = |members: &[(&sdk::MultisigMemberPublicKey, u8)], threshold| {
        sdk::MultisigCommittee::new(
            members.iter().map(|(k, w)| sdk::MultisigMember::new((*k).clone(), *w)).collect(),
            threshold,
        )
    };
    let multi = |c: sdk::MultisigCommittee, sigs: Vec<sdk::MultisigMemberSignature>, bitmap: u16| {
        sdk::UserSignature::Multisig(sdk::MultisigAggregatedSignature::new(c, sigs, bitmap))
    };
    let zk_member = |a| sdk::MultisigMemberSignature::ZkLogin(Box::new(a));
    let both = [(&ed_pk, 1u8), (&zk_pk, 1u8)];

    let delta = Some(30u64);
    let cases: Vec<(&str, u64, Option<u64>, sdk::UserSignature)> = vec![
        ("v1-at-max-epoch", 10, delta, single(zk(&v1, 10))),
        ("v1-before", 1, delta, single(zk(&v1, 10))),
        ("v1-expired", 11, delta, single(zk(&v1, 10))),
        ("v1-expired-no-delta", 11, None, single(zk(&v1, 10))),
        ("v2-at-max-epoch", 10, delta, single(zk(&v2, 10))),
        ("v2-expired", 900, delta, single(zk(&v2, 10))),
        ("too-large", 5, delta, single(zk(&v1, 36))),
        ("at-the-bound", 6, delta, single(zk(&v1, 36))),
        ("too-large-no-delta", 5, None, single(zk(&v1, 36))),
        ("multisig-zk-valid", 10, delta, multi(committee(&both, 1), vec![zk_member(zk(&v1, 10))], 0b10)),
        ("multisig-zk-expired", 12, delta, multi(committee(&both, 1), vec![zk_member(zk(&v1, 10))], 0b10)),
        ("multisig-zk-too-large", 1, delta, multi(committee(&both, 1), vec![ed_sig.clone(), zk_member(zk(&v1, 99))], 0b11)),
        ("multisig-ed25519-signs", 900, delta, multi(committee(&both, 1), vec![ed_sig.clone()], 0b01)),
        ("multisig-threshold-0", 1, delta, multi(committee(&both, 0), vec![ed_sig.clone()], 0b01)),
        ("multisig-no-signature", 1, delta, multi(committee(&both, 1), vec![], 0)),
        ("multisig-same-member-twice", 1, delta, multi(committee(&[(&zk_pk, 1), (&zk_pk, 1)], 1), vec![zk_member(zk(&v1, 10))], 0b01)),
        ("multisig-bitmap-too-wide", 1, delta, multi(committee(&both, 1), vec![ed_sig.clone()], 0x401)),
        ("multisig-more-signatures", 1, delta, multi(committee(&[(&zk_pk, 1)], 1), vec![ed_sig.clone(), ed_sig.clone()], 0b11)),
        ("multisig-bitmap-count", 1, delta, multi(committee(&both, 1), vec![ed_sig.clone()], 0b11)),
    ];
    for (name, epoch, delta, signature) in cases {
        let mut response = proto::VerifySignatureResponse::default();
        match GenericSignature::try_from(signature.clone()) {
            Err(error) => {
                response.is_valid = Some(false);
                response.reason = Some(error.to_string());
            }
            Ok(a) => match a.verify_user_authenticator_epoch(epoch, delta) {
                Err(error) => {
                    response.is_valid = Some(false);
                    response.reason = Some(error.to_string());
                }
                Ok(()) => {
                    let mut zkv = ZkloginVerifier::new_dev();
                    zkv.set_circuit_mode(ZkLoginCircuitMode::Both);
                    *zkv.jwks_mut() = jwks.iter().cloned().map(|a| (a.jwk_id, a.jwk)).collect();
                    let mut v = sui_crypto::UserSignatureVerifier::new();
                    v.with_zklogin_verifier(zkv);
                    match v.verify(&digest, &signature) {
                        Ok(()) => response.is_valid = Some(true),
                        Err(error) => {
                            response.is_valid = Some(false);
                            response.reason = Some(error.to_string());
                        }
                    }
                }
            },
        }
        let mut sig_bcs = proto::Bcs::default();
        sig_bcs.value = Some(signature.to_bytes().into());
        let mut us = proto::UserSignature::default();
        us.bcs = Some(sig_bcs);
        let mut msg = proto::Bcs::default();
        msg.name = Some("PersonalMessage".into());
        msg.value = Some(bcs::to_bytes(&message.0.as_ref() as &&[u8])?.into());
        let mut request = proto::VerifySignatureRequest::default();
        request.message = Some(msg);
        request.signature = Some(us);
        request.jwks = jwks.iter().cloned().map(Into::into).collect();
        println!(
            "{name}\tunknown\t{epoch}\t{}\t{}\t{}",
            delta.map(|d| d.to_string()).unwrap_or("-".into()),
            hex::encode(request.encode_to_vec()),
            hex::encode(response.encode_to_vec()),
        );
        eprintln!("{name}: {:?} {:?}", response.is_valid, response.reason);
    }
    Ok(())
}

// ------------------------------------------------------------------------------------------
// layout-limits: sui-package-resolver's `type_layout` over the system packages of snapshot 146.
// `type \t ok|err under the RPC's limits \t the smallest max_type_resolution_work,
// max_move_value_depth, max_type_nodes and max_type_argument_depth it resolves with` (each with
// the other limits off), or `type \t err` when it fails without limits.

struct SystemPackages(std::collections::BTreeMap<move_core_types::account_address::AccountAddress, std::sync::Arc<sui_package_resolver::Package>>);

impl sui_package_resolver::SyncPackageStore for &SystemPackages {
    fn fetch(
        &self,
        id: move_core_types::account_address::AccountAddress,
    ) -> sui_package_resolver::Result<std::sync::Arc<sui_package_resolver::Package>> {
        self.0.get(&id).cloned().ok_or(sui_package_resolver::error::Error::PackageNotFound(id))
    }
}

fn layout_limits() -> Result<()> {
    use move_core_types::language_storage::TypeTag;
    use sui_package_resolver::{DEFAULT_MAX_TYPE_RESOLUTION_WORK, Limits, Package, SyncResolver};

    let packages = SystemPackages(
        sui_framework_snapshot::load_bytecode_snapshot(146)?
            .into_iter()
            .map(|p| {
                let object = p.genesis_object();
                (object.id().into(), std::sync::Arc::new(Package::read_from_object(&object).unwrap()))
            })
            .collect(),
    );

    const ANY: usize = usize::MAX;
    let limits = |work, depth, nodes, args| Limits {
        max_type_argument_depth: args,
        max_type_argument_width: ANY,
        max_type_nodes: nodes,
        max_move_value_depth: depth,
        max_type_resolution_work: work,
    };
    let resolves = |tag: &TypeTag, limits: Limits| SyncResolver::new_with_limits(&packages, limits).type_layout(tag.clone()).is_ok();
    let smallest = |ok: &dyn Fn(usize) -> bool| {
        let (mut lo, mut hi) = (0usize, 1usize << 24);
        assert!(ok(hi));
        while lo < hi {
            let mid = (lo + hi) / 2;
            if ok(mid) { hi = mid } else { lo = mid + 1 }
        }
        lo
    };

    for name in layout_types() {
        // the parser has its own limits (256 nodes)
        let Ok(tag) = name.parse::<TypeTag>() else { continue };
        if !resolves(&tag, limits(ANY, ANY, ANY, ANY)) {
            println!("{name}\terr");
            continue;
        }
        let rpc = Limits {
            max_type_argument_depth: 16,
            max_type_argument_width: 32,
            max_type_nodes: 256,
            max_move_value_depth: 128,
            max_type_resolution_work: DEFAULT_MAX_TYPE_RESOLUTION_WORK,
        };
        println!(
            "{name}\t{}\t{}\t{}\t{}\t{}",
            if resolves(&tag, rpc) { "ok" } else { "limit" },
            smallest(&|n| resolves(&tag, limits(n, ANY, ANY, ANY))),
            smallest(&|n| resolves(&tag, limits(ANY, n, ANY, ANY))),
            smallest(&|n| resolves(&tag, limits(ANY, ANY, n, ANY))),
            smallest(&|n| resolves(&tag, limits(ANY, ANY, ANY, n))),
        );
    }
    Ok(())
}

fn layout_types() -> Vec<String> {
    let mut out: Vec<String> = [
        "bool",
        "vector<vector<address>>",
        "signer",
        "vector<signer>",
        "0x1::option::Option<signer>",
        "0x2::table::Table<signer, u8>",
        "0x2::coin::Coin",
        "0x2::coin::Coin<u8, u8>",
        "0x2::coin::Missing<u8>",
        "0x77::coin::Coin<u8>",
        "0x2::coin::Coin<0x2::sui::SUI>",
        "0x2::coin::Coin<0x2::coin::Missing>",
        "0x2::coin::CoinMetadata<0x2::sui::SUI>",
        "0x2::coin_registry::Currency<0x2::sui::SUI>",
        "0x3::sui_system::SuiSystemState",
        "0x3::sui_system_state_inner::SuiSystemStateInnerV2",
        "0x3::staking_pool::StakedSui",
        "0x3::validator::Validator",
        "0x2::kiosk::Kiosk",
        "0x2::dynamic_field::Field<0x2::accumulator::Key<0x2::balance::Balance<0x2::sui::SUI>>, 0x2::accumulator::U128>",
    ]
    .map(String::from)
    .to_vec();

    // the argument depth, tag size and work limits from both sides
    let nest = |open: &str, close: &str, n: usize| format!("{}u8{}", open.repeat(n), close.repeat(n));
    for n in [15, 16, 17] {
        out.push(nest("vector<", ">", n));
        out.push(nest("0x1::option::Option<", ">", n));
        out.push(nest("0x2::table::Table<u64, ", ">", n));
    }
    let mut tree = "u64".to_string();
    for _ in 0..8 {
        tree = format!("0x2::vec_map::VecMap<{tree}, {tree}>");
        out.push(tree.clone());
        out.push(format!("0x2::table::Table<{tree}, {tree}>"));
        out.push(format!("0x2::linked_table::Node<{tree}, u8>"));
    }

    // arbitrary instantiations (abilities are not checked here, and neither are they by the resolver)
    const GENERIC: [(&str, usize); 12] = [
        ("0x1::option::Option", 1),
        ("0x2::balance::Balance", 1),
        ("0x2::bag::Bag", 0),
        ("0x2::coin_registry::Currency", 1),
        ("0x2::dynamic_field::Field", 2),
        ("0x2::kiosk::PurchaseCap", 1),
        ("0x2::linked_table::LinkedTable", 2),
        ("0x2::linked_table::Node", 2),
        ("0x2::priority_queue::PriorityQueue", 1),
        ("0x2::vec_map::Entry", 2),
        ("0x2::vec_map::VecMap", 2),
        ("0x2::vec_set::VecSet", 1),
    ];
    fn arbitrary(seed: &mut u64, depth: usize) -> String {
        *seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let x = (*seed >> 33) as usize;
        if depth == 0 || x % 8 == 0 {
            return ["u8", "bool", "0x2::sui::SUI", "address", "0x1::string::String"][(x >> 3) % 5].into();
        }
        if x % 8 == 1 {
            return format!("vector<{}>", arbitrary(seed, depth - 1));
        }
        let (name, params) = GENERIC[(x >> 3) % GENERIC.len()];
        if params == 0 {
            return name.into();
        }
        let args: Vec<_> = (0..params).map(|_| arbitrary(seed, depth - 1)).collect();
        format!("{name}<{}>", args.join(", "))
    }
    let mut seed = 147;
    for i in 0..120 {
        out.push(arbitrary(&mut seed, 2 + i % 7));
    }
    out
}
