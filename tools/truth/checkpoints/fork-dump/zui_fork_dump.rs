// deepwave G30: the checkpoint fork texts of sui-core 1.84 (checkpoints/mod.rs diagnose_split_brain
// and check_for_checkpoint_fork), emitted as Zig string constants for
// src/validator/checkpoints/fork_dump_vectors.zig. The formatting below is copied from
// diagnose_split_brain; every input is fixed.
use diffy::create_patch;
use std::fmt::Write as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use sui_types::base_types::{ConciseableName, ExecutionDigests, SequenceNumber};
use sui_types::crypto::AuthorityPublicKeyBytes;
use sui_types::digests::{CheckpointArtifactsDigest, Digest, TransactionDigest, TransactionEffectsDigest};
use sui_types::gas::GasCostSummary;
use sui_types::messages_checkpoint::{
    CheckpointCommitment, CheckpointContents, CheckpointSummary, CheckpointTransactionContents,
    ECMHLiveObjectSetDigest, EndOfEpochData,
};
use sui_types::message_envelope::Message as _;
use sui_types::signature::GenericSignature;
use fastcrypto::traits::ToFromBytes as _;
use sui_protocol_config::ProtocolVersion;
use fastcrypto::encoding::{Base64, Encoding as _};
use rand::{SeedableRng as _, rngs::StdRng};
use shared_crypto::intent::{Intent, IntentMessage};
use sui_types::crypto::{
    get_key_pair_from_rng, CompressedSignature, PublicKey, Signature, SuiKeyPair, ZkLoginPublicIdentifier,
};
use sui_types::multisig::{MultiSig, MultiSigPublicKey};
use sui_types::multisig_legacy::{MultiSigLegacy, MultiSigPublicKeyLegacy};
use sui_types::digests::CheckpointDigest;
use fastcrypto_zkp::zk_login_utils::Bn254FrElement;
use std::str::FromStr as _;

/// A signature as it comes back from a store: its bytes parsed again (digest cells uninitialized).
fn reparsed(sig: &GenericSignature) -> (Vec<u8>, GenericSignature) {
    let bytes = sig.as_ref().to_vec();
    let again = GenericSignature::from_bytes(&bytes).unwrap();
    (bytes, again)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ed(t: u8, e: u8) -> ExecutionDigests {
    ExecutionDigests::new(TransactionDigest::new([t; 32]), TransactionEffectsDigest::new([e; 32]))
}

fn summary(seq: u64, contents: &CheckpointContents, ts: u64) -> CheckpointSummary {
    CheckpointSummary {
        epoch: 1,
        sequence_number: seq,
        network_total_transactions: 12,
        // on a clone: the printed contents keep their digest cell uninitialized, as read from a store
        content_digest: *contents.clone().digest(),
        previous_digest: None,
        epoch_rolling_gas_cost_summary: GasCostSummary::default(),
        timestamp_ms: ts,
        checkpoint_commitments: vec![],
        end_of_epoch_data: None,
        version_specific_data: vec![],
    }
}

/// The body of diagnose_split_brain for one local checkpoint and the given answers.
fn dump(
    local_name: AuthorityPublicKeyBytes,
    time: SystemTime,
    local_summary: &CheckpointSummary,
    local_checkpoint_contents: &CheckpointContents,
    response_data: &[(AuthorityPublicKeyBytes, sui_types::digests::CheckpointDigest, CheckpointSummary, CheckpointContents)],
) -> String {
    let local_contents_text = format!("{local_checkpoint_contents:?}");
    let local_summary_text = format!("{local_summary:?}");
    let local_validator = local_name.concise();
    let diff_patches = response_data
        .iter()
        .map(|(name, other_digest, other_summary, contents)| {
            let other_contents_text = format!("{contents:?}");
            let other_summary_text = format!("{other_summary:?}");
            let (local_transactions, local_effects): (Vec<_>, Vec<_>) = local_checkpoint_contents
                .enumerate_transactions(local_summary)
                .map(|(_, exec_digest)| (exec_digest.transaction, exec_digest.effects))
                .unzip();
            let (other_transactions, other_effects): (Vec<_>, Vec<_>) = contents
                .enumerate_transactions(other_summary)
                .map(|(_, exec_digest)| (exec_digest.transaction, exec_digest.effects))
                .unzip();
            let summary_patch = create_patch(&local_summary_text, &other_summary_text);
            let contents_patch = create_patch(&local_contents_text, &other_contents_text);
            let local_transactions_text = format!("{local_transactions:#?}");
            let other_transactions_text = format!("{other_transactions:#?}");
            let transactions_patch =
                create_patch(&local_transactions_text, &other_transactions_text);
            let local_effects_text = format!("{local_effects:#?}");
            let other_effects_text = format!("{other_effects:#?}");
            let effects_patch = create_patch(&local_effects_text, &other_effects_text);
            let seq_number = local_summary.sequence_number;
            let local_digest = local_summary.digest();
            let other_validator = name.concise();
            format!(
                "Checkpoint: {seq_number:?}\n\
                Local validator (original): {local_validator:?}, digest: {local_digest:?}\n\
                Other validator (modified): {other_validator:?}, digest: {other_digest:?}\n\n\
                Summary Diff: \n{summary_patch}\n\n\
                Contents Diff: \n{contents_patch}\n\n\
                Transactions Diff: \n{transactions_patch}\n\n\
                Effects Diff: \n{effects_patch}",
            )
        })
        .collect::<Vec<_>>()
        .join("\n\n\n");
    let header = format!(
        "Checkpoint Fork Dump - Authority {local_validator:?}: \n\
        Datetime: {:?}",
        time
    );
    format!("{header}\n\n{diff_patches}\n\n")
}

fn ed25519_sig() -> GenericSignature {
    let mut b = vec![0u8];
    b.extend((0..64u8).map(|i| i ^ 0x5a));
    b.extend((0..32u8).map(|i| i.wrapping_mul(3)));
    GenericSignature::from_bytes(&b).unwrap()
}

#[test]
fn zui_fork_dump() {
    let mut out = String::new();
    out.push_str("//! Generated by tools/truth/checkpoints/fork-dump/run.sh from sui-core 1.84. Do not edit.\n\n");
    let mut emit = |name: &str, text: &str| {
        writeln!(out, "pub const {name} = {text:?};").unwrap();
    };

    // the dump: two disagreeing factions answering, one effects digest differs
    let local_c = CheckpointContents::new_with_digests_and_signatures(vec![ed(1, 2), ed(3, 4)], vec![vec![], vec![]]);
    let other_c = CheckpointContents::new_with_digests_and_signatures(vec![ed(1, 2), ed(3, 5)], vec![vec![], vec![]]);
    let local_s = summary(7, &local_c, 5);
    let other_s = summary(7, &other_c, 5);
    let time = UNIX_EPOCH + Duration::new(1_700_000_000, 5);
    let other = (AuthorityPublicKeyBytes([0x22; 96]), other_s.digest(), other_s.clone(), other_c.clone());
    emit("dump_two", &dump(AuthorityPublicKeyBytes([0x11; 96]), time, &local_s, &local_c, &[other.clone(), other]));

    // Debug forms: an end-of-epoch summary with both commitment kinds, contents V2 with signatures
    let mut eoe = summary(9, &local_c, 77);
    eoe.previous_digest = Some(local_s.digest());
    eoe.epoch_rolling_gas_cost_summary = GasCostSummary::new(1, 2, 3, 4);
    eoe.checkpoint_commitments = vec![CheckpointCommitment::CheckpointArtifactsDigest(CheckpointArtifactsDigest::from([7u8; 32]))];
    eoe.end_of_epoch_data = Some(EndOfEpochData {
        next_epoch_committee: vec![(AuthorityPublicKeyBytes([0xab; 96]), 2500), (AuthorityPublicKeyBytes([0xcd; 96]), 7500)],
        next_epoch_protocol_version: ProtocolVersion::new(142),
        epoch_commitments: vec![CheckpointCommitment::ECMHLiveObjectSetDigest(ECMHLiveObjectSetDigest { digest: Digest::new([8; 32]) })],
    });
    eoe.version_specific_data = vec![0, 1, 255];
    emit("summary_eoe", &format!("{eoe:?}"));
    let v1 = CheckpointContents::new_with_digests_and_signatures(vec![ed(1, 2)], vec![vec![ed25519_sig()]]);
    emit("contents_v1_sig", &format!("{v1:?}"));
    // CheckpointContentsV2's digest cell is private: build it through BCS (the cell is skipped)
    #[derive(serde::Serialize)]
    enum Mirror {
        #[allow(dead_code)]
        V1(()),
        V2(Vec<CheckpointTransactionContents>),
    }
    let mirror = Mirror::V2(vec![
        CheckpointTransactionContents { digest: ed(1, 2), user_signatures: vec![(ed25519_sig(), None)] },
        CheckpointTransactionContents { digest: ed(3, 4), user_signatures: vec![(ed25519_sig(), Some(SequenceNumber::from_u64(4)))] },
    ]);
    let v2: CheckpointContents = bcs::from_bytes(&bcs::to_bytes(&mirror).unwrap()).unwrap();
    emit("contents_v2_sig", &format!("{v2:?}"));
    let txs: Vec<TransactionDigest> = vec![TransactionDigest::new([0; 32]), TransactionDigest::new([1; 32])];
    emit("tx_digests_pretty", &format!("{txs:#?}"));
    let none: Vec<TransactionEffectsDigest> = vec![];
    emit("fx_digests_empty", &format!("{none:#?}"));
    emit("concise", &format!("{:?}", AuthorityPublicKeyBytes([0xab; 96]).concise()));

    // diffy create_patch on line sets that exercise the Myers split, compaction and hunk merging
    let cases: [(&str, &str, &str); 6] = [
        ("patch_same", "x\ny", "x\ny"),
        ("patch_one_line", "a", "b"),
        ("patch_two_hunks", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\nX\n3\n4\n5\n6\n7\n8\n9\n10\nY\n12\n"),
        ("patch_merged", "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", "1\nX\n3\n4\n5\n6\n7\nY\n9\n10\n11\n12\n"),
        ("patch_repeats", "a\nb\nc\na\nb\nb\na\n", "c\nb\na\nb\na\nc\n"),
        ("patch_blank_context", "a\n\nb\nc\n", "a\n\nB\nc\n"),
    ];
    for (name, o, m) in cases {
        emit(name, &create_patch(o, m).to_string());
    }

    // GenericSignature Debug of the multi-part schemes, from their bytes as a store returns them
    let mut rng = StdRng::from_seed([0; 32]);
    let kp1 = SuiKeyPair::Ed25519(get_key_pair_from_rng(&mut rng).1);
    let kp2 = SuiKeyPair::Secp256k1(get_key_pair_from_rng(&mut rng).1);
    let kp3 = SuiKeyPair::Secp256r1(get_key_pair_from_rng(&mut rng).1);
    let msg = IntentMessage::new(Intent::sui_transaction(), 7u64);
    let s1: GenericSignature = Signature::new_secure(&msg, &kp1).into();
    let s2: GenericSignature = Signature::new_secure(&msg, &kp2).into();
    let s3: GenericSignature = Signature::new_secure(&msg, &kp3).into();
    let pks = vec![kp1.public(), kp2.public(), kp3.public()];
    let ms = MultiSig::combine(vec![s1.clone(), s3.clone()], MultiSigPublicKey::new(pks.clone(), vec![1, 2, 3], 3).unwrap()).unwrap();
    let mut sigs: Vec<(&str, GenericSignature)> = vec![("sig_multisig", GenericSignature::MultiSig(ms))];
    let legacy = MultiSigLegacy::combine(vec![s1.clone(), s2.clone()], MultiSigPublicKeyLegacy::new(pks.clone(), vec![1, 1, 1], 2).unwrap()).unwrap();
    sigs.push(("sig_multisig_legacy", GenericSignature::MultiSigLegacy(legacy)));
    let zk = GenericSignature::from_bytes(&Base64::decode("BQNNMTczMTgwODkxMjU5NTI0MjE3MzYzNDIyNjM3MTc5MzI3MTk0Mzc3MTc4NDQyODI0MTAxODc5NTc5ODQ3NTE5Mzk5NDI4OTgyNTEyNTBNMTEzNzM5NjY2NDU0NjkxMjI1ODIwNzQwODIyOTU5ODUzODgyNTg4NDA2ODE2MTgyNjg1OTM5NzY2OTczMjU4OTIyODA5MTU2ODEyMDcBMQMCTDU5Mzk4NzExNDczNDg4MzQ5OTczNjE3MjAxMjIyMzg5ODAxNzcxNTIzMDMyNzQzMTEwNDcyNDk5MDU5NDIzODQ5MTU3Njg2OTA4OTVMNDUzMzU2ODI3MTEzNDc4NTI3ODczMTIzNDU3MDM2MTQ4MjY1MTk5Njc0MDc5MTg4ODI4NTg2NDk2Njg4NDAzMjcxNzA0OTgxMTcwOAJNMTA1NjQzODcyODUwNzE1NTU0Njk3NTM5OTA2NjE0MTA4NDAxMTg2MzU5MjU0NjY1OTcwMzcwMTgwNTg3NzAwNDEzNDc1MTg0NjEzNjhNMTI1OTczMjM1NDcyNzc1NzkxNDQ2OTg0OTYzNzIyNDI2MTUzNjgwODU4MDEzMTMzNDMxNTU3MzU1MTEzMzAwMDM4ODQ3Njc5NTc4NTQCATEBMANNMTU3OTE1ODk0NzI1NTY4MjYyNjMyMzE2NDQ3Mjg4NzMzMzc2MjkwMTUyNjk5ODQ2OTk0MDQwNzM2MjM2MDMzNTI1Mzc2Nzg4MTMxNzFMNDU0Nzg2NjQ5OTI0ODg4MTQ0OTY3NjE2MTE1ODAyNDc0ODA2MDQ4NTM3MzI1MDAyOTQyMzkwNDExMzAxNzQyMjUzOTAzNzE2MjUyNwExMXdpYVhOeklqb2lhSFIwY0hNNkx5OXBaQzUwZDJsMFkyZ3VkSFl2YjJGMWRHZ3lJaXcCMmV5SmhiR2NpT2lKU1V6STFOaUlzSW5SNWNDSTZJa3BYVkNJc0ltdHBaQ0k2SWpFaWZRTTIwNzk0Nzg4NTU5NjIwNjY5NTk2MjA2NDU3MDIyOTY2MTc2OTg2Njg4NzI3ODc2MTI4MjIzNjI4MTEzOTE2MzgwOTI3NTAyNzM3OTExCgAAAAAAAABhAG6Bf8BLuaIEgvF8Lx2jVoRWKKRIlaLlEJxgvqwq5nDX+rvzJxYAUFd7KeQBd9upNx+CHpmINkfgj26jcHbbqAy5xu4WMO8+cRFEpkjbBruyKE9ydM++5T/87lA8waSSAA==").unwrap()).unwrap();
    let pk = GenericSignature::from_bytes(&Base64::decode("BiUL6eJ3+l0jTWmL4buH5lE8Vxe1+ge6xSU0oczBPpmt+h0AAAAAkwF7InR5cGUiOiJ3ZWJhdXRobi5nZXQiLCJjaGFsbGVuZ2UiOiJ5TzEtb3VBczFBRUsyOWd0X1dJTGM4ZndDdlFjMkhEQmEwX2dTU3RpU1FzIiwib3JpZ2luIjoiaHR0cHM6Ly9wYXNza2V5LWV4YW1wbGUudmVyY2VsLmFwcCIsImNyb3NzT3JpZ2luIjpmYWxzZX1iAu0JsgVDVgBZQJhsl9MUZmUfUkNTh1qCg0zNWFrXfTx3NKuakm8Wqaa3qnfo+s9K2KvfYp8jT8BazhK7bi9YSmsCATpOyeWH387SdhY7+172wODmilJnXx5QcaUnR+3QlEM=").unwrap()).unwrap();
    // a MultiSig whose members are a zkLogin identifier and a passkey (signatures unchecked here)
    let zk_id = ZkLoginPublicIdentifier::new("https://accounts.google.com", &Bn254FrElement::from_str("380704556853533152350240698167704405529973457670972223618755249929828551006").unwrap()).unwrap();
    let pk_r1 = match &kp3.public() { PublicKey::Secp256r1(b) => b.clone(), _ => unreachable!() };
    let mixed_pk = MultiSigPublicKey::insecure_new(vec![(PublicKey::ZkLogin(zk_id), 1), (PublicKey::Passkey(pk_r1), 1), (kp1.public(), 1)], 2);
    let mixed = MultiSig::insecure_new(vec![zk.to_compressed().unwrap(), pk.to_compressed().unwrap(), s1.to_compressed().unwrap()], 0b111, mixed_pk);
    let _: &CompressedSignature = &s1.to_compressed().unwrap();
    sigs.push(("sig_zklogin", zk));
    sigs.push(("sig_passkey", pk));
    sigs.push(("sig_multisig_mixed", GenericSignature::MultiSig(mixed)));
    for (name, sig) in &sigs {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reparsed(sig))) {
            Ok((bytes, again)) => {
                emit(&format!("{name}_hex"), &hex(&bytes));
                emit(&format!("{name}_debug"), &format!("{again:?}"));
            }
            Err(_) => {
                emit(&format!("{name}_hex"), "");
                emit(&format!("{name}_debug"), "");
            }
        }
    }

    // CheckpointBuilder::write_checkpoints' fatal! on a re-derived sequence (format copied)
    let previously_computed = CheckpointDigest::new([1; 32]);
    let current = CheckpointDigest::new([2; 32]);
    emit("previously_built", &format!(
        "Checkpoint {} was previously built with a different result: previously_computed_summary {:?} vs current_summary {:?}",
        9u64, previously_computed, current
    ));

    let path = std::env::var("ZUI_VECTORS_OUT").expect("ZUI_VECTORS_OUT");
    std::fs::write(path, out).unwrap();
}
