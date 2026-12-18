//! Truth vectors for what protocol 146 (Sui 1.86) changed in the natives, built with the
//! `sui_186` feature. `zui-truth-sui-natives natives-v146 <dir>` writes
//! `<dir>/vectors/natives/v146.jsonl` (kept in the repo as src/natives/testdata/v146.jsonl):
//!
//! - `validator/..`: `validate_metadata_bcs` over the metadata of sui-types'
//!   validator_metadata_tests.rs (compressed, uncompressed and wrong-length protocol keys and
//!   proofs of possession, current and next epoch).
//! - `ecdsa_r1/..`: `secp256r1_verify` with the SEC1 compressed, uncompressed and compact forms of
//!   the key of sui-framework's ecdsa_r1_tests.move.
//! - `rangeproofs/..`: malformed commitments (INVALID_COMMITMENT, no flag: every version of
//!   execution version 5).
//!
//! Every item runs at 145 and at 147.

use crate::{Gen, PV_MAX, b8, bv, bvv, call, unhex};
use fastcrypto::traits::KeyPair as _;
use rand::{SeedableRng, rngs::StdRng};
use sui_types::base_types::SuiAddress;
use sui_types::crypto::{AuthorityKeyPair, NetworkKeyPair, generate_proof_of_possession, get_key_pair_from_rng};
use sui_types::sui_system_state::sui_system_state_inner_v1::ValidatorMetadataV1;

const GRP: &str = "v146";

fn metadata() -> ValidatorMetadataV1 {
    let sui_address = SuiAddress::from_bytes([3; 32]).unwrap();
    let (_, protocol_kp): (_, AuthorityKeyPair) = get_key_pair_from_rng(&mut StdRng::from_seed([7; 32]));
    let (_, network_kp): (_, NetworkKeyPair) = get_key_pair_from_rng(&mut StdRng::from_seed([8; 32]));
    let (_, worker_kp): (_, NetworkKeyPair) = get_key_pair_from_rng(&mut StdRng::from_seed([9; 32]));
    let pop = generate_proof_of_possession(&protocol_kp, sui_address);
    ValidatorMetadataV1 {
        sui_address,
        protocol_pubkey_bytes: protocol_kp.public().as_ref().to_vec(),
        network_pubkey_bytes: network_kp.public().as_ref().to_vec(),
        worker_pubkey_bytes: worker_kp.public().as_ref().to_vec(),
        proof_of_possession_bytes: pop.as_ref().to_vec(),
        name: "validator".to_string(),
        description: String::new(),
        image_url: String::new(),
        project_url: String::new(),
        net_address: "/dns/localhost/tcp/8080/http".to_string(),
        p2p_address: "/dns/localhost/udp/8081".to_string(),
        primary_address: "/dns/localhost/udp/8082".to_string(),
        worker_address: "/dns/localhost/udp/8083".to_string(),
        next_epoch_protocol_pubkey_bytes: None,
        next_epoch_proof_of_possession: None,
        next_epoch_network_pubkey_bytes: None,
        next_epoch_worker_pubkey_bytes: None,
        next_epoch_net_address: None,
        next_epoch_p2p_address: None,
        next_epoch_primary_address: None,
        next_epoch_worker_address: None,
        extra_fields: Default::default(),
    }
}

/// The encodings of one key or signature the tests try: both valid forms and the wrong lengths.
fn forms(compressed: &[u8], uncompressed: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("compressed", compressed.to_vec()),
        ("uncompressed", uncompressed.to_vec()),
        ("empty", vec![]),
        ("compressed-1", compressed[..compressed.len() - 1].to_vec()),
        ("compressed+1", [compressed, &[0]].concat()),
        ("uncompressed-1", uncompressed[..uncompressed.len() - 1].to_vec()),
        ("uncompressed+1", [uncompressed, &[0]].concat()),
    ]
}

fn gen_validator(g: &mut Gen) {
    let base = metadata();
    let pk = base.protocol_pubkey_bytes.clone();
    let pop = base.proof_of_possession_bytes.clone();
    let pks = forms(&pk, &blst::min_sig::PublicKey::from_bytes(&pk).unwrap().serialize());
    let pops = forms(&pop, &blst::min_sig::Signature::from_bytes(&pop).unwrap().serialize());
    let mut all: Vec<(String, ValidatorMetadataV1)> = Vec::new();
    for (n, b) in &pks {
        let mut m = base.clone();
        m.protocol_pubkey_bytes = b.clone();
        all.push((format!("pubkey/{n}"), m));
        let mut m = base.clone();
        m.next_epoch_protocol_pubkey_bytes = Some(b.clone());
        m.next_epoch_proof_of_possession = Some(pop.clone());
        all.push((format!("next_pubkey/{n}"), m));
    }
    for (n, b) in &pops {
        let mut m = base.clone();
        m.proof_of_possession_bytes = b.clone();
        all.push((format!("pop/{n}"), m));
        let mut m = base.clone();
        m.next_epoch_protocol_pubkey_bytes = Some(pk.clone());
        m.next_epoch_proof_of_possession = Some(b.clone());
        all.push((format!("next_pop/{n}"), m));
    }
    for (n, m) in all {
        let b = bcs::to_bytes(&m).unwrap();
        for pv in [145, PV_MAX] {
            g.push_full(GRP, format!("validator/{n}@{pv}"), pv, None, vec![call(3, "validator", "validate_metadata_bcs", vec![], vec![bv(&b)])]);
        }
    }
}

fn gen_ecdsa_r1(g: &mut Gen) {
    let x = "27322b3a891a0a280d6bc1fb2cbb23d28f54906fd6407f5f741f6def5762609a";
    let msg = b"Hello, world!";
    let sigs = [
        "209841acabd0fdf6d25fa0948b2f5c6c74f930eede89c6fce59502218a3134a147535921bf0cdf5d1990f6f0b3dadb8c05069ddc531db057d325857ce198a529",
        "26d84720652d8bc4ddd1986434a10b3b7b69f0e35a17c6a5987e6d1cba69652f4384a342487642df5e44592d304bea0ceb0fae2e347fa3cec5ce1a8144cfbbb2",
    ];
    let keys = [
        ("02", unhex(&format!("02{x}"))),
        ("03", unhex(&format!("03{x}"))),
        ("05", unhex(&format!("05{x}"))),
        ("05-short", unhex(&format!("05{}", &x[2..]))),
        ("05-only", vec![5]),
        ("empty", vec![]),
    ];
    for (n, pk) in &keys {
        for (h, s) in sigs.iter().enumerate() {
            for pv in [145, PV_MAX] {
                g.push_full(GRP, format!("ecdsa_r1/{n}/h={h}@{pv}"), pv, None, vec![call(2, "ecdsa_r1", "secp256r1_verify", vec![], vec![bv(&unhex(s)), bv(pk), bv(msg), b8(h as u8)])]);
            }
        }
    }
}

fn gen_rangeproofs(g: &mut Gen) {
    let dst = b"test".to_vec();
    let vals = crate::offmain::rand_values(g, 8, 4);
    let (p, c) = crate::offmain::prove(g, 8, &vals, &dst);
    let mut non_canonical = vec![0xffu8; 32];
    non_canonical[0] = 0xed;
    non_canonical[31] = 0x7f;
    for (n, b) in [("valid", c[2].clone()), ("len31", vec![1; 31]), ("len33", vec![1; 33]), ("empty", vec![]), ("not_point", vec![0xff; 32]), ("non_canonical", non_canonical)] {
        let mut cs = c.clone();
        cs[2] = b;
        for pv in [145, PV_MAX] {
            g.push_on(GRP, format!("rangeproofs/{n}@{pv}"), pv, 2, vec![call(2, "rangeproofs", "verify_bulletproofs_with_dst_ristretto255_internal", vec![], vec![bv(&p), b8(8), bvv(&cs), bv(&dst)])]);
        }
    }
}

pub fn gen_all(g: &mut Gen) {
    gen_validator(g);
    gen_ecdsa_r1(g);
    gen_rangeproofs(g);
}
