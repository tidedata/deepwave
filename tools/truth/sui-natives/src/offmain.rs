//! Off-mainnet crypto natives at protocol 142 (and the versions that gate them), each item under
//! the chain whose protocol config it needs (`"chain"`: mainnet, testnet or devnet =
//! `Chain::Unknown`):
//!
//! - `v142_vdf`: `vdf::vdf_verify_internal` and `vdf::hash_to_input_internal` (enable_vdf: devnet
//!   only). The sui-framework vdf_tests vectors, Wesolowski proofs made with fastcrypto-vdf at
//!   small iteration counts, wrong iterations, swapped and tampered forms, equivalent unreduced
//!   and non-canonically encoded forms, BCS errors, out-of-gas budgets, and the NOT_SUPPORTED
//!   gate on mainnet and testnet.
//! - `v142_rangeproofs`: `rangeproofs::verify_bulletproofs_with_dst_ristretto255_internal`
//!   (enable_verify_bulletproofs_ristretto255: devnet from 122, testnet from 127; never mainnet).
//!   Proofs made with fastcrypto's prover for every range and batch size up to
//!   max_bulletproofs_total_bits, wrong dst, bits and commitments, every 32-byte chunk of the
//!   proof flipped or made non-canonical, truncated and oversized proofs, bad ranges and batch
//!   sizes, malformed commitments, out-of-gas budgets, and the gates by chain and version.

use crate::objrt::with_budget;
use crate::vm::Call;
use crate::{Gen, PV_MAX, b64, b8, bv, bvv, call};
use fastcrypto::bulletproofs::{Range, RangeProof};
use fastcrypto::pedersen::PedersenCommitment;
use fastcrypto::serde_helpers::ToFromByteArray;
use fastcrypto_vdf::class_group::QuadraticForm;
use fastcrypto_vdf::class_group::discriminant::DISCRIMINANT_3072;
use fastcrypto_vdf::vdf::VDF;
use fastcrypto_vdf::vdf::wesolowski::DefaultVDF;
use num_bigint::BigInt;
use rand::{Rng, RngCore};

const CHAINS: [(&str, u8); 3] = [("mainnet", 0), ("testnet", 1), ("devnet", 2)];
const DEVNET: u8 = 2;

// sui-framework tests/crypto/vdf_tests.move (1.84).
#[allow(dead_code)]
const TV_SEED_EXPECTED: &str = "22267333dc4015f6f9bac320d7415760b2bb130a096d9c16b85d1c6e930a40df14e04f33ff121d2d7f0adad584d6f21790d800415a9b6a5e815270bfa2ab4aa0f40e5988eaaca821b007f863bbae63ffcdc9896fd05c65df02012b47d1d661485d078eb6020a3e6c85d24c9a11dc53b37582344898550a5bae1364c3f79a63f06c877e35190e020e23c668bd1a1e42c293b96d7f139d039c5cbf9792c379758c705b5cd282f9b3bac964f564ae7520dfa7465195428be86aec06e9d350a56cb15c85aad39bcf309fd7fc31a79992ecb842ddba1ad67cd01305d1b2d913877d3557844a21394bac443a329ba18b05f0816aa99f67c6ec88e9027d4978ba0d0e1d94a1d7aa3739443a8d04ca073c368416fdfa9d7e01e6d26a0f9442d5389a923ea9e740baf94c98d8d3fffa15c5cd440be43c9b61a684767798bcf87dcce303734df7491f4b77f4218c20a2b2e3b9dac7971ffdb83ea5141a57885e3be2f3425a21fd6eb2eded45f555fa03797662824e4eeb447c8f90ba9e8a02af9a1911c2e113632f36d42b7530b2694ff0160fada57cfde663c0dc34ab20af0e709656a09bfe8c8cb075b3d7afb6eb131a6fa1b1828fa7ae03c21f247e";
const TV_INPUT_SEED: &str = "2ef29e01809053dcfc89e7acad77e13c2bf03b5a9a0bbfea555a1423f1f1ae23";
const TV_INPUT: &str = "2300b094d4facc4b552df23714f5d09a6ddfde4f0d06163b7fda1fc022ebafa5be196f4d33fc3bce80649d3e64cb6d1497bf65f6b40ffcf5ca3211889b994019cf4dfa8697b0f69a70c5ee14ef438cf0e50b2f93786f506fde02412ad75a441ab785dbe34ce00cb829962e4216f964fb8c53852cc86e0977428322ef7d505e10c37260a9ebeb0cc66ddb59901556bc4a6fa9bc0f9d8159c3319f3a2e1781912000917a12054126a728b46dc6849cda81648e0f34200824a050fd1e01382bf4cfa17019ae2f6f48cfbe6e4ef84e1b00361ed6a4892e4b5db94e8847e0c7050637d668c5cbef08fc60fde9b5d68a02af4c5ed7f7ba99f3b68eb59fa2ea8a282b705124ec5577f166130a0c043823ea1a3fd495643dfbe8d294a9f034d91f8c8e76689a676ebe1ded776bdf7fd1e4050a84b8cead2e6adcd0ae7d12a6e221cb6579eb54911d3ce9739048924f3451c07b203ab811a9506d4d134b335eab6e84c49983f405f3d5b2040c522922e501086c19db5a82a4c7134a7cad5738bc884b382e4b3cfca0521a0e7eacd0d053855dcbb6fa897f122cc2b49df60d4d3424d37a01764b77b65b5f5472365ae3b82a3cb7f9f7a13d4a6ca100c4";
const TV_OUTPUT: &str = "c001532225cbc82be245b2571c83babcc61ab86234465a7e91e000b14b1a3426cef72a90e5db733523ba5593200c35281b77156eaa978b7ad1c5eac1336ca8e74b1341ae072b9fd620d24ff33590903668ac6d5f53fb6ac32d7c0cd380c790418f68e64505aeb82f40d6e9bcf3642850c440bc458c0465965ce384c7d6d11570d3499e265a38e4e52580e54580fccd28b1dbb9d32a7bca5e59dc9d083c6c6642df20a160da447c78f2695d424984531a1de5a35cd13ba496cf9c0adec749d31d2bbfc001f2d872ba990524a2756e74224f1162bcbceafb2222a2ca19255511f775ceb74a4bc6a36848377201b62b3bc12332781e20097612005d642033866bca926d9242bb2d0a6d305b0e46e9715340b64012271d3fe2c614ab9dca9d2f81a18ba8f49b5b9945fd4b3af743d4c7f2ac0906266ae4c26915bfcbe9ec6a1a17420c442e3cb00422efb70467188e124a56e171004521360f2da80323a2b9d327c43931327a59a711986116333010e743d9ff1c3de811281e5eba84e49c33a78d60e27b065fc101008af0c8fa3fe81a2bbdcdbc3040727f3797121254d48b182ca4a4cd698f0523057b4b223a94253a75842fe823085e8a55b2cb639e4799256f03252ded38eb93a544ca93b89f72c358098b0badedda13de0d3c99c8a33e3b6fa4d894b4031e5400872453086b36cb28d02497c3e2f1e4c6a0b4344b4dc94f4b39481cef8ea05d170f0159f06d7ffcbc99e214d62a1297153a58c41d11dacae5b409b5e6023159897bb773e0a146b7785dc772bc2c61a75aa9b30765027fc1a36bf31113799d2644";
const TV_PROOF: &str = "0101010180032cf35709e1301d02b40a0dbe3dadfe6ec1eeba8fb8060a1decd0c7a126ea3f27fadcad81435601b0e0abca5c89173ef639e5a88043aa29801e6799e430b509e479b57af981f9ddd48d3a8d5919f99258081557a08270bb441233c78030a01e03ec199b5e3eef5ccc9b1a3d4841cbe4ff529c22a8cd1b1b0075338d864e3890942df6b007d2c3e3a8ef1ce7490c6bbec5372adfcbf8704a1ffc9a69db8d9cdc54762f019036e450e457325eef74b794f3f16ff327d68079a5b9de49163d7323937374f8a785a8f9afe84d6a71b336e4de00f239ee3af1d7604a3985e610e1603bd0e1a4998e19fa0c8920ffd8d61b0a87eeee50ac7c03ff7c4708a34f3bc92fd0103758c954ee34032cee2c78ad8cdc79a35dbc810196b7bf6833e1c45c83b09c0d1b78bc6f8753e10770e7045b08d50b4aa16a75b27a096d5ec1331f1fd0a44e95a8737c20240c90307b5497d3470393c2a00da0649e86d13e820591296c644fc1eef9e7c6ca4967c5e19df3153cd7fbd598c271e11c10397349ddc8cc8452ec";
const TV_OUTPUT_101: &str = "c0013f8fa1bc67da02c43b1dafb2dd576be9c301a6281f938f1ff96718ec46ed102344c5e207464a0a90da7a1a0d5a69b1942048596c1dee5a95199a8a7729616135687c0bcacd2bdcb039af9f362649575ca249f793110280d3f6700c199b1d37f8f58a8ad186d60e45f1ffa675f1a067cf706b110c1134c6b6af97a6920db607fa4eb2bdda161a9527d5503494dd3e3a492bce2289934f16cdda528ad3eee75528de240d60f0174d54c987e6849cc11285dca21eeee1d83645fca10a469f116f81c00105f1f6f5f7fcae2abae809e1f7570b3f7dade7724ef61bfcc96c025e205de5a6b3660b3dfc2a92ba83fa799fd9b509c8962d01400560ff9e2ad8ab8d55c1a072ed70297516e69d08245fbd9eb554796eeb249c7252303089ec9e136c6050ef24d425c14836071a517302721827da07273578215b903093b61ce3307c44dd2b66725129f382e28fe7931082aa06f8896ebb79c2828e63bd978f7a328bd2d324711e41f9e2e1c016fe625fb412526662c3f08ed1333061b12bdf4f71975b4b4a95c10100b52ed14a6b298e95644a48edcad1b15df4ef5fbbf3b8b4b3f61ed5e58bbadd660f23940313610b8c95614beb38e1df0888d7b3198fb07ee8d5c0a6bd8309109871aedd999f72fc73b5d1c0972331c9a77d6d28396ec00ea99c928a17ff418bf535678b1a9a87ce52f90b7d23bad0cf80f51357c92457e6d55b74e224f16bdec90f521b5db6c0d02d9d6b9eee0baceeda3037bc39ceee4112e29beb1815807c30539d85ed54cba13bacf381ff761fc95bcc6537ea26e25b249d3473b1ced85e9a";
const TV_PROOF_101: &str = "0101010180032cf35709e1301d02b40a0dbe3dadfe6ec1eeba8fb8060a1decd0c7a126ea3f27fadcad81435601b0e0abca5c89173ef639e5a88043aa29801e6799e430b509e479b57af981f9ddd48d3a8d5919f99258081557a08270bb441233c78030a01e03ec199b5e3eef5ccc9b1a3d4841cbe4ff529c22a8cd1b1b0075338d864e3890942df6b007d2c3e3a8ef1ce7490c6bbec5372adfcbf8704a1ffc9a69db8d9cdc54762f019036e450e457325eef74b794f3f16ff327d68079a5b9de49163d7323937374f8a785a8f9afe84d6a71b336e4de00f239ee3af1d7604a3985e610e1603bd0e1a4998e19fa0c8920ffd8d61b0a87eeee50ac7c03ff7c4708a34f3bc92fd0103758c954ee34032cee2c78ad8cdc79a35dbc810196b7bf6833e1c45c83b09c0d1b78bc6f8753e10770e7045b08d50b4aa16a75b27a096d5ec1331f1fd0a44e95a8737c20240c90307b5497d3470393c2a00da0649e86d13e820591296c644fc1eef9e7c6ca4967c5e19df3153cd7fbd598c271e11c10397349ddc8cc8452ec";
const TV_INPUT_WG: &str = "01020101800315cb487a5d538968cd37b6643d73e7ae67713bcdd98c98dc10dcb36fec3559a0fc2e2a40f0c7647c2f3cc1890606edf7082614238eedeec8a30c04b69a446a4a52114d4b80333d81373d1b8466e59eb5b5f1088853888a415e522facd50986f533bba84ab4359f9a6d17d29096541d4d90348a23dfc728e4fe44bf359fc137ba22754df67873ff7ab5cb183cf2958c672b88528c093f5a769b68676d1f3ba1337e5ae5e71db52f2fe3f9aab1ea709e8f65a10f72e88e5213553feee9a3812dd4f29285016bce48b47f15f69510bd915c688464d644d4e0d674bbe3593b4e200a5a08c8d58598e2017b753fdfebddf7f77ee70c9c5e890eaf3cbe8e8e936592030594833dea222df12ed4113b3bb92792c2b3025f4c04debb9699a3633b0dd20271f9151e9b07ed2709c654e167a97cddcb906a85d91309a667512260cf4093307b7a79aca85c4f550fdaedac4e19314152fe86990f6ed44492a55b48369cb188dc887d190faa0c65deb2ede6884f91cec9c200023ad63e27fed4b8de961a7ddb";
const TV_OUTPUT_WG: &str = "c0012b597511d34d7f852a3608f1b3bd2333005ad09b096d6bb181e39a8695aabc321e6f78f1a0e4792f37eca51d02610eb77a5513059fd00856bf69d64ccb0d09fe967f07f65e9b3dd236c08d219ae7e78551d1100e468c580944459daa31f0a6a5a2c6371c9976118d4ef845f4a84e79501d6f501ceb1b107099089fa985a837fdf7acae642ac211c9b44f9ca7b5d62fc0b04041ccf509a5bd7bda5b0a2c96508ae2a8b61cf75d2b3cc5724b813b9627fc42e2bb6f4fb2e20866aa4f5baa2478c2c001110d9be2918a11962e3349d4f6a2f2b5c1511ea754422ea325d54e42f1e255283c0fe652f62fc16b7affcbe6733afada9b1d748716c85fbca6b959d008afcacad3759c1b37a8485c39acead2e3db0b7eb325e7c331fde1c4148f286cae1c7723db4e3310246917ca22d5dc2bdc67b55386b3f45ffe30b6cf09b4352ddf3e70a51814ebb6079186e2592f1c15f585a247c6de175fa4a7876c89e2ec1c40c04cc066bc1ba2f3527673e3054905cd0b7a478c4a145da5bb015ed27b4b9a710ea88fc101010316392f7a0d2aee08c80b1811e9e3a9700fc976caba58179ab6e046f28b8d0d73f5a68fc298516932296215717354b67384aca578d351f930dd8c34488231633db1694082550cc3eb87ca9ed938dfe9fe811fd4afbcec9ebf823f7e885167dbf9f90b2afc793a44fd055932842f1fcd08618fcfba8121c8279a920b8dbd681be7781c593212aa03208d3f61d181567e5dfe374ed7221f7c10392288c990296b581dba86610e3c31063151b0204c6c4c8e2f90fbbab10f493ecf7c89a879a537";
const TV_PROOF_WG: &str = "0101010180032b9690f4baa712d19a6f6cc87ae7cf5ccee2779bb31931b821b966dfd86ab341f85c5481e18ec8f85e7983120c0ddbee104c28471ddbdd914618096d3488d494a4229a9700667b026e7a3708cdcb3d6b6be21110a7111482bca45f59aa130dea67775095686b3f34da2fa5212ca83a9b20691447bf8e51c9fc897e6b3f826f7444ea9becf0e7fef56b963079e52b18ce5710a518127eb4ed36d0ceda3e774266fcb5cbce3b6a5e5fc7f35563d4e13d1ecb421ee5d11ca426aa7fddd347025ba9e5250a02d79c9168fe2bed2a217b22b8d108c9ac89a9c1ace977c6b2769c4014b41191ab0b31c402f6ea7fbfd7bbefeefdce1938bd121d5e797d1d1d26cb24060b29067bd4445be25da8227677724f25856604be9809bd772d3346c6761ba404e3f22a3d360fda4e138ca9c2cf52f9bb9720d50bb226134ccea244c19e812660f6f4f35950b89eaa1fb5db589c326282a5fd0d321edda889254ab6906d396311b910fa321f5418cbbd65dbcd109f239d9384000475ac7c4ffda971bd2c34fbb6";

fn unhex(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

pub fn gen_all(g: &mut Gen) {
    gen_vdf(g);
    gen_rangeproofs(g);
}

// ---- vdf ---------------------------------------------------------------------------------------

fn verify_call(i: &[u8], o: &[u8], p: &[u8], it: u64) -> Call {
    call(2, "vdf", "vdf_verify_internal", vec![], vec![bv(i), bv(o), bv(p), b64(it)])
}

fn hash_call(m: &[u8]) -> Call {
    call(2, "vdf", "hash_to_input_internal", vec![], vec![bv(m)])
}

fn parts(f: &[u8]) -> [BigInt; 3] {
    let (a, b, c): (Vec<u8>, Vec<u8>, Vec<u8>) = bcs::from_bytes(f).unwrap();
    [a, b, c].map(|x| BigInt::from_signed_bytes_be(&x))
}

fn form(a: &BigInt, b: &BigInt, c: &BigInt) -> Vec<u8> {
    bcs::to_bytes(&(a.to_signed_bytes_be(), b.to_signed_bytes_be(), c.to_signed_bytes_be())).unwrap()
}

fn raw(a: &[u8], b: &[u8], c: &[u8]) -> Vec<u8> {
    bcs::to_bytes(&(a.to_vec(), b.to_vec(), c.to_vec())).unwrap()
}

/// The same class: (a, b + 2ka, a k^2 + b k + c).
fn shifted(f: &[u8], k: i64) -> Vec<u8> {
    let [a, b, c] = parts(f);
    let k = BigInt::from(k);
    let b2 = &b + BigInt::from(2) * &k * &a;
    let c2 = &a * &k * &k + &b * &k + &c;
    form(&a, &b2, &c2)
}

/// Component `which` replaced by `x`.
fn with_part(f: &[u8], which: usize, x: BigInt) -> Vec<u8> {
    let mut p = parts(f);
    p[which] = x;
    form(&p[0], &p[1], &p[2])
}

/// Component `which` encoded with one redundant sign byte (same value).
fn padded(f: &[u8], which: usize) -> Vec<u8> {
    let p = parts(f);
    let mut enc: Vec<Vec<u8>> = p.iter().map(|x| x.to_signed_bytes_be()).collect();
    let pad = if p[which].sign() == num_bigint::Sign::Minus { 0xff } else { 0x00 };
    enc[which].insert(0, pad);
    raw(&enc[0], &enc[1], &enc[2])
}

fn dev(g: &mut Gen, group: &str, id: String, calls: Vec<Call>) {
    g.push_on(group, id, PV_MAX, DEVNET, calls);
}

fn gen_vdf(g: &mut Gen) {
    let grp = "v142_vdf";
    let input = unhex(TV_INPUT);
    let output = unhex(TV_OUTPUT);
    let proof = unhex(TV_PROOF);
    let out101 = unhex(TV_OUTPUT_101);
    let proof101 = unhex(TV_PROOF_101);
    let (iwg, owg, pwg) = (unhex(TV_INPUT_WG), unhex(TV_OUTPUT_WG), unhex(TV_PROOF_WG));

    // The gate: NOT_SUPPORTED (1) before any charge on mainnet and testnet.
    for (cn, ch) in CHAINS {
        for pv in [PV_MAX, 141] {
            g.push_on(grp, format!("gate/{cn}@{pv}/verify"), pv, ch, vec![verify_call(&input, &output, &proof, 100)]);
            g.push_on(grp, format!("gate/{cn}@{pv}/hash"), pv, ch, vec![hash_call(b"seed")]);
        }
    }

    // hash_to_input
    let mut msgs: Vec<(String, Vec<u8>)> = vec![
        ("empty".into(), vec![]),
        ("seed".into(), b"seed".to_vec()),
        ("other_seed".into(), b"other seed".to_vec()),
        ("e2e_seed".into(), unhex(TV_INPUT_SEED)),
        ("zeros_32".into(), vec![0; 32]),
        ("ff_64".into(), vec![0xff; 64]),
        ("long_10000".into(), vec![0x5a; 10_000]),
    ];
    for i in 0..48 {
        let n = [1usize, 7, 16, 31, 32, 33, 64, 100, 255, 256, 1000][i % 11];
        let mut m = vec![0u8; n];
        g.rng.fill_bytes(&mut m);
        msgs.push((format!("rand/{i}/{n}"), m));
    }
    for (name, m) in &msgs {
        dev(g, grp, format!("hash/{name}"), vec![hash_call(m)]);
    }
    for budget in [0u64, 99, 100, 101] {
        dev(g, grp, format!("hash/oog/{budget}"), vec![with_budget(hash_call(b"seed"), budget)]);
    }

    // verify: the framework test vectors
    let v = |i: &[u8], o: &[u8], p: &[u8], it: u64| vec![verify_call(i, o, p, it)];
    dev(g, grp, "verify/move/100".into(), v(&input, &output, &proof, 100));
    dev(g, grp, "verify/move/101_at_100".into(), v(&input, &out101, &proof101, 100));
    dev(g, grp, "verify/move/101".into(), v(&input, &out101, &proof101, 101));
    dev(g, grp, "verify/move/wrong_group".into(), v(&iwg, &owg, &pwg, 100));
    for it in [0u64, 1, 2, 99, 102, 1000, u64::MAX] {
        dev(g, grp, format!("verify/move/iterations/{it}"), v(&input, &output, &proof, it));
    }
    dev(g, grp, "verify/move/swap_output_proof".into(), v(&input, &proof, &output, 100));
    dev(g, grp, "verify/move/output_as_input".into(), v(&output, &output, &proof, 100));
    dev(g, grp, "verify/move/proof_101".into(), v(&input, &output, &proof101, 100));

    // Proofs made here.
    for (k, it) in [1u64, 2, 3, 5, 8, 16, 33, 64].into_iter().enumerate() {
        let mut seed = [0u8; 32];
        g.rng.fill_bytes(&mut seed);
        let x = QuadraticForm::hash_to_group_with_default_parameters(&seed, &DISCRIMINANT_3072).unwrap();
        let (y, pi) = DefaultVDF::new(DISCRIMINANT_3072.clone(), it).evaluate(&x).unwrap();
        let (xb, yb, pb) = (bcs::to_bytes(&x).unwrap(), bcs::to_bytes(&y).unwrap(), bcs::to_bytes(&pi).unwrap());
        dev(g, grp, format!("verify/gen/{k}/ok/{it}"), v(&xb, &yb, &pb, it));
        dev(g, grp, format!("verify/gen/{k}/it_plus_1"), v(&xb, &yb, &pb, it + 1));
        dev(g, grp, format!("verify/gen/{k}/it_minus_1"), v(&xb, &yb, &pb, it - 1));
        dev(g, grp, format!("verify/gen/{k}/output_is_input"), v(&xb, &xb, &pb, it));
        dev(g, grp, format!("verify/gen/{k}/with_move_proof"), v(&xb, &yb, &proof, it));
    }

    // Forms changed one component at a time (out of the group), equivalent forms (in the
    // group, not reduced), and redundant sign bytes (same values).
    let named = [("input", &input), ("output", &output), ("proof", &proof)];
    let place = |w: usize, f: Vec<u8>| -> [Vec<u8>; 3] {
        let mut t = [input.clone(), output.clone(), proof.clone()];
        t[w] = f;
        t
    };
    for (w, (wn, f)) in named.iter().enumerate() {
        for (pi, pn) in ["a", "b", "c"].iter().enumerate() {
            let x = parts(f)[pi].clone();
            for (cn, nx) in [("plus1", &x + 1), ("minus1", &x - 1), ("neg", -&x), ("zero", BigInt::from(0))] {
                let t = place(w, with_part(f, pi, nx));
                dev(g, grp, format!("verify/tamper/{wn}/{pn}/{cn}"), v(&t[0], &t[1], &t[2], 100));
            }
            let t = place(w, padded(f, pi));
            dev(g, grp, format!("verify/padded/{wn}/{pn}"), v(&t[0], &t[1], &t[2], 100));
        }
        for k in [-2i64, -1, 1, 3] {
            let t = place(w, shifted(f, k));
            dev(g, grp, format!("verify/equivalent/{wn}/{k}"), v(&t[0], &t[1], &t[2], 100));
        }
        // BCS errors in each position.
        let mut trailing = f.to_vec();
        trailing.push(0);
        let truncated = f[..f.len() - 1].to_vec();
        let mut long_len = vec![(f[0] & 0x7f) | 0x80, 0x00];
        long_len.extend_from_slice(&f[1..]);
        for (bn, bad) in [("abcd", vec![0xab, 0xcd]), ("empty", vec![]), ("trailing", trailing), ("truncated", truncated), ("two_vectors", f[..f.len() / 2].to_vec()), ("uleb_overlong", long_len)] {
            let t = place(w, bad);
            dev(g, grp, format!("verify/bcs/{wn}/{bn}"), v(&t[0], &t[1], &t[2], 100));
        }
        let t = place(w, raw(&[], &[], &[]));
        dev(g, grp, format!("verify/zero_parts/{wn}"), v(&t[0], &t[1], &t[2], 100));
    }
    let zero = bcs::to_bytes(&QuadraticForm::from_a_b_and_discriminant(BigInt::from(1), BigInt::from(1), &DISCRIMINANT_3072).unwrap()).unwrap();
    dev(g, grp, "verify/identity/all".into(), v(&zero, &zero, &zero, 100));
    dev(g, grp, "verify/identity/proof".into(), v(&input, &output, &zero, 100));
    dev(g, grp, "verify/identity/input".into(), v(&zero, &output, &proof, 100));
    for budget in [0u64, 1499, 1500, 1501] {
        dev(g, grp, format!("verify/oog/{budget}"), vec![with_budget(verify_call(&input, &output, &proof, 100), budget)]);
    }
    dev(g, grp, "verify/twice".into(), vec![verify_call(&input, &output, &proof, 100), verify_call(&input, &out101, &proof101, 101), hash_call(b"seed")]);
}

// ---- rangeproofs -------------------------------------------------------------------------------

fn bp_call(proof: &[u8], bits: u8, cs: &[Vec<u8>], dst: &[u8]) -> Call {
    call(2, "rangeproofs", "verify_bulletproofs_with_dst_ristretto255_internal", vec![], vec![bv(proof), b8(bits), bvv(cs), bv(dst)])
}

fn range_of(bits: u8) -> Range {
    match bits {
        8 => Range::Bits8,
        16 => Range::Bits16,
        32 => Range::Bits32,
        _ => Range::Bits64,
    }
}

/// fastcrypto takes only its `AllowedRng`s (StdRng, ThreadRng): a StdRng seeded from the
/// generator's ChaCha20 stream keeps the vectors reproducible.
fn std_rng(g: &mut Gen) -> rand::rngs::StdRng {
    let mut seed = [0u8; 32];
    g.rng.fill_bytes(&mut seed);
    <rand::rngs::StdRng as rand::SeedableRng>::from_seed(seed)
}

fn commit(g: &mut Gen, v: u64) -> (Vec<u8>, fastcrypto::pedersen::Blinding) {
    let (c, b) = PedersenCommitment::commit_u64(v, &mut std_rng(g));
    (c.0.to_byte_array().to_vec(), b)
}

/// A batch proof of `values` in `bits` over `dst`, with its commitments.
pub(crate) fn prove(g: &mut Gen, bits: u8, values: &[u64], dst: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut cs = Vec::new();
    let mut bl = Vec::new();
    for &v in values {
        let (c, b) = commit(g, v);
        cs.push(c);
        bl.push(b);
    }
    let p = RangeProof::prove_batch(values, &bl, &range_of(bits), dst, &mut std_rng(g)).unwrap();
    (p.to_bytes(), cs)
}

pub(crate) fn rand_values(g: &mut Gen, bits: u8, n: usize) -> Vec<u64> {
    (0..n).map(|_| if bits == 64 { g.rng.r#gen::<u64>() } else { g.rng.gen_range(0..(1u64 << bits)) }).collect()
}

fn gen_rangeproofs(g: &mut Gen) {
    let grp = "v142_rangeproofs";
    let dst = b"test".to_vec();
    let vals = rand_values(g, 8, 8);
    let (p8, c8) = prove(g, 8, &vals, &dst);

    // Gates by chain and version: on at devnet from 122, testnet from 127, never on mainnet;
    // the costs change at 127 and 128, max_bulletproofs_total_bits (default 512) at 128.
    for (cn, ch) in CHAINS {
        for pv in [PV_MAX, 141, 128, 127, 126, 122, 121] {
            g.push_on(grp, format!("gate/{cn}@{pv}"), pv, ch, vec![bp_call(&p8, 8, &c8, &dst)]);
        }
    }
    let v64 = rand_values(g, 64, 16);
    let (p1024, c1024) = prove(g, 64, &v64, &dst);
    for pv in [PV_MAX, 128, 127, 122] {
        g.push_on(grp, format!("max_total_bits/16x64@{pv}"), pv, DEVNET, vec![bp_call(&p1024, 64, &c1024, &dst)]);
        g.push_on(grp, format!("max_total_bits/8x64_as_16@{pv}"), pv, DEVNET, vec![bp_call(&p8, 64, &c8, &dst)]);
    }

    // Every range and batch size within 1024 bits.
    let mut kept: Vec<(u8, Vec<u8>, Vec<Vec<u8>>)> = Vec::new();
    for bits in [8u8, 16, 32, 64] {
        for n in [1usize, 2, 4, 8, 16] {
            if bits as usize * n > 1024 {
                continue;
            }
            let vals = rand_values(g, bits, n);
            let (p, cs) = prove(g, bits, &vals, &dst);
            dev(g, grp, format!("valid/{bits}x{n}"), vec![bp_call(&p, bits, &cs, &dst)]);
            // The same proof checked for another range: verifies false or fails the batch size.
            for other in [8u8, 16, 32, 64] {
                if other != bits {
                    dev(g, grp, format!("wrong_bits/{bits}x{n}/as_{other}"), vec![bp_call(&p, other, &cs, &dst)]);
                }
            }
            dev(g, grp, format!("wrong_dst/{bits}x{n}"), vec![bp_call(&p, bits, &cs, b"tesu")]);
            if n > 1 {
                let mut sw = cs.clone();
                sw.swap(0, 1);
                dev(g, grp, format!("swapped/{bits}x{n}"), vec![bp_call(&p, bits, &sw, &dst)]);
            }
            let mut other_c = cs.clone();
            other_c[0] = commit(g, 1).0;
            dev(g, grp, format!("other_commitment/{bits}x{n}"), vec![bp_call(&p, bits, &other_c, &dst)]);
            let mut ident = cs.clone();
            ident[0] = vec![0; 32];
            dev(g, grp, format!("identity_commitment/{bits}x{n}"), vec![bp_call(&p, bits, &ident, &dst)]);
            kept.push((bits, p, cs));
        }
    }
    // Edge values and dst strings.
    for (bits, n, v) in [(8u8, 2usize, 0u64), (8, 2, 255), (64, 4, 0), (64, 4, u64::MAX), (16, 8, 65535), (32, 1, u32::MAX as u64)] {
        let vals = vec![v; n];
        let (p, cs) = prove(g, bits, &vals, &dst);
        dev(g, grp, format!("edge/{bits}x{n}/{v}"), vec![bp_call(&p, bits, &cs, &dst)]);
    }
    for (dn, d) in [("empty", vec![]), ("one", vec![0x61]), ("64", vec![0x42; 64]), ("1000", vec![0x17; 1000])] {
        let vals = rand_values(g, 32, 2);
        let (p, cs) = prove(g, 32, &vals, &d);
        dev(g, grp, format!("dst/{dn}"), vec![bp_call(&p, 32, &cs, &d)]);
        dev(g, grp, format!("dst/{dn}/checked_with_test"), vec![bp_call(&p, 32, &cs, &dst)]);
    }

    // Every 32-byte chunk of two proofs: a flipped low bit, all 0xff, all zero.
    for (bits, p, cs) in kept.iter().filter(|(b, _, cs)| (*b == 32 && cs.len() == 4) || (*b == 8 && cs.len() == 1)) {
        let n = cs.len();
        for i in 0..p.len() / 32 {
            for (mn, m) in [("flip", 0u8), ("ff", 1), ("zero", 2)] {
                let mut q = p.clone();
                match m {
                    0 => q[32 * i] ^= 1,
                    1 => q[32 * i..32 * i + 32].fill(0xff),
                    _ => q[32 * i..32 * i + 32].fill(0),
                }
                dev(g, grp, format!("tamper/{bits}x{n}/chunk{i}/{mn}"), vec![bp_call(&q, *bits, cs, &dst)]);
            }
        }
        let mut long = p.clone();
        long.extend_from_slice(&[0; 32]);
        let mut long64 = p.clone();
        long64.extend_from_slice(&[0; 64]);
        for (ln, q) in [("minus32", p[..p.len() - 32].to_vec()), ("minus64", p[..p.len() - 64].to_vec()), ("minus1", p[..p.len() - 1].to_vec()), ("plus32", long), ("plus64", long64)] {
            dev(g, grp, format!("length/{bits}x{n}/{ln}"), vec![bp_call(&q, *bits, cs, &dst)]);
        }
    }
    for (ln, len) in [("empty", 0usize), ("7x32", 224), ("9x32", 288), ("928", 928), ("929", 929), ("960", 960), ("4096", 4096)] {
        dev(g, grp, format!("length/zeros/{ln}"), vec![bp_call(&vec![0; len], 8, &c8, &dst)]);
    }

    // Ranges, batch sizes and commitments the native rejects, in its order.
    for bits in [0u8, 1, 7, 9, 12, 63, 65, 128, 255] {
        dev(g, grp, format!("bad_range/{bits}"), vec![bp_call(&p8, bits, &c8, &dst)]);
        dev(g, grp, format!("bad_range_and_proof/{bits}"), vec![bp_call(&[1, 2, 3], bits, &c8, &dst)]);
    }
    for n in [0usize, 3, 5, 6, 7, 9, 32] {
        let cs: Vec<Vec<u8>> = (0..n).map(|i| c8[i % c8.len()].clone()).collect();
        dev(g, grp, format!("batch/{n}x8"), vec![bp_call(&p8, 8, &cs, &dst)]);
    }
    let many: Vec<Vec<u8>> = (0..64).map(|i| c8[i % 8].clone()).collect();
    dev(g, grp, "batch/64x32".into(), vec![bp_call(&p8, 32, &many, &dst)]);
    dev(g, grp, "batch/128x8".into(), vec![bp_call(&p8, 8, &[many.clone(), many.clone()].concat(), &dst)]);
    for (cn, c) in [("len31", vec![1u8; 31]), ("len33", vec![1u8; 33]), ("empty", vec![]), ("not_point", vec![0xff; 32]), ("non_canonical", {
        let mut x = vec![0xffu8; 32];
        x[31] = 0x7f;
        x[0] = 0xed;
        x
    })] {
        let mut cs = c8.clone();
        cs[3] = c;
        dev(g, grp, format!("commitment/{cn}"), vec![bp_call(&p8, 8, &cs, &dst)]);
    }

    // Gas: base 23866, per bit and commitment 621 at 142 (devnet).
    let full = 23866u64 + 621 * 64;
    for budget in [0u64, 23865, 23866, 23867, full - 1, full] {
        dev(g, grp, format!("oog/{budget}"), vec![with_budget(bp_call(&p8, 8, &c8, &dst), budget)]);
    }
    dev(g, grp, "sequence".into(), vec![bp_call(&p8, 8, &c8, &dst), bp_call(&p1024, 64, &c1024, &dst), bp_call(&p8, 7, &c8, &dst)]);
}
