use std::str::FromStr;

use move_core_types::language_storage::{StructTag, TypeTag};
use prost::Message;
use sui_consistent_store::Encode;
use sui_rpc::proto::sui::rpc::v2 as pb;
use sui_types::base_types::{ObjectID, SuiAddress};
use sui_types::storage::{
    DynamicFieldKey, NameTypePattern, ObjectByTypeKey, OwnedObjectKey, OwnedObjectOwner,
    StructTypePattern,
};

use crate::ledger_history::cursor::proto::sui::rpc::cursor::v1 as grpc;
use crate::schema::object_by_owner::OwnerKind;
use cursor::{StateCursor, StateCursorKey};

fn esc(s: &str) -> String {
    hex::encode(s.as_bytes())
}

fn id(b: u8) -> ObjectID {
    ObjectID::from_single_byte(b)
}

fn tag(s: &str) -> StructTag {
    sui_types::parse_sui_struct_tag(s).unwrap()
}

fn struct_pattern(p: &StructTypePattern) -> String {
    match p {
        StructTypePattern::Package(a) => format!("package:{}", hex::encode(a.as_ref() as &[u8])),
        StructTypePattern::Module { package, module } => {
            format!("module:{}:{module}", hex::encode(package.as_ref() as &[u8]))
        }
        StructTypePattern::Type(t) => format!("type:{}", hex::encode(bcs::to_bytes(t).unwrap())),
    }
}

fn line<E: std::fmt::Display>(kind: &str, input: &str, r: std::result::Result<String, E>) {
    match r {
        Ok(v) => println!("{kind}\t{}\tok\t{v}", esc(input)),
        Err(e) => println!("{kind}\t{}\terr\t{}", esc(input), esc(&e.to_string())),
    }
}

const TEXTS: &[&str] = &[
    "", " ", "sui", "std", "deepbook", "sui_system", "bridge", "foo", "0x2", "2", "0x", "0xg", "0x2_0", "1_0",
    "0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "115792089237316195423570985008687907853269984665640564039457584007913129639936",
    "115792089237316195423570985008687907853269984665640564039457584007913129639935",
    "1157920892373161954235709850086879078532699846656405640394575840079131296399355",
    "0x2::", "0x2::kiosk", "sui::kiosk", "foo::kiosk", "0x2::1", "0x2::_", "0x2::_a", "0x2:kiosk", "0x2::kiosk<u8>",
    " 0x2 :: kiosk ", "0x2 kiosk", "0x2::kiosk::", "0x2::kiosk::Kiosk", "sui::kiosk::Kiosk", "foo::kiosk::Kiosk",
    "0x2::coin::Coin<0x2::sui::SUI>", "0x2::coin::Coin<sui::sui::SUI>", "0x2::coin::Coin<foo::sui::SUI>",
    "foo::coin::Coin<bar::sui::SUI>", "0x2::coin::Coin<>", "0x2::coin::Coin<u8,>", "0x2::coin::Coin<u8,,>",
    "0x2::coin::Coin<u8", "0x2::coin::Coin<u8 u8>", "0x2::coin::Coin<0x2::sui::SUI>>", "0x2::coin::Coin u8",
    "0x2::coin::Coin<vector<u8>, address, signer, bool, u16, u32, u64, u128, u256>", "0x2::coin::Coin<vector u8>",
    "0x2::a::B::c", "u8", "u64", "u64::x", "u8::a::B", "vector", "vector<u8>", "vector<u8", "vector<vector<0x2::a::B>>", "address", "signer",
    "not a type", "bool::x::Y", "::", "::a", "<", ">", ",", "$", "0x2::a::$", "true", "truex", "false", "5u8", "0x2u64", "0xau8",
    "@", "{", "}", "[", "]", "(", ")", ":", "b\"ab\"", "b\"a", "b\"a\\\"", "b\"\u{e9}\"", "x\"ab\"", "x\"a\"", "x\"ag\"", "x\"a", "\"ab\"", "\"a", "\"a\\b\"",
    "_", "_a", "\u{e9}", "0x2\u{e9}", "a b", "0x2 0x3", "\t0x2\n", "\u{b}0x2", "0x2::\u{e9}::A", "2::sui::SUI", "0x2<u8>", "sui<", "0x2::a<u8>::B",
    "0x0000000000000000000000000000000000000000000000000000000000000002::sui::SUI",
    "0x00000000000000000000000000000000000000000000000000000000000000002::sui::SUI",
];

fn long_texts() -> Vec<String> {
    let nest = |n: usize| format!("{}u8{}", "vector<".repeat(n), ">".repeat(n));
    vec![
        nest(128),
        nest(129),
        format!("0x2::a::B<{}>", vec!["u8"; 255].join(",")),
        format!("0x2::a::B<{}>", vec!["u8"; 256].join(",")),
        format!("0x2::{}::B", "m".repeat(300)),
        "x".repeat(300),
    ]
}

fn object_filter(terms: &[&[(bool, &str)]]) -> pb::ObjectFilter {
    let mut f = pb::ObjectFilter::default();
    for term in terms {
        let mut t = pb::ObjectTerm::default();
        for (negated, text) in *term {
            let mut l = pb::ObjectLiteral::default();
            l.negated = *negated;
            match *text {
                "!unset" => {}
                "!notype" => {
                    l.predicate = Some(pb::object_literal::Predicate::ObjectType(Default::default()))
                }
                text => {
                    let mut p = pb::ObjectTypeFilter::default();
                    p.object_type = Some(text.to_owned());
                    l.predicate = Some(pb::object_literal::Predicate::ObjectType(p));
                }
            }
            t.literals.push(l);
        }
        f.terms.push(t);
    }
    f
}

fn field_filter(terms: &[&[(bool, &str)]]) -> pb::DynamicFieldFilter {
    let mut f = pb::DynamicFieldFilter::default();
    for term in terms {
        let mut t = pb::DynamicFieldTerm::default();
        for (negated, text) in *term {
            let mut l = pb::DynamicFieldLiteral::default();
            l.negated = *negated;
            match *text {
                "!unset" => {}
                "!dof" => {
                    l.predicate = Some(pb::dynamic_field_literal::Predicate::DynamicObjectField(
                        Default::default(),
                    ))
                }
                "!notype" => {
                    l.predicate =
                        Some(pb::dynamic_field_literal::Predicate::NameType(Default::default()))
                }
                text => {
                    let mut p = pb::DynamicFieldNameTypeFilter::default();
                    p.name_type = Some(text.to_owned());
                    l.predicate = Some(pb::dynamic_field_literal::Predicate::NameType(p));
                }
            }
            t.literals.push(l);
        }
        f.terms.push(t);
    }
    f
}

/// The first violation's field, its description and the reason, from the status details.
fn violation(e: crate::RpcError) -> String {
    let st = e.into_status_proto();
    let mut out = format!("{}\t{}", st.code, hex::encode(st.encode_to_vec()));
    out.push('\t');
    out.push_str(&esc(&st.message));
    out
}

/// `[start, end)` pairs in hex from the Debug text of the private ranges.
fn ranges(r: &key_ranges::KeyRanges) -> String {
    let text = format!("{r:?}");
    let mut out = Vec::new();
    for part in text.split("KeyRange { start: ").skip(1) {
        let nums = |s: &str| -> String {
            s.trim_matches(|c| c == '[' || c == ']')
                .split(", ")
                .filter(|x| !x.is_empty())
                .map(|x| format!("{:02x}", x.parse::<u8>().unwrap()))
                .collect()
        };
        let (start, rest) = part.split_once(", end: ").unwrap();
        let end = if rest.starts_with("None") {
            "-".to_owned()
        } else {
            let body = &rest[5..rest.find(')').unwrap()];
            nums(body)
        };
        out.push(format!("{}:{}", nums(start), end));
    }
    out.join(",")
}

fn cursors() {
    let coin = tag("0x2::coin::Coin<0x2::sui::SUI>");
    let sui = tag("0x2::sui::SUI");
    let owned = |balance| OwnedObjectKey {
        object_type: coin.clone(),
        balance,
        object_id: id(7),
    };
    let keys: Vec<(&str, StateCursorKey)> = vec![
        ("balances", StateCursorKey::Balances { owner: SuiAddress::from(id(1)), coin_type: sui.clone() }),
        ("owned-address", StateCursorKey::OwnedObjects { owner: OwnedObjectOwner::Address(SuiAddress::from(id(1))), key: owned(Some(300)) }),
        ("owned-address-zero", StateCursorKey::OwnedObjects { owner: OwnedObjectOwner::Address(SuiAddress::from(id(1))), key: owned(Some(0)) }),
        ("owned-object", StateCursorKey::OwnedObjects { owner: OwnedObjectOwner::Object(id(2)), key: owned(None) }),
        ("owned-shared", StateCursorKey::OwnedObjects { owner: OwnedObjectOwner::Shared, key: owned(None) }),
        ("owned-immutable", StateCursorKey::OwnedObjects { owner: OwnedObjectOwner::Immutable, key: owned(None) }),
        ("fields", StateCursorKey::DynamicFields { key: DynamicFieldKey { parent: id(3), field_id: id(7), object_type: coin.clone(), balance: Some(5) } }),
        ("objects", StateCursorKey::Objects { key: ObjectByTypeKey { object_type: coin.clone(), object_id: id(7) } }),
        ("objects-by-owner", StateCursorKey::ObjectsByOwner { owner: OwnedObjectOwner::Object(id(2)), key: owned(Some(9)) }),
    ];
    for (name, key) in keys {
        for checkpoint in [0u64, 300] {
            let c = StateCursor { checkpoint, key: key.clone() };
            println!("cursor\t{name}\t{checkpoint}\t{}", hex::encode(c.encode()));
        }
    }

    // refusals of `StateCursor::decode`
    let full = grpc::StatePosition {
        checkpoint: Some(5),
        listing: grpc::StateListing::OwnedObjects as i32,
        owner_kind: grpc::StateOwnerKind::Address as i32,
        owner: Some(id(1).to_vec()),
        move_type: Some(bcs::to_bytes(&coin).unwrap()),
        balance: Some(1),
        object_id: Some(id(7).to_vec()),
    };
    let token = |s: &grpc::StatePosition| {
        grpc::CursorToken {
            kind: grpc::CursorKind::Item as i32,
            public_position: None,
            position: Some(grpc::cursor_token::Position::State(s.clone())),
        }
        .encode_to_vec()
    };
    let mut bad: Vec<(String, Vec<u8>)> = vec![
        ("ok".into(), token(&full)),
        ("empty".into(), vec![]),
        ("garbage".into(), vec![0xff, 0xff]),
        ("long".into(), vec![0; 64 * 1024 + 1]),
        // page tokens of vectors/index/errors.bin (tools/truth/indexes/errors.py)
        ("owned-page".into(), vec![1, 2]),
        ("fields-page".into(), vec![0; 10]),
        ("balances-page".into(), vec![1]),
        ("balances-page-32".into(), vec![0x5e; 32]),
    ];
    let mut kind = grpc::CursorToken::decode(token(&full).as_slice()).unwrap();
    kind.kind = grpc::CursorKind::Boundary as i32;
    bad.push(("boundary".into(), kind.encode_to_vec()));
    kind.kind = grpc::CursorKind::Item as i32;
    kind.public_position = Some(Default::default());
    bad.push(("public".into(), kind.encode_to_vec()));
    kind.public_position = None;
    kind.position = Some(grpc::cursor_token::Position::Checkpoints(grpc::CheckpointsPosition { checkpoint: Some(1) }));
    bad.push(("checkpoints".into(), kind.encode_to_vec()));
    let mut edit = |name: &str, f: &dyn Fn(&mut grpc::StatePosition)| {
        let mut s = full.clone();
        f(&mut s);
        bad.push((name.to_owned(), token(&s)));
    };
    edit("no-checkpoint", &|s| s.checkpoint = None);
    edit("no-type", &|s| s.move_type = None);
    edit("bad-type", &|s| s.move_type = Some(vec![1, 2, 3]));
    edit("trailing-type", &|s| s.move_type.as_mut().unwrap().push(0));
    edit("bad-ident", &|s| {
        let mut t = vec![0u8; 32];
        t.extend_from_slice(&[1, b'-', 1, b'B', 0]);
        s.move_type = Some(t);
    });
    edit("no-checkpoint-no-type", &|s| { s.checkpoint = None; s.move_type = None; });
    edit("listing-0", &|s| s.listing = 0);
    edit("listing-9", &|s| s.listing = 9);
    edit("kind-0", &|s| s.owner_kind = 0);
    edit("kind-9", &|s| s.owner_kind = 9);
    edit("no-owner", &|s| s.owner = None);
    edit("no-owner-object", &|s| { s.owner_kind = 2; s.owner = None; });
    edit("short-owner", &|s| s.owner = Some(vec![1]));
    edit("short-owner-object", &|s| { s.owner_kind = 2; s.owner = Some(vec![1]); });
    edit("shared-owner", &|s| s.owner_kind = 3);
    edit("immutable-owner", &|s| s.owner_kind = 4);
    edit("no-id", &|s| s.object_id = None);
    edit("short-id", &|s| s.object_id = Some(vec![1]));
    edit("balances-kind", &|s| s.listing = 1);
    edit("balances-no-owner", &|s| { s.listing = 1; s.owner_kind = 0; s.owner = None; s.balance = None; s.object_id = None; });
    edit("fields-kind", &|s| s.listing = 3);
    edit("fields-no-owner", &|s| { s.listing = 3; s.owner_kind = 0; s.owner = None; });
    edit("objects-no-id", &|s| { s.listing = 4; s.object_id = None; });
    edit("objects-owner", &|s| { s.listing = 4; s.owner_kind = 0; });
    edit("objects-kind-9", &|s| { s.listing = 4; s.owner_kind = 9; });
    for (name, b) in bad {
        let shown = if b.len() > 4096 { format!("len:{}", b.len()) } else { hex::encode(&b) };
        match StateCursor::decode("options.after", &b) {
            Ok(_) => println!("decode\t{name}\t{shown}\tok"),
            Err(e) => println!("decode\t{name}\t{shown}\t{}", violation(e)),
        }
    }
}

fn filters() {
    let t33: Vec<(bool, &str)> = vec![(false, "0x2"); 33];
    let t32: Vec<(bool, &str)> = vec![(true, "0x2::coin"); 32];
    let long = "x".repeat(300);
    let long_mod = format!("0x2::{}::", "\u{e9}".repeat(200));
    let objects: Vec<(&str, pb::ObjectFilter)> = vec![
        ("none", object_filter(&[])),
        ("empty-term", object_filter(&[&[(false, "0x2")], &[]])),
        ("too-many", object_filter(&[&t33])),
        ("32", object_filter(&[&t32])),
        ("unset", object_filter(&[&[(false, "!unset")]])),
        ("notype", object_filter(&[&[(false, "!notype")]])),
        ("bad", object_filter(&[&[(false, "0x2::a::B::c")]])),
        ("bad-ident", object_filter(&[&[(false, "0x2::a::")]])),
        ("long", object_filter(&[&[(false, &long)]])),
        ("long-utf8", object_filter(&[&[(false, &long_mod)]])),
        ("coin", object_filter(&[&[(false, "0x2::coin::Coin")]])),
        ("coin-sui", object_filter(&[&[(false, "0x2::coin::Coin<0x2::sui::SUI>")]])),
        ("not-coin-not-suins", object_filter(&[&[(true, "0x2::coin::Coin"), (true, "0xd22b::suins_registration")]])),
        ("mixed", object_filter(&[&[(false, "0x2"), (true, "0x2::kiosk")], &[(false, "0x2::kiosk::Kiosk")], &[(true, "0xabc")]])),
        ("all-ff", object_filter(&[&[(false, "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")]])),
        ("contradiction", object_filter(&[&[(false, "0x2"), (true, "0x2")]])),
    ];
    for (name, f) in objects {
        let body = hex::encode(f.encode_to_vec());
        match filter::owned_object_filter(&f) {
            Err(e) => println!("ofilter\t{name}\t{body}\terr\t{}", violation(e)),
            Ok(f) => {
                for (k, kind) in [
                    ("address", OwnerKind::AddressOwner(SuiAddress::from(id(0x10)))),
                    ("object", OwnerKind::ObjectOwner(SuiAddress::from(id(0x10)))),
                ] {
                    let r = key_ranges::owned_object_ranges(kind, Some(&f)).unwrap();
                    println!("ofilter\t{name}\t{body}\tok\t{k}\t{}", ranges(&r));
                }
            }
        }
    }
    let fields: Vec<(&str, pb::DynamicFieldFilter)> = vec![
        ("none", field_filter(&[])),
        ("empty-term", field_filter(&[&[]])),
        ("too-many", field_filter(&[&t33])),
        ("unset", field_filter(&[&[(false, "!unset")]])),
        ("notype", field_filter(&[&[(false, "!notype")]])),
        ("bad", field_filter(&[&[(false, "u64::x")]])),
        ("item", field_filter(&[&[(false, "0x2::kiosk::Item")]])),
        ("framework", field_filter(&[&[(false, "0x2")]])),
        ("dof-module", field_filter(&[&[(false, "0x2::dynamic_object_field")]])),
        ("not-framework", field_filter(&[&[(true, "0x2")]])),
        ("u64", field_filter(&[&[(false, "u64")]])),
        ("vec", field_filter(&[&[(false, "vector<u8>")]])),
        ("key", field_filter(&[&[(false, "0xabc::m::Key")]])),
        ("key-u8", field_filter(&[&[(false, "0xabc::m::Key<u8>")]])),
        ("dof-not-kiosk", field_filter(&[&[(false, "!dof"), (true, "0x2::kiosk")]])),
        ("inline-or-item", field_filter(&[&[(true, "!dof")], &[(false, "0x2::kiosk::Item")]])),
    ];
    for (name, f) in fields {
        let body = hex::encode(f.encode_to_vec());
        match filter::dynamic_field_filter(&f) {
            Err(e) => println!("ffilter\t{name}\t{body}\terr\t{}", violation(e)),
            Ok(f) => {
                let r = key_ranges::dynamic_field_ranges(OwnerKind::ObjectOwner(SuiAddress::from(id(0x10))), Some(&f)).unwrap();
                println!("ffilter\t{name}\t{body}\tok\tobject\t{}", ranges(&r));
            }
        }
    }
}

pub fn run() {
    let mut texts: Vec<String> = TEXTS.iter().map(|s| s.to_string()).collect();
    texts.extend(long_texts());
    for t in &texts {
        line("address", t, sui_types::parse_sui_address(t).map(|a| hex::encode(a.to_vec())));
        line("module", t, sui_types::parse_sui_module_id(t).map(|m| format!("{}:{}", hex::encode(m.address().as_ref() as &[u8]), m.name())));
        line("struct", t, sui_types::parse_sui_struct_tag(t).map(|s| hex::encode(bcs::to_bytes(&s).unwrap())));
        line("type", t, sui_types::parse_sui_type_tag(t).map(|s| hex::encode(bcs::to_bytes(&s).unwrap())));
        line("pattern", t, StructTypePattern::from_str(t).map(|p| struct_pattern(&p)));
        line("name", t, NameTypePattern::from_str(t).map(|p| match p {
            NameTypePattern::Struct(p) => struct_pattern(&p),
            NameTypePattern::Exact(t) => format!("exact:{}", hex::encode(bcs::to_bytes(&t).unwrap())),
        }));
    }
    cursors();
    filters();
}
