//! `core/vectors/agility.json` (ADR 0013 §4.7 rule 6): the `device_caps` op (0x1C), op v2 with an
//! Ed25519 signature block, and a device record with algorithm-tagged and unknown keys. Every
//! value is deterministic (fixed keys, Ed25519 is deterministic).

use keylet_cbor::Value;
use keylet_crypto::{AlgKey, DeviceKeys, KeyAlg, SigAlg, agility::block_message};
use keylet_sync::op::{SIG_CONTEXT_V2, sign_op, sign_op_v2, signing_message, split_signed};
use keylet_sync::{DeviceRecord, Hlc, Op, OpBody, OpSig, RecordExt};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn keys() -> DeviceKeys {
    let b: Vec<u8> = (0u8..96).collect();
    DeviceKeys::from_secret_bytes(&b.try_into().unwrap())
}

fn caps_op() -> Op {
    Op {
        vault_id: [0x07; 16],
        epoch: 0,
        device_id: [0x11; 16],
        seq: 2,
        hlc: Hlc(0x0000_0190_0000_0001),
        body: OpBody::DeviceCaps {
            protocol: 2,
            suites: vec![0x01],
            algs: vec![0x01],
            unknown: vec![],
        },
    }
}

fn record() -> DeviceRecord {
    let k = keys();
    DeviceRecord {
        device_id: [0x11; 16],
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
        npk: k.npk(),
        kdf: Value::Map(vec![]),
        meta: vec![],
        ext: RecordExt {
            keys: vec![
                AlgKey::new(KeyAlg::Ed25519, &k.npk()).unwrap(),
                AlgKey::parse(&[0x7e, 0xaa, 0xbb]).unwrap(),
            ],
            unknown: vec![(Value::Int(9), Value::Text("newer".into()))],
        },
    }
}

fn vectors_json() -> String {
    let k = keys();
    let op = caps_op();
    let body = op.body.encode();
    let v1 = sign_op(&k, &op);
    let v2 = sign_op_v2(&k, &op);
    let op_v2 = op.encode_v(2);
    let msg_v2 = block_message(SIG_CONTEXT_V2, SigAlg::Ed25519, &op_v2);
    let rec = record().encode();
    format!(
        concat!(
            "{{\n",
            "  \"description\": \"ADR 0013 Phase 2 (CRYPTO section 6.3, 6.4). Device key: DeviceKeys from the 96 bytes 00..5f. ",
            "caps_body = device_caps (kind 0x1C) body {{0: protocol, 1: [suite], 2: [alg]}}; ",
            "op_v1 / signed_op_v1 = the op with v = 1 and Op_bytes || Ed25519(\\\"keylet/v1/op-sig\\\" || SHA-256(Op_bytes)); ",
            "op_v2 = the same op with v = 2; sig_message_v2 = \\\"keylet/v2/op-sig\\\" || alg (0x01) || SHA-256(op_v2); ",
            "signed_op_v2 = op_v2 || 0x01 || Ed25519(sig_message_v2). ",
            "device_record = keys 0-5, key 7 = [alg || key] (0x01 Ed25519 = the NPK here, and an unknown alg 0x7e kept opaque), ",
            "key 9 = an unknown key kept unchanged.\",\n",
            "  \"dpk\": \"{}\",\n",
            "  \"caps_body\": \"{}\",\n",
            "  \"op_v1\": \"{}\",\n",
            "  \"sig_message_v1\": \"{}\",\n",
            "  \"signed_op_v1\": \"{}\",\n",
            "  \"op_v2\": \"{}\",\n",
            "  \"sig_message_v2\": \"{}\",\n",
            "  \"signed_op_v2\": \"{}\",\n",
            "  \"device_record\": \"{}\"\n",
            "}}\n"
        ),
        hex(&k.dpk()),
        hex(&body),
        hex(&op.encode()),
        hex(&signing_message(&op.encode())),
        hex(&v1),
        hex(&op_v2),
        hex(&msg_v2),
        hex(&v2),
        hex(&rec),
    )
}

fn vector_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/agility.json")
}

#[test]
#[ignore = "regenerates core/vectors/agility.json"]
fn generate_vectors() {
    std::fs::write(vector_path(), vectors_json()).unwrap();
}

#[test]
fn checked_in_vectors_match() {
    let on_disk = std::fs::read_to_string(vector_path()).unwrap();
    assert_eq!(
        on_disk,
        vectors_json(),
        "run the ignored generate_vectors test and review the diff"
    );
}

#[test]
fn vectors_round_trip() {
    let k = keys();
    let op = caps_op();
    for signed in [sign_op(&k, &op), sign_op_v2(&k, &op)] {
        let (bytes, sig) = split_signed(&signed).unwrap();
        assert_eq!(Op::decode(bytes).unwrap(), op);
        match sig {
            OpSig::V1(_) => assert_eq!(bytes, op.encode().as_slice()),
            OpSig::V2(b) => assert_eq!(b.alg(), SigAlg::Ed25519),
        }
    }
    assert_eq!(DeviceRecord::decode(&record().encode()).unwrap(), record());
}
