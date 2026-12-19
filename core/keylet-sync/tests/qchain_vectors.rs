//! `core/vectors/qchain.json` (ADR 0013 clean cutover, step 3a): the q-chain formats with fixed
//! keys and the **deterministic** variants of ML-DSA (`rnd = 0`) and SLH-DSA (`opt_rand =
//! PK.seed`), so the file is reproducible. Real signatures are hedged; a verifier accepts both.
//! Covers `DPK_pq` from ξ, APKq from ASKq, a `q_genesis` (body, `chain_id`, both blocks), an
//! enrolment and a `kit_set` as op v3, the invite binding (`ctx_aad`, IWK from a fixed MKey, the
//! inner Envelope 0x0C with a fixed nonce, the Sealed plaintext layout) and a segment v3 plain
//! form with its block.

use keylet_cbor::Value;
use keylet_crypto::agility::{
    block_message, sig_label, sign_admin_hybrid_deterministic, sign_device_hybrid_deterministic,
    verify_block_pq,
};
use keylet_crypto::{
    AdminKeyQ, DeviceKeys, DevicePqKey, KdfClass, Kind, MKey, PolicyState, SigAlg, SigBlock,
    SigObject, VaultId, XWingKeyPair, aad, iwk_bytes, seal_with_nonce,
};
use keylet_sync::Hlc;
use keylet_sync::qchain::{
    GenesisBody, Invitee, QGenesis, QKeys, QOp, SnapshotRef, kind, verify_enrolment, verify_kit_set,
};

const V: VaultId = [0x07; 16];
const A: [u8; 16] = [0x11; 16];
const B: [u8; 16] = [0x22; 16];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pat<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

/// Device A: the 128-byte blob 00..7f (DSK ‖ DKSK ‖ NSK ‖ ξ); device B: 80..ff.
fn dev(start: u8) -> (DeviceKeys, DevicePqKey) {
    let blob: [u8; 128] = pat(start);
    keylet_crypto::pq::split_pq_blob(&blob)
}

fn fresh(start: u8) -> XWingKeyPair {
    XWingKeyPair::from_seed(&pat(start))
}

fn ask() -> AdminKeyQ {
    AdminKeyQ::from_bytes(&pat(0x40), &V)
}

fn row(id: [u8; 16], k: &DeviceKeys) -> Invitee {
    Invitee {
        device_id: id,
        dpk: k.dpk(),
        dkpk: k.dkpk().as_bytes().to_vec(),
    }
}

fn body() -> GenesisBody {
    let ((ka, pa), (kb, _)) = (dev(0x00), dev(0x80));
    GenesisBody {
        vault_id: V,
        hlc: Hlc(0x0000_0190_0000_0001),
        author: A,
        apk_q: ask().public(),
        author_keys: QKeys::new(&pa, fresh(0xA0).public()),
        invitees: vec![row(A, &ka), row(B, &kb)],
        snapshot: SnapshotRef {
            len: 4096,
            hash: pat(0x60),
        },
        removals: vec![],
    }
}

struct Signed {
    op: Vec<u8>,
    unsigned_body: Vec<u8>,
    admin_content: Vec<u8>,
    admin_block: Vec<u8>,
    block: Vec<u8>,
}

/// An admin-signed q-op built by hand with the deterministic variants, as `qchain` builds it.
fn admin_op(
    chain_id: [u8; 32],
    author: [u8; 16],
    k: &(DeviceKeys, DevicePqKey),
    op_kind: u8,
    unsigned: Vec<(Value, Value)>,
    admin_key: i128,
) -> Signed {
    let mut op = QOp {
        chain_id,
        epoch: 0,
        device_id: author,
        seq: 1,
        hlc: Hlc(0x0000_0190_0000_0002),
        kind: op_kind,
        body: vec![],
    };
    let unsigned_body = keylet_cbor::encode(&Value::Map(unsigned.clone()));
    let admin_content = op.admin_content(unsigned_body.clone());
    let admin =
        sign_admin_hybrid_deterministic(sig_label::ADMIN, &admin_content, &ask()).to_bytes();
    let mut full = unsigned;
    full.push((Value::Int(admin_key), Value::Bytes(admin.clone())));
    op.body = keylet_cbor::encode(&Value::Map(full));
    let ob = op.encode();
    let block = sign_device_hybrid_deterministic(sig_label::OP, &ob, &k.0, &k.1).to_bytes();
    Signed {
        op: ob,
        unsigned_body,
        admin_content,
        admin_block: admin,
        block,
    }
}

fn genesis_wire(body_bytes: &[u8], admin: &[u8], author: &[u8]) -> Vec<u8> {
    keylet_cbor::encode(&Value::Map(vec![
        (Value::Int(0), Value::Bytes(body_bytes.to_vec())),
        (Value::Int(1), Value::Bytes(admin.to_vec())),
        (Value::Int(2), Value::Bytes(author.to_vec())),
    ]))
}

fn vectors_json() -> String {
    let (a, b) = (dev(0x00), dev(0x80));
    let body_bytes = body().encode();
    let chain_id: [u8; 32] = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&body_bytes).into()
    };
    let g_admin =
        sign_admin_hybrid_deterministic(sig_label::GENESIS, &body_bytes, &ask()).to_bytes();
    let g_author =
        sign_device_hybrid_deterministic(sig_label::GENESIS, &body_bytes, &a.0, &a.1).to_bytes();

    let qk_b = QKeys::new(&b.1, fresh(0xC0).public());
    let qk_val = keylet_cbor::decode(&keylet_cbor::encode(&Value::Array(vec![
        Value::Bytes(
            keylet_crypto::AlgKey::new(keylet_crypto::KeyAlg::MlDsa65, &*b.1.public())
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
        Value::Bytes(
            keylet_crypto::AlgKey::new(keylet_crypto::KeyAlg::XWing, qk_b.dkpk())
                .unwrap()
                .as_bytes()
                .to_vec(),
        ),
    ])))
    .unwrap();
    let enrol = admin_op(
        chain_id,
        B,
        &b,
        kind::Q_ENROL,
        vec![
            (Value::Int(0), Value::Bytes(B.to_vec())),
            (Value::Int(1), qk_val),
        ],
        2,
    );
    let rpk = fresh(0xE0);
    let kit = admin_op(
        chain_id,
        A,
        &a,
        kind::KIT_SET,
        vec![(
            Value::Int(0),
            Value::Bytes(rpk.public().as_bytes().to_vec()),
        )],
        1,
    );

    // Invite binding (the Sealed box itself is randomized by HPKE and not a vector).
    let ctx = aad::q_invite(&chain_id, &B, b.0.dkpk().as_bytes());
    let mkey = MKey::from_bytes(pat(0x30));
    let iwk = iwk_bytes(&mkey, &V, &chain_id, &B);
    struct K([u8; 32]);
    impl keylet_crypto::AeadKey for K {
        fn as_bytes(&self) -> &[u8; 32] {
            &self.0
        }
    }
    let mut secrets = ask().expose().to_vec();
    secrets.extend_from_slice(&pat::<32>(0x50));
    let inner = seal_with_nonce(Kind::QInviteWrap, &K(iwk), 0, &secrets, &ctx, pat(0x70)).unwrap();
    let salt_q: [u8; 16] = pat(0x90);
    let p = KdfClass::Constrained.params();
    let mut invite_pt = salt_q.to_vec();
    for n in [p.m_kib, p.t, p.p] {
        invite_pt.extend_from_slice(&n.to_be_bytes());
    }
    invite_pt.extend_from_slice(&inner);

    // Segment v3 plain form (empty VV, one record, no controls) and its block.
    let seg_plain = keylet_cbor::encode(&Value::Map(vec![
        (Value::Int(0), Value::Int(3)),
        (Value::Int(1), Value::Bytes(V.to_vec())),
        (Value::Int(2), Value::Int(0)),
        (Value::Int(3), Value::Bytes(pat::<32>(0xB0).to_vec())),
        (Value::Int(4), Value::Bytes(A.to_vec())),
        (
            Value::Int(5),
            keylet_sync::VersionVector::default().to_value(),
        ),
        (
            Value::Int(6),
            Value::Array(vec![Value::Bytes(vec![0xEE; 8])]),
        ),
        (Value::Int(7), Value::Array(vec![])),
        (Value::Int(8), Value::Bytes(chain_id.to_vec())),
    ]));
    let seg_block =
        sign_device_hybrid_deterministic(sig_label::SEGMENT, &seg_plain, &a.0, &a.1).to_bytes();

    let fields: Vec<(&str, String)> = vec![
        ("dpk_a", hex(&a.0.dpk())),
        ("dpk_pq_a", hex(&*a.1.public())),
        ("dpk_b", hex(&b.0.dpk())),
        ("dpk_pq_b", hex(&*b.1.public())),
        ("apk_q", hex(&ask().public())),
        ("genesis_body", hex(&body_bytes)),
        ("chain_id", hex(&chain_id)),
        (
            "genesis_admin_message",
            hex(&block_message(
                sig_label::GENESIS,
                SigAlg::Ed25519SlhDsa128s,
                &body_bytes,
            )),
        ),
        ("genesis_admin_block", hex(&g_admin)),
        (
            "genesis_author_message",
            hex(&block_message(
                sig_label::GENESIS,
                SigAlg::Ed25519MlDsa65,
                &body_bytes,
            )),
        ),
        ("genesis_author_block", hex(&g_author)),
        ("enrol_unsigned_body", hex(&enrol.unsigned_body)),
        ("enrol_admin_content", hex(&enrol.admin_content)),
        ("enrol_admin_block", hex(&enrol.admin_block)),
        ("enrol_op_v3", hex(&enrol.op)),
        ("enrol_block", hex(&enrol.block)),
        ("kit_set_admin_content", hex(&kit.admin_content)),
        ("kit_set_admin_block", hex(&kit.admin_block)),
        ("kit_set_op_v3", hex(&kit.op)),
        ("kit_set_block", hex(&kit.block)),
        ("invite_ctx_aad", hex(&ctx)),
        ("invite_iwk", hex(&iwk)),
        ("invite_inner", hex(&inner)),
        ("invite_plaintext", hex(&invite_pt)),
        ("segment_v3_plain", hex(&seg_plain)),
        ("segment_v3_block", hex(&seg_block)),
    ];
    let mut out = String::from("{\n");
    out.push_str(concat!(
        "  \"description\": \"ADR 0013 clean cutover, step 3a (CRYPTO section 6.7). Device A = the 128-byte blob 00..7f ",
        "(DSK || DKSK || NSK || xi), device B = 80..ff; ASKq = 40..5f; vault_id = 07 x16; A = 11 x16, B = 22 x16; fresh DKPKs from ",
        "X-Wing seeds a0.. (A) and c0.. (B); RPK from seed e0... Blocks use the deterministic variants (ML-DSA rnd = 0, ",
        "SLH-DSA opt_rand = PK.seed); real ones are hedged and verify the same way. block = alg || Ed25519(M) || PQ(M, ctx = label), ",
        "M = label || alg || SHA-256(content). genesis = {0: genesis_body, 1: genesis_admin_block (0x03, ASKq), ",
        "2: genesis_author_block (0x02, A)}, both under keylet/v3/q-genesis-sig; chain_id = SHA-256(genesis_body). ",
        "Admin-signed q-ops (q_enrol 0x1D, kit_set 0x1E): admin_content = op v3 with the body without its admin key; ",
        "admin block under keylet/v2/admin-sig; the record is op_v3 || block (0x02, keylet/v2/op-sig). ",
        "Invite to B: ctx_aad = keylet/v1/q-invite || chain_id || B || DKPK_B; IWK = HKDF(MKey = 30.., salt = vault_id, ",
        "info = keylet/v1/q-iwk || chain_id || B); inner = Envelope(0x0C, IWK, epoch 0, ASKq || VKq (50..), nonce 70..); ",
        "invite_plaintext = salt_q (90..) || u32 m || u32 t || u32 p || inner, sealed as Sealed 0x18 to DKPK_B with the same ctx_aad. ",
        "segment_v3_plain is signed by A under keylet/v2/mb-seg-sig.\",\n"
    ));
    for (i, (k, v)) in fields.iter().enumerate() {
        let comma = if i + 1 == fields.len() { "" } else { "," };
        out.push_str(&format!("  \"{k}\": \"{v}\"{comma}\n"));
    }
    out.push_str("}\n");

    // Every signed object verifies with the product code.
    let g = QGenesis::open(&genesis_wire(&body_bytes, &g_admin, &g_author)).unwrap();
    assert_eq!(g.chain_id(), chain_id);
    let e = verify_enrolment(&g, &[enrol.op.clone(), enrol.block.clone()].concat()).unwrap();
    assert_eq!(e.device_id, B);
    let ks = verify_kit_set(
        &g,
        &g.body().author_signer().unwrap(),
        &[kit.op.clone(), kit.block.clone()].concat(),
    )
    .unwrap();
    assert_eq!(ks.rpk, rpk.public().as_bytes());
    verify_block_pq(
        SigObject::MailboxSegment,
        PolicyState::PqRequired,
        sig_label::SEGMENT,
        &seg_plain,
        &a.0.dpk(),
        Some(&*a.1.public()),
        &SigBlock::parse(&seg_block).unwrap(),
    )
    .unwrap();
    out
}

fn vector_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/qchain.json")
}

#[test]
#[ignore = "regenerates core/vectors/qchain.json"]
fn generate_vectors() {
    std::fs::write(vector_path(), vectors_json()).unwrap();
}

#[test]
fn checked_in_vectors_match() {
    let on_disk = std::fs::read_to_string(vector_path()).unwrap();
    assert!(
        on_disk == vectors_json(),
        "run the ignored generate_vectors test and review the diff"
    );
}
