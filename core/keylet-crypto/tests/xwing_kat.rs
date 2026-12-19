//! The CRYPTO §14 Q1 gate: the pinned X-Wing implementation must reproduce the
//! draft-connolly-cfrg-xwing-kem-11 Appendix C vectors (`core/vectors/xwing-draft11.json`).

use hpke::{
    Deserializable, Serializable,
    kem::{Kem, XWing},
};
use keylet_crypto::{XWingKeyPair, XWingPublicKey};

fn vectors() -> Vec<serde_json::Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors/xwing-draft11.json");
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["vectors"].as_array().unwrap().clone()
}

fn field(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn xwing_draft11_kat_seed_to_public_key() {
    let vs = vectors();
    assert_eq!(vs.len(), 3);
    for v in &vs {
        let seed: [u8; 32] = field(v, "seed").try_into().unwrap();
        assert_eq!(field(v, "sk"), seed, "draft-11 private key is the seed");
        let kp = XWingKeyPair::from_seed(&seed);
        assert_eq!(kp.public().as_bytes().as_slice(), field(v, "pk").as_slice());
        // The wire parser accepts the draft's public key.
        XWingPublicKey::from_bytes(&field(v, "pk")).unwrap();
    }
}

#[test]
fn xwing_draft11_kat_decapsulation_to_shared_secret() {
    for v in &vectors() {
        let sk = <XWing as Kem>::PrivateKey::from_bytes(&field(v, "sk")).unwrap();
        let ct = field(v, "ct");
        assert_eq!(ct.len(), 1120);
        let enc = <XWing as Kem>::EncappedKey::from_bytes(&ct).unwrap();
        assert_eq!(enc.to_bytes().as_slice(), ct.as_slice());
        let ss = XWing::decap(&sk, None, &enc).unwrap();
        assert_eq!(ss.0.as_slice(), field(v, "ss").as_slice());
    }
}

#[test]
fn hpke_kem_0x647a_chacha_hkdf_sha256_vector() {
    use hpke::{OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha256, single_shot_open};
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vectors/hpke-xwing-0x647a.json"
    );
    let f: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let v = &f["vector"];
    assert_eq!(v["kem_id"], 0x647a);
    assert_eq!(<XWing as Kem>::KEM_ID, 0x647a);
    let sk = <XWing as Kem>::PrivateKey::from_bytes(&field(v, "skRm")).unwrap();
    assert_eq!(
        XWing::sk_to_pk(&sk).to_bytes().as_slice(),
        field(v, "pkRm").as_slice()
    );
    let enc = <XWing as Kem>::EncappedKey::from_bytes(&field(v, "enc")).unwrap();
    assert_eq!(
        XWing::decap(&sk, None, &enc).unwrap().0.as_slice(),
        field(v, "shared_secret").as_slice()
    );
    // The full key schedule: HKDF-SHA256 + ChaCha20Poly1305 base mode. Each encryption is checked
    // by opening it at its sequence number (a fresh context per seq would differ, so only seq 0
    // goes through the one-shot API; later ones are decrypted in order on one context).
    let mut ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        &field(v, "info"),
    )
    .unwrap();
    for e in f["encryptions"].as_array().unwrap() {
        let pt = ctx.open(&field(e, "ct"), &field(e, "aad")).unwrap();
        assert_eq!(pt, field(e, "pt"));
    }
    let e0 = &f["encryptions"][0];
    let pt0 = single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
        &OpModeR::Base,
        &sk,
        &enc,
        &field(v, "info"),
        &field(e0, "ct"),
        &field(e0, "aad"),
    )
    .unwrap();
    assert_eq!(pt0, field(e0, "pt"));
}
