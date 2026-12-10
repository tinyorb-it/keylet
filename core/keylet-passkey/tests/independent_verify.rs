//! Verifies the authenticator's output using only the public API and the raw crypto crates.

use keylet_cbor::Value;
use keylet_passkey::{
    AAGUID, Algorithm, Caller, Ceremony, CreateRequest, Error, Passkey, check_rp_id,
    client_data_hash, client_data_json, create, get,
};
use p256::ecdsa::signature::Verifier as _;
use sha2::{Digest, Sha256};

const ORIGIN: &str = "https://login.example.com";

fn web() -> Caller<'static> {
    Caller::Web {
        origin: ORIGIN,
        top_origin: None,
        cross_origin_allowed: false,
    }
}

fn req<'a>(algs: &'a [i64], uv: bool, uv_req: bool) -> CreateRequest<'a> {
    CreateRequest {
        rp_id: "example.com",
        user_handle: &[9, 8, 7],
        user_name: "alice@example.com",
        user_display_name: "Alice",
        algorithms: algs,
        client_data_hash: [7; 32],
        user_verified: uv,
        user_verification_required: uv_req,
    }
}

fn map_get(v: &Value, key: i128) -> &Value {
    let Value::Map(m) = v else {
        panic!("not a map")
    };
    &m.iter()
        .find(|(k, _)| *k == Value::Int(key))
        .expect("key")
        .1
}

fn bytes(v: &Value) -> &[u8] {
    let Value::Bytes(b) = v else {
        panic!("not bytes")
    };
    b
}

enum Pub {
    P256(p256::ecdsa::VerifyingKey),
    Ed(ed25519_dalek::VerifyingKey),
}

fn pub_from_cose(cose: &[u8]) -> (Pub, i128) {
    let v = keylet_cbor::decode(cose).unwrap();
    let Value::Int(alg) = *map_get(&v, 3) else {
        panic!()
    };
    match alg {
        -7 => {
            assert_eq!(map_get(&v, 1), &Value::Int(2));
            assert_eq!(map_get(&v, -1), &Value::Int(1));
            let mut pt = vec![4u8];
            pt.extend_from_slice(bytes(map_get(&v, -2)));
            pt.extend_from_slice(bytes(map_get(&v, -3)));
            (
                Pub::P256(p256::ecdsa::VerifyingKey::from_sec1_bytes(&pt).unwrap()),
                alg,
            )
        }
        -8 => {
            assert_eq!(map_get(&v, 1), &Value::Int(1));
            assert_eq!(map_get(&v, -1), &Value::Int(6));
            let Value::Map(m) = &v else { panic!() };
            assert_eq!(m.len(), 4);
            let x: [u8; 32] = bytes(map_get(&v, -2)).try_into().unwrap();
            (
                Pub::Ed(ed25519_dalek::VerifyingKey::from_bytes(&x).unwrap()),
                alg,
            )
        }
        _ => panic!("alg"),
    }
}

fn verifies(p: &Pub, msg: &[u8], sig: &[u8]) -> bool {
    match p {
        Pub::P256(k) => k
            .verify(msg, &p256::ecdsa::Signature::from_der(sig).unwrap())
            .is_ok(),
        Pub::Ed(k) => {
            assert_eq!(sig.len(), 64);
            k.verify_strict(msg, &ed25519_dalek::Signature::from_slice(sig).unwrap())
                .is_ok()
        }
    }
}

fn spki_matches(p: &Pub, spki: &[u8]) {
    use p256::pkcs8::DecodePublicKey as _;
    match p {
        Pub::P256(k) => assert_eq!(
            &p256::ecdsa::VerifyingKey::from_public_key_der(spki).unwrap(),
            k
        ),
        Pub::Ed(k) => {
            assert_eq!(
                &ed25519_dalek::VerifyingKey::from_public_key_der(spki).unwrap(),
                k
            );
        }
    }
}

#[test]
fn full_ceremony_both_algorithms() {
    for (algs, expect) in [
        (&[][..], -7),
        (&[-7][..], -7),
        (&[-8][..], -8),
        (&[-8, -7][..], -8),
        (&[-7, -8][..], -7),
        (&[-257, -7][..], -7),
    ] {
        for uv in [true, false] {
            let (pk, reg) = create(&web(), &req(algs, uv, false), 1_700_000_000_000).unwrap();
            assert_eq!(reg.algorithm, expect);
            assert_eq!(reg.credential_id.len(), 16);
            assert_eq!(pk.credential_id, reg.credential_id);

            // authData by byte offsets (WebAuthn 6.1).
            let ad = &reg.authenticator_data;
            assert_eq!(&ad[0..32], Sha256::digest(b"example.com").as_slice());
            assert_eq!(ad[32], if uv { 0x5D } else { 0x59 });
            assert_eq!(&ad[33..37], &[0, 0, 0, 0]);
            assert_eq!(&ad[37..53], &AAGUID);
            assert_eq!(u16::from_be_bytes([ad[53], ad[54]]), 16);
            assert_eq!(&ad[55..71], reg.credential_id.as_slice());
            let cose = &ad[71..];

            // attestationObject.
            let att = keylet_cbor::decode(&reg.attestation_object).unwrap();
            let Value::Map(m) = &att else { panic!() };
            let get_t = |k: &str| {
                &m.iter()
                    .find(|(kk, _)| *kk == Value::Text(k.into()))
                    .unwrap()
                    .1
            };
            assert_eq!(get_t("fmt"), &Value::Text("none".into()));
            assert_eq!(get_t("attStmt"), &Value::Map(vec![]));
            assert_eq!(bytes(get_t("authData")), ad.as_slice());
            assert_eq!(m.len(), 3);

            let (public, alg) = pub_from_cose(cose);
            assert_eq!(alg, i128::from(expect));
            spki_matches(&public, &reg.public_key_spki_der);
            assert_eq!(cose, pk.public_key_cose().as_slice());

            // Assertion.
            let hash = [0x42; 32];
            let a = get(&web(), "example.com", &pk, hash, uv, false).unwrap();
            assert_eq!(a.credential_id, reg.credential_id);
            assert_eq!(a.user_handle, vec![9, 8, 7]);
            assert_eq!(a.authenticator_data.len(), 37);
            assert_eq!(
                &a.authenticator_data[0..32],
                Sha256::digest(b"example.com").as_slice()
            );
            assert_eq!(a.authenticator_data[32], if uv { 0x1D } else { 0x19 });
            assert_eq!(&a.authenticator_data[33..37], &[0, 0, 0, 0]);
            let mut msg = a.authenticator_data.clone();
            msg.extend_from_slice(&hash);
            assert!(verifies(&public, &msg, &a.signature));
            // A different hash must not verify.
            msg[40] ^= 1;
            assert!(!verifies(&public, &msg, &a.signature));
        }
    }
}

#[test]
fn unsupported_algorithm() {
    assert_eq!(
        create(&web(), &req(&[-257], true, false), 0).unwrap_err(),
        Error::UnsupportedAlgorithm
    );
}

#[test]
fn rp_matrix() {
    let c = |o, rp: &str| {
        check_rp_id(
            &Caller::Web {
                origin: o,
                top_origin: None,
                cross_origin_allowed: false,
            },
            rp,
        )
    };
    assert_eq!(
        c("https://login.example.com", "example.com").unwrap(),
        "example.com"
    );
    assert!(c("https://login.example.com", "login.example.com").is_ok());
    assert_eq!(
        c("https://login.example.com", "other.com"),
        Err(Error::RpIdNotAllowed)
    );
    assert_eq!(c("https://evil.co.uk", "co.uk"), Err(Error::PublicSuffix));
    assert_eq!(
        c("https://a.github.io", "github.io"),
        Err(Error::PublicSuffix)
    );
    assert!(c("https://user.github.io", "user.github.io").is_ok());
    assert_eq!(
        c("http://example.com", "example.com"),
        Err(Error::InvalidOrigin)
    );
    assert!(c("http://localhost:8080", "localhost").is_ok());
    assert!(c("https://[::1]", "example.com").is_err());
    assert!(c("https://127.0.0.1", "example.com").is_err());
    for bad in [
        "https://example.com/p",
        "https://example.com?q",
        "https://u:p@example.com",
        "https://example.com#x",
    ] {
        assert_eq!(c(bad, "example.com"), Err(Error::InvalidOrigin), "{bad}");
    }
    assert_eq!(
        c("https://example.com", "exämple.com"),
        Err(Error::InvalidRpId)
    );
    assert_eq!(
        c("https://login.example.com", "Example.COM").unwrap(),
        "example.com"
    );
}

#[test]
fn cross_origin() {
    let caller = |allowed| Caller::Web {
        origin: ORIGIN,
        top_origin: Some("https://top.org"),
        cross_origin_allowed: allowed,
    };
    assert_eq!(
        create(&caller(false), &req(&[], true, false), 0).unwrap_err(),
        Error::CrossOriginNotAllowed
    );
    let c = caller(true);
    let j = client_data_json(Ceremony::Create, b"chal", &c).unwrap();
    assert!(
        j.ends_with(r#""crossOrigin":true,"topOrigin":"https://top.org"}"#),
        "{j}"
    );
    assert!(create(&c, &req(&[], true, false), 0).is_ok());
}

#[test]
fn client_data_exact() {
    let j = client_data_json(Ceremony::Get, &[1, 2, 3, 4, 5], &web()).unwrap();
    assert_eq!(
        j,
        r#"{"type":"webauthn.get","challenge":"AQIDBAU","origin":"https://login.example.com","crossOrigin":false}"#
    );
    assert_eq!(
        client_data_hash(&j),
        <[u8; 32]>::from(Sha256::digest(j.as_bytes()))
    );
}

#[test]
fn policy_errors() {
    assert_eq!(
        create(&web(), &req(&[], false, true), 0).unwrap_err(),
        Error::UserVerificationRequired
    );
    let (pk, _) = create(&web(), &req(&[], true, true), 0).unwrap();
    assert_eq!(
        get(&web(), "example.com", &pk, [0; 32], false, true).unwrap_err(),
        Error::UserVerificationRequired
    );
    for n in [0usize, 65] {
        let h = vec![1u8; n];
        let mut r = req(&[], true, false);
        r.user_handle = &h;
        assert_eq!(create(&web(), &r, 0).unwrap_err(), Error::InvalidUserHandle);
    }
    for n in [1usize, 64] {
        let h = vec![1u8; n];
        let mut r = req(&[], true, false);
        r.user_handle = &h;
        assert!(create(&web(), &r, 0).is_ok());
    }
    let other = Caller::Web {
        origin: "https://login.other.com",
        top_origin: None,
        cross_origin_allowed: false,
    };
    assert_eq!(
        get(&other, "other.com", &pk, [0; 32], true, false).unwrap_err(),
        Error::WrongRelyingParty
    );
    // Uppercase rp id is normalized and matches.
    assert!(get(&web(), "EXAMPLE.com", &pk, [0; 32], true, false).is_ok());
}

#[test]
fn cbor_round_trip_and_rejections() {
    for alg in [-7i64, -8] {
        let (pk, _) = create(&web(), &req(&[alg], true, false), 123).unwrap();
        let mut v = pk.to_cbor();
        let Value::Map(m) = &mut v else { panic!() };
        m.push((Value::Int(9), Value::Text("future".into())));
        let enc = keylet_cbor::encode(&v);
        let back = Passkey::from_cbor(&keylet_cbor::decode(&enc).unwrap()).unwrap();
        assert_eq!(back.extra, vec![(9, Value::Text("future".into()))]);
        assert_eq!(back.created_ms, 123);
        assert_eq!(keylet_cbor::encode(&back.to_cbor()), enc);
        assert_eq!(back.public_key_cose(), pk.public_key_cose());
        assert_eq!(back.public_key_spki_der(), pk.public_key_spki_der());

        // Alg/key mismatch.
        let mut v = pk.to_cbor();
        let Value::Map(m) = &mut v else { panic!() };
        for (k, val) in m.iter_mut() {
            if *k == Value::Int(5) {
                *val = Value::Int(if alg == -7 { -8 } else { -7 });
            }
        }
        assert!(matches!(
            Passkey::from_cbor(&v),
            Err(Error::InvalidPasskey(_))
        ));
        // Wrong type.
        let mut v = pk.to_cbor();
        let Value::Map(m) = &mut v else { panic!() };
        for (k, val) in m.iter_mut() {
            if *k == Value::Int(1) {
                *val = Value::Bytes(vec![1]);
            }
        }
        assert!(matches!(
            Passkey::from_cbor(&v),
            Err(Error::InvalidPasskey(_))
        ));
    }
}

#[test]
fn debug_has_no_secrets() {
    let (pk, _) = create(&web(), &req(&[], true, false), 0).unwrap();
    let d = format!("{pk:?}");
    assert!(d.contains("example.com"));
    assert!(!d.contains("9, 8, 7") && !d.contains("alice"));
    let Value::Map(m) = pk.to_cbor() else {
        panic!()
    };
    let key = bytes(&m.iter().find(|(k, _)| *k == Value::Int(6)).unwrap().1).to_vec();
    assert!(!d.contains(&format!("{:?}", &key[..8])));
    for e in [Error::InvalidPasskey("x"), Error::Random] {
        assert!(!format!("{e:?}{e}").contains("9, 8, 7"));
    }
}

#[test]
fn creates_are_unique() {
    let (a, ra) = create(&web(), &req(&[], true, false), 0).unwrap();
    let (b, rb) = create(&web(), &req(&[], true, false), 0).unwrap();
    assert_ne!(ra.credential_id, rb.credential_id);
    assert_ne!(a.public_key_cose(), b.public_key_cose());
    assert_eq!(a.algorithm(), Algorithm::Es256);
}

#[test]
fn names_truncated() {
    let long = "é".repeat(300);
    let mut r = req(&[], true, false);
    r.user_name = &long;
    let (pk, _) = create(&web(), &r, 0).unwrap();
    assert_eq!(pk.user_name.len(), 256);
}
