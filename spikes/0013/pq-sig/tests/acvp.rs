//! NIST ACVP vectors (FIPS 204 / FIPS 205 `internalProjection.json` from usnistgov/ACVP-Server)
//! for the parameter sets Keylet uses, plus cross-checks against a second implementation.
//! Fetch the vectors with `./fetch-acvp.sh <dir>` and run with `ACVP_DIR=<dir>`; without it the
//! ACVP tests print a note and pass (the cross-checks always run).
#![allow(deprecated)]

use serde_json::Value;
use std::path::PathBuf;

fn load(name: &str) -> Option<Value> {
    let dir = PathBuf::from(std::env::var("ACVP_DIR").ok()?);
    let s = std::fs::read_to_string(dir.join(format!("{name}.json"))).ok()?;
    Some(serde_json::from_str(&s).unwrap())
}

fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap_or("")).unwrap()
}

fn groups<'a>(d: &'a Value, set: &str) -> impl Iterator<Item = &'a Value> {
    let set = set.to_string();
    d["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(move |g| g["parameterSet"] == set.as_str() && g["preHash"] != "preHash")
}

// ---- ML-DSA-65 ----------------------------------------------------------------------------

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, SigningKey, VerifyingKey};
use ml_dsa::Keypair as _;

#[test]
fn acvp_mldsa65_keygen() {
    let Some(d) = load("ML-DSA-keyGen-FIPS204") else { return eprintln!("ACVP_DIR not set") };
    let mut n = 0;
    for g in groups(&d, "ML-DSA-65") {
        for t in g["tests"].as_array().unwrap() {
            let seed: [u8; 32] = h(t, "seed").try_into().unwrap();
            let sk = SigningKey::<MlDsa65>::from_seed(&seed.into());
            assert_eq!(sk.verifying_key().encode().as_slice(), h(t, "pk"), "tc {}", t["tcId"]);
            assert_eq!(sk.expanded_key().to_expanded().as_slice(), h(t, "sk"));
            n += 1;
        }
    }
    eprintln!("ML-DSA-65 keyGen: {n} vectors passed");
    assert!(n > 0);
}

#[test]
fn acvp_mldsa65_siggen() {
    let Some(d) = load("ML-DSA-sigGen-FIPS204") else { return eprintln!("ACVP_DIR not set") };
    let (mut n, mut skipped) = (0, 0);
    for g in groups(&d, "ML-DSA-65") {
        let det = g["deterministic"].as_bool().unwrap();
        let external = g["signatureInterface"] == "external";
        let mu = g["externalMu"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let skb = h(t, "sk");
            let sk = ExpandedSigningKey::<MlDsa65>::from_expanded(skb.as_slice().try_into().unwrap());
            let rnd: [u8; 32] = if det { [0; 32] } else { h(t, "rnd").try_into().unwrap() };
            let sig = if mu {
                if !det {
                    skipped += 1;
                    continue; // no public API for μ + caller rnd; covered by sigVer
                }
                sk.sign_mu_deterministic(h(t, "mu").as_slice().try_into().unwrap())
            } else if external {
                let ctx = h(t, "context");
                let msg = h(t, "message");
                sk.sign_internal(&[&[0u8, ctx.len() as u8], &ctx, &msg], &rnd.into())
            } else {
                sk.sign_internal(&[&h(t, "message")], &rnd.into())
            };
            assert_eq!(sig.encode().as_slice(), h(t, "signature"), "tc {}", t["tcId"]);
            n += 1;
        }
    }
    eprintln!("ML-DSA-65 sigGen: {n} vectors passed, {skipped} skipped (external μ with rnd)");
    assert!(n > 0);
}

#[test]
fn acvp_mldsa65_sigver() {
    let Some(d) = load("ML-DSA-sigVer-FIPS204") else { return eprintln!("ACVP_DIR not set") };
    let (mut n, mut neg) = (0, 0);
    for g in groups(&d, "ML-DSA-65") {
        let external = g["signatureInterface"] == "external";
        let mu = g["externalMu"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let pkb = h(t, "pk");
            let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pkb.as_slice()).unwrap();
            let pk = VerifyingKey::<MlDsa65>::decode(&enc);
            let sb = h(t, "signature");
            let ok = match ml_dsa::EncodedSignature::<MlDsa65>::try_from(sb.as_slice())
                .ok()
                .and_then(|e| Signature::<MlDsa65>::decode(&e))
            {
                None => false,
                Some(s) if mu => pk.verify_mu(h(t, "mu").as_slice().try_into().unwrap(), &s),
                Some(s) if external => pk.verify_with_context(&h(t, "message"), &h(t, "context"), &s),
                Some(s) => pk.verify_internal(&h(t, "message"), &s),
            };
            assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "tc {} {}", t["tcId"], t["reason"]);
            n += 1;
            neg += usize::from(!ok);
        }
    }
    eprintln!("ML-DSA-65 sigVer: {n} vectors passed ({neg} expected rejections)");
    assert!(n > 0);
}

// ---- SLH-DSA-SHA2-128s / 128f --------------------------------------------------------------

macro_rules! slh_acvp {
    ($kg:ident, $sg:ident, $sv:ident, $P:ty, $set:literal) => {
        #[test]
        fn $kg() {
            let Some(d) = load("SLH-DSA-keyGen-FIPS205") else { return eprintln!("ACVP_DIR not set") };
            let mut n = 0;
            for g in groups(&d, $set) {
                for t in g["tests"].as_array().unwrap() {
                    let sk = slh_dsa::SigningKey::<$P>::slh_keygen_internal(
                        &h(t, "skSeed"), &h(t, "skPrf"), &h(t, "pkSeed"));
                    assert_eq!(sk.to_bytes().as_slice(), h(t, "sk"));
                    assert_eq!(sk.as_ref().to_bytes().as_slice(), h(t, "pk"));
                    n += 1;
                }
            }
            eprintln!("{} keyGen: {n} vectors passed", $set);
            assert!(n > 0);
        }

        #[test]
        fn $sg() {
            let Some(d) = load("SLH-DSA-sigGen-FIPS205") else { return eprintln!("ACVP_DIR not set") };
            let mut n = 0;
            for g in groups(&d, $set) {
                let det = g["deterministic"].as_bool().unwrap();
                let external = g["signatureInterface"] == "external";
                for t in g["tests"].as_array().unwrap() {
                    let sk = slh_dsa::SigningKey::<$P>::try_from(h(t, "sk").as_slice()).unwrap();
                    let r = h(t, "additionalRandomness");
                    let rand = (!det).then_some(r.as_slice());
                    let msg = h(t, "message");
                    let sig = if external {
                        sk.try_sign_with_context(&msg, &h(t, "context"), rand).unwrap()
                    } else {
                        sk.slh_sign_internal(&[&msg], rand)
                    };
                    assert_eq!(sig.to_bytes().as_slice(), h(t, "signature"), "tc {}", t["tcId"]);
                    n += 1;
                }
            }
            eprintln!("{} sigGen: {n} vectors passed", $set);
            assert!(n > 0);
        }

        #[test]
        fn $sv() {
            let Some(d) = load("SLH-DSA-sigVer-FIPS205") else { return eprintln!("ACVP_DIR not set") };
            let (mut n, mut neg) = (0, 0);
            for g in groups(&d, $set) {
                let external = g["signatureInterface"] == "external";
                for t in g["tests"].as_array().unwrap() {
                    let pk = slh_dsa::VerifyingKey::<$P>::try_from(h(t, "pk").as_slice()).unwrap();
                    let msg = h(t, "message");
                    let ok = match slh_dsa::Signature::<$P>::try_from(h(t, "signature").as_slice()) {
                        Err(_) => false,
                        Ok(s) if external => pk.try_verify_with_context(&msg, &h(t, "context"), &s).is_ok(),
                        Ok(s) => pk.slh_verify_internal(&[&msg], &s).is_ok(),
                    };
                    assert_eq!(ok, t["testPassed"].as_bool().unwrap(), "tc {} {}", t["tcId"], t["reason"]);
                    n += 1;
                    neg += usize::from(!ok);
                }
            }
            eprintln!("{} sigVer: {n} vectors passed ({neg} expected rejections)", $set);
            assert!(n > 0);
        }
    };
}

slh_acvp!(acvp_slh128s_keygen, acvp_slh128s_siggen, acvp_slh128s_sigver, slh_dsa::Sha2_128s, "SLH-DSA-SHA2-128s");
slh_acvp!(acvp_slh128f_keygen, acvp_slh128f_siggen, acvp_slh128f_sigver, slh_dsa::Sha2_128f, "SLH-DSA-SHA2-128f");

// ---- second implementations ------------------------------------------------------------------

/// ml-dsa and libcrux-ml-dsa agree on keys and on hedged signatures with the same `rnd`
/// (P3-1), over random seeds, contexts and messages.
#[test]
fn cross_check_libcrux_mldsa65() {
    for i in 0..64u8 {
        let xi = pq_sig_spike::rand32();
        let rnd = pq_sig_spike::rand32();
        let ctx = pq_sig_spike::label::ALL[usize::from(i) % 8];
        let msg = vec![i; usize::from(i) * 7];
        let ours = SigningKey::<MlDsa65>::from_seed(&xi.into());
        let theirs = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(xi);
        assert_eq!(ours.verifying_key().encode().as_slice(), theirs.verification_key.as_slice());
        assert_eq!(ours.expanded_key().to_expanded().as_slice(), theirs.signing_key.as_slice());
        let s1 = ours
            .expanded_key()
            .sign_internal(&[&[0u8, ctx.len() as u8], ctx, &msg], &rnd.into());
        let s2 = libcrux_ml_dsa::ml_dsa_65::sign(&theirs.signing_key, &msg, ctx, rnd).unwrap();
        assert_eq!(s1.encode().as_slice(), s2.as_slice());
        assert!(libcrux_ml_dsa::ml_dsa_65::verify(&theirs.verification_key, &msg, ctx, &s2).is_ok());
    }
}

/// slh-dsa and fips205 agree on keys from the same seeds, and each verifies the other's
/// signatures (P3-1).
#[test]
fn cross_check_fips205_slh128s() {
    use fips205::slh_dsa_sha2_128s as f;
    use fips205::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
    for i in 0..4u8 {
        let s: [[u8; 16]; 3] = core::array::from_fn(|j| [i.wrapping_mul(31).wrapping_add(j as u8); 16]);
        let ours = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(&s[0], &s[1], &s[2]);
        let (fpk, fsk) = f::KG::keygen_from_seed(&s[0], &s[1], &s[2]);
        assert_eq!(ours.as_ref().to_bytes().as_slice(), fpk.clone().into_bytes().as_slice());
        assert_eq!(ours.to_bytes().as_slice(), fsk.clone().into_bytes().as_slice());
        let ctx = pq_sig_spike::label::ADMIN;
        let msg = vec![i; 100];
        let our_sig = ours.try_sign_with_context(&msg, ctx, Some(&[i; 16])).unwrap();
        let arr: [u8; f::SIG_LEN] = our_sig.to_bytes().as_slice().try_into().unwrap();
        assert!(fpk.verify(&msg, &arr, ctx));
        let their_sig = fsk.try_sign(&msg, ctx, true).unwrap();
        let s = slh_dsa::Signature::<slh_dsa::Sha2_128s>::try_from(&their_sig[..]).unwrap();
        assert!(ours.as_ref().try_verify_with_context(&msg, ctx, &s).is_ok());
    }
}
