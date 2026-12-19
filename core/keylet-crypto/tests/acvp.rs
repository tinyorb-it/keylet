//! NIST ACVP known-answer tests (FIPS 204 / FIPS 205 `internalProjection.json` from
//! usnistgov/ACVP-Server) for the two parameter sets Keylet uses: ML-DSA-65 and
//! SLH-DSA-SHA2-128s (ADR 0013 Phase 3, step 3a).
//!
//! The files are about 80 MB and are not committed. Fetch them with
//! `spikes/0013/pq-sig/fetch-acvp.sh <dir>` and run with `ACVP_DIR=<dir>`:
//!
//! ```text
//! ACVP_DIR=/tmp/acvp cargo test -p keylet-crypto --test acvp -- --nocapture
//! ```
//!
//! Without `ACVP_DIR` each test prints a note and passes. Where Keylet has its own wrapper
//! (key generation from ξ, verification with a context) the vectors go through the wrapper, so
//! the wrapper is checked too, not only the crate.
#![allow(deprecated)]

use keylet_crypto::DevicePqKey;
use keylet_crypto::pq::{mldsa65_verify, slh128s_verify};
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

fn groups<'a>(d: &'a Value, set: &'a str) -> impl Iterator<Item = &'a Value> {
    d["testGroups"]
        .as_array()
        .unwrap()
        .iter()
        .filter(move |g| g["parameterSet"] == set && g["preHash"] != "preHash")
}

// ---- ML-DSA-65 ----------------------------------------------------------------------------

use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};

#[test]
fn acvp_mldsa65_keygen() {
    let Some(d) = load("ML-DSA-keyGen-FIPS204") else {
        return eprintln!("ACVP_DIR not set");
    };
    let mut n = 0;
    for g in groups(&d, "ML-DSA-65") {
        for t in g["tests"].as_array().unwrap() {
            let seed: [u8; 32] = h(t, "seed").try_into().unwrap();
            // Through Keylet's own wrapper: ξ → DPK_pq.
            let k = DevicePqKey::from_seed(&seed);
            assert_eq!(k.public().as_slice(), h(t, "pk"), "tc {}", t["tcId"]);
            let sk = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed.into());
            assert_eq!(sk.expanded_key().to_expanded().as_slice(), h(t, "sk"));
            n += 1;
        }
    }
    eprintln!("ML-DSA-65 keyGen: {n} vectors passed");
    assert!(n > 0);
}

#[test]
fn acvp_mldsa65_siggen() {
    let Some(d) = load("ML-DSA-sigGen-FIPS204") else {
        return eprintln!("ACVP_DIR not set");
    };
    let (mut n, mut skipped) = (0, 0);
    for g in groups(&d, "ML-DSA-65") {
        let det = g["deterministic"].as_bool().unwrap();
        let external = g["signatureInterface"] == "external";
        let mu = g["externalMu"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let skb = h(t, "sk");
            let sk =
                ExpandedSigningKey::<MlDsa65>::from_expanded(skb.as_slice().try_into().unwrap());
            let rnd: [u8; 32] = if det {
                [0; 32]
            } else {
                h(t, "rnd").try_into().unwrap()
            };
            let sig = if mu {
                if !det {
                    skipped += 1;
                    continue; // no public API for μ + caller rnd; covered by sigVer
                }
                sk.sign_mu_deterministic(h(t, "mu").as_slice().try_into().unwrap())
            } else if external {
                // Keylet's construction: M' = 0 ‖ |ctx| ‖ ctx ‖ M (FIPS 204 Algorithm 2).
                let ctx = h(t, "context");
                let msg = h(t, "message");
                sk.sign_internal(&[&[0u8, ctx.len() as u8], &ctx, &msg], &rnd.into())
            } else {
                sk.sign_internal(&[&h(t, "message")], &rnd.into())
            };
            assert_eq!(
                sig.encode().as_slice(),
                h(t, "signature"),
                "tc {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    eprintln!("ML-DSA-65 sigGen: {n} vectors passed, {skipped} skipped (external μ with rnd)");
    assert!(n > 0);
}

#[test]
fn acvp_mldsa65_sigver() {
    let Some(d) = load("ML-DSA-sigVer-FIPS204") else {
        return eprintln!("ACVP_DIR not set");
    };
    let (mut n, mut neg) = (0, 0);
    for g in groups(&d, "ML-DSA-65") {
        let external = g["signatureInterface"] == "external";
        let mu = g["externalMu"].as_bool().unwrap();
        for t in g["tests"].as_array().unwrap() {
            let pkb = h(t, "pk");
            let sb = h(t, "signature");
            let ok = if external && !mu {
                // Through Keylet's own verifier.
                mldsa65_verify(&pkb, &h(t, "context"), &h(t, "message"), &sb)
            } else {
                let enc = EncodedVerifyingKey::<MlDsa65>::try_from(pkb.as_slice()).unwrap();
                let pk = VerifyingKey::<MlDsa65>::decode(&enc);
                match ml_dsa::EncodedSignature::<MlDsa65>::try_from(sb.as_slice())
                    .ok()
                    .and_then(|e| Signature::<MlDsa65>::decode(&e))
                {
                    None => false,
                    Some(s) if mu => pk.verify_mu(h(t, "mu").as_slice().try_into().unwrap(), &s),
                    Some(s) => pk.verify_internal(&h(t, "message"), &s),
                }
            };
            assert_eq!(
                ok,
                t["testPassed"].as_bool().unwrap(),
                "tc {} {}",
                t["tcId"],
                t["reason"]
            );
            n += 1;
            neg += usize::from(!ok);
        }
    }
    eprintln!("ML-DSA-65 sigVer: {n} vectors passed ({neg} expected rejections)");
    assert!(n > 0);
}

// ---- SLH-DSA-SHA2-128s ----------------------------------------------------------------------

type P = slh_dsa::Sha2_128s;
const SLH_SET: &str = "SLH-DSA-SHA2-128s";

#[test]
fn acvp_slh128s_keygen() {
    let Some(d) = load("SLH-DSA-keyGen-FIPS205") else {
        return eprintln!("ACVP_DIR not set");
    };
    let mut n = 0;
    for g in groups(&d, SLH_SET) {
        for t in g["tests"].as_array().unwrap() {
            let sk = slh_dsa::SigningKey::<P>::slh_keygen_internal(
                &h(t, "skSeed"),
                &h(t, "skPrf"),
                &h(t, "pkSeed"),
            );
            assert_eq!(sk.to_bytes().as_slice(), h(t, "sk"));
            assert_eq!(sk.as_ref().to_bytes().as_slice(), h(t, "pk"));
            n += 1;
        }
    }
    eprintln!("{SLH_SET} keyGen: {n} vectors passed");
    assert!(n > 0);
}

#[test]
fn acvp_slh128s_siggen() {
    let Some(d) = load("SLH-DSA-sigGen-FIPS205") else {
        return eprintln!("ACVP_DIR not set");
    };
    let mut n = 0;
    for g in groups(&d, SLH_SET) {
        let det = g["deterministic"].as_bool().unwrap();
        let external = g["signatureInterface"] == "external";
        for t in g["tests"].as_array().unwrap() {
            let sk = slh_dsa::SigningKey::<P>::try_from(h(t, "sk").as_slice()).unwrap();
            let r = h(t, "additionalRandomness");
            let rand = (!det).then_some(r.as_slice());
            let msg = h(t, "message");
            let sig = if external {
                sk.try_sign_with_context(&msg, &h(t, "context"), rand)
                    .unwrap()
            } else {
                sk.slh_sign_internal(&[&msg], rand)
            };
            assert_eq!(
                sig.to_bytes().as_slice(),
                h(t, "signature"),
                "tc {}",
                t["tcId"]
            );
            n += 1;
        }
    }
    eprintln!("{SLH_SET} sigGen: {n} vectors passed");
    assert!(n > 0);
}

#[test]
fn acvp_slh128s_sigver() {
    let Some(d) = load("SLH-DSA-sigVer-FIPS205") else {
        return eprintln!("ACVP_DIR not set");
    };
    let (mut n, mut neg) = (0, 0);
    for g in groups(&d, SLH_SET) {
        let external = g["signatureInterface"] == "external";
        for t in g["tests"].as_array().unwrap() {
            let pkb = h(t, "pk");
            let msg = h(t, "message");
            let sb = h(t, "signature");
            let ok = if external {
                // Through Keylet's own verifier.
                slh128s_verify(&pkb, &h(t, "context"), &msg, &sb)
            } else {
                let pk = slh_dsa::VerifyingKey::<P>::try_from(pkb.as_slice()).unwrap();
                match slh_dsa::Signature::<P>::try_from(sb.as_slice()) {
                    Err(_) => false,
                    Ok(s) => pk.slh_verify_internal(&[&msg], &s).is_ok(),
                }
            };
            assert_eq!(
                ok,
                t["testPassed"].as_bool().unwrap(),
                "tc {} {}",
                t["tcId"],
                t["reason"]
            );
            n += 1;
            neg += usize::from(!ok);
        }
    }
    eprintln!("{SLH_SET} sigVer: {n} vectors passed ({neg} expected rejections)");
    assert!(n > 0);
}
