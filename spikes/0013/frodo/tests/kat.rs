//! Reference KATs: the whole `FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` of
//! microsoft/PQCrypto-LWEKE (salted FrodoKEM, not eFrodoKEM) regenerated through the crate.
//! Without the file the test still checks the SHA-256 of the regenerated text against the
//! reference file's hash (fetched with `./fetch-kat.sh`, recorded in the ADR).

use frodo_spike::*;
use sha2::{Digest, Sha256};

const REF_SHA256: &str = "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0";

#[test]
fn all_100_reference_kats() {
    let ours = kat_rsp(100);
    assert_eq!(hex::encode(Sha256::digest(ours.as_bytes())), REF_SHA256);
    if let Ok(path) = std::env::var("FRODO_KAT") {
        let theirs = std::fs::read_to_string(path).unwrap();
        for (i, (a, b)) in ours.lines().zip(theirs.lines()).enumerate() {
            assert_eq!(a, b, "line {i}");
        }
        assert_eq!(ours.len(), theirs.len());
    }
}

#[test]
fn seeded_keygen_is_deterministic_and_reads_exactly_its_seed() {
    let seed: Vec<u8> = (0..KEYGEN_SEED_LEN as u8).collect();
    let mut r1 = SeedRng::new(&seed);
    let (pk1, sk1) = ALG.generate_keypair(&mut r1);
    let mut r2 = SeedRng::new(&seed);
    let (pk2, sk2) = ALG.generate_keypair(&mut r2);
    assert_eq!(pk1.value(), pk2.value());
    assert_eq!(sk1.value(), sk2.value());
    assert_eq!(r1.consumed(), KEYGEN_SEED_LEN);
    assert_eq!(r1.reads, vec![KEYGEN_SEED_LEN]);
    // The public key is recomputable from the secret key, and is embedded in it.
    assert_eq!(ALG.encryption_key_from_decryption_key(&sk1).value(), pk1.value());
    // A different seed gives a different key.
    let mut other = seed.clone();
    other[87] ^= 1;
    let (pk3, _) = ALG.generate_keypair(&mut SeedRng::new(&other));
    assert_ne!(pk3.value(), pk1.value());
}

#[test]
fn sizes_and_length_checks() {
    let p = ALG.params();
    assert_eq!(p.encryption_key_length, 15_632);
    assert_eq!(p.decryption_key_length, 31_296);
    assert_eq!(p.ciphertext_length, 15_792);
    assert_eq!(p.shared_secret_length, 24);
    assert_eq!(p.message_length, MU_LEN);
    assert_eq!(p.salt_length, SALT_LEN);
    for (len, ok) in [(15_631, false), (15_632, true), (15_633, false)] {
        assert_eq!(ALG.encryption_key_from_bytes(vec![0u8; len]).is_ok(), ok, "pk {len}");
    }
    for (len, ok) in [(15_791, false), (15_792, true), (15_793, false)] {
        assert_eq!(ALG.ciphertext_from_bytes(&vec![0u8; len]).is_ok(), ok, "ct {len}");
    }
    for (len, ok) in [(31_295, false), (31_296, true), (31_297, false)] {
        assert_eq!(ALG.decryption_key_from_bytes(vec![0u8; len]).is_ok(), ok, "sk {len}");
    }
    // Finding: a wrong mu length is an error, but a wrong salt length *panics* (an
    // `assert_eq!` in hazmat `encapsulate`). The product must pass fixed-size arrays only.
    let seed = [7u8; KEYGEN_SEED_LEN];
    let (pk, _) = ALG.generate_keypair(&mut SeedRng::new(&seed));
    assert!(ALG.encapsulate(&pk, [0u8; 23], [0u8; 48]).is_err());
    let r = std::panic::catch_unwind(|| ALG.encapsulate(&pk, [0u8; 24], [0u8; 47]));
    assert!(r.is_err(), "salt length is checked by a panic, not an error");
}

#[test]
fn tampered_ciphertext_gives_the_implicit_rejection_secret() {
    let seed = [9u8; KEYGEN_SEED_LEN];
    let (pk, sk) = ALG.generate_keypair(&mut SeedRng::new(&seed));
    let (ct, ss) = ALG.encapsulate(&pk, [1u8; 24], [2u8; 48]).unwrap();
    for i in [0, 100, 15_000, 15_743, 15_744, 15_791] {
        let mut b = ct.value().to_vec();
        b[i] ^= 1;
        let bad = ALG.ciphertext_from_bytes(&b).unwrap();
        let (ss2, _) = ALG.decapsulate(&sk, &bad).unwrap();
        assert_ne!(ss2.value(), ss.value(), "byte {i}");
    }
    // Same ciphertext under another key: a different (pseudo-random) secret, no error.
    let (_, sk_other) = ALG.generate_keypair(&mut SeedRng::new(&[10u8; KEYGEN_SEED_LEN]));
    let (ss3, _) = ALG.decapsulate(&sk_other, &ct).unwrap();
    assert_ne!(ss3.value(), ss.value());
}
