//! FrodoKEM-976-SHAKE reference KATs (ADR 0013 P4-1, P4-2): the whole
//! `FrodoKEM/KAT/PQCkemKAT_31296_shake.rsp` of microsoft/PQCrypto-LWEKE (salted FrodoKEM of the
//! ISO proposal, not eFrodoKEM; commit b5ec41b5, 2026-12-13) is regenerated through the pinned
//! crate with the reference `PQCgenKAT_kem.c` DRBG, and its SHA-256 must equal the reference
//! file's. Keylet's own seeded key generation (`FrodoKeyPair::from_seed`) must give every KAT
//! public key from the same 88 bytes. `FRODO_KAT=<path>` also compares the file line by line.

use aes::Aes256;
use aes::cipher::{BlockCipherEncrypt, KeyInit};
use core::convert::Infallible;
use frodo_kem::dynamic::Algorithm;
use keylet_crypto::{FRODO_SEED_LEN, FrodoKeyPair};
use rand_core::{TryCryptoRng, TryRng};
use sha2::{Digest, Sha256};

const ALG: Algorithm = Algorithm::FrodoKem976Shake;
const REF_SHA256: &str = "e29858b32dbd88f926e2a45d3d464812642e1df7cd45fcf9c3db4b4c683f45f0";

/// NIST AES-256 CTR_DRBG without derivation function, as the reference `rng.c`.
struct CtrDrbg {
    key: [u8; 32],
    v: [u8; 16],
}

fn inc(v: &mut [u8; 16]) {
    for j in (0..16).rev() {
        if v[j] == 0xff {
            v[j] = 0;
        } else {
            v[j] += 1;
            break;
        }
    }
}

impl CtrDrbg {
    fn new(entropy: &[u8; 48]) -> Self {
        let mut d = Self {
            key: [0; 32],
            v: [0; 16],
        };
        d.update(Some(entropy));
        d
    }
    fn block(&self) -> [u8; 16] {
        let mut b = self.v.into();
        Aes256::new(&self.key.into()).encrypt_block(&mut b);
        b.into()
    }
    fn update(&mut self, data: Option<&[u8; 48]>) {
        let mut t = [0u8; 48];
        for i in 0..3 {
            inc(&mut self.v);
            t[16 * i..16 * i + 16].copy_from_slice(&self.block());
        }
        if let Some(d) = data {
            t.iter_mut().zip(d).for_each(|(a, b)| *a ^= b);
        }
        self.key.copy_from_slice(&t[..32]);
        self.v.copy_from_slice(&t[32..]);
    }
    fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(16) {
            inc(&mut self.v);
            let b = self.block();
            chunk.copy_from_slice(&b[..chunk.len()]);
        }
        self.update(None);
    }
}

impl TryRng for CtrDrbg {
    type Error = Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!()
    }
    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!()
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.fill(dst);
        Ok(())
    }
}
impl TryCryptoRng for CtrDrbg {}

#[test]
fn all_100_reference_kats_and_seeded_keygen() {
    let entropy: [u8; 48] = core::array::from_fn(|i| i as u8);
    let mut master = CtrDrbg::new(&entropy);
    let mut out = String::from("# FrodoKEM-976-SHAKE\n\n");
    for count in 0..100 {
        let mut seed = [0u8; 48];
        master.fill(&mut seed);
        // The crate's key generation reads one 88-byte block; Keylet's seeded path must match.
        let mut ours = CtrDrbg::new(&seed);
        let mut kseed = [0u8; FRODO_SEED_LEN];
        ours.fill(&mut kseed);
        let mine = FrodoKeyPair::from_seed(&kseed);

        let mut rng = CtrDrbg::new(&seed);
        let (sk, pk) = ALG.generate_keypair_from_rng(&mut rng);
        assert_eq!(
            mine.public().as_bytes(),
            pk.value(),
            "seeded keygen, count {count}"
        );
        let mut mu = [0u8; 24 + 48];
        rng.fill(&mut mu);
        let (ct, ss) = ALG.encapsulate(&pk, &mu[..24], &mu[24..]).unwrap();
        let ss2 = ALG.decapsulate(&sk, &ct).unwrap();
        assert_eq!(ss.value(), ss2.value());
        let up = |b: &[u8]| hex::encode_upper(b);
        out.push_str(&format!(
            "count = {count}\nseed = {}\npk = {}\nsk = {}\nct = {}\nss = {}\n\n",
            up(&seed),
            up(pk.value()),
            up(sk.value()),
            up(ct.value()),
            up(ss.value())
        ));
    }
    assert_eq!(hex::encode(Sha256::digest(out.as_bytes())), REF_SHA256);
    if let Ok(path) = std::env::var("FRODO_KAT") {
        let theirs = std::fs::read_to_string(path).unwrap();
        for (i, (a, b)) in out.lines().zip(theirs.lines()).enumerate() {
            assert_eq!(a, b, "line {i}");
        }
        assert_eq!(out.len(), theirs.len());
    }
}
