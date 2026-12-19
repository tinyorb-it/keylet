//! Speed of libcrux-ml-dsa 0.0.12 (portable/NEON dispatch) next to ml-dsa 0.1.2. Release only.
use std::time::Instant;
fn main() {
    let n = 5000;
    let kp = libcrux_ml_dsa::ml_dsa_65::generate_key_pair(pq_sig_spike::rand32());
    let m = [7u8; 49];
    let t = Instant::now();
    let mut s = None;
    for _ in 0..n {
        s = Some(libcrux_ml_dsa::ml_dsa_65::sign(&kp.signing_key, &m, b"keylet/v2/op-sig", pq_sig_spike::rand32()).unwrap());
    }
    let sign = t.elapsed() / n;
    let s = s.unwrap();
    let t = Instant::now();
    for _ in 0..n {
        libcrux_ml_dsa::ml_dsa_65::verify(&kp.verification_key, &m, b"keylet/v2/op-sig", &s).unwrap();
    }
    let ver = t.elapsed() / n;
    let t = Instant::now();
    for _ in 0..n {
        std::hint::black_box(libcrux_ml_dsa::ml_dsa_65::generate_key_pair(pq_sig_spike::rand32()));
    }
    println!("libcrux-ml-dsa 0.0.12 ML-DSA-65 mean: keygen {:?} sign {sign:?} verify {ver:?}", t.elapsed() / n);
}
