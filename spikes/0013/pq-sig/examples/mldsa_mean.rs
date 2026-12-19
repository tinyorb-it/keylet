use ml_dsa::Keypair as _;
use std::time::Instant;
fn main() {
    let n = 5000u32;
    let k = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&pq_sig_spike::rand32().into());
    let v = k.verifying_key();
    let m = [7u8; 49];
    let t = Instant::now();
    let mut s = vec![];
    for _ in 0..n { s = pq_sig_spike::mldsa_sign(&k, &m, b"keylet/v2/op-sig"); }
    let sign = t.elapsed() / n;
    let t = Instant::now();
    for _ in 0..n { assert!(pq_sig_spike::mldsa_verify(&v, &m, b"keylet/v2/op-sig", &s)); }
    println!("ml-dsa 0.1.2 ML-DSA-65 mean: sign {sign:?} verify {:?}", t.elapsed() / n);
}
