//! Measurements: `cargo run --release` (timings) and `cargo run --release -- ct` (a dudect-style
//! Welch t-test on decapsulation, valid against tampered ciphertexts).

use frodo_spike::*;
use std::time::Instant;

fn timings() {
    let seed = [3u8; KEYGEN_SEED_LEN];
    let n = 50;
    let t = Instant::now();
    let mut kp = None;
    for _ in 0..n {
        kp = Some(ALG.generate_keypair(&mut SeedRng::new(&seed)));
    }
    let kg = t.elapsed().as_secs_f64() * 1e3 / n as f64;
    let (pk, sk) = kp.unwrap();
    let t = Instant::now();
    let mut c = None;
    for i in 0..n {
        c = Some(ALG.encapsulate(&pk, [i as u8; 24], [1u8; 48]).unwrap());
    }
    let en = t.elapsed().as_secs_f64() * 1e3 / n as f64;
    let (ct, _) = c.unwrap();
    let t = Instant::now();
    for _ in 0..n {
        let _ = ALG.decapsulate(&sk, &ct).unwrap();
    }
    let de = t.elapsed().as_secs_f64() * 1e3 / n as f64;
    println!("FrodoKEM-976-SHAKE ({n} runs): keygen {kg:.2} ms, encaps {en:.2} ms, decaps {de:.2} ms");
    let p = ALG.params();
    println!(
        "sizes: pk {} sk {} ct {} ss {} mu {} salt {}",
        p.encryption_key_length,
        p.decryption_key_length,
        p.ciphertext_length,
        p.shared_secret_length,
        p.message_length,
        p.salt_length
    );
}

fn now_ns() -> u64 {
    // Monotonic clock with ns resolution on macOS.
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_nanos() as u64
}

/// Interleaved samples, class 0 = valid ct, class 1 = ct with one flipped bit in c2 (the
/// re-encryption check fails, so the implicit-rejection path is taken). |t| > 4.5 suggests a
/// leak (dudect's threshold). Upper 10% of each class cropped against OS noise.
fn ct_test(rounds: usize) {
    let (pk, sk) = ALG.generate_keypair(&mut SeedRng::new(&[5u8; KEYGEN_SEED_LEN]));
    let (good, _) = ALG.encapsulate(&pk, [1u8; 24], [2u8; 48]).unwrap();
    let mut b = good.value().to_vec();
    b[15_750] ^= 0x10;
    let bad = ALG.ciphertext_from_bytes(&b).unwrap();
    let mut xs: [Vec<f64>; 2] = [Vec::new(), Vec::new()];
    let mut state = 0x9e3779b97f4a7c15u64;
    for _ in 0..rounds {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let class = (state & 1) as usize;
        let ct = if class == 0 { &good } else { &bad };
        let t0 = now_ns();
        let r = ALG.decapsulate(&sk, ct).unwrap();
        let t1 = now_ns();
        std::hint::black_box(r);
        xs[class].push((t1 - t0) as f64);
    }
    for v in xs.iter_mut() {
        v.sort_by(|a, b| a.partial_cmp(b).unwrap());
        v.truncate(v.len() * 9 / 10);
    }
    let stat = |v: &[f64]| {
        let m = v.iter().sum::<f64>() / v.len() as f64;
        let var = v.iter().map(|x| (x - m) * (x - m)).sum::<f64>() / (v.len() - 1) as f64;
        (m, var, v.len() as f64)
    };
    let (m0, v0, n0) = stat(&xs[0]);
    let (m1, v1, n1) = stat(&xs[1]);
    let t = (m0 - m1) / (v0 / n0 + v1 / n1).sqrt();
    println!(
        "decaps timing: valid {:.1} µs, rejected {:.1} µs, Welch t = {t:.2} over {rounds} samples",
        m0 / 1e3,
        m1 / 1e3
    );
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_default();
    match arg.as_str() {
        "ct" => {
            let n = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(20_000);
            ct_test(n)
        }
        _ => timings(),
    }
}
