//! Phase 3 spike measurements. Run in release: `cargo run --release -- all`.
//!
//! Modes:
//! * `all`               timings and sizes for every algorithm, the op-log model, admin_rotate
//! * `mem <what>`        one keygen+sign+verify of `what`, for `/usr/bin/time -l` (peak RSS)
//! * `stack <what> <kb>` the same on a thread with a `kb` KiB stack (aborts if too small)

use ml_dsa::Keypair as _;
use pq_sig_spike::*;
use std::time::{Duration, Instant};

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

fn time<F: FnMut()>(n: usize, mut f: F) -> (Duration, Duration) {
    f(); // warm
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let t = Instant::now();
        f();
        v.push(t.elapsed());
    }
    let max = *v.iter().max().unwrap();
    (median(v), max)
}

fn ms(d: Duration) -> String {
    format!("{:.3} ms", d.as_secs_f64() * 1e3)
}

fn row(name: &str, n: usize, r: (Duration, Duration)) {
    println!("  {name:<34} median {:>12}   max {:>12}   (n={n})", ms(r.0), ms(r.1));
}

const VID: [u8; 16] = [7; 16];

fn bench_all() {
    let msg = [0x5au8; 400];
    println!("== Timings (this machine, release build)");

    // Ed25519
    let ed = ed25519_dalek::SigningKey::from_bytes(&rand32());
    let m = block_message(label::OP, Alg::Ed25519, &msg);
    use ed25519_dalek::Signer;
    let s = ed.sign(&m);
    let vk = ed.verifying_key();
    println!("Ed25519");
    row("keygen", 2000, time(2000, || {
        std::hint::black_box(ed25519_dalek::SigningKey::from_bytes(&rand32()).verifying_key());
    }));
    row("sign", 2000, time(2000, || { std::hint::black_box(ed.sign(&m)); }));
    row("verify_strict", 2000, time(2000, || { assert!(vk.verify_strict(&m, &s).is_ok()); }));

    // ML-DSA-65
    println!("ML-DSA-65 (ml-dsa 0.1.2)");
    let xi = rand32();
    row("keygen (from 32-byte seed ξ)", 500, time(500, || {
        std::hint::black_box(ml_dsa::SigningKey::<MlDsa65>::from_seed(&xi.into()));
    }));
    let pq = ml_dsa::SigningKey::<MlDsa65>::from_seed(&xi.into());
    let pqv = pq.verifying_key();
    row("sign (hedged, ctx = label)", 2000, time(2000, || {
        std::hint::black_box(mldsa_sign(&pq, &m, label::OP));
    }));
    let sig = mldsa_sign(&pq, &m, label::OP);
    row("verify", 2000, time(2000, || { assert!(mldsa_verify(&pqv, &m, label::OP, &sig)); }));
    let enc = pqv.encode();
    row("decode public key (1952 B)", 2000, time(2000, || {
        std::hint::black_box(ml_dsa::VerifyingKey::<MlDsa65>::decode(&enc));
    }));

    // Hybrid device block
    let dev = DeviceSigner::generate();
    let dpub = dev.public();
    println!("HSig 0x02 (Ed25519 + ML-DSA-65), whole block");
    row("sign", 2000, time(2000, || { std::hint::black_box(sign_device(Obj::Op, &dev, &msg)); }));
    let b = sign_device(Obj::Op, &dev, &msg);
    row("verify", 2000, time(2000, || {
        assert!(verify_device(Obj::Op, Policy::PqRequired, &dpub, &msg, &b).is_ok());
    }));

    // Sign-time spread for ML-DSA (rejection loop): percentiles over 20 000 signatures.
    let mut v: Vec<Duration> = (0..20_000)
        .map(|_| {
            let t = Instant::now();
            std::hint::black_box(mldsa_sign(&pq, &m, label::OP));
            t.elapsed()
        })
        .collect();
    v.sort();
    let p = |q: f64| ms(v[((v.len() as f64 - 1.0) * q) as usize]);
    println!(
        "  ML-DSA-65 sign spread (n=20000): p1 {} p50 {} p90 {} p99 {} p99.9 {} max {}",
        p(0.01), p(0.5), p(0.9), p(0.99), p(0.999), p(1.0)
    );

    slh::<Sha2_128s>("SLH-DSA-SHA2-128s (slh-dsa 0.2.0)", 10);
    slh::<Sha2_128f>("SLH-DSA-SHA2-128f (slh-dsa 0.2.0)", 50);

    sizes();
    oplog();
    admin_rotate();
}

fn slh<P: SlhParams>(name: &str, n: usize) {
    println!("{name}");
    let ask2 = rand32();
    row("keygen (HKDF from ASK2)", n, time(n, || {
        std::hint::black_box(AdminSigner::<P>::from_ask2(&ask2, &VID));
    }));
    let k = AdminSigner::<P>::from_ask2(&ask2, &VID);
    let pk = k.public();
    let content = [1u8; 300];
    row("hybrid sign (Ed25519 + SLH, hedged)", n, time(n, || {
        std::hint::black_box(sign_admin(&k, &content));
    }));
    let b = sign_admin(&k, &content);
    row("hybrid verify", 200, time(200, || {
        assert!(verify_admin(Policy::PqRequired, &pk, &content, &b).is_ok());
    }));
}

fn sizes() {
    println!("\n== Sizes (bytes)");
    println!("  Ed25519            pk 32     sk 32 (seed)             sig 64");
    println!(
        "  ML-DSA-65          pk {MLDSA65_PK}   sk 32 seed ξ (expanded {MLDSA65_SK_EXPANDED})  sig {MLDSA65_SIG}"
    );
    println!("  SLH-DSA-SHA2-128s  pk {SLH128_PK}     sk {SLH128_SK}                    sig {SLH128S_SIG}");
    println!("  SLH-DSA-SHA2-128f  pk {SLH128_PK}     sk {SLH128_SK}                    sig {SLH128F_SIG}");
    for a in [Alg::Ed25519, Alg::Ed25519MlDsa65, Alg::Ed25519Slh128s, Alg::Ed25519Slh128f] {
        println!("  block {a:?}: {} B", 1 + a.sig_len());
    }
    // In-memory key objects (what a process holds while signing).
    println!(
        "  in-memory: ml_dsa::SigningKey<65> {} B, VerifyingKey<65> {} B, slh SigningKey<128s> {} B",
        size_of::<ml_dsa::SigningKey<MlDsa65>>(),
        size_of::<ml_dsa::VerifyingKey<MlDsa65>>(),
        size_of::<slh_dsa::SigningKey<Sha2_128s>>()
    );
}

/// The op-log model. Classical record bytes: OpRecord prefix 24 (device_id ‖ seq) + Envelope
/// 9 + 24 + 16 + the SignedOp: Op CBOR head (~62: v, vault_id, epoch, device_id, seq, hlc,
/// kind, bstr head) + body + 64. Body sizes are assumptions (stated in the ADR).
fn oplog() {
    println!("\n== Op log");
    let rec = |body: usize, sig: usize| 24 + 49 + 62 + body + sig;
    for body in [120usize, 250, 600] {
        let c = rec(body, 64);
        let h = rec(body, 1 + 64 + MLDSA65_SIG);
        println!("  body {body:>4} B: record {c:>5} B classic → {h:>5} B HSig  (×{:.1}, +{} B)", h as f64 / c as f64, h - c);
    }
    let ops = 500 * 20;
    let c = rec(250, 64) * ops;
    let h = rec(250, 1 + 64 + MLDSA65_SIG) * ops;
    println!(
        "  vault 500 items × 20 edits = {ops} ops (250 B body): {:.1} MB classic → {:.1} MB HSig per copy",
        c as f64 / 1e6, h as f64 / 1e6
    );
    println!(
        "  that log to 3 other devices (1 up + 3 down): {:.1} MB → {:.1} MB",
        4.0 * c as f64 / 1e6, 4.0 * h as f64 / 1e6
    );
    let imp = 5000;
    println!(
        "  5 000-login import, one op each: +{:.1} MB upload per copy",
        (imp * (1 + MLDSA65_SIG)) as f64 / 1e6
    );
    // A 4 MiB segment carries ~1 100 HSig records; one segment signature each.
    let per_seg = (4 * 1024 * 1024) / rec(250, 1 + 64 + MLDSA65_SIG);
    println!("  4 MiB segment holds ~{per_seg} HSig records; segment HSig adds {} B per segment", 1 + 64 + MLDSA65_SIG);
    // Signing / verifying cost of the whole log.
    let dev = DeviceSigner::generate();
    let dpub = dev.public();
    let body = [3u8; 250];
    let t = Instant::now();
    let blocks: Vec<_> = (0..ops).map(|_| sign_device(Obj::Op, &dev, &body)).collect();
    let ts = t.elapsed();
    let t = Instant::now();
    for b in &blocks {
        assert!(verify_device(Obj::Op, Policy::PqRequired, &dpub, &body, b).is_ok());
    }
    let tv = t.elapsed();
    println!("  sign all {ops} ops: {}   verify all: {}", ms(ts), ms(tv));
    let t = Instant::now();
    for _ in 0..imp {
        std::hint::black_box(sign_device(Obj::Op, &dev, &body));
    }
    println!("  sign a 5 000-op import: {}", ms(t.elapsed()));
}

fn argon(m_kib: u32, t: u32, p: u32) -> Duration {
    let params = argon2::Params::new(m_kib, t, p, Some(32)).unwrap();
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    let mut mem = vec![argon2::Block::default(); m_kib as usize];
    let s = Instant::now();
    a.hash_password_into_with_memory(b"correct horse battery staple", &[9u8; 16], &mut out, &mut mem)
        .unwrap();
    s.elapsed()
}

/// `admin_rotate` = password change to the same password (Argon2id per recipient with the
/// recipient's parameters) + X-Wing seals + one hybrid admin signature + (O2) a VK rotation.
fn admin_rotate() {
    println!("\n== admin_rotate building blocks");
    let d = argon(256 * 1024, 3, 4);
    let a = argon(64 * 1024, 3, 2);
    let i = argon(32 * 1024, 6, 1);
    println!("  Argon2id desktop 256 MiB/t3/p4 (single-threaded impl): {}", ms(d));
    println!("  Argon2id Android  64 MiB/t3/p2: {}", ms(a));
    println!("  Argon2id iPhone   32 MiB/t6/p1: {}", ms(i));
    let ask2 = rand32();
    let k = AdminSigner::<Sha2_128s>::from_ask2(&ask2, &VID);
    let s = Instant::now();
    let _ = sign_admin(&k, &[0u8; 20_000]);
    let s128 = s.elapsed();
    let k = AdminSigner::<Sha2_128f>::from_ask2(&ask2, &VID);
    let s = Instant::now();
    let _ = sign_admin(&k, &[0u8; 20_000]);
    let s128f = s.elapsed();
    println!("  one admin signature: 128s {}  128f {}", ms(s128), ms(s128f));
    for (n_desk, n_and, n_ios) in [(1, 0, 1), (2, 1, 2), (3, 2, 3)] {
        let argon_total = d * n_desk + a * n_and + i * n_ios;
        println!(
            "  vault with {n_desk} desktop + {n_and} Android + {n_ios} iPhone recipients: Argon2 {}  + 128s {} = {}  (128f: {})",
            ms(argon_total), ms(s128), ms(argon_total + s128), ms(argon_total + s128f)
        );
    }
}

fn one(what: &str) {
    let msg = [1u8; 400];
    match what {
        "none" => {}
        "ed25519" => {
            use ed25519_dalek::Signer;
            let k = ed25519_dalek::SigningKey::from_bytes(&rand32());
            let s = k.sign(&msg);
            assert!(k.verifying_key().verify_strict(&msg, &s).is_ok());
        }
        "mldsa-sign" => {
            let k = DeviceSigner::generate();
            std::hint::black_box(sign_device(Obj::Op, &k, &msg));
        }
        "mldsa-verify" => {
            let k = DeviceSigner::generate();
            let b = sign_device(Obj::Op, &k, &msg);
            let p = k.public();
            drop(k);
            assert!(verify_device(Obj::Op, Policy::PqRequired, &p, &msg, &b).is_ok());
        }
        "slh128s" => {
            let k = AdminSigner::<Sha2_128s>::from_ask2(&rand32(), &VID);
            let b = sign_admin(&k, &msg);
            assert!(verify_admin(Policy::PqRequired, &k.public(), &msg, &b).is_ok());
        }
        "slh128f" => {
            let k = AdminSigner::<Sha2_128f>::from_ask2(&rand32(), &VID);
            let b = sign_admin(&k, &msg);
            assert!(verify_admin(Policy::PqRequired, &k.public(), &msg, &b).is_ok());
        }
        "argon-ios" => {
            argon(32 * 1024, 6, 1);
        }
        "argon-desktop" => {
            argon(256 * 1024, 3, 4);
        }
        _ => panic!("unknown {what}"),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("all") | None => bench_all(),
        Some("mem") => one(&a[2]),
        Some("stack") => {
            let what = a[2].clone();
            let kb: usize = a[3].parse().unwrap();
            std::thread::Builder::new()
                .stack_size(kb * 1024)
                .spawn(move || one(&what))
                .unwrap()
                .join()
                .unwrap();
            println!("ok {} {kb} KiB", a[2]);
        }
        Some(x) => panic!("unknown mode {x}"),
    }
}
