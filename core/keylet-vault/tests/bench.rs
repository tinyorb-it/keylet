//! `cargo test --release -p keylet-vault --test bench -- --ignored --nocapture`
//! Uses real Constrained-class Argon2id parameters.

use keylet_vault::{DeviceKeys, KdfClass, LockedVault, Login, Vault};
use std::time::Instant;

#[test]
#[ignore = "benchmark: run in release mode"]
fn ten_thousand_items() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bench.db");
    let t = Instant::now();
    let mut v = Vault::create(
        &path,
        "benchmark password",
        KdfClass::Constrained,
        DeviceKeys::from_secret_bytes(&[7u8; 96]),
        None,
    )
    .unwrap()
    .vault;
    println!("create vault (1 Argon2id):  {:?}", t.elapsed());

    let t = Instant::now();
    for i in 0..10_000 {
        let mut l = Login::new(
            &format!("Site {i} account"),
            &format!("user{i}@example.com"),
            &format!("p@ss-{i}-xxxxxxxxxxxxxxxxxxxx"),
        );
        l.urls = vec![format!("https://www.site{i}.example.com/login")];
        l.notes = "some notes about this login".into();
        v.add(l).unwrap();
    }
    println!("add 10 000 items:           {:?}", t.elapsed());
    let size = std::fs::metadata(&path).unwrap().len()
        + std::fs::metadata(path.with_extension("db-wal")).map_or(0, |m| m.len());
    println!("db + wal size:              {} KiB", size / 1024);

    let locked = v.lock();
    let t = Instant::now();
    let v = locked
        .unlock(
            "benchmark password",
            DeviceKeys::from_secret_bytes(&[7u8; 96]),
        )
        .unwrap();
    println!(
        "unlock (Argon2id + decrypt 10 000 + index): {:?}",
        t.elapsed()
    );
    drop(v);
    let locked = LockedVault::open(&path).unwrap();
    let t = Instant::now();
    let v = locked
        .unlock(
            "benchmark password",
            DeviceKeys::from_secret_bytes(&[7u8; 96]),
        )
        .unwrap();
    println!("unlock again:               {:?}", t.elapsed());

    for q in [
        "site 5000",
        "site9",
        "www.site1234.example.com",
        "example",
        "zzz-no-match",
    ] {
        let t = Instant::now();
        let n = v.search(q).len();
        println!("search {q:<26} {n:>6} hits in {:?}", t.elapsed());
    }
    let t = Instant::now();
    let n = v.matches_for_host("site777.example.com").len();
    println!(
        "matches_for_host            {n:>6} hits in {:?}",
        t.elapsed()
    );
}
