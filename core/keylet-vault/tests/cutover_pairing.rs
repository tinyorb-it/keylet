//! ADR 0013 step 3d at the vault level: V10 (a crossed sponsor pairs only onto its chain with a
//! version 2 Welcome; a device holding an invite refuses; clear errors across the cutover) and
//! V6 (the q-chain Recovery Kit: commit, seals of VKq and ASKq, the old Kit voided, a re-cut
//! starting without one).

use keylet_cbor::Value;
use keylet_crypto::{
    AlgKey, DeviceKeys, DevicePqKey, KdfParams, KeyAlg, RecoveryKey, XWingKeyPair,
};
use keylet_vault::keylet_sync::mailbox::QObject;
use keylet_vault::keylet_sync::qchain::{ChainId, QKeys};
use keylet_vault::keylet_sync::qsync::{QSigner, QSync, SponsorMode};
use keylet_vault::keylet_sync::{DeviceRecord, Download, RecordExt};
use keylet_vault::{Error, LockedVault, UnlockedVault, Vault, Welcome, device_record};
use std::path::{Path, PathBuf};

const PW: &str = "correct horse battery staple";
const NOW: u64 = 1_900_000_000_000;

fn keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_secret_bytes(&[n; 96])
}

fn pq(n: u8) -> DevicePqKey {
    DevicePqKey::from_seed(&[n.wrapping_add(100); 32])
}

fn qkeys(n: u8) -> QKeys {
    QKeys::new(
        &pq(n),
        XWingKeyPair::from_seed(&[n.wrapping_add(200); 32]).public(),
    )
}

/// A joiner's record; `pq` adds its ML-DSA-65 key (key 7), as a 3e build will.
fn joiner(n: u8, with_pq: bool) -> DeviceRecord {
    let mut r = device_record(&keys(n), [n; 16], KdfParams::INSECURE_TEST);
    if with_pq {
        r.ext = RecordExt {
            keys: vec![AlgKey::new(KeyAlg::MlDsa65, &*pq(n).public()).unwrap()],
            unknown: vec![],
        };
    }
    r
}

fn new_vault(dir: &Path) -> (PathBuf, UnlockedVault) {
    let path = dir.join("a.db");
    let v = Vault::create_with_params(&path, PW, KdfParams::INSECURE_TEST, keys(1), None)
        .unwrap()
        .vault;
    (path, v)
}

/// Device 1 alone starts a cutover (it is then on chain `c`) and saves the state.
fn crossed(v: &mut UnlockedVault, k: &DeviceKeys, p: &DevicePqKey, qk: &QKeys) -> (QSync, ChainId) {
    let me = *v.engine().device_id();
    let mut q = QSync::new(v.vault_id(), me);
    let signer = QSigner {
        keys: k,
        pq: p,
        qkeys: qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    let plan = q
        .cutover()
        .plan_from_old(&v.engine().old_view(), QSync::nonce().unwrap());
    let (c, _, _) = q
        .start(v.engine(), plan, PW, KdfParams::INSECURE_TEST, &signer, NOW)
        .unwrap();
    assert_eq!(q.cutover().current(), Some(c));
    v.save_cutover(&mut q).unwrap();
    (q, c)
}

#[test]
fn bt10_a_crossed_vault_pairs_only_onto_its_chain() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut v) = new_vault(dir.path());
    v.add(keylet_vault::Login::new("a", "me", "pw")).unwrap();
    let (k, p, qk) = (keys(1), pq(1), qkeys(1));
    let (mut q, c) = crossed(&mut v, &k, &p, &qk);
    // The old-chain pairing is refused once crossed.
    assert!(matches!(
        v.sponsor(PW, joiner(2, true)),
        Err(Error::ChainSponsorRequired)
    ));
    let signer = QSigner {
        keys: &k,
        pq: &p,
        qkeys: &qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    // An older joiner (no ML-DSA key in its record): a clear error, nothing written.
    assert!(matches!(
        v.sponsor_on_chain(PW, &joiner(2, false), &mut q, &signer),
        Err(Error::JoinerOutdated)
    ));
    assert!(matches!(
        v.sponsor_on_chain("wrong", &joiner(2, true), &mut q, &signer),
        Err(Error::WrongPassword)
    ));
    let sp = v
        .sponsor_on_chain(PW, &joiner(2, true), &mut q, &signer)
        .unwrap();
    // The Welcome is version 2: the chain id and ASKq, no old ASK, epoch 0.
    let w = Welcome::decode(&sp.welcome).unwrap();
    assert_eq!(w.chain(), Some(&c));
    assert!(!w.has_admin_key());
    assert_eq!(w.epoch, 0);
    // A build that can't make a q-only vault yet refuses it clearly.
    assert!(matches!(
        Vault::join_with_params(
            &dir.path().join("b.db"),
            &w,
            PW,
            KdfParams::INSECURE_TEST,
            keys(2),
            &sp.export,
        ),
        Err(Error::ChainWelcome)
    ));
    // The joiner's side lands on the sponsor's chain.
    assert!(matches!(
        w.join_chain("wrong", [2; 16], &qkeys(2), &sp.export, NOW),
        Err(Error::WrongPassword)
    ));
    let mut bad = sp.export.to_vec();
    bad[40] ^= 1;
    assert!(matches!(
        w.join_chain(PW, [2; 16], &qkeys(2), &bad, NOW),
        Err(Error::InvalidWelcome)
    ));
    let j = w
        .join_chain(PW, [2; 16], &qkeys(2), &sp.export, NOW)
        .unwrap();
    assert_eq!(j.cutover().current(), Some(c));
    assert_eq!(j.sponsor_mode(), SponsorMode::Chain(c));
    let content = |q: &QSync| q.cutover().chain(&c).unwrap().content().live_items();
    assert_eq!(content(&j), content(&q));
    assert!(
        !content(&j).is_empty(),
        "the snapshot carries the old content"
    );
    // The add was saved with the cutover state.
    let back = v.load_cutover().unwrap().unwrap();
    assert!(back.cutover().reg(&c).active.contains(&[2; 16]));
}

#[test]
fn welcome_versions_across_the_cutover() {
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut v) = new_vault(dir.path());
    let (k, p, qk) = (keys(1), pq(1), qkeys(1));
    let (mut q, _c) = crossed(&mut v, &k, &p, &qk);
    let signer = QSigner {
        keys: &k,
        pq: &p,
        qkeys: &qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    let sp = v
        .sponsor_on_chain(PW, &joiner(2, true), &mut q, &signer)
        .unwrap();
    let Value::Map(mut m) = keylet_cbor::decode(&sp.welcome).unwrap() else {
        panic!()
    };
    let enc = |m: &Vec<(Value, Value)>| keylet_cbor::encode(&Value::Map(m.clone()));
    // A newer sponsor's Welcome says "update this device".
    m[0].1 = Value::Int(3);
    assert!(matches!(
        Welcome::decode(&enc(&m)),
        Err(Error::WelcomeNewer)
    ));
    // Version 2 without its chain block, or with an old ASK, is invalid; so is version 1
    // carrying a different version's shape is still read as version 1 (key 10 ignored).
    m[0].1 = Value::Int(2);
    let mut no_q = m.clone();
    no_q.retain(|(k, _)| *k != Value::Int(10));
    assert!(matches!(
        Welcome::decode(&enc(&no_q)),
        Err(Error::InvalidWelcome)
    ));
    let mut with_ask = m.clone();
    with_ask.insert(
        with_ask.len() - 1,
        (Value::Int(9), Value::Bytes(vec![3; 32])),
    );
    assert!(matches!(
        Welcome::decode(&enc(&with_ask)),
        Err(Error::InvalidWelcome)
    ));
    let mut v1 = m.clone();
    v1[0].1 = Value::Int(1);
    let w1 = Welcome::decode(&enc(&v1)).unwrap();
    assert!(w1.chain().is_none(), "version 1 ignores key 10, as before");
}

#[test]
fn a_device_holding_an_invite_refuses_to_sponsor() {
    let dir = tempfile::tempdir().unwrap();
    let (_pa, mut a) = new_vault(dir.path());
    // B joins A on the old chain.
    let s = a
        .sponsor(
            PW,
            device_record(&keys(2), [2; 16], KdfParams::INSECURE_TEST),
        )
        .unwrap();
    let w = Welcome::decode(&s.welcome).unwrap();
    let mut b = Vault::join_with_params(
        &dir.path().join("b.db"),
        &w,
        PW,
        KdfParams::INSECURE_TEST,
        keys(2),
        &s.export.wire,
    )
    .unwrap();
    // A starts a cutover; B receives its invite but doesn't join yet.
    let (k, p, qk) = (keys(1), pq(1), qkeys(1));
    let (mut qa, _c) = crossed(&mut a, &k, &p, &qk);
    let signer = QSigner {
        keys: &k,
        pq: &p,
        qkeys: &qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    let ups = qa.plan(a.engine(), &signer).unwrap();
    assert!(!ups.is_empty());
    let mut qb = QSync::new(b.vault_id(), [2; 16]);
    let downs: Vec<Download> = ups
        .iter()
        .enumerate()
        .map(|(i, u)| Download {
            key: u.key,
            held: vec![],
            segments: vec![(i as u64 + 1, u.segment.clone())],
        })
        .collect();
    qb.receive_old(b.engine(), &downs);
    assert!(!qb.pending_invites().is_empty());
    assert_eq!(qb.sponsor_mode(), SponsorMode::Refuse);
    b.save_cutover(&mut qb).unwrap();
    assert!(matches!(
        b.sponsor(
            PW,
            device_record(&keys(3), [3; 16], KdfParams::INSECURE_TEST)
        ),
        Err(Error::UpgradePending)
    ));
    let _ = QObject::Genesis(vec![]);
}

#[test]
fn v6_a_q_kit_seals_the_new_keys_voids_the_old_kit_and_a_recut_needs_a_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let (path, mut v) = new_vault(dir.path());
    assert!(v.has_recovery(), "a new vault has its old Kit");
    let (k, p, qk) = (keys(1), pq(1), qkeys(1));
    let (mut q, c) = crossed(&mut v, &k, &p, &qk);
    assert!(q.needs_kit());
    let rk = RecoveryKey::generate().unwrap();
    // Nothing to open before the Kit is committed.
    assert!(matches!(v.open_q_recovery(&q, &rk), Err(Error::NoRecovery)));
    let signer = QSigner {
        keys: &k,
        pq: &p,
        qkeys: &qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    v.commit_q_kit(&mut q, &signer, &rk, None).unwrap();
    assert!(!q.needs_kit());
    // Owner answer 6: the old Kit is void. Build note 3e-4: the header's wraps now seal to the
    // new Kit (so it can reopen this database), not to the old one.
    assert!(v.has_recovery());
    let (cc, vkq, ask) = v.open_q_recovery(&q, &rk).unwrap();
    let (c2, vkq2, ask2) = q.chain_keys().unwrap();
    assert_eq!(
        (cc, vkq.expose(), ask.expose()),
        (c2, vkq2.expose(), ask2.expose())
    );
    assert_eq!(cc, c);
    assert!(matches!(
        v.open_q_recovery(&q, &RecoveryKey::generate().unwrap()),
        Err(Error::WrongRecoveryKey)
    ));
    // It survives a restart (the Kit's seals and the cutover state are on disk).
    drop(v);
    let mut v = LockedVault::open(&path)
        .unwrap()
        .unlock(PW, keys(1))
        .unwrap();
    let mut q = v.load_cutover().unwrap().unwrap();
    assert!(v.open_q_recovery(&q, &rk).is_ok());
    // "Reset vault keys" (a re-cut) never inherits the Kit: the new chain asks for one.
    let (vkq, ask) = (vkq2, ask2);
    q.set_chain_keys(&c, vkq, Some(ask));
    let plan = q
        .cutover()
        .plan_recut(&v.engine().old_view(), QSync::nonce().unwrap())
        .unwrap();
    assert!(plan.needs_kit);
    let (c3, _, _) = q
        .start(
            v.engine(),
            plan,
            PW,
            KdfParams::INSECURE_TEST,
            &signer,
            NOW + 1000,
        )
        .unwrap();
    assert_ne!(c3, c);
    assert_eq!(q.cutover().current(), Some(c3));
    assert!(q.needs_kit());
    assert!(matches!(v.open_q_recovery(&q, &rk), Err(Error::NoRecovery)));
}

/// QK9: a new chain key reaches the Kit. After a removal rotates the key, saving the cutover
/// re-seals the q-chain Recovery seal with the ring, and the Kit opens it.
#[test]
fn qk9_a_rotation_reaches_the_q_kit() {
    use keylet_vault::keylet_sync::qbody::{QBody, RemoveOrigin};
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut v) = new_vault(dir.path());
    let (k, p, qk) = (keys(1), pq(1), qkeys(1));
    let (mut q, c) = crossed(&mut v, &k, &p, &qk);
    let signer = QSigner {
        keys: &k,
        pq: &p,
        qkeys: &qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    let rk = RecoveryKey::generate().unwrap();
    v.commit_q_kit(&mut q, &signer, &rk, None).unwrap();
    assert!(v.open_q_recovery_ring(&q, &rk).unwrap().is_empty());
    // Pair 2 onto the chain, then remove it: the removal rotates the chain's key.
    v.sponsor_on_chain(PW, &joiner(2, true), &mut q, &signer)
        .unwrap();
    q.write(
        &c,
        &[QBody::Remove {
            target: [2; 16],
            cutoff: 0,
            origin: RemoveOrigin::Chain(c),
            lost: false,
        }],
        &signer,
        NOW + 10,
    )
    .unwrap();
    assert!(q.write_key(&c).is_none(), "the genesis key is exposed");
    q.maintain_keys(&c, &signer, NOW + 11).unwrap();
    let ring = q.chain_ring(&c);
    assert_eq!(ring.len(), 1);
    assert_eq!(q.write_key(&c), Some(ring[0].0));
    // Saving re-seals the Kit's seal with the ring.
    v.save_cutover(&mut q).unwrap();
    let kit = v.open_q_recovery_ring(&q, &rk).unwrap();
    assert_eq!(kit.len(), 1);
    assert_eq!(kit[0].0, ring[0].0.0);
    assert_eq!(kit[0].1.expose(), ring[0].1.expose());
    // A restored device takes the keys back (each checked against its commit).
    let mut back = v.load_cutover().unwrap().unwrap();
    let (cc, vkq, ask) = v.open_q_recovery(&back, &rk).unwrap();
    back.set_chain_keys(&cc, vkq, Some(ask));
    assert_eq!(back.add_ring_keys(&c, kit), 0, "already in the saved state");
    assert_eq!(back.write_key(&c), q.write_key(&c));
}

/// ADR 0013 Phase 4b (review S4, q-chain side): a version 2 Welcome pins the counting Kit's
/// `SHA-256(FPK)` beside its RPK, and the joiner refuses a Welcome whose Kit differs from the one
/// the export's admin-signed `kit_set` makes count (dropped or another hash, or a hash with no Kit).
#[test]
fn a_q_welcome_pins_the_chain_kit_fpk() {
    use sha2::Digest;
    let dir = tempfile::tempdir().unwrap();
    let (_path, mut v) = new_vault(dir.path());
    let (k, p, qk) = (keys(1), pq(1), qkeys(1));
    let (mut q, _c) = crossed(&mut v, &k, &p, &qk);
    let signer = QSigner {
        keys: &k,
        pq: &p,
        qkeys: &qk,
        qdk: &XWingKeyPair::from_seed(&[201; 32]),
    };
    let enc = |m: Vec<(Value, Value)>| keylet_cbor::encode(&Value::Map(m));
    let top = |w: &[u8]| match keylet_cbor::decode(w).unwrap() {
        Value::Map(m) => m,
        _ => panic!(),
    };
    // No Kit yet: neither key 6 nor key 11; a key 11 added anyway is refused at the join.
    let sp = v
        .sponsor_on_chain(PW, &joiner(2, true), &mut q, &signer)
        .unwrap();
    let w = Welcome::decode(&sp.welcome).unwrap();
    assert!(w.rpk.is_none() && w.fpk_sha256.is_none());
    w.join_chain(PW, [2; 16], &qkeys(2), &sp.export, NOW)
        .unwrap();

    let rk = RecoveryKey::generate().unwrap();
    v.commit_q_kit(&mut q, &signer, &rk, None).unwrap();
    let sp = v
        .sponsor_on_chain(PW, &joiner(3, true), &mut q, &signer)
        .unwrap();
    let w = Welcome::decode(&sp.welcome).unwrap();
    let fpk = q.kit_fpk().unwrap();
    assert_eq!(fpk, rk.frodo_public_key().as_bytes().to_vec());
    assert_eq!(
        w.fpk_sha256,
        Some(<[u8; 32]>::from(sha2::Sha256::digest(&fpk)))
    );
    let j = w
        .join_chain(PW, [3; 16], &qkeys(3), &sp.export, NOW)
        .unwrap();
    assert_eq!(j.kit_fpk(), Some(fpk));
    let good = top(&sp.welcome);
    let mut missing = good.clone();
    missing.retain(|(k, _)| *k != Value::Int(11));
    let mut other = good.clone();
    other
        .iter_mut()
        .find(|(k, _)| *k == Value::Int(11))
        .unwrap()
        .1 = Value::Bytes(vec![3; 32]);
    for m in [missing, other] {
        let w = Welcome::decode(&enc(m)).unwrap();
        assert!(matches!(
            w.join_chain(PW, [3; 16], &qkeys(3), &sp.export, NOW),
            Err(Error::InvalidWelcome)
        ));
    }
}
