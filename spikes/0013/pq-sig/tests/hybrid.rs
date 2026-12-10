//! The hybrid combiner: can't be stripped, downgraded, swapped or moved across objects
//! (ADR 0013 §4.4 A/B, review P3-2, P3-3). The attacker model throughout is the quantum forger:
//! it knows every Ed25519 secret (it ran Shor on the public key) but no ML-DSA / SLH-DSA secret.

use ed25519_dalek::Signer;
use pq_sig_spike::*;
use sha2::{Digest, Sha256};

const VID: [u8; 16] = [1; 16];
const DEV: [u8; 16] = [2; 16];
const DEVICE_OBJS: [Obj; 6] = [Obj::Op, Obj::Export, Obj::Hello, Obj::Membership, Obj::Control, Obj::Segment];

fn dev() -> DeviceSigner {
    DeviceSigner::generate()
}

#[test]
fn device_block_round_trip_under_both_policies() {
    let k = dev();
    for obj in DEVICE_OBJS {
        let b = sign_device(obj, &k, b"content");
        assert_eq!(b.len(), 3374);
        assert_eq!(b[0], 0x02);
        for p in [Policy::Classic, Policy::PqRequired] {
            assert_eq!(verify_device(obj, p, &k.public(), b"content", &b), Ok(()));
        }
    }
}

#[test]
fn hedged_signatures_differ_but_both_verify() {
    // Why equivocation must compare Op bytes, not signature bytes (review B5).
    let k = dev();
    let a = sign_device(Obj::Op, &k, b"op");
    let b = sign_device(Obj::Op, &k, b"op");
    assert_ne!(a, b);
    assert!(verify_device(Obj::Op, Policy::PqRequired, &k.public(), b"op", &a).is_ok());
    assert!(verify_device(Obj::Op, Policy::PqRequired, &k.public(), b"op", &b).is_ok());
}

/// Stripping: the Ed25519 half of a hybrid block, re-labelled as an `alg` 0x01 block, fails,
/// because it signed `label ‖ 0x02 ‖ H`, not `label ‖ 0x01 ‖ H`.
#[test]
fn stripped_ed25519_half_is_not_a_classic_signature() {
    let k = dev();
    for obj in DEVICE_OBJS {
        let b = sign_device(obj, &k, b"c");
        let mut stripped = vec![0x01];
        stripped.extend_from_slice(&b[1..65]);
        assert_eq!(
            verify_device(obj, Policy::Classic, &k.public(), b"c", &stripped),
            Err(Error::BadSignature),
            "{obj:?}"
        );
    }
}

/// P3-2: the Ed25519 half of an HSig doesn't verify as a v1 signature for any v1 label.
#[test]
fn ed25519_half_is_not_a_v1_signature_for_any_v1_label() {
    let k = dev();
    let content = b"op bytes";
    let b = sign_device(Obj::Op, &k, content);
    let sig = ed25519_dalek::Signature::from_slice(&b[1..65]).unwrap();
    for l in V1_SIG_LABELS {
        let mut m = l.to_vec();
        m.extend_from_slice(&Sha256::digest(content));
        assert!(k.public().ed.verify_strict(&m, &sig).is_err());
    }
    assert!(k.public().ed.verify_strict(&v1_op_message(content), &sig).is_err());
}

/// Downgrade by policy: once `pq_required` applies, a valid classic block is refused before any
/// cryptography, and so is garbage with the classic `alg`.
#[test]
fn pq_required_refuses_classic_blocks_before_crypto() {
    let k = dev();
    for obj in DEVICE_OBJS {
        let good = sign_device_classic(obj, &k, b"c");
        assert!(verify_device(obj, Policy::Classic, &k.public(), b"c", &good).is_ok());
        assert_eq!(verify_device(obj, Policy::PqRequired, &k.public(), b"c", &good), Err(Error::PolicyRefused));
        let mut junk = vec![0x01];
        junk.extend_from_slice(&[0u8; 64]);
        assert_eq!(verify_device(obj, Policy::PqRequired, &k.public(), b"c", &junk), Err(Error::PolicyRefused));
    }
}

#[test]
fn alg_byte_length_and_truncation_are_strict() {
    let k = dev();
    let b = sign_device(Obj::Op, &k, b"c");
    for a in [0x03u8, 0x04] {
        let mut x = b.clone();
        x[0] = a;
        assert!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"c", &x).is_err());
    }
    let mut x = b.clone();
    x[0] = 0x7f;
    assert_eq!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"c", &x), Err(Error::Unsupported(0x7f)));
    for cut in [1usize, 64, 65, 3373] {
        assert_eq!(
            verify_device(Obj::Op, Policy::Classic, &k.public(), b"c", &b[..cut]),
            Err(Error::Malformed)
        );
    }
    let mut longer = b.clone();
    longer.push(0);
    assert_eq!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"c", &longer), Err(Error::Malformed));
    assert_eq!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"c", &[]), Err(Error::Malformed));
}

/// Both halves are required: a single flipped bit in either one fails.
#[test]
fn each_half_is_required() {
    let k = dev();
    let b = sign_device(Obj::Op, &k, b"c");
    for i in [1usize, 40, 64, 65, 500, 3000, 3373] {
        let mut x = b.clone();
        x[i] ^= 1;
        assert_eq!(verify_device(Obj::Op, Policy::PqRequired, &k.public(), b"c", &x), Err(Error::BadSignature), "byte {i}");
    }
}

/// Halves from two blocks (other content, or another device) don't combine.
#[test]
fn halves_do_not_swap() {
    let k = dev();
    let other = dev();
    let a = sign_device(Obj::Op, &k, b"A");
    let b = sign_device(Obj::Op, &k, b"B");
    let c = sign_device(Obj::Op, &other, b"A");
    let mix = |ed: &[u8], pq: &[u8]| [&[0x02u8][..], &ed[1..65], &pq[65..]].concat();
    assert!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"A", &mix(&a, &b)).is_err());
    assert!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"A", &mix(&b, &a)).is_err());
    assert!(verify_device(Obj::Op, Policy::Classic, &k.public(), b"A", &mix(&a, &c)).is_err());
    assert!(verify_device(Obj::Op, Policy::Classic, &other.public(), b"A", &mix(&a, &c)).is_err());
}

/// Domain separation: a block for one object never verifies as another, for every pair.
#[test]
fn blocks_do_not_move_across_objects() {
    let k = dev();
    for from in DEVICE_OBJS {
        let b = sign_device(from, &k, b"same content");
        for to in DEVICE_OBJS {
            let r = verify_device(to, Policy::PqRequired, &k.public(), b"same content", &b);
            assert_eq!(r.is_ok(), from == to, "{from:?} → {to:?}");
        }
    }
}

/// The quantum forger: knows the device's Ed25519 secret, can sign any Ed25519 message, and
/// holds real hybrid blocks the device made for other objects or contents. It can't make a
/// block that passes once `pq_required` applies.
#[test]
fn quantum_forger_cannot_produce_a_hybrid_block() {
    let victim = dev();
    let pk = victim.public();
    let target = b"forged op";
    // 1. Its own ML-DSA key.
    let forger = DeviceSigner { ed: victim.ed.clone(), pq: DeviceSigner::generate().pq };
    let b = sign_device(Obj::Op, &forger, target);
    assert_eq!(verify_device(Obj::Op, Policy::PqRequired, &pk, target, &b), Err(Error::BadSignature));
    // 2. A real PQ half from a real block (other content, or same content as another object).
    for (obj, content) in [(Obj::Op, &b"real op"[..]), (Obj::Segment, &target[..]), (Obj::Export, &target[..])] {
        let real = sign_device(obj, &victim, content);
        let m = block_message(label::OP, Alg::Ed25519MlDsa65, target);
        let forged = [&[0x02u8][..], &victim.ed.sign(&m).to_bytes(), &real[65..]].concat();
        assert_eq!(verify_device(Obj::Op, Policy::PqRequired, &pk, target, &forged), Err(Error::BadSignature));
    }
    // 3. Before the switch, the forger's classic block still passes: that is accepted risk R1.
    let classic = sign_device_classic(Obj::Op, &victim, target);
    assert!(verify_device(Obj::Op, Policy::Classic, &pk, target, &classic).is_ok());
}

// ---- admin blocks --------------------------------------------------------------------------

#[test]
fn admin_block_128s_round_trip_and_policy() {
    let k = AdminSigner::<Sha2_128s>::from_ask2(&rand32(), &VID);
    let pk = k.public();
    assert_eq!(pk.to_bytes().len(), 64);
    let b = sign_admin(&k, b"admin op");
    assert_eq!(b.len(), 7921);
    assert_eq!(b[0], 0x03);
    assert!(verify_admin(Policy::PqRequired, &pk, b"admin op", &b).is_ok());
    assert!(verify_admin(Policy::PqRequired, &pk, b"other op", &b).is_err());
    // Stripped to Ed25519 alone: wrong message under Classic, refused under PqRequired.
    let stripped = [&[0x01u8][..], &b[1..65]].concat();
    assert_eq!(verify_admin(Policy::Classic, &pk, b"admin op", &stripped), Err(Error::BadSignature));
    assert_eq!(verify_admin(Policy::PqRequired, &pk, b"admin op", &stripped), Err(Error::PolicyRefused));
    // Each half required.
    for i in [10usize, 70, 4000, 7920] {
        let mut x = b.clone();
        x[i] ^= 1;
        assert!(verify_admin(Policy::PqRequired, &pk, b"admin op", &x).is_err());
    }
    // A 128f block is not accepted where 128s is the admin alg.
    let kf = AdminSigner::<Sha2_128f>::from_ask2(&rand32(), &VID);
    let bf = sign_admin(&kf, b"admin op");
    assert_eq!(verify_admin(Policy::Classic, &pk, b"admin op", &bf), Err(Error::PolicyRefused));
}

#[test]
fn admin_and_device_blocks_never_cross() {
    // Admin ops use their own label and alg; a device block can't stand in for one.
    let d = dev();
    let a = AdminSigner::<Sha2_128s>::from_ask2(&rand32(), &VID);
    let db = sign_device(Obj::Op, &d, b"x");
    assert!(verify_admin(Policy::Classic, &a.public(), b"x", &db).is_err());
    let ab = sign_admin(&a, b"x");
    assert!(verify_device(Obj::Op, Policy::Classic, &d.public(), b"x", &ab).is_err());
}

#[test]
fn ask2_derivation_is_deterministic_and_separated() {
    let ask2 = [9u8; 32];
    let a = AdminSigner::<Sha2_128s>::from_ask2(&ask2, &VID).public().to_bytes();
    let b = AdminSigner::<Sha2_128s>::from_ask2(&ask2, &VID).public().to_bytes();
    let c = AdminSigner::<Sha2_128s>::from_ask2(&ask2, &[2; 16]).public().to_bytes();
    let f = AdminSigner::<Sha2_128f>::from_ask2(&ask2, &VID).public().to_bytes();
    assert_eq!(a, b);
    assert_ne!(a, c);
    assert_ne!(a[32..], f[32..]); // different HKDF info per parameter set
    assert_eq!(a[..32], f[..32]); // the Ed25519 half is the same key
}

// ---- device_pq_bind proof of possession (B4, P3-3) --------------------------------------------

#[test]
fn pq_bind_pop_binds_vault_device_and_both_keys() {
    let k = dev();
    let pk = k.public();
    let pop = pq_bind_pop(&VID, &DEV, &k);
    assert!(pq_bind_check(&VID, &DEV, &pk, &pop));
    assert!(!pq_bind_check(&[0; 16], &DEV, &pk, &pop));
    assert!(!pq_bind_check(&VID, &[0; 16], &pk, &pop));
    // Someone else's DPK with the same DPK_pq.
    let mut other = pk.clone();
    other.ed = dev().public().ed;
    assert!(!pq_bind_check(&VID, &DEV, &other, &pop));
    // A forger can't claim a victim's DPK_pq for its own device (it has no ML-DSA secret).
    let forger_dev = [3u8; 16];
    assert!(!pq_bind_check(&VID, &forger_dev, &pk, &pop));
    // But a quantum forger who binds *its own* fresh DPK_pq to the victim's device_id makes a
    // valid PoP: the PoP proves possession, not ownership. That is R3 (two binds void each other).
    let forger = DeviceSigner { ed: k.ed.clone(), pq: DeviceSigner::generate().pq };
    let fpop = pq_bind_pop(&VID, &DEV, &forger);
    assert!(pq_bind_check(&VID, &DEV, &forger.public(), &fpop));
}

// ---- labels ----------------------------------------------------------------------------------

/// Every Ed25519 label the device or admin key signs under today (from `core/`).
const V1_SIG_LABELS: [&[u8]; 9] = [
    b"keylet/v1/op-sig",
    b"keylet/v1/snap-sig",
    b"keylet/v1/mb-seg-sig",
    b"keylet/v1/admin-sig",
    b"keylet/v1/ctl/lock-all",
    b"keylet/v1/ctl/wiped",
    b"keylet/v1/pair/hello",
    b"keylet/v1/export",
    b"keylet/v2/pair/hello", // Phase 1 Hello: label ‖ T[32] ‖ H[32]
];

#[test]
fn phase3_labels_are_prefix_free_and_disjoint_from_existing_ones() {
    let all: Vec<&[u8]> = label::ALL.iter().copied().collect();
    for (i, a) in all.iter().enumerate() {
        assert!(a.len() <= 255, "FIPS 204/205 context limit");
        for (j, b) in all.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "{} is a prefix of {}", String::from_utf8_lossy(a), String::from_utf8_lossy(b));
            }
        }
        for old in V1_SIG_LABELS {
            assert!(!old.starts_with(a) && !a.starts_with(old), "{} vs {}", String::from_utf8_lossy(a), String::from_utf8_lossy(old));
        }
    }
    // Phase 2 already signs op v2 with alg 0x01 under "keylet/v2/op-sig"; the alg byte
    // separates that from the hybrid (tested above), so the Op label is shared on purpose.
    assert_eq!(label::OP, b"keylet/v2/op-sig");
}
