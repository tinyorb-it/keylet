//! The clean cutover's formats (ADR 0013 step 3a): `q_genesis` and `chain_id` (B-T6), enrolment
//! judged by the invitee table (V3), `kit_set` (V6), invites checked against the genesis (B-T1,
//! V8), op v3 and segment v3 (0x02 only).

use keylet_crypto::agility::{sig_label, sign_ed25519_block};
use keylet_crypto::{
    AdminKeyQ, DeviceId, DeviceKeys, DevicePqKey, Error as CryptoError, KdfClass, Olk, VaultId,
    VaultKey, XWingKeyPair,
};
use keylet_sync::mailbox::{
    QSegment, Segment, open_segment, open_segment_v3, seal_segment, seal_segment_v3,
};
use keylet_sync::qchain::{
    GenesisBody, HSIG_DEVICE_LEN, Invitee, QGenesis, QInvite, QKeys, QOp, QSignerKeys, QSlot,
    SnapshotRef, enrol, kind, kit_set, sign_qop, split_qop, verify_enrolment, verify_kit_set,
    verify_qop,
};
use keylet_sync::{Error, Hlc, KeyId, VersionVector};

const V: VaultId = [7; 16];
const PW: &str = "correct horse battery staple";

struct Dev {
    id: DeviceId,
    keys: DeviceKeys,
    pq: DevicePqKey,
    /// Its fresh new-chain DKPK (Q4).
    fresh: XWingKeyPair,
}

fn dev(n: u8) -> Dev {
    let mut b = [0u8; 96];
    for (i, x) in b.iter_mut().enumerate() {
        *x = n.wrapping_mul(37).wrapping_add(i as u8);
    }
    Dev {
        id: [n; 16],
        keys: DeviceKeys::from_secret_bytes(&b),
        pq: DevicePqKey::from_seed(&[n.wrapping_add(100); 32]),
        fresh: XWingKeyPair::from_seed(&[n.wrapping_add(200); 32]),
    }
}

impl Dev {
    fn row(&self) -> Invitee {
        Invitee {
            device_id: self.id,
            dpk: self.keys.dpk(),
            dkpk: self.keys.dkpk().as_bytes().to_vec(),
        }
    }
    fn qkeys(&self) -> QKeys {
        QKeys::new(&self.pq, self.fresh.public())
    }
    fn signer(&self) -> QSignerKeys {
        QSignerKeys {
            dpk: self.keys.dpk(),
            mldsa: self.pq.public(),
        }
    }
}

fn ask() -> AdminKeyQ {
    AdminKeyQ::from_bytes(&[0x55; 32], &V)
}

fn body(author: &Dev, others: &[&Dev], ask: &AdminKeyQ) -> GenesisBody {
    let mut invitees: Vec<Invitee> = others.iter().map(|d| d.row()).collect();
    invitees.push(author.row());
    invitees.sort_by_key(|i| i.device_id);
    GenesisBody {
        vault_id: V,
        hlc: Hlc(0x0190_0000_0000_0001),
        author: author.id,
        apk_q: ask.public(),
        author_keys: author.qkeys(),
        invitees,
        snapshot: SnapshotRef {
            len: 1234,
            hash: [0xAB; 32],
        },
        removals: vec![vec![1, 2, 3]],
    }
}

fn genesis(author: &Dev, others: &[&Dev]) -> QGenesis {
    let a = ask();
    QGenesis::sign(body(author, others, &a), &a, &author.keys, &author.pq).unwrap()
}

fn slot(g: &QGenesis, d: &Dev, seq: u64) -> QSlot {
    QSlot {
        chain_id: g.chain_id(),
        epoch: 0,
        device_id: d.id,
        seq,
        hlc: Hlc(0x0190_0000_0001_0000 + seq),
    }
}

// ---- genesis and chain_id (V3, B-T6) -------------------------------------------------------

#[test]
fn genesis_round_trip_and_both_signatures_checked() {
    let (a, b) = (dev(1), dev(2));
    let g = genesis(&a, &[&b]);
    let wire = g.encode();
    let back = QGenesis::open(&wire).unwrap();
    assert_eq!(back, g);
    assert_eq!(back.chain_id(), g.chain_id());
    assert_eq!(g.body().invitee(&b.id).unwrap().dpk, b.keys.dpk());

    // Any flipped bit in the body or either block is refused.
    let len = wire.len();
    for pos in [20, len - 4000, len - 10] {
        let mut w = wire.clone();
        w[pos] ^= 1;
        assert!(QGenesis::open(&w).is_err(), "bit at {pos}");
    }
}

/// B-T6: two geneses with the same signer and body are one chain; different bodies are two.
#[test]
fn chain_id_is_the_body_hash() {
    let (a, b) = (dev(1), dev(2));
    let k = ask();
    let g1 = QGenesis::sign(body(&a, &[&b], &k), &k, &a.keys, &a.pq).unwrap();
    let g2 = QGenesis::sign(body(&a, &[&b], &k), &k, &a.keys, &a.pq).unwrap();
    assert_ne!(g1.encode(), g2.encode(), "hedged signatures differ");
    assert_eq!(g1.chain_id(), g2.chain_id(), "one body, one chain");
    let mut other = body(&a, &[&b], &k);
    other.hlc = Hlc(other.hlc.0 + 1);
    let g3 = QGenesis::sign(other, &k, &a.keys, &a.pq).unwrap();
    assert_ne!(
        g1.chain_id(),
        g3.chain_id(),
        "different bodies, different chains"
    );
    let mut fewer = body(&a, &[], &k);
    fewer.removals.clear();
    assert_ne!(
        QGenesis::sign(fewer, &k, &a.keys, &a.pq)
            .unwrap()
            .chain_id(),
        g1.chain_id()
    );
}

#[test]
fn genesis_signer_must_match_its_body() {
    let (a, b) = (dev(1), dev(2));
    let k = ask();
    // ASKq that isn't the body's APKq.
    let other = AdminKeyQ::from_bytes(&[0x56; 32], &V);
    assert_eq!(
        QGenesis::sign(body(&a, &[&b], &k), &other, &a.keys, &a.pq).err(),
        Some(Error::WrongAdminKey)
    );
    // Another device's keys for the author.
    assert_eq!(
        QGenesis::sign(body(&a, &[&b], &k), &k, &b.keys, &a.pq).err(),
        Some(Error::KeyMismatch)
    );
    assert_eq!(
        QGenesis::sign(body(&a, &[&b], &k), &k, &a.keys, &b.pq).err(),
        Some(Error::KeyMismatch)
    );
    // The author must be in the table; the table strictly ascending.
    let mut nb = body(&a, &[&b], &k);
    nb.invitees.retain(|i| i.device_id != a.id);
    assert!(QGenesis::sign(nb, &k, &a.keys, &a.pq).is_err());
    let mut unsorted = body(&a, &[&b], &k);
    unsorted.invitees.reverse();
    assert!(QGenesis::sign(unsorted, &k, &a.keys, &a.pq).is_err());
    let mut dup = body(&a, &[&b], &k);
    dup.invitees.push(dup.invitees[1].clone());
    assert!(QGenesis::sign(dup, &k, &a.keys, &a.pq).is_err());
}

/// A genesis whose author row names a DPK the author doesn't hold can't be made to verify by
/// a forger with only ASKq: it would need the author's DSK (or the forger is the author).
#[test]
fn genesis_author_row_is_what_the_author_signature_is_checked_under() {
    let (a, b) = (dev(1), dev(2));
    let k = ask();
    let g = genesis(&a, &[&b]);
    // Rebuild the wire with a body whose author row has b's DPK, keeping a's blocks.
    let mut forged = body(&a, &[&b], &k);
    for r in &mut forged.invitees {
        if r.device_id == a.id {
            r.dpk = b.keys.dpk();
        }
    }
    let real = keylet_cbor::decode(&g.encode()).unwrap();
    let keylet_cbor::Value::Map(mut m) = real else {
        panic!()
    };
    m[0].1 = keylet_cbor::Value::Bytes(forged.encode());
    let w = keylet_cbor::encode(&keylet_cbor::Value::Map(m));
    assert!(QGenesis::open(&w).is_err());
}

// ---- enrolment (CU2, V3, B-T6) -------------------------------------------------------------

#[test]
fn enrolment_verifies_against_the_invitee_table() {
    let (a, b, c) = (dev(1), dev(2), dev(3));
    let g = genesis(&a, &[&b]);
    let k = ask();
    let e = enrol(&slot(&g, &b, 1), &b.qkeys(), &k, &b.keys, &b.pq).unwrap();
    let got = verify_enrolment(&g, &e).unwrap();
    assert_eq!(got.device_id, b.id);
    assert_eq!(*got.keys.mldsa(), *b.pq.public());
    assert_eq!(got.keys.dkpk(), b.fresh.public().as_bytes());
    assert_eq!(got.signer(g.body()).unwrap(), b.signer());

    // A device not in the table can't enrol, whatever keys it holds.
    let ec = enrol(&slot(&g, &c, 1), &c.qkeys(), &k, &c.keys, &c.pq).unwrap();
    assert_eq!(verify_enrolment(&g, &ec).err(), Some(Error::UnknownDevice));

    // Another chain's genesis doesn't accept it.
    let g2 = genesis(&a, &[&b, &c]);
    assert!(verify_enrolment(&g2, &e).is_err());
}

/// B-T6 / V3: the Ed25519 half is judged under the table's DPK. A thief with the password (so
/// with ASKq) but without b's DSK can't enrol in b's name, even if some old registry it forged
/// lists the thief's key for b: the verifier never reads an old registry.
#[test]
fn enrolment_needs_the_table_dpk_and_ask_q() {
    let (a, b, thief) = (dev(1), dev(2), dev(9));
    let g = genesis(&a, &[&b]);
    let k = ask();
    // The thief signs with its own DSK and a fresh ML-DSA key, in b's slot.
    let s = slot(&g, &b, 1);
    let forged = enrol(&s, &thief.qkeys(), &k, &thief.keys, &thief.pq).unwrap();
    assert_eq!(
        verify_enrolment(&g, &forged).err(),
        Some(Error::Crypto(CryptoError::BadSignature))
    );
    // b's DSK but a forger's ASKq (no password): refused.
    let wrong_ask = AdminKeyQ::from_bytes(&[0x66; 32], &V);
    let no_pw = enrol(&s, &b.qkeys(), &wrong_ask, &b.keys, &b.pq).unwrap();
    assert_eq!(
        verify_enrolment(&g, &no_pw).err(),
        Some(Error::Crypto(CryptoError::BadSignature))
    );
    // The enrolled ML-DSA key must be the one signing (proof of possession).
    assert_eq!(
        enrol(
            &s,
            &QKeys::new(&thief.pq, b.fresh.public()),
            &k,
            &b.keys,
            &b.pq
        )
        .err(),
        Some(Error::KeyMismatch)
    );
}

#[test]
fn enrolment_admin_signature_binds_the_whole_op() {
    let (a, b) = (dev(1), dev(2));
    let g = genesis(&a, &[&b]);
    let k = ask();
    let e = enrol(&slot(&g, &b, 1), &b.qkeys(), &k, &b.keys, &b.pq).unwrap();
    // Move the body (with its admin block) to another seq and re-sign the op with b's keys: the
    // admin block, bound to seq 1, no longer verifies.
    let (op, _, _) = split_qop(&e).unwrap();
    let moved = QOp { seq: 2, ..op };
    let resigned = sign_qop(&moved, &b.keys, &b.pq).unwrap();
    assert_eq!(
        verify_enrolment(&g, &resigned).err(),
        Some(Error::Crypto(CryptoError::BadSignature))
    );
}

// ---- kit_set (V6) --------------------------------------------------------------------------

#[test]
fn kit_set_round_trip_and_checks() {
    let (a, b) = (dev(1), dev(2));
    let g = genesis(&a, &[&b]);
    let k = ask();
    let rpk = XWingKeyPair::from_seed(&[0x77; 32]);
    let fpk = keylet_crypto::FrodoKeyPair::from_seed(&[0x78; keylet_crypto::FRODO_SEED_LEN]);
    let op = kit_set(
        &slot(&g, &a, 1),
        rpk.public(),
        fpk.public(),
        &k,
        &a.keys,
        &a.pq,
    )
    .unwrap();
    let ks = verify_kit_set(&g, &g.body().author_signer().unwrap(), &op).unwrap();
    assert_eq!(ks.setter, a.id);
    assert_eq!(ks.rpk, rpk.public().as_bytes());
    assert_eq!(ks.fpk.as_deref(), Some(fpk.public().as_bytes()));
    // ADR 0013 Phase 4, P4-5 (B8): FPK is under the admin signature. A device re-signing the
    // op with another FPK but the original admin block (a device key without ASKq) is refused.
    {
        use keylet_cbor::Value;
        let other = keylet_crypto::FrodoKeyPair::from_seed(&[0x79; keylet_crypto::FRODO_SEED_LEN]);
        let (mut qop, _, _) = keylet_sync::qchain::split_qop(&op).unwrap();
        let Value::Map(mut m) = keylet_cbor::decode(&qop.body).unwrap() else {
            panic!("body is a map")
        };
        m[1].1 = Value::Bytes(other.public().as_bytes().to_vec());
        qop.body = keylet_cbor::encode(&Value::Map(m));
        let forged = keylet_sync::qchain::sign_qop(&qop, &a.keys, &a.pq).unwrap();
        assert!(verify_kit_set(&g, &a.signer(), &forged).is_err());
    }
    // A pre-Phase-4 Kit (no FPK) still verifies and reads as such.
    let legacy =
        keylet_sync::qchain::kit_set_pre_phase4(&slot(&g, &a, 1), rpk.public(), &k, &a.keys, &a.pq)
            .unwrap();
    let ks = verify_kit_set(&g, &a.signer(), &legacy).unwrap();
    assert_eq!(ks.fpk, None);
    // A malformed FPK (one byte short) is refused even under a valid admin signature.
    assert!(keylet_crypto::FrodoPublicKey::from_bytes(&fpk.public().as_bytes()[1..]).is_err());
    // Under another device's keys: refused.
    assert!(verify_kit_set(&g, &b.signer(), &op).is_err());
    // Without ASKq: refused.
    let bad = kit_set(
        &slot(&g, &a, 1),
        rpk.public(),
        fpk.public(),
        &AdminKeyQ::from_bytes(&[1; 32], &V),
        &a.keys,
        &a.pq,
    )
    .unwrap();
    assert!(verify_kit_set(&g, &a.signer(), &bad).is_err());
    // An enrolment is not a kit_set and vice versa.
    let e = enrol(&slot(&g, &b, 1), &b.qkeys(), &k, &b.keys, &b.pq).unwrap();
    assert!(verify_kit_set(&g, &b.signer(), &e).is_err());
    assert!(verify_enrolment(&g, &op).is_err());
}

// ---- op v3 ---------------------------------------------------------------------------------

#[test]
fn q_ops_accept_only_the_hybrid() {
    let (a, b) = (dev(1), dev(2));
    let g = genesis(&a, &[&b]);
    let op = QOp {
        chain_id: g.chain_id(),
        epoch: 0,
        device_id: a.id,
        seq: 3,
        hlc: Hlc(5),
        kind: 0x01,
        body: vec![0xA0],
    };
    let signed = sign_qop(&op, &a.keys, &a.pq).unwrap();
    assert_eq!(signed.len(), op.encode().len() + HSIG_DEVICE_LEN);
    assert_eq!(verify_qop(&signed, &a.signer()).unwrap(), op);
    assert!(verify_qop(&signed, &b.signer()).is_err());
    // Strip: Op_bytes ‖ the Ed25519 half re-tagged 0x01.
    let ob = op.encode();
    let mut stripped = ob.clone();
    stripped.push(0x01);
    stripped.extend_from_slice(&signed[ob.len() + 1..ob.len() + 65]);
    assert!(verify_qop(&stripped, &a.signer()).is_err());
    // Downgrade: a valid Ed25519 block over the same bytes.
    let mut classic = ob.clone();
    classic
        .extend_from_slice(&sign_ed25519_block(sig_label::OP, &ob, |m| a.keys.sign(m)).to_bytes());
    assert!(verify_qop(&classic, &a.signer()).is_err());
    // A v1/v2 op never parses as v3: the version is part of the signed bytes.
    let mut v2 = op.encode();
    let pos = v2.iter().position(|&x| x == 0x03).unwrap();
    v2[pos] = 0x02;
    assert!(QOp::decode(&v2).is_err());
    assert_eq!(kind::Q_ENROL, 0x1D);
    assert_eq!(kind::KIT_SET, 0x1E);
}

// ---- invites (B-T1, V8) --------------------------------------------------------------------

fn params() -> keylet_crypto::KdfParams {
    KdfClass::Constrained.params()
}

/// B-T1 at the chain level: an invite opens only for its chain, device and key, with the
/// password, and only if its ASKq gives the genesis APKq.
#[test]
fn invites_check_against_the_genesis() {
    let (a, b, c) = (dev(1), dev(2), dev(3));
    let g = genesis(&a, &[&b]);
    let k = ask();
    let vkq = VaultKey::from_bytes([0x11; 32]);
    let inv = QInvite::seal(&g, &b.id, PW, params(), &k, &vkq).unwrap();
    let back = QInvite::decode(&inv.encode()).unwrap();
    assert_eq!(back, inv);
    assert_eq!(back.address(), inv.address());
    let opened = back.open(&g, b.keys.dkpk_pair(), &b.id, PW).unwrap();
    assert_eq!(opened.vault_key().expose(), vkq.expose());
    assert_eq!(opened.admin_key(&V).public(), g.body().apk_q);

    assert_eq!(
        inv.open(&g, b.keys.dkpk_pair(), &b.id, "not the password")
            .err(),
        Some(Error::Crypto(CryptoError::WrongPassword))
    );
    assert!(
        inv.open(&g, a.keys.dkpk_pair(), &a.id, PW).is_err(),
        "other device"
    );
    assert_eq!(
        inv.open(&g, c.keys.dkpk_pair(), &b.id, PW).err(),
        Some(Error::KeyMismatch),
        "other DKPK"
    );
    let g2 = genesis(&a, &[&b, &c]);
    assert!(
        inv.open(&g2, b.keys.dkpk_pair(), &b.id, PW).is_err(),
        "other chain"
    );
    // Not invited: nothing to seal to.
    assert_eq!(
        QInvite::seal(&g, &c.id, PW, params(), &k, &vkq).err(),
        Some(Error::UnknownDevice)
    );
    // An invite carrying another ASKq (a thief who knows the password and makes its own admin
    // key) is refused against this genesis.
    let thief_ask = AdminKeyQ::from_bytes(&[0x99; 32], &V);
    let chain_id = g.chain_id();
    let forged = QInvite {
        sealed: keylet_crypto::seal_invite(
            keylet_crypto::InviteTarget {
                vault_id: &V,
                chain_id: &chain_id,
                device_id: &b.id,
                dkpk: b.keys.dkpk(),
            },
            PW,
            params(),
            &thief_ask,
            &vkq,
        )
        .unwrap(),
        ..inv.clone()
    };
    assert_eq!(
        forged.open(&g, b.keys.dkpk_pair(), &b.id, PW).err(),
        Some(Error::WrongAdminKey)
    );
    assert!(QInvite::decode(&[0u8; 20_000]).is_err());
}

// ---- segment v3 ----------------------------------------------------------------------------

#[test]
fn segment_v3_round_trip_and_old_readers_drop_it() {
    let (a, b) = (dev(1), dev(2));
    let g = genesis(&a, &[&b]);
    let olk = Olk::derive(&VaultKey::from_bytes([3; 32]), &V, 0);
    let key: KeyId = (0, [4; 32]);
    let mut vv = VersionVector::default();
    vv.set(a.id, 7);
    let seg = QSegment {
        writer: a.id,
        vv,
        records: vec![vec![1; 40], vec![2; 50]],
        controls: vec![vec![3; 10]],
    };
    let cid = g.chain_id();
    let wire = seal_segment_v3(&olk, &V, &cid, key, &seg, &a.keys, &a.pq).unwrap();
    let o = open_segment_v3(&olk, &V, &cid, key, &wire).unwrap();
    assert_eq!(o.segment, seg);
    assert!(o.verify(&a.signer()));
    assert!(!o.verify(&b.signer()));
    assert!(
        open_segment_v3(&olk, &V, &[0; 32], key, &wire).is_err(),
        "other chain"
    );
    assert!(open_segment_v3(&olk, &V, &cid, (0, [5; 32]), &wire).is_err());
    // A reader from before 3a drops it as malformed.
    assert!(open_segment(&olk, &V, key, &wire).is_err());
    // A v1 segment never opens as v3.
    let v1 = seal_segment(
        &olk,
        &V,
        key,
        &Segment {
            writer: a.id,
            vv: VersionVector::default(),
            records: vec![vec![1; 40]],
        },
        |m| a.keys.sign(m),
    )
    .unwrap();
    assert!(open_segment_v3(&olk, &V, &cid, key, &v1).is_err());
}
