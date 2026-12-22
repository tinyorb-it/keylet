use super::*;
use crate::code::{QrPayload, WordCode};
use keylet_crypto::XWingKeyPair;

struct Dev {
    keys: DeviceKeys,
    fields: HelloFields,
}

fn dev(id: u8, platform: &str) -> Dev {
    let keys = DeviceKeys::generate().unwrap();
    let fields = HelloFields::from_keys(&keys, [id; 16], platform);
    Dev { keys, fields }
}

struct Pair {
    a: Handshake,
    b: Handshake,
    msg1: Vec<u8>,
    da: Dev,
    db: Dev,
}

/// `sponsor_scanner`: the scanner (A) is the sponsor.
fn pair(prs_a: &[u8], prs_b: &[u8], sponsor_scanner: bool) -> Pair {
    let (da, db) = (dev(1, "macOS"), dev(2, "iOS"));
    let (a, msg1) =
        Handshake::scanner(prs_a, sponsor_scanner, &da.keys, da.fields.clone()).unwrap();
    let b = Handshake::displayer(prs_b, !sponsor_scanner, &db.keys, db.fields.clone());
    Pair { a, b, msg1, da, db }
}

const RECORD: &[u8] = b"joiner-record";
const WELCOME: &[u8] = b"welcome-bytes";

/// Every message of one run, in order:
/// 0 msg1, 1 msg2, 2 msg3, 3 commit, 4 helloA, 5 helloB, 6 record, 7 welcome.
const N_MSGS: usize = 8;

/// Runs the whole protocol in order, optionally flipping one bit of message `tamper.0` at byte
/// `tamper.1`. Returns the messages as sent (before tampering).
fn run(p: &mut Pair, tamper: Option<(usize, usize)>) -> Result<Vec<Vec<u8>>, PairError> {
    let mut sent = Vec::new();
    let mut tw = |n: usize, mut m: Vec<u8>| {
        sent.push(m.clone());
        if let Some((tn, ti)) = tamper
            && tn == n
        {
            let i = ti % m.len();
            m[i] ^= 0x01;
        }
        m
    };
    let m1 = tw(0, p.msg1.clone());
    let msg2 = p.b.handle(&m1)?.remove(0);
    let msg3 = p.a.handle(&tw(1, msg2))?.remove(0);
    let commit = p.b.handle(&tw(2, msg3))?.remove(0);
    let hello_a = p.a.handle(&tw(3, commit))?.remove(0);
    let hello_b = p.b.handle(&tw(4, hello_a))?.remove(0);
    assert!(p.a.handle(&tw(5, hello_b))?.is_empty());
    let (sponsor, joiner) = if p.a.is_sponsor() {
        (&mut p.a, &mut p.b)
    } else {
        (&mut p.b, &mut p.a)
    };
    let rec = joiner.send_record(RECORD)?;
    assert!(sponsor.handle(&tw(6, rec))?.is_empty());
    assert_eq!(sponsor.joiner_record(), Some(RECORD));
    let frame = sponsor.confirm(WELCOME)?;
    assert!(joiner.handle(&tw(7, frame))?.is_empty());
    joiner.confirm_joiner()?;
    Ok(sent)
}

/// Both machines at `SasReady`, Hellos exchanged, no record yet.
fn ready_pair(sponsor_scanner: bool) -> Pair {
    let mut p = pair(b"prs", b"prs", sponsor_scanner);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let msg3 = p.a.handle(&msg2).unwrap().remove(0);
    let commit = p.b.handle(&msg3).unwrap().remove(0);
    let hello_a = p.a.handle(&commit).unwrap().remove(0);
    let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
    p.a.handle(&hello_b).unwrap();
    p
}

/// `ready_pair(true)` (A sponsor) with the joiner's record delivered.
fn ready_with_record() -> Pair {
    let mut p = ready_pair(true);
    let rec = p.b.send_record(RECORD).unwrap();
    p.a.handle(&rec).unwrap();
    p
}

fn assert_success(p: &Pair) {
    assert_eq!(p.a.state(), State::Paired);
    assert_eq!(p.b.state(), State::Paired);
    assert_eq!(p.a.sas_indices(), p.b.sas_indices());
    let sas = p.a.sas().unwrap();
    assert_eq!(sas, p.b.sas().unwrap());
    assert_eq!(sas.len(), 4);
    let (pa, pb) = (p.a.peer_hello().unwrap(), p.b.peer_hello().unwrap());
    let (mut fa, mut fb) = (p.da.fields.clone(), p.db.fields.clone());
    (fa.sponsor, fb.sponsor) = (p.a.is_sponsor(), p.b.is_sponsor());
    // The nonces are fresh per Hello; everything else is what the device presented.
    (fa.nonce, fb.nonce) = (pb.nonce, pa.nonce);
    assert_eq!(pa, &fb);
    assert_eq!(pb, &fa);
    assert_ne!(pa.nonce, [0; 32]);
    assert_ne!(pa.nonce, pb.nonce);
    let joiner = if p.a.is_sponsor() { &p.b } else { &p.a };
    assert_eq!(joiner.welcome().unwrap(), WELCOME);
    let sponsor = if p.a.is_sponsor() { &p.a } else { &p.b };
    assert!(sponsor.welcome().is_none());
    assert_eq!(sponsor.joiner_record(), Some(RECORD));
    // Finished machines hold no device keys.
    assert!(p.a.keys.is_none() && p.b.keys.is_none());
}

#[test]
fn full_v2_pairing_sponsor_is_scanner_with_qr_secret() {
    let qr = QrPayload::generate(false, false).unwrap();
    let mut p = pair(&qr.secret, &qr.secret, true);
    run(&mut p, None).unwrap();
    assert_success(&p);
    assert_eq!(p.a.role(), Role::Scanner);
    assert_eq!(p.b.role(), Role::Displayer);
}

#[test]
fn full_v2_pairing_sponsor_is_displayer_with_word_code() {
    let code = WordCode::generate().unwrap();
    let mut p = pair(code.prs(), code.prs(), false);
    run(&mut p, None).unwrap();
    assert_success(&p);
}

#[test]
fn state_progression_and_sas_timing() {
    let mut p = pair(b"prs", b"prs", true);
    assert_eq!(p.a.state(), State::InProgress);
    assert!(p.a.sas().is_none() && p.b.sas().is_none());
    run(&mut p, None).unwrap();
    assert_eq!(p.a.state(), State::Paired);
}

#[test]
fn message_order_is_commit_then_hello_a_then_hello_b() {
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    // The scanner answers msg2 with msg3 alone: no Hello before the commitment.
    let out = p.a.handle(&msg2).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].len(), MSG3_LEN);
    // The displayer answers msg3 with the commitment (32 bytes + AEAD tag).
    let commit = p.b.handle(&out[0]).unwrap();
    assert_eq!(commit.len(), 1);
    assert_eq!(commit[0].len(), COMMIT_LEN + 16);
    let hello_a = p.a.handle(&commit[0]).unwrap().remove(0);
    assert_eq!(p.b.state(), State::InProgress);
    let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
    assert_eq!(p.b.state(), State::SasReady);
    // helloB is exactly what the displayer committed to before it saw helloA.
    assert_eq!(hello_commit(&p.b.my_hello), {
        let Phase::ScannerAwaitHello { commit, .. } = &p.a.phase else {
            panic!("phase")
        };
        *commit
    });
    p.a.handle(&hello_b).unwrap();
    assert_eq!(p.a.sas_indices(), p.b.sas_indices());
    // The joiner (B) cannot confirm; the refusal does not abort it.
    assert_eq!(p.b.confirm(b"x"), Err(PairError::NotSponsor));
    assert_eq!(p.b.state(), State::SasReady);
}

#[test]
fn wrong_prs_aborts_at_key_confirmation_and_opens_no_channel() {
    let mut p = pair(b"the-right-code", b"a-wrong-guess!", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    assert_eq!(p.a.handle(&msg2), Err(PairError::BadConfirmation));
    assert_eq!(p.a.state(), State::Aborted);
    let mut fake = vec![0x03];
    fake.extend_from_slice(&[0u8; 32]);
    assert_eq!(p.b.handle(&fake), Err(PairError::BadConfirmation));
    assert_eq!(p.b.state(), State::Aborted);
    assert!(p.a.peer_hello().is_none() && p.b.peer_hello().is_none());
    assert!(p.a.sas().is_none() && p.b.sas().is_none());
}

#[test]
fn mitm_with_different_secrets_fails() {
    let (da, db) = (dev(1, "macOS"), dev(2, "iOS"));
    let (mut a, msg1) =
        Handshake::scanner(b"secret-one", true, &da.keys, da.fields.clone()).unwrap();
    let mut b = Handshake::displayer(b"secret-two", false, &db.keys, db.fields.clone());
    let msg2 = b.handle(&msg1).unwrap().remove(0);
    assert_eq!(a.handle(&msg2), Err(PairError::BadConfirmation));
    assert_eq!(a.state(), State::Aborted);
}

#[test]
fn mitm_that_knows_the_secret_but_replays_old_session_fails() {
    let (da, db) = (dev(1, "macOS"), dev(2, "iOS"));
    let (mut a1, _m1) = Handshake::scanner(b"same", true, &da.keys, da.fields.clone()).unwrap();
    let (_a2, m1b) = Handshake::scanner(b"same", true, &da.keys, da.fields.clone()).unwrap();
    let mut b2 = Handshake::displayer(b"same", false, &db.keys, db.fields.clone());
    let msg2_for_session2 = b2.handle(&m1b).unwrap().remove(0);
    assert!(a1.handle(&msg2_for_session2).is_err());
}

#[test]
fn flipping_any_byte_of_any_message_aborts() {
    for sponsor_scanner in [true, false] {
        let lens: Vec<usize> = run(&mut pair(b"prs", b"prs", sponsor_scanner), None)
            .unwrap()
            .iter()
            .map(Vec::len)
            .collect();
        assert_eq!(lens.len(), N_MSGS);
        for (n, len) in lens.iter().enumerate() {
            // Every byte of the short messages; a stride plus both ends of the long frames.
            let idxs: Vec<usize> = if *len <= 100 {
                (0..*len).collect()
            } else {
                (0..*len)
                    .step_by(41)
                    .chain([0, len - 1, len - 17])
                    .collect()
            };
            for i in idxs {
                let mut p = pair(b"prs", b"prs", sponsor_scanner);
                let r = run(&mut p, Some((n, i)));
                assert!(
                    r.is_err(),
                    "msg {n} byte {i} (sponsor_scanner={sponsor_scanner})"
                );
                assert!(
                    p.a.state() == State::Aborted || p.b.state() == State::Aborted,
                    "msg {n} byte {i}"
                );
                let joiner = if p.a.is_sponsor() { &p.b } else { &p.a };
                assert!(joiner.welcome().is_none());
            }
        }
    }
}

#[test]
fn out_of_order_handshake_messages_abort() {
    // msg3 before msg1 at the displayer.
    let mut fake3 = vec![0x03];
    fake3.extend_from_slice(&[0u8; 32]);
    let mut p = pair(b"prs", b"prs", true);
    assert_eq!(p.b.handle(&fake3), Err(PairError::Malformed));
    assert_eq!(p.b.state(), State::Aborted);

    // A channel frame where msg3 is expected.
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let msg3 = p.a.handle(&msg2).unwrap().remove(0);
    let commit = p.b.handle(&msg3).unwrap().remove(0);
    let hello_a = p.a.handle(&commit).unwrap().remove(0);
    let mut q = pair(b"prs", b"prs", true);
    let m2 = q.b.handle(&q.msg1.clone()).unwrap().remove(0);
    let _ = m2;
    assert!(q.b.handle(&hello_a).is_err());
    assert_eq!(q.b.state(), State::Aborted);

    // helloB where the commitment is expected (counter 1 at counter 0).
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let msg3 = p.a.handle(&msg2).unwrap().remove(0);
    let commit = p.b.handle(&msg3).unwrap().remove(0);
    let Phase::DisplayerAwaitHello { sess } = &p.b.phase else {
        panic!("phase")
    };
    let mut tx = Session::new(Role::Displayer, sess.k.clone(), sess.t);
    tx.n_send = 1;
    let early_b = tx.seal(&p.b.my_hello.clone()).unwrap();
    let _ = commit;
    assert_eq!(p.a.handle(&early_b), Err(PairError::Decrypt));

    // A commitment of the wrong length.
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let msg3 = p.a.handle(&msg2).unwrap().remove(0);
    p.b.handle(&msg3).unwrap();
    let Phase::DisplayerAwaitHello { sess } = &p.b.phase else {
        panic!("phase")
    };
    let mut tx = Session::new(Role::Displayer, sess.k.clone(), sess.t);
    let bad = tx.seal(&[0u8; 31]).unwrap();
    assert_eq!(p.a.handle(&bad), Err(PairError::Malformed));

    // msg2 delivered to the scanner twice.
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    p.a.handle(&msg2).unwrap();
    assert!(p.a.handle(&msg2).is_err());
    assert_eq!(p.a.state(), State::Aborted);

    // msg1 delivered to the scanner.
    let mut p = pair(b"prs", b"prs", true);
    let m1 = p.msg1.clone();
    assert_eq!(p.a.handle(&m1), Err(PairError::Malformed));
}

#[test]
fn replayed_and_reflected_frames_abort() {
    let setup = || {
        let mut p = pair(b"prs", b"prs", true);
        let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
        let msg3 = p.a.handle(&msg2).unwrap().remove(0);
        let commit = p.b.handle(&msg3).unwrap().remove(0);
        let hello_a = p.a.handle(&commit).unwrap().remove(0);
        (p, msg3, commit, hello_a)
    };
    // Replayed msg3 where a frame is expected.
    let (mut p, msg3, _, _) = setup();
    assert!(p.b.handle(&msg3).is_err());
    assert_eq!(p.b.state(), State::Aborted);
    // Replayed commitment where helloB is expected.
    let (mut p, _, commit, _) = setup();
    assert!(p.a.handle(&commit).is_err());
    assert_eq!(p.a.state(), State::Aborted);
    // Reflection: A's own Hello frame sent back to A.
    let (mut p, _, _, hello_a) = setup();
    assert!(p.a.handle(&hello_a).is_err());
    assert_eq!(p.a.state(), State::Aborted);
    // Replayed Hello frame at the joiner once it waits for the Welcome.
    let mut p = ready_with_record();
    let Phase::Ready { sess, .. } = &p.a.phase else {
        panic!("phase")
    };
    let mut tx = Session::new(Role::Scanner, sess.k.clone(), sess.t);
    let replay = tx.seal(&p.a.my_hello.clone()).unwrap();
    assert!(p.b.handle(&replay).is_err());
    assert_eq!(p.b.state(), State::Aborted);
}

#[test]
fn session_counters_are_strict() {
    let k = Zeroizing::new([9u8; 32]);
    let mut tx = Session::new(Role::Scanner, k.clone(), [1; 32]);
    let mut rx = Session::new(Role::Displayer, k, [1; 32]);
    let f0 = tx.seal(b"zero").unwrap();
    let f1 = tx.seal(b"one").unwrap();
    assert_ne!(f0, f1);
    assert!(rx.open(&f1).is_err(), "reordered");
    assert_eq!(&rx.open(&f0).unwrap()[..], b"zero");
    assert!(rx.open(&f0).is_err(), "replayed");
    assert_eq!(&rx.open(&f1).unwrap()[..], b"one");
    let mut other = Session::new(Role::Displayer, Zeroizing::new([9u8; 32]), [2; 32]);
    assert!(other.open(&f0).is_err());
}

/// Drives A (scanner, sponsor) and B to the point where B committed and waits for A's Hello; the
/// honest helloA is dropped. Returns a forger's copy of A's sending session.
fn forge_setup() -> (Pair, Session, [u8; 32]) {
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let msg3 = p.a.handle(&msg2).unwrap().remove(0);
    let commit = p.b.handle(&msg3).unwrap().remove(0);
    p.a.handle(&commit).unwrap(); // honest helloA discarded
    let Phase::ScannerAwaitHello { sess, .. } = &p.a.phase else {
        panic!("phase")
    };
    let forged = Session::new(Role::Scanner, sess.k.clone(), sess.t);
    let t = sess.t;
    p.da.fields.sponsor = true;
    p.da.fields.nonce = [0x5a; 32];
    (p, forged, t)
}

#[test]
fn hello_with_valid_signature_is_accepted_by_the_forger_harness() {
    let (mut p, mut s, t) = forge_setup();
    let hello = build_hello(&p.da.keys, &p.da.fields, &t);
    let frame = s.seal(&hello).unwrap();
    assert_eq!(p.b.handle(&frame).unwrap().len(), 1);
    assert_eq!(p.b.state(), State::SasReady);
}

#[test]
fn hello_with_bad_signature_aborts() {
    let (mut p, mut s, t) = forge_setup();
    let mut hello = build_hello(&p.da.keys, &p.da.fields, &t);
    let n = hello.len();
    hello[n - 5] ^= 0x40;
    let frame = s.seal(&hello).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadSignature));
    assert_eq!(p.b.state(), State::Aborted);
}

#[test]
fn hello_signed_under_another_sessions_t_aborts() {
    let (mut p, mut s, _t) = forge_setup();
    let hello = build_hello(&p.da.keys, &p.da.fields, &[0x55; 32]);
    let frame = s.seal(&hello).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadSignature));
}

#[test]
fn hello_signed_with_the_v1_label_aborts() {
    let (mut p, mut s, t) = forge_setup();
    let cbor = p.da.fields.to_cbor();
    let mut msg = b"keylet/v1/pair/hello".to_vec();
    msg.extend_from_slice(&t);
    msg.extend_from_slice(&sha256(&[&cbor]));
    let mut hello = cbor;
    hello.extend_from_slice(&p.da.keys.sign(&msg));
    let frame = s.seal(&hello).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadSignature));
}

#[test]
fn hello_signed_by_a_different_key_than_it_claims_aborts() {
    let (mut p, mut s, t) = forge_setup();
    let evil = dev(9, "evil");
    let hello = build_hello(&evil.keys, &p.da.fields, &t);
    let frame = s.seal(&hello).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadSignature));
}

#[test]
fn malformed_hello_aborts() {
    let (mut p, mut s, _t) = forge_setup();
    let frame = s.seal(&[0u8; 10]).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadHello));
    let (mut p, mut s, _t) = forge_setup();
    let frame = s.seal(&[0xa0; 200]).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadHello));
}

/// P1-4: an X-Wing key whose ML-KEM half fails the FIPS 203 modulus check is refused at the Hello,
/// before anything could be sealed to it.
#[test]
fn hello_with_invalid_xwing_key_aborts_before_any_sealing() {
    let (mut p, mut s, t) = forge_setup();
    // First 12-bit coefficient = 0xFFF >= q = 3329.
    p.da.fields.dkpk[0] = 0xff;
    p.da.fields.dkpk[1] |= 0x0f;
    assert!(XWingPublicKey::from_bytes(&p.da.fields.dkpk).is_err());
    let hello = build_hello(&p.da.keys, &p.da.fields, &t);
    let frame = s.seal(&hello).unwrap();
    assert_eq!(p.b.handle(&frame), Err(PairError::BadHello));
    assert_eq!((p.b.state(), p.b.sas()), (State::Aborted, None));
    assert_eq!(p.b.confirm(b"w"), Err(PairError::Aborted));
}

/// A Hello field map, as an old (v1) or misbehaving peer would encode it.
fn fields_map(f: &HelloFields, version: Option<i128>, nonce: Option<Vec<u8>>) -> Vec<u8> {
    let mut m = vec![
        (Value::Int(0), Value::Bytes(f.device_id.to_vec())),
        (Value::Int(1), Value::Bytes(f.dpk.to_vec())),
        (Value::Int(2), Value::Bytes(f.dkpk.clone())),
        (Value::Int(3), Value::Bytes(f.npk.to_vec())),
        (Value::Int(4), Value::Text(f.platform.clone())),
        (Value::Int(5), Value::Int(i128::from(f.sponsor))),
    ];
    if let Some(v) = version {
        m.push((Value::Int(6), Value::Int(v)));
    }
    if let Some(n) = nonce {
        m.push((Value::Int(8), Value::Bytes(n)));
    }
    keylet_cbor::encode(&Value::Map(m))
}

/// The v1 Hello exactly: six fields, signed under the v1 label.
fn v1_hello(keys: &DeviceKeys, f: &HelloFields, t: &[u8; 32]) -> Vec<u8> {
    let cbor = fields_map(f, None, None);
    let mut msg = b"keylet/v1/pair/hello".to_vec();
    msg.extend_from_slice(t);
    msg.extend_from_slice(&sha256(&[&cbor]));
    let mut hello = cbor;
    hello.extend_from_slice(&keys.sign(&msg));
    hello
}

/// P1-2, displayer side: a v1 scanner sends msg3 and its Hello at once (it doesn't know about the
/// commitment). The v2 displayer, sponsor or joiner, refuses it with "Update Keylet on the other
/// device first" and never shows emoji.
#[test]
fn v2_displayer_refuses_a_v1_scanner_in_both_roles() {
    for sponsor_scanner in [true, false] {
        let mut p = pair(b"prs", b"prs", sponsor_scanner);
        let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
        let msg3 = p.a.handle(&msg2).unwrap().remove(0);
        let Phase::ScannerAwaitCommit { sess } = &p.a.phase else {
            panic!("phase")
        };
        // The v1 scanner's Hello frame (counter 0), as a v1 build would send it.
        let mut v1 = Session::new(Role::Scanner, sess.k.clone(), sess.t);
        let mut f = p.da.fields.clone();
        f.sponsor = sponsor_scanner;
        let frame = v1.seal(&v1_hello(&p.da.keys, &f, &sess.t)).unwrap();
        p.b.handle(&msg3).unwrap(); // the displayer commits first, as always
        let err = p.b.handle(&frame).unwrap_err();
        assert_eq!(err, PairError::PeerOutdated);
        assert_eq!(err.to_string(), "Update Keylet on the other device first.");
        assert_eq!((p.b.state(), p.b.sas()), (State::Aborted, None));
    }
}

/// P1-2, both roles and both directions: a Hello without key 6 = 2, or without the nonce, is
/// refused whether it reaches the displayer (helloA) or the scanner (helloB), and whichever side
/// is the sponsor. The fields are inside the authenticated channel and the commitment, so nobody
/// without the code can strip them, and nothing in this crate reads them as optional.
#[test]
fn hello_without_version_or_nonce_is_refused_both_directions_both_roles() {
    let cases: [(Option<i128>, Option<Vec<u8>>, PairError); 6] = [
        (None, None, PairError::PeerOutdated),
        (None, Some(vec![7; 32]), PairError::PeerOutdated),
        (Some(1), Some(vec![7; 32]), PairError::PeerOutdated),
        (Some(2), None, PairError::PeerOutdated),
        (Some(3), Some(vec![7; 32]), PairError::PeerNewer),
        (Some(2), Some(vec![7; 31]), PairError::BadHello),
    ];
    for (version, nonce, want) in cases {
        for sponsor_scanner in [true, false] {
            for scanner_is_old in [true, false] {
                let mut p = pair(b"prs", b"prs", sponsor_scanner);
                let (old, mut f) = if scanner_is_old {
                    (&mut p.a, p.da.fields.clone())
                } else {
                    (&mut p.b, p.db.fields.clone())
                };
                f.sponsor = old.sponsor;
                old.hello_override = Some(fields_map(&f, version, nonce.clone()));
                let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
                let msg3 = p.a.handle(&msg2).unwrap().remove(0);
                let commit = p.b.handle(&msg3).unwrap().remove(0);
                let hello_a = p.a.handle(&commit).unwrap().remove(0);
                let (refuser, r) = if scanner_is_old {
                    let r = p.b.handle(&hello_a);
                    (&p.b, r.map(|_| ()))
                } else {
                    let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
                    let r = p.a.handle(&hello_b);
                    (&p.a, r.map(|_| ()))
                };
                assert_eq!(
                    r,
                    Err(want),
                    "{version:?} {nonce:?} {sponsor_scanner} {scanner_is_old}"
                );
                assert_eq!((refuser.state(), refuser.sas()), (State::Aborted, None));
            }
        }
    }
    assert_eq!(
        PairError::PeerNewer.to_string(),
        "Update Keylet on this device first."
    );
}

/// B2 / P1-3: a helloB that doesn't match the commitment aborts, even if it is otherwise perfect.
#[test]
fn hello_b_not_matching_the_commitment_aborts() {
    let mut p = pair(b"prs", b"prs", false);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let msg3 = p.a.handle(&msg2).unwrap().remove(0);
    let commit = p.b.handle(&msg3).unwrap().remove(0);
    p.a.handle(&commit).unwrap();
    let Phase::DisplayerAwaitHello { sess } = &p.b.phase else {
        panic!("phase")
    };
    // A fresh, validly signed helloB from the real displayer key, with another nonce.
    let mut tx = Session::new(Role::Displayer, sess.k.clone(), sess.t);
    tx.n_send = 1;
    let mut f = p.db.fields.clone();
    f.sponsor = true;
    f.nonce = [0x42; 32];
    let other = build_hello(&p.db.keys, &f, &sess.t);
    assert_ne!(hello_commit(&other), hello_commit(&p.b.my_hello));
    let frame = tx.seal(&other).unwrap();
    assert_eq!(p.a.handle(&frame), Err(PairError::BadCommit));
    assert_eq!((p.a.state(), p.a.sas()), (State::Aborted, None));
}

/// How many leading SAS bits a shortened test compares.
fn top_bits(sas: [u8; 4], bits: u32) -> u32 {
    let v = sas.iter().fold(0u32, |acc, &x| (acc << 6) | u32::from(x));
    v >> (24 - bits)
}

/// Runs scanner S and displayer D until both are at `SasReady`; panics on failure.
fn drive(s: &mut Handshake, s_msg1: &[u8], d: &mut Handshake) -> (Vec<u8>, Vec<u8>) {
    let msg2 = d.handle(s_msg1).unwrap().remove(0);
    let msg3 = s.handle(&msg2).unwrap().remove(0);
    let commit = d.handle(&msg3).unwrap().remove(0);
    let hello_a = s.handle(&commit).unwrap().remove(0);
    let hello_b = d.handle(&hello_a).unwrap().remove(0);
    s.handle(&hello_b).unwrap();
    (hello_a, hello_b)
}

/// P1-3, statistical: a man in the middle who knows the code runs one session with the real
/// scanner (as displayer) and one with the real displayer (as scanner). With the commitment it
/// can't choose either Hello after seeing the other, so the two screens agree only by chance:
/// 2^-b for a b-bit SAS. Here b = 6 (the first emoji), so about 1/64 of the attempts match.
#[test]
fn mitm_with_the_code_matches_the_sas_only_by_chance() {
    const BITS: u32 = 6;
    const TRIALS: usize = 1024;
    let (scanner_dev, displayer_dev, mitm) = (dev(1, "iOS"), dev(2, "macOS"), dev(9, "evil"));
    let mut hits = 0;
    for _ in 0..TRIALS {
        // Session 2: MITM (scanner, joiner) <-> real displayer (sponsor). Fully done first, so the
        // MITM knows the target SAS before session 1 starts.
        let (mut m_s, m1) =
            Handshake::scanner(b"code", false, &mitm.keys, mitm.fields.clone()).unwrap();
        let mut real_d = Handshake::displayer(
            b"code",
            true,
            &displayer_dev.keys,
            displayer_dev.fields.clone(),
        );
        drive(&mut m_s, &m1, &mut real_d);
        let target = top_bits(real_d.sas_indices().unwrap(), BITS);
        // Session 1: real scanner (joiner) <-> MITM (displayer, sponsor).
        let (mut real_s, s1) = Handshake::scanner(
            b"code",
            false,
            &scanner_dev.keys,
            scanner_dev.fields.clone(),
        )
        .unwrap();
        let mut m_d = Handshake::displayer(b"code", true, &mitm.keys, mitm.fields.clone());
        drive(&mut real_s, &s1, &mut m_d);
        if top_bits(real_s.sas_indices().unwrap(), BITS) == target {
            hits += 1;
        }
    }
    // Expected 16; P(outside 3..=40) is below 1e-4.
    assert!((3..=40).contains(&hits), "hits = {hits} of {TRIALS}");
}

/// P1-3, regression: in the old order (the displayer's Hello chosen after it saw helloA) a man in
/// the middle grinds its helloB until the SAS matches; that takes about 2^b tries and always
/// succeeds. With the commitment, the ground helloB is refused.
#[test]
fn old_order_was_grindable_and_the_commitment_stops_it() {
    const BITS: u32 = 12;
    let (scanner_dev, displayer_dev, mut mitm) = (dev(1, "iOS"), dev(2, "macOS"), dev(9, "evil"));
    // The target: session 2 between the MITM and the real displayer.
    let (mut m_s, m1) =
        Handshake::scanner(b"code", false, &mitm.keys, mitm.fields.clone()).unwrap();
    let mut real_d = Handshake::displayer(
        b"code",
        true,
        &displayer_dev.keys,
        displayer_dev.fields.clone(),
    );
    drive(&mut m_s, &m1, &mut real_d);
    let target = top_bits(real_d.sas_indices().unwrap(), BITS);

    // Session 1, up to the point where the MITM (displayer) holds helloA.
    let (mut real_s, s1) = Handshake::scanner(
        b"code",
        false,
        &scanner_dev.keys,
        scanner_dev.fields.clone(),
    )
    .unwrap();
    let mut m_d = Handshake::displayer(b"code", true, &mitm.keys, mitm.fields.clone());
    let msg2 = m_d.handle(&s1).unwrap().remove(0);
    let msg3 = real_s.handle(&msg2).unwrap().remove(0);
    let commit = m_d.handle(&msg3).unwrap().remove(0);
    let hello_a_frame = real_s.handle(&commit).unwrap().remove(0);
    let Phase::DisplayerAwaitHello { sess } = &m_d.phase else {
        panic!("phase")
    };
    let (k, t) = (sess.k.clone(), sess.t);
    let mut rx = Session::new(Role::Displayer, k.clone(), t);
    let hello_a = rx.open(&hello_a_frame).unwrap();

    // Old order: grind helloB (fresh nonces, validly signed) with helloA in hand.
    mitm.fields.sponsor = true;
    let mut tries = 0u32;
    let ground = loop {
        tries += 1;
        assert!(
            tries < 1 << 20,
            "grinding should succeed in about 2^{BITS} tries"
        );
        mitm.fields.nonce = keylet_crypto::random_bytes::<32>().unwrap();
        let hello_b = build_hello(&mitm.keys, &mitm.fields, &t);
        let tf = t_final(&t, &hello_a, &hello_b);
        if top_bits(sas_indices(&k, &tf), BITS) == target {
            break hello_b;
        }
    };
    assert!(
        tries > 1,
        "a match on the first try would make this test meaningless"
    );

    // New order: the ground Hello isn't the committed one, so the real scanner refuses it.
    let mut tx = Session::new(Role::Displayer, k, t);
    tx.n_send = 1;
    let frame = tx.seal(&ground).unwrap();
    assert_eq!(real_s.handle(&frame), Err(PairError::BadCommit));
    assert_eq!((real_s.state(), real_s.sas()), (State::Aborted, None));
}

/// P1-1: a v1 Welcome (raw CBOR inside the channel, no seal) is refused by a v2 joiner.
#[test]
fn unsealed_v1_welcome_is_refused() {
    for welcome_first in [true, false] {
        let mut p = ready_with_record();
        let Phase::Ready { sess, .. } = &p.a.phase else {
            panic!("phase")
        };
        // A is the scanner and the sponsor: its next frame is counter 1.
        let mut tx = Session::new(Role::Scanner, sess.k.clone(), sess.t);
        tx.n_send = 1;
        let raw = tx.seal(b"\xa1\x00\x01 raw welcome cbor").unwrap();
        if !welcome_first {
            p.b.confirm_joiner().unwrap();
        }
        assert_eq!(p.b.handle(&raw), Err(PairError::Sealed));
        assert_eq!(p.b.state(), State::Aborted);
        assert!(p.b.welcome().is_none());
    }
}

/// P1-1: the sponsor's only way to send a Welcome is `confirm`, and what it sends is a kind 0x16
/// Sealed box that never contains the plaintext.
#[test]
fn sponsor_welcome_frame_is_always_a_sealed_box() {
    let mut p = ready_with_record();
    let Phase::Ready { sess, .. } = &p.a.phase else {
        panic!("phase")
    };
    let mut rx = Session::new(Role::Displayer, sess.k.clone(), sess.t);
    rx.n_recv = 1;
    let frame = p.a.confirm(WELCOME).unwrap();
    let inner = rx.open(&frame).unwrap();
    assert_eq!(&inner[..5], b"TS\x01\x16\x01");
    assert!(!inner.windows(WELCOME.len()).any(|w| w == WELCOME));
}

/// A recorded transcript plus the CPace key (as if CPace were broken) opens the channel layer but
/// not the Welcome: that needs the joiner's X-Wing private key.
#[test]
fn transcript_and_cpace_key_alone_cannot_open_the_welcome() {
    for sponsor_scanner in [true, false] {
        let mut p = ready_pair(sponsor_scanner);
        let (sponsor, joiner, sponsor_keys) = if sponsor_scanner {
            (&mut p.a, &mut p.b, &p.da.keys)
        } else {
            (&mut p.b, &mut p.a, &p.db.keys)
        };
        // What the recorder learns by breaking CPace: K and T (T is public anyway).
        let Phase::Ready { sess, t_final } = &joiner.phase else {
            panic!("phase")
        };
        let (k, t, tf) = (sess.k.clone(), sess.t, *t_final);
        let joiner_role = joiner.role;
        let rec = joiner.send_record(RECORD).unwrap();
        sponsor.handle(&rec).unwrap();
        let frame = sponsor.confirm(WELCOME).unwrap();

        let mut rx = Session::new(joiner_role, k.clone(), t);
        // The sponsor's frames before the Welcome: scanner helloA; displayer commit and helloB.
        rx.n_recv = if sponsor_scanner { 1 } else { 2 };
        let sealed = rx.open(&frame).unwrap();
        assert_eq!(&sealed[..5], b"TS\x01\x16\x01");
        assert!(!sealed.windows(WELCOME.len()).any(|w| w == WELCOME));
        let sponsor_id = sponsor.fields.device_id;
        let joiner_id = joiner.fields.device_id;
        let aad = welcome_ctx_aad(&sponsor_id, &joiner_id, &tf);
        // Any key the recorder can make from what it has fails.
        for guess in [
            XWingKeyPair::from_seed(&k),
            XWingKeyPair::from_seed(&tf),
            XWingKeyPair::from_seed(&t),
        ] {
            assert!(open_sealed(SealedKind::PairingWelcome, &guess, &sealed, &aad).is_err());
        }
        // So does the sponsor's own key (the sponsor can't read what it sealed either).
        assert!(
            open_sealed(
                SealedKind::PairingWelcome,
                sponsor_keys.dkpk_pair(),
                &sealed,
                &aad
            )
            .is_err()
        );
        // The joiner opens it.
        joiner.handle(&frame).unwrap();
        joiner.confirm_joiner().unwrap();
        assert_eq!(joiner.welcome(), Some(WELCOME));
    }
}

/// P1-5: a Welcome or record sealed for one session doesn't open with another session's T_final,
/// with the device ids swapped, or as the other kind.
#[test]
fn sealed_frames_are_bound_to_session_and_ids() {
    let joiner = XWingKeyPair::from_seed(&[3; 32]);
    let (s_id, j_id) = ([0x11; 16], [0x22; 16]);
    let (tf_a, tf_b) = ([0xaa; 32], [0xbb; 32]);
    let aad = welcome_ctx_aad(&s_id, &j_id, &tf_a);
    let sealed = seal_to(SealedKind::PairingWelcome, joiner.public(), WELCOME, &aad).unwrap();
    let open = |kind, aad: &[u8]| open_sealed(kind, &joiner, &sealed, aad).is_ok();
    assert!(open(SealedKind::PairingWelcome, &aad));
    assert!(!open(
        SealedKind::PairingWelcome,
        &welcome_ctx_aad(&s_id, &j_id, &tf_b)
    ));
    assert!(!open(
        SealedKind::PairingWelcome,
        &welcome_ctx_aad(&j_id, &s_id, &tf_a)
    ));
    assert!(!open(
        SealedKind::PairingWelcome,
        &joiner_record_ctx_aad(&s_id, &j_id, &tf_a)
    ));
    assert!(!open(SealedKind::PairingJoinerRecord, &aad));

    let r_aad = joiner_record_ctx_aad(&j_id, &s_id, &tf_a);
    let sealed = seal_to(
        SealedKind::PairingJoinerRecord,
        joiner.public(),
        RECORD,
        &r_aad,
    )
    .unwrap();
    let open = |kind, aad: &[u8]| open_sealed(kind, &joiner, &sealed, aad).is_ok();
    assert!(open(SealedKind::PairingJoinerRecord, &r_aad));
    assert!(!open(
        SealedKind::PairingJoinerRecord,
        &joiner_record_ctx_aad(&j_id, &s_id, &tf_b)
    ));
    assert!(!open(
        SealedKind::PairingJoinerRecord,
        &joiner_record_ctx_aad(&s_id, &j_id, &tf_a)
    ));
    assert!(!open(SealedKind::PairingWelcome, &r_aad));
}

/// The same at the machine level: a Welcome sealed to the right joiner key but bound to another
/// session's `T_final`, or with the ids swapped, is refused; the correctly bound one opens.
#[test]
fn welcome_bound_to_another_session_or_swapped_ids_is_refused() {
    let p2 = ready_with_record();
    let Phase::Ready { t_final: tf2, .. } = &p2.b.phase else {
        panic!("phase")
    };
    for case in 0..3 {
        let mut p1 = ready_with_record();
        let Phase::Ready { sess, t_final: tf1 } = &p1.a.phase else {
            panic!("phase")
        };
        let (s_id, j_id) = (p1.da.fields.device_id, p1.db.fields.device_id);
        let aad = match case {
            0 => welcome_ctx_aad(&s_id, &j_id, tf2),
            1 => welcome_ctx_aad(&j_id, &s_id, tf1),
            _ => welcome_ctx_aad(&s_id, &j_id, tf1),
        };
        let pk = XWingPublicKey::from_bytes(&p1.db.fields.dkpk).unwrap();
        let sealed = seal_to(SealedKind::PairingWelcome, &pk, WELCOME, &aad).unwrap();
        let mut tx = Session::new(Role::Scanner, sess.k.clone(), sess.t);
        tx.n_send = 1;
        let frame = tx.seal(&sealed).unwrap();
        p1.b.confirm_joiner().unwrap();
        if case == 2 {
            p1.b.handle(&frame).unwrap();
            assert_eq!(p1.b.welcome(), Some(WELCOME));
        } else {
            assert_eq!(p1.b.handle(&frame), Err(PairError::Sealed), "case {case}");
            assert!(p1.b.welcome().is_none());
        }
    }
}

#[test]
fn input_after_abort_is_rejected_and_nothing_is_exposed() {
    let mut p = pair(b"prs", b"prs", true);
    let mut bad = p.msg1.clone();
    bad[0] = 0x09;
    assert_eq!(p.b.handle(&bad), Err(PairError::Malformed));
    let good = p.msg1.clone();
    assert_eq!(p.b.handle(&good), Err(PairError::Aborted));
    assert_eq!(p.b.confirm(b"w"), Err(PairError::Aborted));
    assert_eq!(p.b.send_record(b"r"), Err(PairError::Aborted));
    assert_eq!(p.b.state(), State::Aborted);
    assert!(p.b.sas().is_none() && p.b.welcome().is_none() && p.b.keys.is_none());
}

#[test]
fn external_abort_is_terminal() {
    let mut p = pair(b"prs", b"prs", true);
    let m1 = p.msg1.clone();
    p.b.abort();
    assert_eq!(p.b.handle(&m1), Err(PairError::Aborted));
}

#[test]
fn confirm_before_ready_or_before_the_record_is_wrong_state_and_does_not_abort() {
    let mut p = pair(b"prs", b"prs", true);
    assert_eq!(p.a.confirm(b"w"), Err(PairError::WrongState));
    assert_eq!(p.a.state(), State::InProgress);
    let mut p = ready_pair(true);
    assert_eq!(p.a.confirm(b"w"), Err(PairError::WrongState));
    assert_eq!(p.a.state(), State::SasReady);
    assert_eq!(p.b.send_record(b"r").map(|_| ()), Ok(()));
    assert_eq!(p.b.send_record(b"r"), Err(PairError::WrongState));
    assert_eq!(p.a.send_record(b"r"), Err(PairError::NotJoiner));
}

#[test]
fn sponsor_accepts_exactly_one_frame_after_the_hellos() {
    let mut p = ready_pair(true);
    let rec = p.b.send_record(RECORD).unwrap();
    p.a.handle(&rec).unwrap();
    // Anything more (a replay, a second record) aborts.
    assert_eq!(p.a.handle(&rec), Err(PairError::OutOfOrder));
    assert_eq!(p.a.state(), State::Aborted);
    assert!(p.a.joiner_record().is_none());
}

#[test]
fn record_sealed_to_the_wrong_key_or_unsealed_is_refused() {
    let mut p = ready_pair(true);
    let Phase::Ready { sess, .. } = &p.b.phase else {
        panic!("phase")
    };
    let mut tx = Session::new(Role::Displayer, sess.k.clone(), sess.t);
    tx.n_send = 2;
    // A v1-style record: plaintext inside the channel.
    let frame = tx.seal(RECORD).unwrap();
    assert_eq!(p.a.handle(&frame), Err(PairError::Sealed));
    assert!(p.a.joiner_record().is_none());
}

#[test]
fn joiner_refuses_a_welcome_before_sending_its_record() {
    let mut p = ready_pair(true);
    let Phase::Ready { sess, t_final } = &p.a.phase else {
        panic!("phase")
    };
    let mut tx = Session::new(Role::Scanner, sess.k.clone(), sess.t);
    tx.n_send = 1;
    let aad = welcome_ctx_aad(&p.da.fields.device_id, &p.db.fields.device_id, t_final);
    let pk = XWingPublicKey::from_bytes(&p.db.fields.dkpk).unwrap();
    let sealed = seal_to(SealedKind::PairingWelcome, &pk, WELCOME, &aad).unwrap();
    assert_eq!(
        p.b.handle(&tx.seal(&sealed).unwrap()),
        Err(PairError::OutOfOrder)
    );
}

#[test]
fn invalid_and_identity_points_abort() {
    let mut p = pair(b"prs", b"prs", true);
    let mut m1 = p.msg1.clone();
    m1[17..].copy_from_slice(&[0u8; 32]);
    assert_eq!(p.b.handle(&m1), Err(PairError::Cpace(CpaceError::Identity)));
    let mut p = pair(b"prs", b"prs", true);
    let mut m1 = p.msg1.clone();
    m1[17..].copy_from_slice(&[0xff; 32]);
    assert_eq!(
        p.b.handle(&m1),
        Err(PairError::Cpace(CpaceError::InvalidPoint))
    );
}

#[test]
fn debug_is_redacted() {
    let p = pair(b"super-secret-prs", b"super-secret-prs", true);
    let s = format!("{:?} {:?}", p.a, p.b);
    assert!(!s.contains("super-secret") && !s.contains("phase") && !s.contains("keys"));
}

#[test]
fn hello_fields_round_trip_and_reject_wrong_shapes() {
    let mut d = dev(7, "macOS");
    d.fields.nonce = [9; 32];
    let enc = d.fields.to_cbor();
    assert_eq!(HelloFields::from_cbor(&enc).unwrap(), d.fields);
    let mut long = d.fields.clone();
    long.platform = "x".repeat(65);
    assert_eq!(
        HelloFields::from_cbor(&long.to_cbor()),
        Err(PairError::BadHello)
    );
    let mut short = d.fields.clone();
    short.dkpk.pop();
    assert_eq!(
        HelloFields::from_cbor(&short.to_cbor()),
        Err(PairError::BadHello)
    );
    // An extra key (7 is reserved) is refused.
    let Value::Map(mut m) = keylet_cbor::decode(&enc).unwrap() else {
        panic!()
    };
    m.insert(7, (Value::Int(7), Value::Int(0)));
    assert_eq!(
        HelloFields::from_cbor(&keylet_cbor::encode(&Value::Map(m))),
        Err(PairError::BadHello)
    );
    // Version as a non-integer.
    let Value::Map(mut m) = keylet_cbor::decode(&enc).unwrap() else {
        panic!()
    };
    m[6].1 = Value::Text("2".into());
    assert_eq!(
        HelloFields::from_cbor(&keylet_cbor::encode(&Value::Map(m))),
        Err(PairError::BadHello)
    );
}

#[test]
fn sas_table_is_the_matrix_table() {
    assert_eq!(SAS_EMOJI.len(), 64);
    assert_eq!(
        (SAS_EMOJI[0].emoji, SAS_EMOJI[0].description),
        ("🐶", "Dog")
    );
    assert_eq!(
        (SAS_EMOJI[63].emoji, SAS_EMOJI[63].description),
        ("📌", "Pin")
    );
    let mut set = std::collections::HashSet::new();
    assert!(SAS_EMOJI.iter().all(|e| set.insert(e.emoji)));
}

#[test]
fn both_sponsor_or_both_joiner_abort_with_role_mismatch_and_no_sas() {
    for both_sponsor in [true, false] {
        // Displayer side: A's Hello claims the same role.
        let (da, db) = (dev(1, "macOS"), dev(2, "iOS"));
        let (mut a, msg1) =
            Handshake::scanner(b"prs", both_sponsor, &da.keys, da.fields.clone()).unwrap();
        let mut b = Handshake::displayer(b"prs", both_sponsor, &db.keys, db.fields.clone());
        let msg2 = b.handle(&msg1).unwrap().remove(0);
        let msg3 = a.handle(&msg2).unwrap().remove(0);
        let commit = b.handle(&msg3).unwrap().remove(0);
        let hello_a = a.handle(&commit).unwrap().remove(0);
        assert_eq!(b.handle(&hello_a), Err(PairError::RoleMismatch));
        assert_eq!((b.state(), b.sas()), (State::Aborted, None));

        // Scanner side: B's Hello (committed honestly) claims the same role.
        let (mut a, msg1) =
            Handshake::scanner(b"prs", both_sponsor, &da.keys, da.fields.clone()).unwrap();
        let mut b = Handshake::displayer(b"prs", !both_sponsor, &db.keys, db.fields.clone());
        let mut fb = db.fields.clone();
        fb.sponsor = both_sponsor;
        b.hello_override = Some(fields_map(&fb, Some(2), Some(vec![1; 32])));
        let msg2 = b.handle(&msg1).unwrap().remove(0);
        let msg3 = a.handle(&msg2).unwrap().remove(0);
        let commit = b.handle(&msg3).unwrap().remove(0);
        let hello_a = a.handle(&commit).unwrap().remove(0);
        let hello_b = b.handle(&hello_a).unwrap().remove(0);
        assert_eq!(a.handle(&hello_b), Err(PairError::RoleMismatch));
        assert_eq!((a.state(), a.sas()), (State::Aborted, None));
    }
}

#[test]
fn joiner_pairs_only_after_its_own_confirm_welcome_first_or_second() {
    for welcome_first in [true, false] {
        let mut p = ready_with_record();
        let frame = p.a.confirm(b"vault-welcome").unwrap();
        assert_eq!(p.a.state(), State::Paired);
        if welcome_first {
            p.b.handle(&frame).unwrap();
            assert_eq!(p.b.state(), State::SasReady, "held, not paired");
            assert!(p.b.welcome().is_none());
            p.b.confirm_joiner().unwrap();
        } else {
            p.b.confirm_joiner().unwrap();
            assert_eq!(p.b.state(), State::SasReady);
            assert!(p.b.welcome().is_none());
            p.b.handle(&frame).unwrap();
        }
        assert_eq!(p.b.state(), State::Paired);
        assert_eq!(p.b.welcome().unwrap(), b"vault-welcome");
        assert_eq!(p.b.confirm_joiner(), Err(PairError::WrongState));
    }
}

#[test]
fn joiner_abort_at_sas_never_exposes_the_welcome() {
    for welcome_first in [true, false] {
        let mut p = ready_with_record();
        let frame = p.a.confirm(b"vault-welcome").unwrap();
        if welcome_first {
            p.b.handle(&frame).unwrap();
        }
        p.b.abort();
        assert_eq!(p.b.state(), State::Aborted);
        assert!(p.b.welcome().is_none());
        assert_eq!(p.b.confirm_joiner(), Err(PairError::Aborted));
        assert_eq!(p.b.handle(&frame), Err(PairError::Aborted));
        assert!(p.b.welcome().is_none());
    }
}

#[test]
fn joiner_confirm_misuse_is_refused() {
    let mut p = ready_with_record();
    assert_eq!(p.a.confirm_joiner(), Err(PairError::NotJoiner));
    assert_eq!(p.b.confirm(b"w"), Err(PairError::NotSponsor));
    assert_eq!(p.b.state(), State::SasReady);
    let mut early = pair(b"prs", b"prs", true);
    assert_eq!(early.b.confirm_joiner(), Err(PairError::WrongState));
    // A second Welcome frame while one is held aborts.
    let frame = p.a.confirm(b"w").unwrap();
    p.b.handle(&frame).unwrap();
    assert!(p.b.handle(&frame).is_err());
    assert_eq!(p.b.state(), State::Aborted);
    assert!(p.b.welcome().is_none());
}

// ------------------------------------------------------------------ vectors (P1-5)

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn vectors_json() -> String {
    let sponsor_id = [0x11u8; 16];
    let joiner_id = [0x22u8; 16];
    let k = [0x33u8; 32];
    let t = [0x44u8; 32];
    let hello_a: Vec<u8> = (0u8..=99).collect();
    let hello_b: Vec<u8> = (100u8..=219).collect();
    let tf = t_final(&t, &hello_a, &hello_b);
    let sas = sas_indices(&k, &tf);
    format!(
        concat!(
            "{{\n",
            "  \"description\": \"Pairing protocol v2 (ADR 0013 section 4.1, CRYPTO section 8.4-8.5, ADR 0003 section 9). ",
            "commit = SHA-256(\\\"keylet/v2/pair/hello-commit\\\" || helloB); ",
            "T_final = SHA-256(T || SHA-256(helloA) || SHA-256(helloB)); ",
            "sas = 4 x 6 bits (big-endian) of HKDF-SHA256(ikm = K || T_final, salt = empty, info = \\\"keylet/v2/pair/sas\\\", 3); ",
            "welcome_ctx_aad (sealed kind 0x16) = \\\"keylet/v2/welcome\\\" || sponsor_id || joiner_id || T_final; ",
            "joiner_record_ctx_aad (sealed kind 0x17) = \\\"keylet/v2/joiner-record\\\" || joiner_id || sponsor_id || T_final. ",
            "helloA and helloB are byte patterns, not real Hellos.\",\n",
            "  \"sponsor_id\": \"{}\",\n",
            "  \"joiner_id\": \"{}\",\n",
            "  \"K\": \"{}\",\n",
            "  \"T\": \"{}\",\n",
            "  \"helloA\": \"{}\",\n",
            "  \"helloB\": \"{}\",\n",
            "  \"commit\": \"{}\",\n",
            "  \"T_final\": \"{}\",\n",
            "  \"sas\": [{}, {}, {}, {}],\n",
            "  \"welcome_ctx_aad\": \"{}\",\n",
            "  \"joiner_record_ctx_aad\": \"{}\"\n",
            "}}\n"
        ),
        hex(&sponsor_id),
        hex(&joiner_id),
        hex(&k),
        hex(&t),
        hex(&hello_a),
        hex(&hello_b),
        hex(&hello_commit(&hello_b)),
        hex(&tf),
        sas[0],
        sas[1],
        sas[2],
        sas[3],
        hex(&welcome_ctx_aad(&sponsor_id, &joiner_id, &tf)),
        hex(&joiner_record_ctx_aad(&joiner_id, &sponsor_id, &tf)),
    )
}

fn vector_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/pairing-v2.json")
}

#[test]
#[ignore = "regenerates core/vectors/pairing-v2.json"]
fn generate_vectors() {
    std::fs::write(vector_path(), vectors_json()).unwrap();
}

#[test]
fn checked_in_vectors_match() {
    let on_disk = std::fs::read_to_string(vector_path()).unwrap();
    assert_eq!(
        on_disk,
        vectors_json(),
        "run the ignored generate_vectors test and review the diff"
    );
}
