use super::*;
use crate::code::{QrPayload, WordCode};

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

/// Runs the whole protocol in order, optionally flipping one bit of message `tamper.0`
/// (0 msg1, 1 msg2, 2 msg3, 3 helloA, 4 helloB, 5 welcome) at byte `tamper.1`.
fn run(p: &mut Pair, tamper: Option<(usize, usize)>) -> Result<(), PairError> {
    let tw = |n: usize, mut m: Vec<u8>| {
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
    let mut out = p.a.handle(&tw(1, msg2))?;
    let hello_a = out.pop().unwrap();
    let msg3 = out.pop().unwrap();
    p.b.handle(&tw(2, msg3))?;
    let hello_b = p.b.handle(&tw(3, hello_a))?.remove(0);
    assert!(p.a.handle(&tw(4, hello_b))?.is_empty());
    let (sponsor, joiner) = if p.a.is_sponsor() {
        (&mut p.a, &mut p.b)
    } else {
        (&mut p.b, &mut p.a)
    };
    let frame = sponsor.confirm(b"welcome-bytes")?;
    assert!(joiner.handle(&tw(5, frame))?.is_empty());
    joiner.confirm_joiner()?;
    Ok(())
}

fn assert_success(p: &Pair) {
    assert_eq!(p.a.state(), State::Paired);
    assert_eq!(p.b.state(), State::Paired);
    assert_eq!(p.a.sas_indices(), p.b.sas_indices());
    let sas = p.a.sas().unwrap();
    assert_eq!(sas, p.b.sas().unwrap());
    assert_eq!(sas.len(), 4);
    let (mut fa, mut fb) = (p.da.fields.clone(), p.db.fields.clone());
    (fa.sponsor, fb.sponsor) = (p.a.is_sponsor(), p.b.is_sponsor());
    assert_eq!(p.a.peer_hello().unwrap(), &fb);
    assert_eq!(p.b.peer_hello().unwrap(), &fa);
    let joiner = if p.a.is_sponsor() { &p.b } else { &p.a };
    assert_eq!(joiner.welcome().unwrap(), b"welcome-bytes");
    let sponsor = if p.a.is_sponsor() { &p.a } else { &p.b };
    assert!(sponsor.welcome().is_none());
}

#[test]
fn success_sponsor_is_scanner_with_qr_secret() {
    let qr = QrPayload::generate(false, false).unwrap();
    let mut p = pair(&qr.secret, &qr.secret, true);
    run(&mut p, None).unwrap();
    assert_success(&p);
    assert_eq!(p.a.role(), Role::Scanner);
    assert_eq!(p.b.role(), Role::Displayer);
}

#[test]
fn success_sponsor_is_displayer_with_word_code() {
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
fn sas_visible_before_confirm() {
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let mut out = p.a.handle(&msg2).unwrap();
    let hello_a = out.pop().unwrap();
    let msg3 = out.pop().unwrap();
    p.b.handle(&msg3).unwrap();
    assert_eq!(p.b.state(), State::InProgress);
    let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
    p.a.handle(&hello_b).unwrap();
    assert_eq!(
        (p.a.state(), p.b.state()),
        (State::SasReady, State::SasReady)
    );
    assert_eq!(p.a.sas_indices(), p.b.sas_indices());
    // The joiner (B) cannot confirm; the refusal does not abort it.
    assert_eq!(p.b.confirm(b"x"), Err(PairError::NotSponsor));
    assert_eq!(p.b.state(), State::SasReady);
}

#[test]
fn wrong_prs_aborts_at_key_confirmation_and_opens_no_channel() {
    let mut p = pair(b"the-right-code", b"a-wrong-guess!", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    // A rejects tagB: no msg3, no Hello.
    assert_eq!(p.a.handle(&msg2), Err(PairError::BadConfirmation));
    assert_eq!(p.a.state(), State::Aborted);
    // B, fed anything claiming to be msg3, rejects it and aborts too.
    let mut fake = vec![0x03];
    fake.extend_from_slice(&[0u8; 32]);
    assert_eq!(p.b.handle(&fake), Err(PairError::BadConfirmation));
    assert_eq!(p.b.state(), State::Aborted);
    assert!(p.a.peer_hello().is_none() && p.b.peer_hello().is_none());
    assert!(p.a.sas().is_none() && p.b.sas().is_none());
}

#[test]
fn mitm_with_different_secrets_fails() {
    // A shares s1 with the attacker, B shares s2 with the attacker; the attacker relays verbatim.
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
    // Same PRS, two sessions: msg2 from session 2 does not confirm in session 1 (fresh sid/scalars).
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
        let lens = {
            // Measure message lengths from an untampered run.
            let mut p = pair(b"prs", b"prs", sponsor_scanner);
            let m1 = p.msg1.len();
            let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
            let mut out = p.a.handle(&msg2).unwrap();
            let hello_a = out.pop().unwrap();
            let msg3 = out.pop().unwrap();
            p.b.handle(&msg3).unwrap();
            let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
            [m1, msg2.len(), msg3.len(), hello_a.len(), hello_b.len(), 0]
        };
        for (n, len) in lens.iter().enumerate().take(5) {
            // Every byte of the short handshake messages; a stride plus both ends of the frames.
            let idxs: Vec<usize> = if *len <= 100 {
                (0..*len).collect()
            } else {
                (0..*len).step_by(7).chain([0, len - 1, len - 17]).collect()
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
            }
        }
        // The Welcome frame (sponsor to joiner) too.
        for i in 0..8 {
            let mut p = pair(b"prs", b"prs", sponsor_scanner);
            assert!(run(&mut p, Some((5, i * 2))).is_err());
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

    // A Hello frame before msg3.
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let mut out = p.a.handle(&msg2).unwrap();
    let hello_a = out.pop().unwrap();
    assert!(p.b.handle(&hello_a).is_err());
    assert_eq!(p.b.state(), State::Aborted);

    // msg2 delivered to the scanner twice; the second is out of order.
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
        let mut out = p.a.handle(&msg2).unwrap();
        let hello_a = out.pop().unwrap();
        let msg3 = out.pop().unwrap();
        (p, msg3, hello_a)
    };
    // Replayed msg3 where a frame is expected.
    let (mut p, msg3, _) = setup();
    p.b.handle(&msg3).unwrap();
    assert!(p.b.handle(&msg3).is_err());
    assert_eq!(p.b.state(), State::Aborted);
    // Replayed Hello frame: B (joiner) now expects the Welcome at counter 1.
    let (mut p, msg3, hello_a) = setup();
    p.b.handle(&msg3).unwrap();
    p.b.handle(&hello_a).unwrap();
    assert!(
        p.b.handle(&hello_a).is_err(),
        "replay of counter 0 at counter 1"
    );
    assert_eq!(p.b.state(), State::Aborted);
    // Reflection: A's own Hello frame sent back to A.
    let (mut p, msg3, hello_a) = setup();
    p.b.handle(&msg3).unwrap();
    assert!(p.a.handle(&hello_a).is_err());
    assert_eq!(p.a.state(), State::Aborted);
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
    // A different T (another session) does not open it.
    let mut other = Session::new(Role::Displayer, Zeroizing::new([9u8; 32]), [2; 32]);
    assert!(other.open(&f0).is_err());
}

/// Drives A and B to the point where A has sent msg3 and B waits for A's Hello frame, and returns
/// what a forger would need: the shared session secrets as seen by A.
fn forge_setup() -> (Pair, Session, [u8; 32]) {
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let mut out = p.a.handle(&msg2).unwrap();
    out.pop().unwrap(); // discard the honest Hello
    let msg3 = out.pop().unwrap();
    p.b.handle(&msg3).unwrap();
    let Phase::AwaitHello { sess } = &p.a.phase else {
        panic!("phase")
    };
    let forged = Session::new(Role::Scanner, sess.k.clone(), sess.t);
    let t = sess.t;
    p.da.fields.sponsor = true; // A is the sponsor in this setup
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
    assert_eq!(p.b.state(), State::Aborted);
}

#[test]
fn hello_signed_by_a_different_key_than_it_claims_aborts() {
    let (mut p, mut s, t) = forge_setup();
    let evil = dev(9, "evil");
    // Claims A's DPK but is signed with another device key.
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

#[test]
fn input_after_abort_is_rejected_and_nothing_is_exposed() {
    let mut p = pair(b"prs", b"prs", true);
    let mut bad = p.msg1.clone();
    bad[0] = 0x09;
    assert_eq!(p.b.handle(&bad), Err(PairError::Malformed));
    // Even the correct msg1 is refused now.
    let good = p.msg1.clone();
    assert_eq!(p.b.handle(&good), Err(PairError::Aborted));
    assert_eq!(p.b.confirm(b"w"), Err(PairError::Aborted));
    assert_eq!(p.b.state(), State::Aborted);
    assert!(p.b.sas().is_none() && p.b.welcome().is_none());
}

#[test]
fn external_abort_is_terminal() {
    let mut p = pair(b"prs", b"prs", true);
    let m1 = p.msg1.clone();
    p.b.abort();
    assert_eq!(p.b.handle(&m1), Err(PairError::Aborted));
}

#[test]
fn confirm_before_ready_is_wrong_state_and_does_not_abort() {
    let mut p = pair(b"prs", b"prs", true);
    assert_eq!(p.a.confirm(b"w"), Err(PairError::WrongState));
    assert_eq!(p.a.state(), State::InProgress);
}

#[test]
fn sponsor_receiving_a_frame_after_hellos_aborts() {
    let mut p = pair(b"prs", b"prs", true);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let mut out = p.a.handle(&msg2).unwrap();
    let hello_a = out.pop().unwrap();
    let msg3 = out.pop().unwrap();
    p.b.handle(&msg3).unwrap();
    let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
    p.a.handle(&hello_b).unwrap();
    // A is the sponsor and must not accept any further frame.
    assert_eq!(p.a.handle(&hello_b), Err(PairError::OutOfOrder));
    assert_eq!(p.a.state(), State::Aborted);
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
    let d = dev(7, "macOS");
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
        let (da, db) = (dev(1, "macOS"), dev(2, "iOS"));
        let (mut a, msg1) =
            Handshake::scanner(b"prs", both_sponsor, &da.keys, da.fields.clone()).unwrap();
        let mut b = Handshake::displayer(b"prs", both_sponsor, &db.keys, db.fields.clone());
        let msg2 = b.handle(&msg1).unwrap().remove(0);
        let mut out = a.handle(&msg2).unwrap();
        let hello_a = out.pop().unwrap();
        b.handle(&out.pop().unwrap()).unwrap();
        // Displayer side: A's Hello claims the same role.
        assert_eq!(b.handle(&hello_a), Err(PairError::RoleMismatch));
        assert_eq!((b.state(), b.sas()), (State::Aborted, None));
        // Scanner side: B's Hello (built the way B would) claims the same role.
        let Phase::AwaitHello { sess } = &a.phase else {
            panic!("phase")
        };
        let mut tx = Session::new(Role::Displayer, sess.k.clone(), sess.t);
        let mut fb = db.fields.clone();
        fb.sponsor = both_sponsor;
        let frame = tx.seal(&build_hello(&db.keys, &fb, &sess.t)).unwrap();
        assert_eq!(a.handle(&frame), Err(PairError::RoleMismatch));
        assert_eq!((a.state(), a.sas()), (State::Aborted, None));
    }
}

/// Both machines at `SasReady`; returns (pair, sponsor_is_a).
fn ready_pair(sponsor_scanner: bool) -> Pair {
    let mut p = pair(b"prs", b"prs", sponsor_scanner);
    let msg2 = p.b.handle(&p.msg1.clone()).unwrap().remove(0);
    let mut out = p.a.handle(&msg2).unwrap();
    let hello_a = out.pop().unwrap();
    p.b.handle(&out.pop().unwrap()).unwrap();
    let hello_b = p.b.handle(&hello_a).unwrap().remove(0);
    p.a.handle(&hello_b).unwrap();
    p
}

#[test]
fn joiner_pairs_only_after_its_own_confirm_welcome_first_or_second() {
    for welcome_first in [true, false] {
        let mut p = ready_pair(true);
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
        let mut p = ready_pair(true);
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
    let mut p = ready_pair(true);
    // The sponsor has no joiner confirmation; the joiner cannot send a Welcome.
    assert_eq!(p.a.confirm_joiner(), Err(PairError::NotJoiner));
    assert_eq!(p.b.confirm(b"w"), Err(PairError::NotSponsor));
    assert_eq!(p.b.state(), State::SasReady);
    // Not ready yet.
    let mut early = pair(b"prs", b"prs", true);
    assert_eq!(early.b.confirm_joiner(), Err(PairError::WrongState));
    // A second Welcome frame while one is held aborts.
    let frame = p.a.confirm(b"w").unwrap();
    p.b.handle(&frame).unwrap();
    assert!(p.b.handle(&frame).is_err());
    assert_eq!(p.b.state(), State::Aborted);
    assert!(p.b.welcome().is_none());
}
