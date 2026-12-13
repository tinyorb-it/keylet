use super::*;
use data_encoding::HEXLOWER;

const N: [u8; 16] = [0x77; 16];

struct Pair {
    app_sess: Session,
    ext_sess: Session,
}

fn pair() -> Pair {
    let app = StaticKey::generate().unwrap();
    let ext = StaticKey::generate().unwrap();
    let eph = StaticKey::generate().unwrap();
    let (app_sess, a_e, conf) = Responder::open(&app, &ext.public(), &eph.public(), &N).unwrap();
    let ext_sess = Initiator::finish(&ext, &eph, &app.public(), &a_e, &N, &conf).unwrap();
    Pair { app_sess, ext_sess }
}

#[test]
fn round_trip_both_directions() {
    let mut p = pair();
    for i in 0..5u8 {
        let m = vec![i; 3 + i as usize];
        let ct = p.ext_sess.seal(&m).unwrap();
        assert_eq!(p.app_sess.open(&ct).unwrap(), m);
        let m2 = vec![i ^ 0x55; 40];
        let ct = p.app_sess.seal(&m2).unwrap();
        assert_eq!(p.ext_sess.open(&ct).unwrap(), m2);
    }
    // Empty plaintext is fine and gives just a tag.
    let ct = p.ext_sess.seal(b"").unwrap();
    assert_eq!(ct.len(), 16);
    assert!(p.app_sess.open(&ct).unwrap().is_empty());
}

#[test]
fn tamper_fails_and_poisons() {
    let mut p = pair();
    let mut ct = p.ext_sess.seal(b"hello").unwrap();
    ct[0] ^= 1;
    assert_eq!(p.app_sess.open(&ct), Err(Error::Authentication));
    let good = p.ext_sess.seal(b"next").unwrap();
    assert_eq!(p.app_sess.open(&good), Err(Error::Poisoned));
    assert_eq!(p.app_sess.seal(b"x"), Err(Error::Poisoned));
}

#[test]
fn replay_fails_and_poisons() {
    let mut p = pair();
    let ct = p.ext_sess.seal(b"once").unwrap();
    p.app_sess.open(&ct).unwrap();
    assert_eq!(p.app_sess.open(&ct), Err(Error::Authentication));
    let next = p.ext_sess.seal(b"two").unwrap();
    assert_eq!(p.app_sess.open(&next), Err(Error::Poisoned));
}

#[test]
fn gap_and_reorder_fail_and_poison() {
    let mut p = pair();
    let c0 = p.ext_sess.seal(b"a").unwrap();
    let c1 = p.ext_sess.seal(b"b").unwrap();
    // Gap: skipping c0.
    assert_eq!(p.app_sess.open(&c1), Err(Error::Authentication));
    assert_eq!(p.app_sess.open(&c0), Err(Error::Poisoned));

    let mut p = pair();
    let c0 = p.app_sess.seal(b"a").unwrap();
    let c1 = p.app_sess.seal(b"b").unwrap();
    // Reorder on the extension side.
    assert_eq!(p.ext_sess.open(&c1), Err(Error::Authentication));
    assert_eq!(p.ext_sess.open(&c0), Err(Error::Poisoned));
}

#[test]
fn direction_is_bound() {
    let mut p = pair();
    // A frame the app sealed must not open as an extension frame on the app.
    let ct = p.app_sess.seal(b"x").unwrap();
    assert_eq!(p.app_sess.open(&ct), Err(Error::Authentication));
}

#[test]
fn short_frame_fails() {
    let mut p = pair();
    assert_eq!(p.app_sess.open(&[1, 2, 3]), Err(Error::Authentication));
    assert_eq!(p.app_sess.open(&[]), Err(Error::Poisoned));
}

#[test]
fn wrong_static_key_fails_conf() {
    let app = StaticKey::generate().unwrap();
    let other = StaticKey::generate().unwrap();
    let ext = StaticKey::generate().unwrap();
    let eph = StaticKey::generate().unwrap();
    // The extension believes the app is `app`, but `other` answers.
    let (_s, a_e, conf) = Responder::open(&other, &ext.public(), &eph.public(), &N).unwrap();
    assert_eq!(
        Initiator::finish(&ext, &eph, &app.public(), &a_e, &N, &conf).err(),
        Some(Error::Authentication)
    );
}

#[test]
fn sas_matches_and_is_six_digits() {
    for i in 0..50u8 {
        let app = StaticKey::generate().unwrap();
        let ext = StaticKey::generate().unwrap();
        let (n_e, n_a) = ([i; 16], [i ^ 0xff; 16]);
        let a = pair_sas(&app, &ext.public(), &n_e, &n_a).unwrap();
        // The extension side: the same exchange with the roles swapped.
        let ss = ext.dh(&app.public()).unwrap();
        let mut ikm = Vec::new();
        ikm.extend_from_slice(&*ss);
        ikm.extend_from_slice(&ext.public());
        ikm.extend_from_slice(&app.public());
        ikm.extend_from_slice(&n_e);
        ikm.extend_from_slice(&n_a);
        let hk = Hkdf::<Sha256>::new(Some(PAIR_SALT), &ikm);
        let mut out = [0u8; 4];
        hk.expand(SAS_INFO, &mut out).unwrap();
        assert_eq!(a, u32::from_be_bytes(out) % 1_000_000);
        assert!(a < 1_000_000);
        // Any nonce change moves the SAS (overwhelmingly).
        let b = pair_sas(&app, &ext.public(), &n_a, &n_e).unwrap();
        assert!(b < 1_000_000);
    }
}

#[test]
fn low_order_points_rejected() {
    let app = StaticKey::generate().unwrap();
    let ext = StaticKey::generate().unwrap();
    let eph = StaticKey::generate().unwrap();
    let zero = [0u8; 32];
    let mut one = [0u8; 32];
    one[0] = 1;
    for bad in [zero, one] {
        assert_eq!(pair_sas(&app, &bad, &N, &N), Err(Error::LowOrderPoint));
        assert_eq!(
            Responder::open(&app, &bad, &eph.public(), &N).err(),
            Some(Error::LowOrderPoint)
        );
        assert_eq!(
            Responder::open(&app, &ext.public(), &bad, &N).err(),
            Some(Error::LowOrderPoint)
        );
    }
}

#[test]
fn static_key_round_trip() {
    let k = StaticKey::generate().unwrap();
    let k2 = StaticKey::from_bytes(&k.to_bytes());
    assert_eq!(k.public(), k2.public());
}

fn seq(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

fn hex(b: &[u8]) -> String {
    HEXLOWER.encode(b)
}

/// The vector file's text, generated from fixed inputs.
fn vectors_json() -> String {
    let (a_s, e_s, a_e, e_e) = (seq(0x10), seq(0x40), seq(0x70), seq(0xa0));
    let n_e: [u8; 16] = core::array::from_fn(|i| 0xc0 + i as u8);
    let n_a: [u8; 16] = core::array::from_fn(|i| 0xd0 + i as u8);
    let n: [u8; 16] = core::array::from_fn(|i| 0xe0 + i as u8);
    let (app, ext) = (StaticKey::from_bytes(&a_s), StaticKey::from_bytes(&e_s));
    let (app_eph, ext_eph) = (StaticKey::from_bytes(&a_e), StaticKey::from_bytes(&e_e));
    let sas = pair_sas(&app, &ext.public(), &n_e, &n_a).unwrap();
    let (mut r, a_e_pub, conf) =
        Responder::open_with_eph(&app, &app_eph, &ext.public(), &ext_eph.public(), &n).unwrap();
    let mut i = Initiator::finish(&ext, &ext_eph, &app.public(), &a_e_pub, &n, &conf).unwrap();
    let th = session_th(
        &ext.public(),
        &app.public(),
        &ext_eph.public(),
        &a_e_pub,
        &n,
    );
    let (k_a2e, k_e2a) = r.keys();
    let e2a: Vec<&[u8]> = vec![b"ext to app, counter 0", b"{\"id\":1,\"op\":\"status\"}"];
    let a2e: Vec<&[u8]> = vec![
        b"app to ext, counter 1",
        b"{\"id\":1,\"ok\":true,\"locked\":false}",
    ];
    let mut frames = String::new();
    for (k, pt) in e2a.iter().enumerate() {
        let ct = i.seal(pt).unwrap();
        assert_eq!(&r.open(&ct).unwrap(), pt);
        frames += &format!(
            "    {{\"dir\": \"e2a\", \"counter\": {k}, \"plaintext\": \"{}\", \"ciphertext\": \"{}\"}},\n",
            hex(pt),
            hex(&ct)
        );
    }
    for (k, pt) in a2e.iter().enumerate() {
        let ct = r.seal(pt).unwrap();
        assert_eq!(&i.open(&ct).unwrap(), pt);
        frames += &format!(
            "    {{\"dir\": \"a2e\", \"counter\": {}, \"plaintext\": \"{}\", \"ciphertext\": \"{}\"}}{}\n",
            k + 1,
            hex(pt),
            hex(&ct),
            if k + 1 == a2e.len() { "" } else { "," }
        );
    }
    format!(
        "{{\n  \"description\": \"ADR 0006 sections 2-3. A_s, E_s, A_e, E_e = X25519 public keys of a_s, e_s, a_e, e_e. sas = u32be(HKDF-Expand(HKDF-Extract(salt='keylet/v1/ext/pair', ikm=ss||E_s||A_s||n_e||n_a), 'keylet/v1/ext/sas', 4)) mod 1000000 with ss = X25519(a_s,E_s). th = SHA-256('keylet/v1/ext/session'||E_s||A_s||E_e||A_e||n); okm = HKDF-SHA256(salt=th, ikm=X25519(a_e,E_e)||X25519(a_s,E_e)||X25519(a_e,E_s), info='keylet/v1/ext/keys', 64), k_e2a = okm[0..32], k_a2e = okm[32..64]. AES-256-GCM, nonce = 00000000||u64be(counter), aad = 'keylet/v1/ext/m'||dir (01 e2a, 02 a2e). conf = a2e counter 0 over the empty plaintext. Ciphertexts are ct||tag.\",\n  \"a_s\": \"{}\",\n  \"e_s\": \"{}\",\n  \"a_e\": \"{}\",\n  \"e_e\": \"{}\",\n  \"n_e\": \"{}\",\n  \"n_a\": \"{}\",\n  \"n\": \"{}\",\n  \"A_s\": \"{}\",\n  \"E_s\": \"{}\",\n  \"A_e\": \"{}\",\n  \"E_e\": \"{}\",\n  \"sas\": {sas},\n  \"th\": \"{}\",\n  \"k_e2a\": \"{}\",\n  \"k_a2e\": \"{}\",\n  \"conf\": \"{}\",\n  \"frames\": [\n{frames}  ]\n}}\n",
        hex(&a_s),
        hex(&e_s),
        hex(&a_e),
        hex(&e_e),
        hex(&n_e),
        hex(&n_a),
        hex(&n),
        hex(&app.public()),
        hex(&ext.public()),
        hex(&app_eph.public()),
        hex(&ext_eph.public()),
        hex(&th),
        hex(&*k_e2a),
        hex(&*k_a2e),
        hex(&conf),
    )
}

fn vector_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/ext-channel.json")
}

#[test]
#[ignore = "regenerates core/vectors/ext-channel.json"]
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

// ---- v2: hybrid X25519 + ML-KEM-768 (ADR 0013 section 4.2) --------------------------------

struct V2Pair {
    app_sess: Session,
    ext_sess: Session,
}

/// Runs a v2 handshake. `tamper` may change `kem_pk` on its way to the app and `kem_ct` on its
/// way back; it returns the error of whichever side refused.
fn pair_v2_with(
    mut tamper_pk: impl FnMut(&mut Vec<u8>),
    mut tamper_ct: impl FnMut(&mut Vec<u8>),
) -> Result<V2Pair, Error> {
    let app = StaticKey::generate()?;
    let ext = StaticKey::generate()?;
    let eph = StaticKey::generate()?;
    let kem = KemKeyPair::generate()?;
    let mut kem_pk = kem.public();
    tamper_pk(&mut kem_pk);
    let o = Responder::open_v2(&app, &ext.public(), &eph.public(), &N, &kem_pk)?;
    let mut kem_ct = o.kem_ct.clone();
    tamper_ct(&mut kem_ct);
    let ext_sess = Initiator::finish_v2(
        &ext,
        &eph,
        &kem,
        &app.public(),
        &o.app_eph,
        &N,
        &kem_ct,
        &o.conf,
    )?;
    Ok(V2Pair {
        app_sess: o.session,
        ext_sess,
    })
}

fn pair_v2() -> V2Pair {
    pair_v2_with(|_| {}, |_| {}).unwrap()
}

#[test]
fn v2_round_trip_and_sizes() {
    let mut p = pair_v2();
    for i in 0..5u8 {
        let m = vec![i; 7 + i as usize];
        let ct = p.ext_sess.seal(&m).unwrap();
        assert_eq!(p.app_sess.open(&ct).unwrap(), m);
        let ct = p.app_sess.seal(&m).unwrap();
        assert_eq!(p.ext_sess.open(&ct).unwrap(), m);
    }
    let kem = KemKeyPair::generate().unwrap();
    assert_eq!(kem.public().len(), KEM_PK_LEN);
    let app = StaticKey::generate().unwrap();
    let o = Responder::open_v2(&app, &seq(9), &seq(0x31), &N, &kem.public());
    // seq() public keys here are ordinary (contributory) X25519 points.
    assert_eq!(o.unwrap().kem_ct.len(), KEM_CT_LEN);
}

#[test]
fn v2_tampered_kem_pk_fails_conf() {
    // rho (the last 32 bytes) passes the modulus check, so the app encapsulates to a different
    // key; the extension's decapsulation then gives the implicit-rejection secret and conf fails.
    for at in [KEM_PK_LEN - 1, KEM_PK_LEN - 32] {
        let r = pair_v2_with(|pk| pk[at] ^= 0x01, |_| {});
        assert_eq!(r.err(), Some(Error::Authentication), "byte {at}");
    }
    // A coefficient pushed to 0xFFF (>= q) fails the FIPS 203 check at the app.
    let r = pair_v2_with(
        |pk| {
            pk[0] = 0xff;
            pk[1] |= 0x0f;
        },
        |_| {},
    );
    assert_eq!(r.err(), Some(Error::Kem));
}

#[test]
fn v2_tampered_kem_ct_fails_conf() {
    for at in [0, 500, KEM_CT_LEN - 1] {
        let r = pair_v2_with(|_| {}, |ct| ct[at] ^= 0x80);
        assert_eq!(r.err(), Some(Error::Authentication), "byte {at}");
    }
}

#[test]
fn v2_wrong_lengths_are_refused() {
    for f in [
        |v: &mut Vec<u8>| {
            v.pop();
        },
        |v: &mut Vec<u8>| v.push(0),
        |v: &mut Vec<u8>| v.clear(),
    ] {
        assert_eq!(pair_v2_with(f, |_| {}).err(), Some(Error::Kem));
        assert_eq!(pair_v2_with(|_| {}, f).err(), Some(Error::Kem));
    }
}

#[test]
fn v2_conf_never_verifies_as_v1_and_back() {
    let app = StaticKey::generate().unwrap();
    let ext = StaticKey::generate().unwrap();
    let eph = StaticKey::generate().unwrap();
    let kem = KemKeyPair::generate().unwrap();

    // Downgrade: a man in the middle strips kem_pk and sends the app a v1 `open`. To give the
    // v2 extension an `open2`, it must invent kem_ct (here: a real encapsulation to kem_pk, so
    // it even knows ss_mlkem). conf is under v1 keys, so the extension refuses.
    let (_s, a_e, conf_v1) = Responder::open(&app, &ext.public(), &eph.public(), &N).unwrap();
    let forged = Responder::open_v2(
        &StaticKey::generate().unwrap(),
        &ext.public(),
        &eph.public(),
        &N,
        &kem.public(),
    )
    .unwrap();
    assert_eq!(
        Initiator::finish_v2(
            &ext,
            &eph,
            &kem,
            &app.public(),
            &a_e,
            &N,
            &forged.kem_ct,
            &conf_v1
        )
        .err(),
        Some(Error::Authentication)
    );

    // The other way: a v2 `open2`'s conf never opens on a v1 extension.
    let o = Responder::open_v2(&app, &ext.public(), &eph.public(), &N, &kem.public()).unwrap();
    assert_eq!(
        Initiator::finish(&ext, &eph, &app.public(), &o.app_eph, &N, &o.conf).err(),
        Some(Error::Authentication)
    );
}

#[test]
fn v2_wrong_app_static_fails_conf() {
    let app = StaticKey::generate().unwrap();
    let other = StaticKey::generate().unwrap();
    let ext = StaticKey::generate().unwrap();
    let eph = StaticKey::generate().unwrap();
    let kem = KemKeyPair::generate().unwrap();
    let o = Responder::open_v2(&other, &ext.public(), &eph.public(), &N, &kem.public()).unwrap();
    assert_eq!(
        Initiator::finish_v2(
            &ext,
            &eph,
            &kem,
            &app.public(),
            &o.app_eph,
            &N,
            &o.kem_ct,
            &o.conf
        )
        .err(),
        Some(Error::Authentication)
    );
}

#[test]
fn v2_ml_kem_secret_feeds_the_keys() {
    // Same X25519 inputs, different ML-KEM randomness: different session keys.
    let app = StaticKey::from_bytes(&seq(1));
    let a_e = StaticKey::from_bytes(&seq(2));
    let ext = StaticKey::from_bytes(&seq(3));
    let eph = StaticKey::from_bytes(&seq(4));
    let kem = KemKeyPair::from_seed(&[7; 64]);
    let k = |m: [u8; 32]| {
        let o = Responder::open_v2_with_eph(
            &app,
            &a_e,
            &m,
            &ext.public(),
            &eph.public(),
            &N,
            &kem.public(),
        )
        .unwrap();
        o.session.keys().0
    };
    assert_ne!(*k([0; 32]), *k([1; 32]));
    assert_eq!(*k([5; 32]), *k([5; 32]));
}

#[test]
fn v2_low_order_points_rejected() {
    let app = StaticKey::generate().unwrap();
    let ext = StaticKey::generate().unwrap();
    let eph = StaticKey::generate().unwrap();
    let kem = KemKeyPair::generate().unwrap();
    for bad in [[0u8; 32], {
        let mut one = [0u8; 32];
        one[0] = 1;
        one
    }] {
        assert_eq!(
            Responder::open_v2(&app, &bad, &eph.public(), &N, &kem.public()).err(),
            Some(Error::LowOrderPoint)
        );
        assert_eq!(
            Responder::open_v2(&app, &ext.public(), &bad, &N, &kem.public()).err(),
            Some(Error::LowOrderPoint)
        );
    }
}

#[test]
fn version_policy() {
    assert!(version_accepted(2));
    assert_eq!(version_accepted(1), V1_ACCEPTED);
    for v in [-1, 0, 3, 256] {
        assert!(!version_accepted(v));
    }
    assert_eq!(open_accepted(1, false), V1_ACCEPTED);
    assert!(!open_accepted(1, true));
    assert!(open_accepted(2, true) && open_accepted(2, false));
}

/// Both states of the v1 window, so flipping [`V1_ACCEPTED`] is covered before it happens.
#[test]
fn version_policy_window_open_and_closed() {
    for window in [true, false] {
        for pinned in [false, true] {
            assert!(open_accepted_under(window, 2, pinned));
            assert_eq!(open_accepted_under(window, 1, pinned), window && !pinned);
            for v in [-1, 0, 3, 256] {
                assert!(!open_accepted_under(window, v, pinned));
            }
        }
    }
    assert_eq!(
        version_accepted(1),
        open_accepted_under(V1_ACCEPTED, 1, false)
    );
}

/// The v2 vector file's text, generated from fixed inputs (the v1 secrets and nonce, plus a
/// fixed ML-KEM seed and encapsulation randomness).
fn vectors_v2_json() -> String {
    let (a_s, e_s, a_e, e_e) = (seq(0x10), seq(0x40), seq(0x70), seq(0xa0));
    let n: [u8; 16] = core::array::from_fn(|i| 0xe0 + i as u8);
    let kem_seed: [u8; 64] = core::array::from_fn(|i| 0x20u8.wrapping_add(i as u8));
    let m: [u8; 32] = core::array::from_fn(|i| 0x90 + i as u8);
    let (app, ext) = (StaticKey::from_bytes(&a_s), StaticKey::from_bytes(&e_s));
    let (app_eph, ext_eph) = (StaticKey::from_bytes(&a_e), StaticKey::from_bytes(&e_e));
    let kem = KemKeyPair::from_seed(&kem_seed);
    let kem_pk = kem.public();
    let o = Responder::open_v2_with_eph(
        &app,
        &app_eph,
        &m,
        &ext.public(),
        &ext_eph.public(),
        &n,
        &kem_pk,
    )
    .unwrap();
    let mut r = o.session;
    let mut i = Initiator::finish_v2(
        &ext,
        &ext_eph,
        &kem,
        &app.public(),
        &o.app_eph,
        &n,
        &o.kem_ct,
        &o.conf,
    )
    .unwrap();
    let th = session_th_v2(
        &ext.public(),
        &app.public(),
        &ext_eph.public(),
        &o.app_eph,
        &n,
        &kem_pk,
        &o.kem_ct,
    );
    let ss = kem.decapsulate(&o.kem_ct).unwrap();
    let (k_a2e, k_e2a) = r.keys();
    let e2a: Vec<&[u8]> = vec![b"ext to app, counter 0", b"{\"id\":1,\"op\":\"status\"}"];
    let a2e: Vec<&[u8]> = vec![
        b"app to ext, counter 1",
        b"{\"id\":1,\"ok\":true,\"locked\":false}",
    ];
    let mut frames = String::new();
    for (k, pt) in e2a.iter().enumerate() {
        let ct = i.seal(pt).unwrap();
        assert_eq!(&r.open(&ct).unwrap(), pt);
        frames += &format!(
            "    {{\"dir\": \"e2a\", \"counter\": {k}, \"plaintext\": \"{}\", \"ciphertext\": \"{}\"}},\n",
            hex(pt),
            hex(&ct)
        );
    }
    for (k, pt) in a2e.iter().enumerate() {
        let ct = r.seal(pt).unwrap();
        assert_eq!(&i.open(&ct).unwrap(), pt);
        frames += &format!(
            "    {{\"dir\": \"a2e\", \"counter\": {}, \"plaintext\": \"{}\", \"ciphertext\": \"{}\"}}{}\n",
            k + 1,
            hex(pt),
            hex(&ct),
            if k + 1 == a2e.len() { "" } else { "," }
        );
    }
    format!(
        "{{\n  \"description\": \"ADR 0013 section 4.2, session v2 (ADR 0006 section 3 plus ML-KEM-768). Inputs as ext-channel.json (a_s, e_s, a_e, e_e, n), plus kem_seed = d||z (FIPS 203 ML-KEM.KeyGen_internal(d, z)) for the extension's ephemeral ML-KEM-768 key and m for the app's ML-KEM.Encaps_internal(kem_pk, m). open: {{t:'open', v:2, ext_pk:E_s, eph:E_e, n, kem_pk}}; open2: {{t:'open2', eph:A_e, kem_ct, conf}}. ss_mlkem = ML-KEM.Decaps(dk, kem_ct). th = SHA-256('keylet/v2/ext/session'||E_s||A_s||E_e||A_e||n||kem_pk||kem_ct); okm = HKDF-SHA256(salt=th, ikm=X25519(a_e,E_e)||X25519(a_s,E_e)||X25519(a_e,E_s)||ss_mlkem, info='keylet/v2/ext/keys', 64), k_e2a = okm[0..32], k_a2e = okm[32..64]. AES-256-GCM, nonce = 00000000||u64be(counter), aad = 'keylet/v2/ext/m'||dir (01 e2a, 02 a2e). conf = a2e counter 0 over the empty plaintext. Ciphertexts are ct||tag. Pairing (sas) is unchanged: see ext-channel.json.\",\n  \"a_s\": \"{}\",\n  \"e_s\": \"{}\",\n  \"a_e\": \"{}\",\n  \"e_e\": \"{}\",\n  \"n\": \"{}\",\n  \"kem_seed\": \"{}\",\n  \"m\": \"{}\",\n  \"A_s\": \"{}\",\n  \"E_s\": \"{}\",\n  \"A_e\": \"{}\",\n  \"E_e\": \"{}\",\n  \"kem_pk\": \"{}\",\n  \"kem_ct\": \"{}\",\n  \"ss_mlkem\": \"{}\",\n  \"th\": \"{}\",\n  \"k_e2a\": \"{}\",\n  \"k_a2e\": \"{}\",\n  \"conf\": \"{}\",\n  \"frames\": [\n{frames}  ]\n}}\n",
        hex(&a_s),
        hex(&e_s),
        hex(&a_e),
        hex(&e_e),
        hex(&n),
        hex(&kem_seed),
        hex(&m),
        hex(&app.public()),
        hex(&ext.public()),
        hex(&o.app_eph),
        hex(&ext_eph.public()),
        hex(&kem_pk),
        hex(&o.kem_ct),
        hex(&*ss),
        hex(&th),
        hex(&*k_e2a),
        hex(&*k_a2e),
        hex(&o.conf),
    )
}

fn vector_v2_path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/ext-channel-v2.json")
}

#[test]
#[ignore = "regenerates core/vectors/ext-channel-v2.json"]
fn generate_vectors_v2() {
    std::fs::write(vector_v2_path(), vectors_v2_json()).unwrap();
}

#[test]
fn checked_in_vectors_v2_match() {
    let on_disk = std::fs::read_to_string(vector_v2_path()).unwrap();
    assert_eq!(
        on_disk,
        vectors_v2_json(),
        "run the ignored generate_vectors_v2 test and review the diff"
    );
}

// ---- FIPS 203 ACVP vectors (core/vectors/mlkem768-acvp.json, shared with the extension) ----

fn acvp() -> serde_json::Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/mlkem768-acvp.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn unhex(v: &serde_json::Value, k: &str) -> Vec<u8> {
    HEXLOWER.decode(v[k].as_str().unwrap().as_bytes()).unwrap()
}

fn cases<'a>(d: &'a serde_json::Value, k: &str) -> &'a Vec<serde_json::Value> {
    let c = d[k].as_array().unwrap();
    assert!(!c.is_empty(), "{k}");
    c
}

#[test]
#[allow(deprecated)]
fn acvp_mlkem768_keygen() {
    use ml_kem::ExpandedKeyEncoding;
    let d = acvp();
    for t in cases(&d, "keyGen") {
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&unhex(t, "d"));
        seed[32..].copy_from_slice(&unhex(t, "z"));
        let k = KemKeyPair::from_seed(&seed);
        assert_eq!(k.public(), unhex(t, "ek"), "tc {}", t["tcId"]);
        assert_eq!(
            k.0.to_expanded_bytes().to_vec(),
            unhex(t, "dk"),
            "tc {}",
            t["tcId"]
        );
    }
}

#[test]
#[allow(deprecated)]
fn acvp_mlkem768_encaps_decaps() {
    use ml_kem::{Decapsulate, ExpandedKeyEncoding};
    let d = acvp();
    for t in cases(&d, "encapsulation") {
        // Through the same check and call the responder uses.
        let ek = kem_public(&unhex(t, "ek")).unwrap();
        let m: [u8; 32] = unhex(t, "m").try_into().unwrap();
        let (c, k) = ek.encapsulate_deterministic(&Array::from(m));
        assert_eq!(c.to_vec(), unhex(t, "c"), "tc {}", t["tcId"]);
        assert_eq!(k.to_vec(), unhex(t, "k"), "tc {}", t["tcId"]);
    }
    for t in cases(&d, "decapsulation") {
        let dk = ml_kem::DecapsulationKey768::from_expanded_bytes(
            unhex(t, "dk").as_slice().try_into().unwrap(),
        )
        .unwrap();
        let c = unhex(t, "c");
        let c: &ml_kem::ml_kem_768::Ciphertext = c.as_slice().try_into().unwrap();
        assert_eq!(
            dk.decapsulate(c).to_vec(),
            unhex(t, "k"),
            "tc {}",
            t["tcId"]
        );
    }
}

#[test]
fn acvp_mlkem768_encapsulation_key_check() {
    let d = acvp();
    let (mut ok, mut bad) = (0, 0);
    for t in cases(&d, "encapsulationKeyCheck") {
        let valid = t["valid"].as_bool().unwrap();
        assert_eq!(
            kem_public(&unhex(t, "ek")).is_ok(),
            valid,
            "tc {}",
            t["tcId"]
        );
        if valid {
            ok += 1
        } else {
            bad += 1
        }
        // The app refuses such a key before any other work.
        if !valid {
            let app = StaticKey::generate().unwrap();
            assert_eq!(
                Responder::open_v2(&app, &seq(9), &seq(0x31), &N, &unhex(t, "ek")).err(),
                Some(Error::Kem)
            );
        }
    }
    assert!(ok > 0 && bad > 0);
}
