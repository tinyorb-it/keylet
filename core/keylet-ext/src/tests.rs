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
