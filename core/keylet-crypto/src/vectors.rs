//! Known-answer vectors for `core/vectors/*.json` (CRYPTO §15). Everything is deterministic:
//! fixed keys, ids and nonces. Swift and Kotlin check the same files.
//!
//! Regenerate with
//! `cargo test -p keylet-crypto --features test-vectors -- --ignored generate_vectors`.

use crate::RecoveryKey;
use crate::{
    DeviceId, KdfClass, Kind, Luk, Mbid, VaultId, VaultKey, aad, derive, derive_luk, derive_mkey,
    labels, padding, seal_with_nonce,
};
use sha2::{Digest, Sha256};
use std::fmt::Write;

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn seq(start: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| start.wrapping_add(i as u8)).collect()
}

fn arr<const N: usize>(start: u8) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(&seq(start, N));
    a
}

const VAULT_ID_START: u8 = 0xa0;
const DEVICE_ID_START: u8 = 0xb0;

fn ids() -> (VaultKey, VaultId, DeviceId) {
    (
        VaultKey::from_bytes(arr(0x00)),
        arr(VAULT_ID_START),
        arr(DEVICE_ID_START),
    )
}

fn hkdf_labels() -> String {
    let (vk, vid, _) = ids();
    let all: [(&str, &[u8]); 6] = [
        ("keylet/v1/kwk", labels::KWK),
        ("keylet/v1/olk", labels::OLK),
        ("keylet/v1/mailbox-token", labels::MAILBOX_TOKEN),
        ("keylet/v1/backup-write", labels::BACKUP_WRITE),
        ("keylet/v1/discovery", labels::DISCOVERY),
        ("keylet/v1/meta", labels::META),
    ];
    let mut cases = Vec::new();
    for epoch in [0u32, 1, 0x0102_0304] {
        for (name, l) in all {
            cases.push(format!(
                "    {{\"label\": \"{name}\", \"epoch\": {epoch}, \"key\": \"{}\"}}",
                hex(&*derive(&vk, &vid, epoch, l))
            ));
        }
        cases.push(format!(
            "    {{\"label\": \"keylet/v1/mailbox-id\", \"epoch\": {epoch}, \"key\": \"{}\", \"mbid\": \"{}\"}}",
            hex(&*derive(&vk, &vid, epoch, labels::MAILBOX_ID)),
            hex(&Mbid::derive(&vk, &vid, epoch).0)
        ));
    }
    format!(
        "{{\n  \"description\": \"HKDF-SHA256(ikm=vk, salt=vault_id, info=label || u32_be(epoch), L=32); mbid = first 16 bytes of the mailbox-id key\",\n  \"vk\": \"{}\",\n  \"vault_id\": \"{}\",\n  \"cases\": [\n{}\n  ]\n}}\n",
        hex(vk.expose()),
        hex(&vid),
        cases.join(",\n")
    )
}

/// One envelope case per kind.
pub(crate) struct EnvCase {
    pub kind: Kind,
    pub key: [u8; 32],
    pub epoch: u32,
    pub plaintext: Vec<u8>,
    pub ctx_aad: Vec<u8>,
    pub envelope: Vec<u8>,
}

pub(crate) fn envelope_cases() -> Vec<EnvCase> {
    let (_, vid, did) = ids();
    let (item, att): ([u8; 16], [u8; 16]) = (arr(0xc0), arr(0xd0));
    let ctx = |k: u8| match k {
        1 => aad::item(&vid, &item),
        2 => aad::item_key(&vid, &item),
        3 => aad::op(&vid, &did, 0x0102_0304_0506_0708),
        4 => aad::snapshot(&vid, &did, &att),
        5 => aad::local_pw_wrap(&vid, &did),
        6 => aad::device_meta(&vid, &did),
        7 => aad::export(&att),
        _ => aad::attachment(&vid, &item, &att, 3),
    };
    let kinds = [
        Kind::ItemPayload,
        Kind::ItemKey,
        Kind::OpLog,
        Kind::Snapshot,
        Kind::LocalPasswordWrap,
        Kind::DeviceMeta,
        Kind::Export,
        Kind::Attachment,
    ];
    kinds
        .into_iter()
        .map(|kind| {
            let k = kind as u8;
            let key: [u8; 32] = arr(0x40 + k);
            let plaintext = format!("keylet vector plaintext, kind {k}").into_bytes();
            let ctx_aad = ctx(k);
            let epoch = u32::from(k) * 0x0101;
            let envelope = seal_with_nonce(
                kind,
                &crate::ItemKey::from_bytes(key),
                epoch,
                &plaintext,
                &ctx_aad,
                arr(0x70 + k),
            )
            .unwrap_or_default();
            EnvCase {
                kind,
                key,
                epoch,
                plaintext,
                ctx_aad,
                envelope,
            }
        })
        .collect()
}

fn envelope_json() -> String {
    let cases: Vec<String> = envelope_cases()
        .iter()
        .map(|c| {
            format!(
                "    {{\"kind\": {}, \"key\": \"{}\", \"epoch\": {}, \"nonce\": \"{}\", \"plaintext\": \"{}\", \"ctx_aad\": \"{}\", \"envelope\": \"{}\"}}",
                c.kind as u8, hex(&c.key), c.epoch, hex(&c.envelope[9..33]), hex(&c.plaintext),
                hex(&c.ctx_aad), hex(&c.envelope)
            )
        })
        .collect();
    format!(
        "{{\n  \"description\": \"Envelope = \\\"TK\\\" 01 kind 01 u32_be(epoch) nonce[24] ct; AEAD aad = first 9 bytes || ctx_aad\",\n  \"cases\": [\n{}\n  ]\n}}\n",
        cases.join(",\n")
    )
}

/// The wrap-pw case shared by the generator and the tests.
pub(crate) struct WrapCase {
    pub password: &'static str,
    pub salt_pw: [u8; 16],
    pub mkey: Vec<u8>,
    pub luk: Luk,
    pub vk: VaultKey,
    pub epoch: u32,
    pub wrap_pw: Vec<u8>,
}

pub(crate) fn wrap_case() -> WrapCase {
    let (vk, vid, did) = ids();
    let (password, salt_pw, epoch) = ("correct horse battery staple", arr(0xc0), 7u32);
    let mkey = derive_mkey(password, &salt_pw, KdfClass::Constrained.params()).expect("kdf");
    let mk = mkey.expose().to_vec();
    let luk = derive_luk(&mkey, &vid, &did);
    let mut pt = vk.expose().to_vec();
    pt.extend_from_slice(&epoch.to_be_bytes());
    let wrap_pw = seal_with_nonce(
        Kind::LocalPasswordWrap,
        &luk,
        epoch,
        &pt,
        &aad::local_pw_wrap(&vid, &did),
        arr(0x90),
    )
    .unwrap_or_default();
    WrapCase {
        password,
        salt_pw,
        mkey: mk,
        luk,
        vk,
        epoch,
        wrap_pw,
    }
}

fn wrap_pw_json() -> String {
    let (_, vid, did) = ids();
    let c = wrap_case();
    let p = KdfClass::Constrained.params();
    format!(
        "{{\n  \"description\": \"wrap_pw = Envelope(0x05, LUK, VK || u32_be(epoch)); LUK = HKDF(MKey, salt=vault_id, info=\\\"keylet/v1/luk\\\" || device_id); Constrained class\",\n  \"password\": \"{}\",\n  \"salt_pw\": \"{}\",\n  \"m_kib\": {}, \"t\": {}, \"p\": {},\n  \"vault_id\": \"{}\",\n  \"device_id\": \"{}\",\n  \"vk\": \"{}\",\n  \"epoch\": {},\n  \"mkey\": \"{}\",\n  \"luk\": \"{}\",\n  \"nonce\": \"{}\",\n  \"wrap_pw\": \"{}\"\n}}\n",
        c.password,
        hex(&c.salt_pw),
        p.m_kib,
        p.t,
        p.p,
        hex(&vid),
        hex(&did),
        hex(c.vk.expose()),
        c.epoch,
        hex(&c.mkey),
        hex(crate::AeadKey::as_bytes(&c.luk)),
        hex(&c.wrap_pw[9..33]),
        hex(&c.wrap_pw)
    )
}

fn padme_json() -> String {
    let ls = [
        0usize, 1, 2, 3, 9, 100, 255, 256, 257, 300, 1000, 1024, 1025, 5000, 65_536, 100_000,
        1_000_000,
    ];
    let padme: Vec<String> = ls
        .iter()
        .map(|&l| format!("    {{\"l\": {l}, \"padme\": {}}}", padding::padme(l)))
        .collect();
    let padded: Vec<String> = [
        (10usize, 256usize),
        (256, 256),
        (257, 256),
        (1000, 256),
        (500, 1024),
        (1025, 1024),
        (5000, 1024),
    ]
    .iter()
    .map(|&(l, f)| {
        format!(
            "    {{\"l\": {l}, \"floor\": {f}, \"padded\": {}}}",
            padding::padded(l, f)
        )
    })
    .collect();
    let pads: Vec<String> = [0usize, 5, 254, 255, 256, 300]
        .iter()
        .map(|&n| {
            let data = seq(0, n);
            format!(
                "    {{\"data\": \"{}\", \"floor\": 256, \"padded\": \"{}\"}}",
                hex(&data),
                hex(&padding::pad(&data, 256))
            )
        })
        .collect();
    format!(
        "{{\n  \"description\": \"padme(L) and padded(L, floor) per CRYPTO 14 Q6; pad = data || 0x80 || zeros up to padded(len+1, floor)\",\n  \"padme\": [\n{}\n  ],\n  \"padded\": [\n{}\n  ],\n  \"pad\": [\n{}\n  ]\n}}\n",
        padme.join(",\n"),
        padded.join(",\n"),
        pads.join(",\n")
    )
}

fn argon2id_json() -> String {
    let p = KdfClass::Constrained.params();
    let salt: [u8; 16] = arr(0xc0);
    // The second password is NFD ("cafe" + combining acute + coffee): it must normalise to NFC.
    let pws: [(&str, &str); 2] = [
        ("ascii", "correct horse battery staple"),
        ("nfd", "cafe\u{301} \u{2615}"),
    ];
    let cases: Vec<String> = pws
        .iter()
        .map(|(name, pw)| {
            let mk = derive_mkey(pw, &salt, p).expect("kdf");
            format!(
                "    {{\"name\": \"{name}\", \"password_utf8\": \"{}\", \"mkey\": \"{}\"}}",
                hex(pw.as_bytes()),
                hex(mk.expose())
            )
        })
        .collect();
    format!(
        "{{\n  \"description\": \"MKey = Argon2id v1.3 (NFKC(password) as UTF-8, salt_pw, m, t, p, out 32), Constrained class. password_utf8 is the raw input before NFKC.\",\n  \"salt_pw\": \"{}\",\n  \"m_kib\": {}, \"t\": {}, \"p\": {},\n  \"cases\": [\n{}\n  ]\n}}\n",
        hex(&salt),
        p.m_kib,
        p.t,
        p.p,
        cases.join(",\n")
    )
}

fn parse_result(text: &str) -> String {
    use crate::RecoveryKeyError as E;
    match RecoveryKey::parse(text) {
        Ok(rk) => format!("\"ok\", \"rk\": \"{}\"", hex(rk.expose())),
        Err(E::Incomplete) => "\"incomplete\"".into(),
        Err(E::TooLong) => "\"too_long\"".into(),
        Err(E::BadChecksum) => "\"bad_checksum\"".into(),
        Err(E::BadCharacter { position }) => {
            format!("\"bad_character\", \"position\": {position}")
        }
    }
}

fn recovery_json() -> String {
    let rks: [[u8; 16]; 3] = [arr(0x00), [0u8; 16], [0xff; 16]];
    let mut keys = Vec::new();
    for b in rks {
        let rk = RecoveryKey::from_bytes(b);
        let rpk = rk.public_key();
        keys.push(format!(
            "    {{\"rk\": \"{}\", \"crc16\": \"{:04x}\", \"kit_text\": \"{}\", \"kit_compact\": \"{}\", \"rpk_sha256\": \"{}\", \"backup_id\": \"{}\", \"brt\": \"{}\"}}",
            hex(&b),
            crate::recovery::crc16(&b),
            *rk.kit_text(),
            *rk.kit_compact(),
            hex(&Sha256::digest(rpk.as_bytes())),
            hex(&crate::backup_id(&rpk)),
            hex(&*rk.backup_read_token()),
        ));
    }
    let base = RecoveryKey::from_bytes(arr(0x00));
    let compact = base.kit_compact().to_string();
    let mut wrong = compact.clone().into_bytes();
    wrong[5] = if wrong[5] == b'2' { b'3' } else { b'2' };
    let wrong = String::from_utf8(wrong).unwrap();
    let mut with_u = compact.clone();
    with_u.replace_range(3..4, "U");
    let spaced: String = compact.chars().flat_map(|c| [c, ' ']).collect();
    let inputs: Vec<String> = vec![
        base.kit_text().to_string(),
        base.kit_text().to_lowercase(),
        compact.clone(),
        spaced,
        compact.replace('1', "l").replace('0', "O"),
        wrong,
        with_u,
        compact[..28].to_string(),
        String::new(),
        format!("{compact}0"),
    ];
    let cases: Vec<String> = inputs
        .iter()
        .map(|t| {
            format!(
                "    {{\"input\": \"{t}\", \"result\": {}}}",
                parse_result(t)
            )
        })
        .collect();
    format!(
        "{{\n  \"description\": \"CRYPTO 7.1 Recovery Key. kit_compact = Crockford-Base32(rk || crc16(rk)), crc16 = CRC-16/CCITT-FALSE big-endian, 29 symbols; kit_text = groups of 4 joined by '-'. RSK/RPK = X-Wing keypair from seed HKDF(rk, salt='keylet/v1/rk', info='keylet/v1/recovery-kem', 32); rpk_sha256 = SHA-256 of the 1216-byte RPK; backup_id = SHA-256('keylet/v1/backup-id' || RPK)[0..16]; brt = HKDF(rk, salt='keylet/v1/rk', info='keylet/v1/backup-read', 32). parse: position counts symbols only (separators ignored).\",\n  \"keys\": [\n{}\n  ],\n  \"parse\": [\n{}\n  ]\n}}\n",
        keys.join(",\n"),
        cases.join(",\n")
    )
}

/// ADR 0013 Phase 4, P4-4: suite 0x02 (X-Wing + FrodoKEM-976-SHAKE, HPKE PSK mode) for a
/// Recovery seal, with every intermediate value.
fn recovery_suite2_json() -> String {
    use crate::{FRODO_CT_LEN, SealedKind, XWING_ENC_LEN};
    let rk = RecoveryKey::from_bytes(arr(0x00));
    let (rpk, fpk) = (rk.public_key(), rk.frodo_public_key());
    let mut seed = [0u8; crate::FRODO_SEED_LEN];
    let _ = hkdf::Hkdf::<Sha256>::new(Some(b"keylet/v1/rk"), rk.expose())
        .expand(b"keylet/v2/recovery-frodo", &mut seed);
    let (mu, salt, xr) = (arr::<24>(0x40), arr::<48>(0x60), arr::<32>(0x90));
    let (_, vid, did) = ids();
    let ctx = crate::aad_rk_wrap(&vid, &did);
    let pt = seq(0x00, 36);
    let sealed = crate::seal_to2_deterministic(
        SealedKind::RecoveryVk,
        &rpk,
        &fpk,
        &pt,
        &ctx,
        &mu,
        &salt,
        xr,
    )
    .unwrap();
    let ct_f = &sealed[5..5 + FRODO_CT_LEN];
    let (_, ss_f) = fpk.encapsulate(&mu, &salt).unwrap();
    let (psk, psk_id) = crate::sealed::frodo_psk(&*ss_f, ct_f, &fpk);
    format!(
        "{{\n  \"description\": \"ADR 0013 4.6 / CRYPTO 4 suite 0x02, a Recovery seal (kind 0x13). FSK/FPK = FrodoKEM-976-SHAKE (salted FrodoKEM, ISO/IEC 18033-2 Amd 2; not eFrodoKEM) KeyGen with randombytes = frodo_seed = HKDF(rk, salt='keylet/v1/rk', info='keylet/v2/recovery-frodo', 88) (s[24] || seedSE[48] || z[16]). (ct_f, ss_f) = Encaps(FPK) with mu and salt (ct_f = c1 || c2 || salt). psk = HKDF(ss_f, salt='keylet/v2/frodo-psk', info=SHA-256(ct_f) || SHA-256(FPK), 32); psk_id = SHA-256(ct_f). sealed = 'TS' || 0x01 || 0x13 || 0x02 || ct_f[15792] || enc[1120] || HPKE PSK mode (X-Wing 0x647A, HKDF-SHA256, ChaCha20Poly1305) to RPK, info = 'keylet/v1/sealed/' || 0x13, aad = sealed[0..5] || ctx_aad, ctx_aad = 'keylet/v1/rk-wrap' || vault_id || device_id. The X-Wing encapsulation randomness is SHA-256(xwing_rand || u64_be(i)) blocks (vectors only), so check enc by opening, not by re-sealing, unless your HPKE takes the same randomness.\",\n  \"rk\": \"{}\",\n  \"frodo_seed\": \"{}\",\n  \"fpk_sha256\": \"{}\",\n  \"rpk_sha256\": \"{}\",\n  \"mu\": \"{}\",\n  \"salt\": \"{}\",\n  \"xwing_rand\": \"{}\",\n  \"ctx_aad\": \"{}\",\n  \"plaintext\": \"{}\",\n  \"ct_f_sha256\": \"{}\",\n  \"ss_f\": \"{}\",\n  \"psk\": \"{}\",\n  \"psk_id\": \"{}\",\n  \"enc_sha256\": \"{}\",\n  \"sealed_len\": {},\n  \"sealed\": \"{}\"\n}}\n",
        hex(rk.expose()),
        hex(&seed),
        hex(&Sha256::digest(fpk.as_bytes())),
        hex(&Sha256::digest(rpk.as_bytes())),
        hex(&mu),
        hex(&salt),
        hex(&xr),
        hex(&ctx),
        hex(&pt),
        hex(&Sha256::digest(ct_f)),
        hex(&*ss_f),
        hex(&*psk),
        hex(&psk_id),
        hex(&Sha256::digest(
            &sealed[5 + FRODO_CT_LEN..5 + FRODO_CT_LEN + XWING_ENC_LEN]
        )),
        sealed.len(),
        hex(&sealed),
    )
}

/// All vector files as `(file name, contents)`.
pub fn generate() -> Vec<(&'static str, String)> {
    vec![
        ("hkdf-labels.json", hkdf_labels()),
        ("envelope.json", envelope_json()),
        ("wrap-pw.json", wrap_pw_json()),
        ("padme.json", padme_json()),
        ("argon2id.json", argon2id_json()),
        ("recovery.json", recovery_json()),
        ("recovery-suite2.json", recovery_suite2_json()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{open, unwrap_vk};

    const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../vectors");

    #[test]
    fn checked_in_vectors_match() {
        for (name, want) in generate() {
            let have = std::fs::read_to_string(format!("{DIR}/{name}"))
                .unwrap_or_else(|e| panic!("{name}: {e} (run the generator)"));
            assert_eq!(have, want, "{name} is stale");
        }
    }

    #[test]
    fn envelope_vectors_open() {
        for c in envelope_cases() {
            assert!(!c.envelope.is_empty());
            let k = crate::ItemKey::from_bytes(c.key);
            let pt = open(c.kind, &k, c.epoch, &c.envelope, &c.ctx_aad).unwrap();
            assert_eq!(*pt, c.plaintext);
        }
    }

    #[test]
    fn wrap_vector_unwraps() {
        let (_, vid, did) = ids();
        let c = wrap_case();
        let (vk, ep) = unwrap_vk(&c.luk, &c.wrap_pw, &vid, &did).unwrap();
        assert_eq!((vk.expose(), ep), (c.vk.expose(), c.epoch));
    }

    #[test]
    fn recovery_vectors_check_out() {
        let text = std::fs::read_to_string(format!("{DIR}/recovery.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        for k in v["keys"].as_array().unwrap() {
            let rk = RecoveryKey::parse(k["kit_text"].as_str().unwrap()).unwrap();
            assert_eq!(hex(rk.expose()), k["rk"].as_str().unwrap());
            assert_eq!(&*rk.kit_compact(), k["kit_compact"].as_str().unwrap());
        }
        let results: Vec<&str> = v["parse"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["result"].as_str().unwrap())
            .collect();
        assert_eq!(
            results,
            [
                "ok",
                "ok",
                "ok",
                "ok",
                "ok",
                "bad_checksum",
                "bad_character",
                "incomplete",
                "incomplete",
                "too_long"
            ]
        );
    }

    #[test]
    fn recovery_suite2_vector_opens() {
        let text = std::fs::read_to_string(format!("{DIR}/recovery-suite2.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let h = |k: &str| v[k].as_str().unwrap().to_string();
        let rk = RecoveryKey::from_bytes(arr(0x00));
        assert_eq!(hex(rk.expose()), h("rk"));
        let sealed: Vec<u8> = (0..h("sealed").len() / 2)
            .map(|i| u8::from_str_radix(&h("sealed")[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        let (_, vid, did) = ids();
        let pt = rk
            .open(
                crate::SealedKind::RecoveryVk,
                &sealed,
                &crate::aad_rk_wrap(&vid, &did),
            )
            .unwrap();
        assert_eq!(hex(&pt), h("plaintext"));
        assert_eq!(sealed[4], 0x02);
    }

    /// Phase 4 security review: the suite-0x02 vector checked against ADR 0013 §4.6 without
    /// `frodo_psk` or `open_sealed2`: the PSK is recomputed from the literal labels, and the box
    /// is opened by plain HPKE PSK mode (RFC 9180 §5.1.2) with it. A PSK or `psk_id` one bit
    /// off fails, so both really enter the key schedule (breaking X-Wing alone isn't enough).
    #[test]
    fn recovery_suite2_vector_matches_the_adr_formula_independently() {
        use hkdf::Hkdf;
        use hpke::{
            Deserializable, OpModeR, PskBundle, aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::Kem,
            kem::XWing, single_shot_open,
        };
        let text = std::fs::read_to_string(format!("{DIR}/recovery-suite2.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let unhex = |k: &str| -> Vec<u8> {
            let s = v[k].as_str().unwrap();
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        let rk = RecoveryKey::from_bytes(arr(0x00));
        // FSK/FPK from RK under its own label, apart from the X-Wing seed's.
        let mut seed = [0u8; 88];
        Hkdf::<Sha256>::new(Some(b"keylet/v1/rk"), rk.expose())
            .expand(b"keylet/v2/recovery-frodo", &mut seed)
            .unwrap();
        assert_eq!(seed.to_vec(), unhex("frodo_seed"));
        let mut xseed = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"keylet/v1/rk"), rk.expose())
            .expand(b"keylet/v1/recovery-kem", &mut xseed)
            .unwrap();
        assert_ne!(seed[..32], xseed);
        let fpk = rk.frodo_public_key();
        assert_eq!(Sha256::digest(fpk.as_bytes()).to_vec(), unhex("fpk_sha256"));
        let sealed = unhex("sealed");
        let (h, rest) = sealed.split_at(5);
        let (ct_f, rest) = rest.split_at(crate::FRODO_CT_LEN);
        let (enc, ct) = rest.split_at(crate::XWING_ENC_LEN);
        // ss_f really is what FSK decapsulates from ct_f.
        assert_eq!(
            rk.frodo_keypair().decapsulate(ct_f).unwrap().to_vec(),
            unhex("ss_f")
        );
        // psk = HKDF(ss_f, salt = "keylet/v2/frodo-psk", info = SHA-256(ct_f) ‖ SHA-256(FPK), 32)
        let info = [Sha256::digest(ct_f), Sha256::digest(fpk.as_bytes())].concat();
        let mut psk = [0u8; 32];
        Hkdf::<Sha256>::new(Some(b"keylet/v2/frodo-psk"), &unhex("ss_f"))
            .expand(&info, &mut psk)
            .unwrap();
        assert_eq!(psk.to_vec(), unhex("psk"));
        let psk_id: [u8; 32] = Sha256::digest(ct_f).into();
        assert_eq!(psk_id.to_vec(), unhex("psk_id"));
        // Plain HPKE PSK mode to RSK, info and aad as suite 0x01 with the 0x02 header.
        let sk = <XWing as Kem>::PrivateKey::from_bytes(&xseed).unwrap();
        let enc = <XWing as Kem>::EncappedKey::from_bytes(enc).unwrap();
        let (_, vid, did) = ids();
        let aad = [h, &crate::aad_rk_wrap(&vid, &did)].concat();
        let hinfo = [b"keylet/v1/sealed/".as_slice(), &[0x13]].concat();
        let open_with = |psk: &[u8], id: &[u8]| {
            single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
                &OpModeR::Psk(PskBundle::new(psk, id).unwrap()),
                &sk,
                &enc,
                &hinfo,
                ct,
                &aad,
            )
        };
        assert_eq!(open_with(&psk, &psk_id).unwrap(), unhex("plaintext"));
        let mut bad = psk;
        bad[0] ^= 1;
        assert!(open_with(&bad, &psk_id).is_err(), "psk is in the schedule");
        let mut bad_id = psk_id;
        bad_id[0] ^= 1;
        assert!(
            open_with(&psk, &bad_id).is_err(),
            "psk_id is in the schedule"
        );
        // The suite byte is in the aad: the same box under a 0x01 header doesn't open.
        let mut aad1 = aad.clone();
        aad1[4] = 0x01;
        assert!(
            single_shot_open::<ChaCha20Poly1305, HkdfSha256, XWing>(
                &OpModeR::Psk(PskBundle::new(&psk, &psk_id).unwrap()),
                &sk,
                &enc,
                &hinfo,
                ct,
                &aad1,
            )
            .is_err()
        );
    }

    #[cfg(feature = "test-vectors")]
    #[test]
    #[ignore = "writes core/vectors/*.json"]
    fn generate_vectors() {
        for (name, content) in generate() {
            std::fs::write(format!("{DIR}/{name}"), content).unwrap();
        }
    }
}
