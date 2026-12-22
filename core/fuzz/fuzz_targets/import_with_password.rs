#![no_main]
use aes::Aes256;
use cbc::cipher::{BlockModeEncrypt, KeyIvInit, block_padding::Pkcs7};
use data_encoding::BASE64;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use keylet_import::ImportError;
use libfuzzer_sys::fuzz_target;
use sha2::Sha256;
use std::sync::OnceLock;

const PW: &str = "fuzz password 1";
const SALT: &str = "fuzz-salt-string";
const IV: [u8; 16] = [7; 16];
const ITERATIONS: u32 = 5000;

type Keys = ([u8; 32], [u8; 32]);

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| {
        let mut prk = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(PW.as_bytes(), SALT.as_bytes(), ITERATIONS, &mut prk);
        let hk = Hkdf::<Sha256>::from_prk(&prk).expect("prk length");
        let (mut enc, mut mac) = ([0u8; 32], [0u8; 32]);
        hk.expand(b"enc", &mut enc).expect("expand enc");
        hk.expand(b"mac", &mut mac).expect("expand mac");
        (enc, mac)
    })
}

fn enc_string(plain: &[u8]) -> String {
    let (enc, mac) = keys();
    let ct = cbc::Encryptor::<Aes256>::new_from_slices(enc, &IV)
        .expect("key/iv length")
        .encrypt_padded_vec::<Pkcs7>(plain);
    let mut hm = <Hmac<Sha256> as KeyInit>::new_from_slice(mac).expect("mac key");
    hm.update(&IV);
    hm.update(&ct);
    let tag = hm.finalize().into_bytes();
    format!(
        "2.{}|{}|{}",
        BASE64.encode(&IV),
        BASE64.encode(&ct),
        BASE64.encode(&tag)
    )
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let _ = keylet_import::import_with_password(rest, PW);
        return;
    }
    let doc = serde_json::json!({
        "encrypted": true,
        "passwordProtected": true,
        "salt": SALT,
        "kdfType": 0,
        "kdfIterations": ITERATIONS,
        "kdfMemory": null,
        "kdfParallelism": null,
        "encKeyValidation_DO_NOT_EDIT": enc_string(b"fuzz validation"),
        "data": enc_string(rest),
    })
    .to_string();
    match keylet_import::import_with_password(doc.as_bytes(), PW) {
        Err(ImportError::WrongPassword) => {
            panic!(
                "sealed bitwarden export rejected as WrongPassword: harness key derivation is wrong"
            )
        }
        Err(ImportError::Malformed(
            m @ ("unsupported key settings" | "malformed encrypted export"),
        )) => {
            panic!(
                "sealed bitwarden export rejected as Malformed({m:?}): envelope should be valid by construction"
            )
        }
        _ => {}
    }
});
