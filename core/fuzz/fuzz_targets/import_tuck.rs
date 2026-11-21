#![no_main]
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;
use tuck_crypto::{ExportKey, KdfParams, Kind, aad, derive_export_key, seal};
use tuck_import::ImportError;

const PW: &str = "fuzz password 1";
const SALT: [u8; 16] = [3; 16];
const EXPORT_ID: [u8; 16] = [9; 16];

fn ek() -> &'static ExportKey {
    static K: OnceLock<ExportKey> = OnceLock::new();
    K.get_or_init(|| {
        derive_export_key(PW, &SALT, KdfParams::INSECURE_TEST).expect("insecure test KDF")
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    if mode % 2 == 0 {
        let _ = tuck_import::import_tuck(rest, PW);
        return;
    }
    let p = KdfParams::INSECURE_TEST;
    let sealed = seal(Kind::Export, ek(), 0, rest, &aad::export(&EXPORT_ID)).expect("seal");
    let mut file = Vec::with_capacity(50 + sealed.len());
    file.extend_from_slice(b"TUCKX1");
    file.extend_from_slice(&SALT);
    file.extend_from_slice(&p.m_kib.to_be_bytes());
    file.extend_from_slice(&p.t.to_be_bytes());
    file.extend_from_slice(&p.p.to_be_bytes());
    file.extend_from_slice(&EXPORT_ID);
    file.extend_from_slice(&sealed);
    match tuck_import::import_tuck(&file, PW) {
        Err(ImportError::WrongPassword) => {
            panic!("sealed .tuck archive rejected as WrongPassword: harness bug")
        }
        Err(ImportError::Malformed(m @ ("invalid KDF parameters" | "key derivation failed"))) => {
            panic!(
                "sealed .tuck rejected as Malformed({m:?}): fuzz build lost debug assertions (do not pass -O), sealed mode tests nothing"
            )
        }
        _ => {}
    }
});
