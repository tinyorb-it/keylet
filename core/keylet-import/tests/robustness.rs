//! Imported files are untrusted: nothing may panic, whatever the bytes.

use keylet_import::{import, import_with_password};
use proptest::prelude::*;

const FIXTURES: [&[u8]; 10] = [
    include_bytes!("fixtures/bitwarden.json"),
    include_bytes!("fixtures/bitwarden.csv"),
    include_bytes!("fixtures/chrome.csv"),
    include_bytes!("fixtures/edge_reordered.csv"),
    include_bytes!("fixtures/firefox.csv"),
    include_bytes!("fixtures/apple.csv"),
    include_bytes!("fixtures/bitwarden_encrypted.json"),
    include_bytes!("fixtures/bitwarden_encrypted_password.json"),
    include_bytes!("fixtures/bitwarden_protected_pbkdf2.json"),
    include_bytes!("fixtures/bitwarden_protected_argon2.json"),
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = import(&bytes);
        let _ = import_with_password(&bytes, "pw");
    }

    #[test]
    fn random_encrypted_json_never_panics(
        kdf in 0u64..4,
        iters in any::<u64>(),
        mem in proptest::option::of(any::<u64>()),
        par in proptest::option::of(any::<u64>()),
        salt in "\\PC{0,32}",
        a in "\\PC{0,64}",
        b in "\\PC{0,64}",
    ) {
        let doc = serde_json::json!({
            "encrypted": true, "passwordProtected": true, "salt": salt, "kdfType": kdf,
            "kdfIterations": iters, "kdfMemory": mem, "kdfParallelism": par,
            "encKeyValidation_DO_NOT_EDIT": a, "data": b,
        });
        let _ = import_with_password(doc.to_string().as_bytes(), "pw");
    }

    #[test]
    fn random_text_never_panics(s in "\\PC{0,512}") {
        let _ = import(s.as_bytes());
        let _ = import(format!("name,url,username,password\n{s}").as_bytes());
        let _ = import(format!("{{\"items\":[{s}]}}").as_bytes());
    }

    #[test]
    fn mutated_fixtures_never_panic(
        idx in 0..FIXTURES.len(),
        edits in proptest::collection::vec((any::<usize>(), any::<u8>()), 0..16),
        cut in proptest::option::of(any::<usize>()),
        insert in proptest::option::of((any::<usize>(), proptest::collection::vec(any::<u8>(), 0..32))),
    ) {
        let mut data = FIXTURES[idx].to_vec();
        for (pos, byte) in edits {
            let n = data.len();
            data[pos % n] = byte;
        }
        if let Some((pos, bytes)) = insert {
            let at = pos % (data.len() + 1);
            data.splice(at..at, bytes);
        }
        if let Some(c) = cut {
            data.truncate(c % (data.len() + 1));
        }
        let _ = import(&data);
        // Mutated KDF parameters stay in range often enough to reach the decrypt path, but the
        // iteration caps keep each case fast.
        let _ = import_with_password(&data, "pw");
    }
}
