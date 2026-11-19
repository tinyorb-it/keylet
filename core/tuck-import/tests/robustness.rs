//! Imported files are untrusted: nothing may panic, whatever the bytes.

use proptest::prelude::*;
use tuck_import::import;

const FIXTURES: [&[u8]; 8] = [
    include_bytes!("fixtures/bitwarden.json"),
    include_bytes!("fixtures/bitwarden.csv"),
    include_bytes!("fixtures/chrome.csv"),
    include_bytes!("fixtures/edge_reordered.csv"),
    include_bytes!("fixtures/firefox.csv"),
    include_bytes!("fixtures/apple.csv"),
    include_bytes!("fixtures/bitwarden_encrypted.json"),
    include_bytes!("fixtures/bitwarden_encrypted_password.json"),
];

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn random_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = import(&bytes);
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
    }
}
