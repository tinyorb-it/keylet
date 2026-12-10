#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(imp) = keylet_import::import(data) {
        assert_eq!(
            keylet_import::detect(data),
            Ok(imp.format),
            "import succeeded but detect disagrees"
        );
    }
});
