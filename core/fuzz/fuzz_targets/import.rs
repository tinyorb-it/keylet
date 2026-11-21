#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(imp) = tuck_import::import(data) {
        assert_eq!(
            tuck_import::detect(data),
            Ok(imp.format),
            "import succeeded but detect disagrees"
        );
    }
});
