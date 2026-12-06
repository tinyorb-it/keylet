//! macOS: embed `Info.plist` in the binary. The Mac app signs `keylet-agent` with the App Sandbox
//! entitlement and the identifier `app.keylet.Keylet`, so it shares the app's container (and
//! reaches `ag.sock` there) like `keylet-nm` (ADR 0006 §1); a sandboxed tool without an embedded
//! Info.plist is killed at launch.
fn main() {
    println!("cargo:rerun-if-changed=Info.plist");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        let plist =
            std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("Info.plist");
        println!(
            "cargo:rustc-link-arg-bins=-Wl,-sectcreate,__TEXT,__info_plist,{}",
            plist.display()
        );
    }
}
