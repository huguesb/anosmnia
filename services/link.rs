//! Build script shared by all services: link with the common user-mode layout.
fn main() {
    let script = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("../../crates/abi/user.ld");
    println!("cargo:rustc-link-arg-bins=-T{}", script.display());
    println!("cargo:rerun-if-changed={}", script.display());
    if std::env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64" {
        // Some addresses are computed wrongly otherwise, by the core of the MT7622 too.
        println!("cargo:rustc-link-arg-bins=--fix-cortex-a53-843419");
    }
}
