#[path = "../crates/image/build_keys.rs"]
mod keys;

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // Where the system is loaded, and where the loader moves to make room.
    let is_chosen = |p: &str| std::env::var_os(format!("CARGO_FEATURE_{p}")).is_some();
    let (system, loader) = match ["OMNIA", "VIRT", "E8450"].map(is_chosen) {
        [true, false, false] => (0x0100_0000u32, 0x0400_0000u32),
        [false, true, false] => (0x4001_0000, 0x4400_0000),
        [false, false, true] => (0x4401_0000, 0x4800_0000),
        _ => panic!("select exactly one platform feature: omnia, virt or e8450"),
    };
    for (bin, address) in [
        ("loader", loader),
        ("ramboot", loader),
        ("testsystem", system),
        ("disktest", system),
        ("writetest", system),
    ] {
        println!("cargo:rustc-link-arg-bin={bin}=--defsym=LINK_ADDR={address:#x}");
    }
    println!("cargo:rustc-link-arg-bins=-T{dir}/link.ld");
    if std::env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64" {
        // See services/link.rs.
        println!("cargo:rustc-link-arg-bins=--fix-cortex-a53-843419");
    }
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-changed=src/boot.s");
    println!("cargo:rerun-if-changed=src/boot64.s");

    keys::write();

    // The absolute path of a signed image for ramboot.
    println!("cargo:rerun-if-env-changed=RAM_IMAGE");
    let image = match std::env::var("RAM_IMAGE") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            format!("include_bytes!({path:?})")
        }
        Err(_) => "&[]".into(),
    };
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/image.rs"), image).unwrap();
}
