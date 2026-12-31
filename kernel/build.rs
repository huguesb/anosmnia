#[path = "../crates/image/build_keys.rs"]
mod keys;

fn main() {
    keys::write();
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let is_64_bit = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap() == "aarch64";
    // Physical load address, its distance to the virtual address, and the
    // Cortex-A9 private peripheral base (0 on other cores).
    // Omnia loads at U-Boot's kernel_addr_r, virt at QEMU's -kernel address, e8450 behind
    // the memory of its firmware.
    let is_e8450 = std::env::var_os("CARGO_FEATURE_E8450").is_some();
    let (load, offset, periph) = match (
        std::env::var_os("CARGO_FEATURE_OMNIA").is_some(),
        std::env::var_os("CARGO_FEATURE_VIRT").is_some(),
    ) {
        (false, false) if is_e8450 && is_64_bit => (0x4401_0000, 0xffff_ffff_4000_0000, 0),
        (true, false) if !is_64_bit => (0x0100_0000u32, 0x7f00_0000u64, 0xf100_c000u32),
        (false, true) if is_64_bit => (0x4001_0000, 0xffff_ffff_4000_0000, 0),
        (false, true) => (0x4001_0000, 0x4000_0000, 0),
        _ => panic!(
            "select exactly one platform feature: omnia, for 32 bits, e8450, for 64 bits, or virt"
        ),
    };
    for (name, value) in [
        ("LOAD_ADDR", load.into()),
        ("__phys_offset", offset),
        ("__a9_periph", periph.into()),
    ] {
        println!("cargo:rustc-link-arg=--defsym={name}={value:#x}");
    }
    println!("cargo:rustc-link-arg=-T{dir}/link.ld");
    if is_64_bit {
        // See services/link.rs.
        println!("cargo:rustc-link-arg=--fix-cortex-a53-843419");
    }
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-changed=src/armv7.s");
    println!("cargo:rerun-if-changed=src/armv8.s");
    println!("cargo:rerun-if-env-changed=SERVICE_DIR");
}
