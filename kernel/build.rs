#[path = "../crates/image/build_keys.rs"]
mod keys;

fn main() {
    keys::write();
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // Physical load address, its distance to the virtual address, and the
    // Cortex-A9 private peripheral base (0 on other cores).
    // Omnia loads at U-Boot's kernel_addr_r, virt at QEMU's -kernel address.
    let (load, offset, periph) = match (
        std::env::var_os("CARGO_FEATURE_OMNIA").is_some(),
        std::env::var_os("CARGO_FEATURE_VIRT").is_some(),
    ) {
        (true, false) => (0x0100_0000u32, 0x7f00_0000u32, 0xf100_c000u32),
        (false, true) => (0x4001_0000, 0x4000_0000, 0),
        _ => panic!("select exactly one platform feature: omnia or virt"),
    };
    for (name, value) in [
        ("LOAD_ADDR", load),
        ("__phys_offset", offset),
        ("__a9_periph", periph),
    ] {
        println!("cargo:rustc-link-arg=--defsym={name}={value:#x}");
    }
    println!("cargo:rustc-link-arg=-T{dir}/link.ld");
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-changed=src/armv7.s");
    println!("cargo:rerun-if-env-changed=SERVICE_DIR");
}
