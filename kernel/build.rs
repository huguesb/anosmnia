fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // Load address: Omnia is U-Boot's kernel_addr_r, virt is QEMU's -kernel address.
    let base = match (
        std::env::var_os("CARGO_FEATURE_OMNIA").is_some(),
        std::env::var_os("CARGO_FEATURE_VIRT").is_some(),
    ) {
        (true, false) => "0x01000000",
        (false, true) => "0x40010000",
        _ => panic!("select exactly one platform feature: omnia or virt"),
    };
    println!("cargo:rustc-link-arg=--defsym=LOAD_ADDR={base}");
    println!("cargo:rustc-link-arg=-T{dir}/link.ld");
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-changed=src/boot.s");
}
