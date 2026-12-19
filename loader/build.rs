use base64ct::{Base64, Encoding};

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    // Where the system is loaded, and where the loader moves to make room.
    let (system, loader) = match (
        std::env::var_os("CARGO_FEATURE_OMNIA").is_some(),
        std::env::var_os("CARGO_FEATURE_VIRT").is_some(),
    ) {
        (true, false) => (0x0100_0000u32, 0x0400_0000u32),
        (false, true) => (0x4001_0000, 0x4400_0000),
        _ => panic!("select exactly one platform feature: omnia or virt"),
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
    println!("cargo:rerun-if-changed=link.ld");
    println!("cargo:rerun-if-changed=src/boot.s");

    // The public keys of those who may sign images: two, separated by a comma.
    println!("cargo:rerun-if-env-changed=IMAGE_KEYS");
    let keys = std::env::var("IMAGE_KEYS").ok().map(|text| {
        let keys = text.split(',').map(|key| {
            let bytes = Base64::decode_vec(key.trim()).expect("IMAGE_KEYS is not base64");
            <[u8; 32]>::try_from(bytes).expect("a key has 32 bytes")
        });
        <[[u8; 32]; 2]>::try_from(keys.collect::<Vec<_>>()).expect("IMAGE_KEYS needs two keys")
    });
    let out = std::env::var("OUT_DIR").unwrap();
    std::fs::write(format!("{out}/keys.rs"), format!("{keys:?}")).unwrap();

    // The absolute path of a signed image for ramboot.
    println!("cargo:rerun-if-env-changed=RAM_IMAGE");
    let image = match std::env::var("RAM_IMAGE") {
        Ok(path) => {
            println!("cargo:rerun-if-changed={path}");
            format!("include_bytes!({path:?})")
        }
        Err(_) => "&[]".into(),
    };
    std::fs::write(format!("{out}/image.rs"), image).unwrap();
}
