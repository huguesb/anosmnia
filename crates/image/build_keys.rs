//! For the build scripts of the loader and the kernel, which include this file:
//! the public keys of those who may sign images, from IMAGE_KEYS. There are two,
//! separated by a comma.

use base64ct::{Base64, Encoding};

/// Writes them to keys.rs, as an `Option<[[u8; 32]; 2]>`.
pub fn write() {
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
}
