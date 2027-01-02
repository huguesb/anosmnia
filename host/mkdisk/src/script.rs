//! The boot script in U-Boot's legacy image format, as made by `mkimage -T script`.

pub const TEXT: &str = include_str!("../../../loader/boot.cmd");

const MAGIC: u32 = 0x2705_1956;
/// Linux, ARM, script, not compressed.
const KIND: [u8; 4] = [5, 2, 6, 0];

pub fn boot_script() -> Vec<u8> {
    // A list of sizes that ends with zero, then the texts.
    let mut data = (TEXT.len() as u32).to_be_bytes().to_vec();
    data.extend([0; 4]);
    data.extend(TEXT.as_bytes());

    let mut header = [0; 64];
    header[..4].copy_from_slice(&MAGIC.to_be_bytes());
    header[12..16].copy_from_slice(&(data.len() as u32).to_be_bytes());
    header[24..28].copy_from_slice(&crc32(&data).to_be_bytes());
    header[28..32].copy_from_slice(&KIND);
    header[32..41].copy_from_slice(b"omnia-rs\0");
    // Computed while its own field is zero.
    let checksum = crc32(&header);
    header[4..8].copy_from_slice(&checksum.to_be_bytes());
    [&header[..], &data].concat()
}

pub fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            crc >> 1 ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 }
        })
    })
}

#[test]
fn checksum_is_the_usual_one() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}
