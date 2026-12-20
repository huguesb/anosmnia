//! AES-SIV (RFC 5297), which NTS puts on NTP packets.

use alloc::vec::Vec;

use aes_siv::KeyInit;
use aes_siv::siv::Aes128Siv;

/// AEAD_AES_SIV_CMAC_256, by its number. Every server must have it.
pub const ID: [u8; 2] = [0, 15];
pub const TAG: usize = 16;

pub type Key = [u8; 32];

/// The tag and the encrypted text.
pub fn seal(key: &Key, before: &[u8], nonce: &[u8], text: &[u8]) -> Option<Vec<u8>> {
    let mut text = text.to_vec();
    let mut cipher = Aes128Siv::new(&(*key).into());
    let tag = cipher.encrypt_inout_detached([before, nonce], text.as_mut_slice().into());
    let mut out = tag.ok()?.to_vec();
    out.extend_from_slice(&text);
    Some(out)
}

/// The text, if it and what is `before` are as they were made.
pub fn open(key: &Key, before: &[u8], nonce: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (tag, text) = sealed.split_first_chunk::<TAG>()?;
    let mut text = text.to_vec();
    let mut cipher = Aes128Siv::new(&(*key).into());
    let good =
        cipher.decrypt_inout_detached([before, nonce], text.as_mut_slice().into(), &(*tag).into());
    good.ok().map(|()| text)
}
