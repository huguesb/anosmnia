//! HalfSipHash-1-3, the keyed hash that Linux uses for its hash tables on
//! 32-bit CPUs. The key keeps remote hosts from choosing colliding flows.

#[derive(Clone, Copy)]
pub struct Hasher(pub [u32; 2]);

#[inline]
fn round(v: &mut [u32; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(5) ^ v[0];
    v[0] = v[0].rotate_left(16);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(8) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(7) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[2];
    v[2] = v[2].rotate_left(16);
}

/// Hashes whole words, then the last block: up to three more bytes with the
/// total length in the top byte.
#[inline]
fn half_sip<const C: usize, const D: usize>(key: [u32; 2], words: &[u32], last: u32) -> u32 {
    let mut v = [key[0], key[1], key[0] ^ 0x6c79_6765, key[1] ^ 0x7465_6462];
    for &m in words.iter().chain(&[last]) {
        v[3] ^= m;
        for _ in 0..C {
            round(&mut v);
        }
        v[0] ^= m;
    }
    v[2] ^= 0xff;
    for _ in 0..D {
        round(&mut v);
    }
    v[1] ^ v[3]
}

impl Hasher {
    /// Of any number of words, and 24 bits. Different numbers never give the same input.
    #[inline]
    pub fn hash_long(self, words: &[u32], rest: u32) -> u32 {
        half_sip::<1, 3>(
            self.0,
            words,
            (words.len() as u32) << 26 | rest & 0xff_ffff | 3 << 24,
        )
    }

    #[inline]
    pub fn hash(self, words: [u32; 3], byte: u8) -> u32 {
        half_sip::<1, 3>(self.0, &words, 13 << 24 | u32::from(byte))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From the reference implementation, for the 2-4 variant.
    #[test]
    fn reference_vectors() {
        let key = [0x0302_0100, 0x0706_0504];
        assert_eq!(half_sip::<2, 4>(key, &[], 0), 0x5b9f_35a9);
        assert_eq!(half_sip::<2, 4>(key, &[0x0302_0100], 4 << 24), 0x8946_6e2a);
    }
}
