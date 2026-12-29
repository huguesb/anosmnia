//! The Internet checksum (RFC 1071) and its incremental update (RFC 1624).

use core::net::{Ipv4Addr, Ipv6Addr};

/// Folds a sum of 16-bit words to 16 bits with end-around carry.
const fn fold(sum: u32) -> u16 {
    let sum = (sum & 0xffff).wrapping_add(sum >> 16);
    let sum = (sum & 0xffff).wrapping_add(sum >> 16);
    sum as u16
}

/// A running one's complement sum.
#[derive(Clone, Copy, Default, Debug)]
pub struct Sum(u32);

impl Sum {
    pub const fn new() -> Self {
        Self(0)
    }

    pub const fn word(self, v: u16) -> Self {
        Self((fold(self.0) as u32).wrapping_add(v as u32))
    }

    pub const fn addr(self, a: Ipv4Addr) -> Self {
        let v = a.to_bits();
        self.word((v >> 16) as u16).word(v as u16)
    }

    /// Adds a byte string. Only the last one added may have an odd length.
    pub fn bytes(self, data: &[u8]) -> Self {
        // The sum does not depend on byte order, so add native words and swap
        // the result once.
        let (words, rest) = data.as_chunks::<4>();
        let mut sum = 0u64;
        for w in words {
            sum = sum.wrapping_add(u64::from(u32::from_ne_bytes(*w)));
        }
        let mut last = [0u8; 4];
        for (to, from) in last.iter_mut().zip(rest) {
            *to = *from;
        }
        sum = sum.wrapping_add(u64::from(u32::from_ne_bytes(last)));
        let sum = (sum & 0xffff_ffff).wrapping_add(sum >> 32);
        let sum = (sum & 0xffff).wrapping_add(sum >> 16);
        self.word(u16::from_be(fold(sum as u32)))
    }

    /// The checksum: the complement of the sum.
    pub const fn finish(self) -> u16 {
        !fold(self.0)
    }
}

/// Checksum of a byte string. Zero if the data includes a correct checksum.
pub fn checksum(data: &[u8]) -> u16 {
    Sum::new().bytes(data).finish()
}

/// Checksum of a TCP or UDP segment with its pseudo-header. Zero if the
/// segment includes a correct checksum.
pub fn transport(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, segment: &[u8]) -> u16 {
    Sum::new()
        .addr(src)
        .addr(dst)
        .word(proto as u16)
        .word(segment.len() as u16)
        .bytes(segment)
        .finish()
}

/// The same with the pseudo-header of IPv6 (RFC 8200, section 8.1). There, UDP must have
/// a checksum too.
pub fn transport_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, segment: &[u8]) -> u16 {
    Sum::new()
        .bytes(&src.octets())
        .bytes(&dst.octets())
        .word(proto as u16)
        .word(segment.len() as u16)
        .bytes(segment)
        .finish()
}

/// The effect of changing some 16-bit words on a checksum. It depends only on
/// the old and new values, so it can be computed once and applied to every
/// packet of a flow.
///
/// It cannot tell the two forms of zero apart, so it is wrong for data that is
/// all zeros. No IPv4 header or pseudo-header is.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Delta(u16);

impl Delta {
    pub const NONE: Self = Self(0);

    pub const fn word(self, old: u16, new: u16) -> Self {
        Self(fold(
            (self.0 as u32)
                .wrapping_add(!old as u32)
                .wrapping_add(new as u32),
        ))
    }

    pub const fn long(self, old: u32, new: u32) -> Self {
        self.word((old >> 16) as u16, (new >> 16) as u16)
            .word(old as u16, new as u16)
    }

    /// Checksum after the change, given the checksum before it.
    #[inline]
    pub const fn apply(self, checksum: u16) -> u16 {
        !fold((!checksum as u32).wrapping_add(self.0 as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The definition in RFC 1071, one word at a time.
    fn reference(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        for w in data.chunks(2) {
            sum += u32::from(w[0]) << 8 | u32::from(*w.get(1).unwrap_or(&0));
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn rfc1071_example() {
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            !0xddf2
        );
    }

    #[test]
    fn matches_reference_at_every_length() {
        let data: Vec<u8> = (0..1600u32).map(|i| ((i * 7919) >> 3) as u8).collect();
        for len in 0..data.len() {
            assert_eq!(checksum(&data[..len]), reference(&data[..len]), "{len}");
        }
        assert_eq!(checksum(&[0xff; 1500]), 0);
    }

    #[test]
    fn delta_matches_recomputation() {
        let mut data = [0x45u8, 0, 1, 2, 0xff, 0xff, 0, 0, 9, 8, 7, 6, 0, 0, 0, 1];
        for new in [0u32, 1, 0xffff, 0x1_0000, 0xffff_ffff, 0x1234_5678] {
            for at in [0, 4, 8] {
                let before = checksum(&data);
                let old = u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
                data[at..at + 4].copy_from_slice(&new.to_be_bytes());
                assert_eq!(Delta::NONE.long(old, new).apply(before), checksum(&data));
            }
        }
    }
}
