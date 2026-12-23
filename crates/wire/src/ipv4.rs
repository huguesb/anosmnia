//! IPv4 headers, options and fragmentation.

use crate::checksum::{Delta, Sum, checksum};
use core::net::Ipv4Addr;

/// Length of a header without options.
pub const HEADER_LEN: usize = 20;

/// Bits of the 16-bit word that holds the flags and the fragment offset.
const DONT_FRAGMENT: u16 = 0x4000;
const MORE_FRAGMENTS: u16 = 0x2000;
const OFFSET: u16 = 0x1fff;

/// Checks the version and lengths. Returns the header and total lengths.
#[inline]
fn lengths(b: &[u8]) -> Option<(usize, usize)> {
    let h = b.first_chunk::<HEADER_LEN>()?;
    let header = usize::from(h[0] & 0xf).wrapping_mul(4);
    let total = usize::from(u16::from_be_bytes([h[2], h[3]]));
    (h[0] >> 4 == 4 && header >= HEADER_LEN && total >= header).then_some((header, total))
}

/// A checked IPv4 packet.
#[derive(Clone, Copy, Debug)]
pub struct Ipv4<'a> {
    head: &'a [u8; HEADER_LEN],
    options: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Ipv4<'a> {
    #[inline]
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        let (header, total) = lengths(packet)?;
        Self::split(packet.get(..total)?, header)
    }

    /// Like `parse`, for a packet quoted in an ICMP error, whose payload may
    /// be cut short.
    pub fn parse_quoted(packet: &'a [u8]) -> Option<Self> {
        let (header, total) = lengths(packet)?;
        Self::split(packet.get(..total).unwrap_or(packet), header)
    }

    #[inline]
    fn split(packet: &'a [u8], header: usize) -> Option<Self> {
        let (header, payload) = packet.split_at_checked(header)?;
        let (head, options) = header.split_first_chunk()?;
        Some(Self {
            head,
            options,
            payload,
        })
    }

    #[inline]
    pub fn src(&self) -> Ipv4Addr {
        let h = self.head;
        Ipv4Addr::new(h[12], h[13], h[14], h[15])
    }

    #[inline]
    pub fn dst(&self) -> Ipv4Addr {
        let h = self.head;
        Ipv4Addr::new(h[16], h[17], h[18], h[19])
    }

    #[inline]
    pub fn proto(&self) -> u8 {
        self.head[9]
    }

    #[inline]
    pub fn ttl(&self) -> u8 {
        self.head[8]
    }

    /// The byte that holds the DSCP and ECN fields.
    pub fn tos(&self) -> u8 {
        self.head[1]
    }

    pub fn id(&self) -> u16 {
        u16::from_be_bytes([self.head[4], self.head[5]])
    }

    #[inline]
    fn fragment_word(&self) -> u16 {
        u16::from_be_bytes([self.head[6], self.head[7]])
    }

    pub fn dont_fragment(&self) -> bool {
        self.fragment_word() & DONT_FRAGMENT != 0
    }

    pub fn more_fragments(&self) -> bool {
        self.fragment_word() & MORE_FRAGMENTS != 0
    }

    /// Position of the payload in the original packet, in bytes.
    pub fn fragment_offset(&self) -> usize {
        usize::from(self.fragment_word() & OFFSET).wrapping_mul(8)
    }

    /// True for any fragment, including the first.
    #[inline]
    pub fn is_fragment(&self) -> bool {
        self.fragment_word() & (MORE_FRAGMENTS | OFFSET) != 0
    }

    #[inline]
    pub fn header_len(&self) -> usize {
        HEADER_LEN.wrapping_add(self.options.len())
    }

    /// The total length field.
    #[inline]
    pub fn total_len(&self) -> usize {
        usize::from(u16::from_be_bytes([self.head[2], self.head[3]]))
    }

    pub fn options(&self) -> Options<'a> {
        Options(self.options)
    }

    #[inline]
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    #[inline]
    pub fn checksum_ok(&self) -> bool {
        Sum::new().bytes(self.head).bytes(self.options).finish() == 0
    }
}

/// Iterates over IPv4 or TCP options as `(kind, data)`. Padding is skipped. A
/// malformed option gives one `Err` and ends the iteration.
#[derive(Clone, Debug)]
pub struct Options<'a>(pub(crate) &'a [u8]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl<'a> Iterator for Options<'a> {
    type Item = Result<(u8, &'a [u8]), Malformed>;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some((&kind, rest)) = self.0.split_first() {
            match kind {
                0 => return None,
                1 => self.0 = rest,
                _ => {
                    let option = rest
                        .first()
                        .and_then(|&len| self.0.split_at_checked(usize::from(len)))
                        .and_then(|(option, rest)| Some((option.get(2..)?, rest)));
                    self.0 = option.map_or(&[], |(_, rest)| rest);
                    return Some(option.map(|(data, _)| (kind, data)).ok_or(Malformed));
                }
            }
        }
        None
    }
}

/// A checked IPv4 packet that can be edited.
#[derive(Debug)]
pub struct Ipv4Mut<'a> {
    head: &'a mut [u8; HEADER_LEN],
    options: &'a mut [u8],
    payload: &'a mut [u8],
}

impl<'a> Ipv4Mut<'a> {
    #[inline]
    pub fn parse(packet: &'a mut [u8]) -> Option<Self> {
        let (header, total) = lengths(packet)?;
        Self::split(packet.get_mut(..total)?, header)
    }

    /// See [`Ipv4::parse_quoted`].
    pub fn parse_quoted(packet: &'a mut [u8]) -> Option<Self> {
        let (header, total) = lengths(packet)?;
        let end = total.min(packet.len());
        Self::split(packet.get_mut(..end)?, header)
    }

    #[inline]
    fn split(packet: &'a mut [u8], header: usize) -> Option<Self> {
        let (header, payload) = packet.split_at_mut_checked(header)?;
        let (head, options) = header.split_first_chunk_mut()?;
        Some(Self {
            head,
            options,
            payload,
        })
    }

    #[inline]
    pub fn view(&self) -> Ipv4<'_> {
        Ipv4 {
            head: self.head,
            options: self.options,
            payload: self.payload,
        }
    }

    #[inline]
    pub fn payload_mut(&mut self) -> &mut [u8] {
        self.payload
    }

    /// Replaces both addresses. `delta` is the effect of that on the checksum.
    #[inline]
    pub fn set_addrs(&mut self, src: Ipv4Addr, dst: Ipv4Addr, delta: Delta) {
        let h = &mut *self.head;
        [h[12], h[13], h[14], h[15]] = src.octets();
        [h[16], h[17], h[18], h[19]] = dst.octets();
        self.apply(delta);
    }

    /// Reduces the time to live, stopping at zero.
    #[inline]
    pub fn decrement_ttl(&mut self) {
        let (ttl, proto) = (self.head[8], self.head[9]);
        let new = ttl.saturating_sub(1);
        self.head[8] = new;
        self.apply(Delta::NONE.word(
            u16::from_be_bytes([ttl, proto]),
            u16::from_be_bytes([new, proto]),
        ));
    }

    #[inline]
    fn apply(&mut self, delta: Delta) {
        let h = &mut *self.head;
        [h[10], h[11]] = delta
            .apply(u16::from_be_bytes([h[10], h[11]]))
            .to_be_bytes();
    }
}

/// The fields of a header to write. It has no options.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub ttl: u8,
    pub tos: u8,
    pub id: u16,
    pub dont_fragment: bool,
}

impl Header {
    /// A header with a time to live of 64 that forbids fragmentation, so that
    /// an ID is not needed (RFC 6864).
    pub const fn new(src: Ipv4Addr, dst: Ipv4Addr, proto: u8) -> Self {
        Self {
            src,
            dst,
            proto,
            ttl: 64,
            tos: 0,
            id: 0,
            dont_fragment: true,
        }
    }

    /// Writes the header in front of a payload of `payload_len` bytes, which
    /// must fit in `packet` too. Returns the total length.
    pub fn write(&self, packet: &mut [u8], payload_len: usize) -> Option<usize> {
        let total = HEADER_LEN.checked_add(payload_len)?;
        let h = packet.get_mut(..total)?.first_chunk_mut::<HEADER_LEN>()?;
        *h = [0; HEADER_LEN];
        (h[0], h[1]) = (0x45, self.tos);
        [h[2], h[3]] = u16::try_from(total).ok()?.to_be_bytes();
        [h[4], h[5]] = self.id.to_be_bytes();
        h[6] = if self.dont_fragment { 0x40 } else { 0 };
        (h[8], h[9]) = (self.ttl, self.proto);
        [h[12], h[13], h[14], h[15]] = self.src.octets();
        [h[16], h[17], h[18], h[19]] = self.dst.octets();
        [h[10], h[11]] = checksum(h).to_be_bytes();
        Some(total)
    }
}

/// Splits a packet that is too large for the next link.
#[derive(Clone, Debug)]
pub struct Fragments<'a> {
    packet: Ipv4<'a>,
    /// Payload bytes per fragment, a multiple of eight.
    step: usize,
    done: usize,
}

impl<'a> Fragments<'a> {
    /// `None` if the packet forbids fragmentation or `mtu` leaves no room.
    pub fn new(packet: Ipv4<'a>, mtu: usize) -> Option<Self> {
        let step = mtu.checked_sub(packet.header_len())? & !7;
        (step > 0 && !packet.dont_fragment()).then_some(Self {
            packet,
            step,
            done: 0,
        })
    }

    /// Writes the next fragment to `out` and returns its length. `None` at the
    /// end, if `out` is too small, or if the place of the fragment has no number.
    pub fn write_next(&mut self, out: &mut [u8]) -> Option<usize> {
        let rest = self.packet.payload.get(self.done..)?;
        if rest.is_empty() {
            return None;
        }
        let part = rest.get(..self.step).unwrap_or(rest);
        let last = part.len() == rest.len();
        let header = self.packet.header_len();
        let total = header.checked_add(part.len())?;
        let (h, body) = out.get_mut(..total)?.split_at_mut_checked(header)?;
        body.copy_from_slice(part);
        let (head, options) = h.split_first_chunk_mut::<HEADER_LEN>()?;
        *head = *self.packet.head;
        options.copy_from_slice(self.packet.options);
        if self.done > 0 {
            drop_uncopied(options);
        }
        [head[2], head[3]] = u16::try_from(total).ok()?.to_be_bytes();
        let offset = self.packet.fragment_offset().checked_add(self.done)? >> 3;
        let mut word = u16::try_from(offset).ok().filter(|o| *o <= OFFSET)?;
        if !last || self.packet.more_fragments() {
            word |= MORE_FRAGMENTS;
        }
        [head[6], head[7]] = word.to_be_bytes();
        [head[10], head[11]] = [0, 0];
        let sum = checksum(h).to_be_bytes();
        h.get_mut(10..12)?.copy_from_slice(&sum);
        self.done = self.done.checked_add(part.len())?;
        Some(total)
    }
}

/// Replaces options that belong only in the first fragment with padding.
fn drop_uncopied(mut options: &mut [u8]) {
    while let Some(&kind) = options.first() {
        let len = match kind {
            0 => return,
            1 => 1,
            _ => usize::from(options.get(1).copied().unwrap_or(0)).max(1),
        };
        let len = len.min(options.len());
        let Some((option, rest)) = core::mem::take(&mut options).split_at_mut_checked(len) else {
            return;
        };
        if kind & 0x80 == 0 {
            option.fill(1);
        }
        options = rest;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
    const B: Ipv4Addr = Ipv4Addr::new(8, 8, 8, 8);

    fn packet(payload: usize) -> Vec<u8> {
        let mut b = vec![0u8; HEADER_LEN + payload];
        for (i, v) in b.iter_mut().enumerate() {
            *v = i as u8;
        }
        let h = Header {
            dont_fragment: false,
            id: 77,
            ..Header::new(A, B, 17)
        };
        h.write(&mut b, payload).unwrap();
        b
    }

    #[test]
    fn header_from_rfc_style_example() {
        // Known good header, from the Wikipedia article on the IPv4 checksum.
        let b = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        let mut full = b.to_vec();
        full.resize(0x73, 0);
        let p = Ipv4::parse(&full).unwrap();
        assert!(p.checksum_ok() && p.dont_fragment() && !p.is_fragment());
        assert_eq!((p.ttl(), p.proto(), p.payload().len()), (64, 17, 0x73 - 20));
        let mut out = [0u8; 0x73];
        Header::new(p.src(), p.dst(), 17)
            .write(&mut out, 0x73 - 20)
            .unwrap();
        assert_eq!(out[..20], b);
    }

    #[test]
    fn rejects_bad_lengths() {
        let good = packet(8);
        for len in 0..good.len() {
            assert!(Ipv4::parse(&good[..len]).is_none());
        }
        for (at, v) in [(0, 0x44), (0, 0x65), (0, 0x4f), (3, 19), (3, 29)] {
            let mut b = good.clone();
            b[at] = v;
            assert!(Ipv4::parse(&b).is_none(), "{at} {v}");
        }
        // Padding behind the packet is not payload.
        let mut padded = good.clone();
        padded.resize(60, 0xaa);
        assert_eq!(Ipv4::parse(&padded).unwrap().payload().len(), 8);
        // A quoted packet may be cut short, but not inside its header.
        assert_eq!(Ipv4::parse_quoted(&good[..24]).unwrap().payload().len(), 4);
        assert!(Ipv4::parse_quoted(&good[..19]).is_none());
    }

    #[test]
    fn edits_keep_the_checksum() {
        let mut b = packet(8);
        let mut p = Ipv4Mut::parse(&mut b).unwrap();
        let c = Ipv4Addr::new(255, 255, 0, 1);
        let delta = Delta::NONE.long(A.to_bits(), c.to_bits());
        p.set_addrs(c, B, delta);
        for ttl in (0..64).rev() {
            p.decrement_ttl();
            assert_eq!(p.view().ttl(), ttl);
            assert!(p.view().checksum_ok());
        }
        p.decrement_ttl();
        assert_eq!((p.view().ttl(), p.view().src()), (0, c));
        assert!(p.view().checksum_ok());
    }

    #[test]
    fn options() {
        let all = |b: &'static [u8]| Options(b).collect::<Vec<_>>();
        assert_eq!(
            all(&[1, 1, 7, 3, 9, 1, 0, 5]),
            [Ok((7, &[9u8][..]))].to_vec()
        );
        assert_eq!(all(&[7, 2, 8, 9, 9]), [Ok((7, &[][..])), Err(Malformed)]);
        for bad in [&[7u8][..], &[7, 0], &[7, 1], &[7, 3]] {
            assert_eq!(Options(bad).collect::<Vec<_>>(), [Err(Malformed)]);
        }
    }

    #[test]
    fn fragments_reassemble() {
        // Header with one copied option (0x82, 4 bytes) and one not (0x07).
        let plain = packet(1000);
        let mut b = plain[..20].to_vec();
        b.extend([0x82, 4, 1, 2, 7, 3, 9, 0]);
        b.extend(&plain[20..]);
        b[0] = 0x47;
        b[2..4].copy_from_slice(&1028u16.to_be_bytes());
        b[10..12].fill(0);
        let sum = checksum(&b[..28]);
        b[10..12].copy_from_slice(&sum.to_be_bytes());

        let original = Ipv4::parse(&b).unwrap();
        for mtu in [36, 100, 576, 1027, 1028] {
            let mut frags = Fragments::new(original, mtu).unwrap();
            let mut whole: Vec<u8> = Vec::new();
            let mut out = [0u8; 1500];
            let mut more = true;
            while let Some(len) = frags.write_next(&mut out) {
                assert!(len <= mtu && more);
                let f = Ipv4::parse(&out[..len]).unwrap();
                assert!(f.checksum_ok());
                assert_eq!((f.fragment_offset(), f.id()), (whole.len(), 77));
                let kinds: Vec<u8> = f.options().map(|o| o.unwrap().0).collect();
                let first = whole.is_empty();
                assert_eq!(kinds, if first { vec![0x82, 7] } else { vec![0x82] });
                whole.extend(f.payload());
                more = f.more_fragments();
            }
            assert!(!more);
            assert_eq!(whole, original.payload());
        }
        assert!(Fragments::new(original, 35).is_none());
    }

    /// A fragment near the end of the largest packet, and longer than what is left there.
    #[test]
    fn no_piece_starts_again_at_the_front() {
        let mut b = packet(1000);
        b[6..8].copy_from_slice(&(OFFSET - 9).to_be_bytes());
        b[10..12].fill(0);
        let sum = checksum(&b[..20]);
        b[10..12].copy_from_slice(&sum.to_be_bytes());
        let original = Ipv4::parse(&b).unwrap();
        let mut frags = Fragments::new(original, 100).unwrap();
        let mut out = [0u8; 1500];
        let mut last = original.fragment_offset();
        assert_eq!(frags.write_next(&mut out), Some(100));
        while let Some(len) = frags.write_next(&mut out) {
            let at = Ipv4::parse(&out[..len]).unwrap().fragment_offset();
            assert!(at > last, "{at} after {last}");
            last = at;
        }
    }
}
