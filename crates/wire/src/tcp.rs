//! TCP headers and options.

use crate::checksum::{Delta, transport, transport_v6};
use crate::ipv4::{self, Header, Ipv4, Options};
use crate::ipv6::{self, Ipv6};
use crate::proto;
use core::net::Ipv4Addr;

pub const HEADER_LEN: usize = 20;

/// Flag bits.
pub mod flags {
    pub const FIN: u8 = 1;
    pub const SYN: u8 = 2;
    pub const RST: u8 = 4;
    pub const PSH: u8 = 8;
    pub const ACK: u8 = 16;
    pub const URG: u8 = 32;
}

const OPTION_MSS: u8 = 2;

/// Header length from the data offset field.
#[inline]
fn header_len(head: &[u8; HEADER_LEN]) -> usize {
    usize::from(head[12] >> 4).wrapping_mul(4)
}

/// A checked segment.
#[derive(Clone, Copy, Debug)]
pub struct Tcp<'a> {
    head: &'a [u8; HEADER_LEN],
    options: &'a [u8],
    payload: &'a [u8],
}

impl<'a> Tcp<'a> {
    #[inline]
    pub fn parse(segment: &'a [u8]) -> Option<Self> {
        let head = segment.first_chunk::<HEADER_LEN>()?;
        let (header, payload) = segment.split_at_checked(header_len(head))?;
        Some(Self {
            head,
            options: header.get(HEADER_LEN..)?,
            payload,
        })
    }

    pub fn src_port(&self) -> u16 {
        u16::from_be_bytes([self.head[0], self.head[1]])
    }

    pub fn dst_port(&self) -> u16 {
        u16::from_be_bytes([self.head[2], self.head[3]])
    }

    #[inline]
    pub fn seq(&self) -> u32 {
        let h = self.head;
        u32::from_be_bytes([h[4], h[5], h[6], h[7]])
    }

    #[inline]
    pub fn ack(&self) -> u32 {
        let h = self.head;
        u32::from_be_bytes([h[8], h[9], h[10], h[11]])
    }

    /// See [`flags`].
    #[inline]
    pub fn flags(&self) -> u8 {
        self.head[13]
    }

    pub fn window(&self) -> u16 {
        u16::from_be_bytes([self.head[14], self.head[15]])
    }

    pub fn options(&self) -> Options<'a> {
        Options(self.options)
    }

    /// The maximum segment size option.
    pub fn mss(&self) -> Option<u16> {
        self.options().find_map(|o| match o {
            Ok((OPTION_MSS, &[a, b])) => Some(u16::from_be_bytes([a, b])),
            _ => None,
        })
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

/// Replaces both ports. `delta` is the effect on the checksum of that and of
/// any address change.
#[inline]
pub fn set_ports(segment: &mut [u8], src: u16, dst: u16, delta: Delta) -> Option<()> {
    let h = segment.first_chunk_mut::<HEADER_LEN>()?;
    [h[0], h[1]] = src.to_be_bytes();
    [h[2], h[3]] = dst.to_be_bytes();
    apply(h, delta);
    Some(())
}

fn apply(h: &mut [u8; HEADER_LEN], delta: Delta) {
    [h[16], h[17]] = delta
        .apply(u16::from_be_bytes([h[16], h[17]]))
        .to_be_bytes();
}

/// Lowers the maximum segment size option to `max` if it is larger. Meant for
/// segments with the SYN flag.
pub fn clamp_mss(segment: &mut [u8], max: u16) -> Option<()> {
    let head = segment.first_chunk::<HEADER_LEN>()?;
    let options = segment.get(HEADER_LEN..header_len(head))?;
    // Position of the option's data. An odd position shifts the bytes within
    // the words that the checksum adds up.
    let mut rest = Options(options);
    let at = loop {
        match rest.next()? {
            Ok((OPTION_MSS, &[_, _])) => {
                let used = options.len().checked_sub(rest.0.len())?;
                break HEADER_LEN.checked_add(used)?.checked_sub(2)?;
            }
            Ok(_) => {}
            Err(_) => return None,
        }
    };
    let field = segment.get_mut(at..)?.first_chunk_mut::<2>()?;
    let old = u16::from_be_bytes(*field);
    if old > max {
        *field = max.to_be_bytes();
        let delta = if at & 1 == 0 {
            Delta::NONE.word(old, max)
        } else {
            Delta::NONE.word(old.swap_bytes(), max.swap_bytes())
        };
        apply(segment.first_chunk_mut()?, delta);
    }
    Some(())
}

/// Sequence number, acknowledgement and flags of the reset that answers a segment
/// (RFC 9293, section 3.10.7.1). `None` if it must not be answered.
fn reset_for(tcp: &Tcp) -> Option<(u32, u32, u8)> {
    let f = tcp.flags();
    if f & flags::RST != 0 {
        return None;
    }
    if f & flags::ACK != 0 {
        return Some((tcp.ack(), 0, flags::RST));
    }
    let used = u32::try_from(tcp.payload().len())
        .ok()?
        .wrapping_add(u32::from(f & flags::SYN != 0))
        .wrapping_add(u32::from(f & flags::FIN != 0));
    Some((0, tcp.seq().wrapping_add(used), flags::RST | flags::ACK))
}

/// A header without options and without a checksum.
fn bare_header(ports: (u16, u16), (seq, ack, flags): (u32, u32, u8)) -> [u8; HEADER_LEN] {
    let mut h = [0; HEADER_LEN];
    [h[0], h[1]] = ports.0.to_be_bytes();
    [h[2], h[3]] = ports.1.to_be_bytes();
    [h[4], h[5], h[6], h[7]] = seq.to_be_bytes();
    [h[8], h[9], h[10], h[11]] = ack.to_be_bytes();
    h[12] = 5 << 4;
    h[13] = flags;
    h
}

/// Replaces the packet at the start of `buf` with a reset that answers it. Returns the
/// new length, or `None` if the packet must not be answered.
pub fn make_reset(buf: &mut [u8]) -> Option<usize> {
    let ip = Ipv4::parse(buf)?;
    let tcp = Tcp::parse(ip.payload())?;
    if ip.proto() != proto::TCP || ip.is_fragment() {
        return None;
    }
    let mut h = bare_header((tcp.dst_port(), tcp.src_port()), reset_for(&tcp)?);
    let (src, dst): (Ipv4Addr, Ipv4Addr) = (ip.dst(), ip.src());
    let total = Header::new(src, dst, proto::TCP).write(buf, HEADER_LEN)?;
    [h[16], h[17]] = transport(src, dst, proto::TCP, &h).to_be_bytes();
    buf.get_mut(ipv4::HEADER_LEN..total)?.copy_from_slice(&h);
    Some(total)
}

/// The same for IPv6.
pub fn make_reset_v6(buf: &mut [u8]) -> Option<usize> {
    let ip = Ipv6::parse(buf)?;
    let upper = ip.upper()?;
    if upper.proto != proto::TCP || upper.fragment.is_some() {
        return None;
    }
    let tcp = Tcp::parse(upper.payload)?;
    let mut h = bare_header((tcp.dst_port(), tcp.src_port()), reset_for(&tcp)?);
    let (src, dst) = (ip.dst(), ip.src());
    if src.is_multicast() || dst.is_multicast() || dst.is_unspecified() {
        return None;
    }
    let total = ipv6::Header::new(src, dst, proto::TCP).write(buf, HEADER_LEN)?;
    [h[16], h[17]] = transport_v6(src, dst, proto::TCP, &h).to_be_bytes();
    buf.get_mut(ipv6::HEADER_LEN..total)?.copy_from_slice(&h);
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn packet(f: u8, options: &[u8], payload: &[u8]) -> Vec<u8> {
        assert_eq!(options.len() % 4, 0);
        let mut s = vec![0u8; 20];
        s[..4].copy_from_slice(&[0x9c, 0x40, 0, 80]);
        s[4..8].copy_from_slice(&1000u32.to_be_bytes());
        s[8..12].copy_from_slice(&2000u32.to_be_bytes());
        s[12] = ((5 + options.len() / 4) << 4) as u8;
        s[13] = f;
        s.extend(options);
        s.extend(payload);
        let sum = transport(A, B, proto::TCP, &s);
        s[16..18].copy_from_slice(&sum.to_be_bytes());
        let mut b = vec![0u8; 20];
        b.extend(&s);
        Header::new(A, B, proto::TCP)
            .write(&mut b, s.len())
            .unwrap();
        b
    }

    fn valid(b: &[u8], src: Ipv4Addr, dst: Ipv4Addr) -> bool {
        transport(src, dst, proto::TCP, &b[20..]) == 0
    }

    #[test]
    fn clamps_mss_at_even_and_odd_positions() {
        let options: [&[u8]; 3] = [
            &[2, 4, 5, 0xb4],
            &[1, 2, 4, 5, 0xb4, 1, 1, 1],
            &[1, 3, 3, 7, 2, 4, 5, 0xb4],
        ];
        for o in options {
            let mut b = packet(flags::SYN, o, b"");
            assert_eq!(Tcp::parse(&b[20..]).unwrap().mss(), Some(1460));
            clamp_mss(&mut b[20..], 1460).unwrap();
            clamp_mss(&mut b[20..], 1500).unwrap();
            assert_eq!(b, packet(flags::SYN, o, b""));
            clamp_mss(&mut b[20..], 1380).unwrap();
            assert_eq!(Tcp::parse(&b[20..]).unwrap().mss(), Some(1380));
            assert!(valid(&b, A, B));
        }
        let mut b = packet(flags::SYN, &[4, 9, 2, 4], b"");
        assert!(clamp_mss(&mut b[20..], 100).is_none());
    }

    #[test]
    fn resets() {
        let mut b = packet(flags::SYN, &[2, 4, 5, 0xb4], b"abc");
        assert_eq!(make_reset(&mut b), Some(40));
        let t = Tcp::parse(&b[20..40]).unwrap();
        assert_eq!((t.src_port(), t.dst_port()), (80, 40000));
        assert_eq!((t.seq(), t.ack()), (0, 1004));
        assert_eq!(t.flags(), flags::RST | flags::ACK);
        assert!(valid(&b[..40], B, A));
        assert_eq!(make_reset(&mut b), None);

        let mut b = packet(flags::ACK, &[], b"");
        make_reset(&mut b).unwrap();
        let t = Tcp::parse(&b[20..]).unwrap();
        assert_eq!((t.seq(), t.flags()), (2000, flags::RST));
    }

    #[test]
    fn rejects_bad_offsets() {
        let b = packet(0, &[1, 1, 1, 1], b"xy");
        assert_eq!(Tcp::parse(&b[20..]).unwrap().payload(), b"xy");
        for offset in [0, 4, 7, 15] {
            let mut s = b[20..].to_vec();
            s[12] = offset << 4;
            assert!(Tcp::parse(&s).is_none());
            assert!(clamp_mss(&mut s, 1).is_none());
        }
        assert!(Tcp::parse(&b[20..39]).is_none());
    }
}
