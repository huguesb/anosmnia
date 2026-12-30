//! UDP datagrams.

use crate::checksum::{Delta, transport, transport_v6};
use crate::ipv4::{self, Header};
use crate::ipv6;
use crate::proto;
use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4};

pub const HEADER_LEN: usize = 8;

/// A checked datagram.
#[derive(Clone, Copy, Debug)]
pub struct Udp<'a> {
    head: &'a [u8; HEADER_LEN],
    segment: &'a [u8],
}

impl<'a> Udp<'a> {
    /// Parses the payload of an unfragmented IPv4 packet.
    pub fn parse(segment: &'a [u8]) -> Option<Self> {
        let head = segment.first_chunk::<HEADER_LEN>()?;
        let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
        if len < HEADER_LEN {
            return None;
        }
        Some(Self {
            head,
            segment: segment.get(..len)?,
        })
    }

    pub fn src_port(&self) -> u16 {
        u16::from_be_bytes([self.head[0], self.head[1]])
    }

    pub fn dst_port(&self) -> u16 {
        u16::from_be_bytes([self.head[2], self.head[3]])
    }

    pub fn payload(&self) -> &'a [u8] {
        self.segment.get(HEADER_LEN..).unwrap_or(&[])
    }

    /// True if the checksum is correct, or absent, which IPv4 allows.
    pub fn checksum_ok(&self, src: Ipv4Addr, dst: Ipv4Addr) -> bool {
        [self.head[6], self.head[7]] == [0, 0] || transport(src, dst, proto::UDP, self.segment) == 0
    }

    /// True if the checksum is correct. In IPv6 there must be one.
    pub fn checksum_ok_v6(&self, src: Ipv6Addr, dst: Ipv6Addr) -> bool {
        [self.head[6], self.head[7]] != [0, 0]
            && transport_v6(src, dst, proto::UDP, self.segment) == 0
    }
}

/// Writes a UDP packet, IPv6 header included, and returns its length.
pub fn write_v6(
    packet: &mut [u8],
    src: (Ipv6Addr, u16),
    dst: (Ipv6Addr, u16),
    payload: &[u8],
) -> Option<usize> {
    let len = HEADER_LEN.checked_add(payload.len())?;
    let header = ipv6::Header::new(src.0, dst.0, proto::UDP);
    let total = header.write(packet, len)?;
    let segment = packet.get_mut(ipv6::HEADER_LEN..total)?;
    let (h, body) = segment.split_first_chunk_mut::<HEADER_LEN>()?;
    body.copy_from_slice(payload);
    [h[0], h[1]] = src.1.to_be_bytes();
    [h[2], h[3]] = dst.1.to_be_bytes();
    [h[4], h[5]] = u16::try_from(len).ok()?.to_be_bytes();
    fill_checksum_v6(src.0, dst.0, segment)?;
    Some(total)
}

/// Computes the checksum of a datagram in an IPv6 packet, where it must have one.
pub fn fill_checksum_v6(src: Ipv6Addr, dst: Ipv6Addr, segment: &mut [u8]) -> Option<()> {
    segment.get_mut(6..HEADER_LEN)?.fill(0);
    // Zero would mean that there is none.
    let sum = match transport_v6(src, dst, proto::UDP, segment) {
        0 => 0xffff,
        v => v,
    };
    let field = segment.get_mut(6..HEADER_LEN)?;
    field.copy_from_slice(&sum.to_be_bytes());
    Some(())
}

/// Replaces both ports. `delta` is the effect on the checksum of that and of
/// any address change. An absent checksum stays absent. The rest of the
/// datagram may be missing.
#[inline]
pub fn set_ports(segment: &mut [u8], src: u16, dst: u16, delta: Delta) -> Option<()> {
    let h = segment.first_chunk_mut::<HEADER_LEN>()?;
    [h[0], h[1]] = src.to_be_bytes();
    [h[2], h[3]] = dst.to_be_bytes();
    let old = u16::from_be_bytes([h[6], h[7]]);
    if old != 0 {
        // Zero would mean that there is no checksum.
        let new = match delta.apply(old) {
            0 => 0xffff,
            v => v,
        };
        [h[6], h[7]] = new.to_be_bytes();
    }
    Some(())
}

/// Writes a UDP packet, IPv4 header included, and returns its length.
///
/// `header` sets the addresses and the IP options that matter; its protocol
/// field is ignored.
pub fn write_with(
    packet: &mut [u8],
    header: Header,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<usize> {
    let len = HEADER_LEN.checked_add(payload.len())?;
    let header = Header {
        proto: proto::UDP,
        ..header
    };
    let total = header.write(packet, len)?;
    let segment = packet.get_mut(ipv4::HEADER_LEN..total)?;
    let (h, body) = segment.split_first_chunk_mut::<HEADER_LEN>()?;
    body.copy_from_slice(payload);
    [h[0], h[1]] = src_port.to_be_bytes();
    [h[2], h[3]] = dst_port.to_be_bytes();
    [h[4], h[5]] = u16::try_from(len).ok()?.to_be_bytes();
    [h[6], h[7]] = [0, 0];
    let sum = match transport(header.src, header.dst, proto::UDP, segment) {
        0 => 0xffff,
        v => v,
    };
    let field = segment.get_mut(6..HEADER_LEN)?;
    field.copy_from_slice(&sum.to_be_bytes());
    Some(total)
}

/// Writes a UDP packet with the default IPv4 header; see [`write_with`].
pub fn write(
    packet: &mut [u8],
    src: SocketAddrV4,
    dst: SocketAddrV4,
    payload: &[u8],
) -> Option<usize> {
    let header = Header::new(*src.ip(), *dst.ip(), proto::UDP);
    write_with(packet, header, src.port(), dst.port(), payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipv4::Ipv4;

    const A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 53);
    const B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 5353);

    #[test]
    fn round_trip() {
        let mut buf = [0u8; 64];
        for payload in [&b""[..], b"x", b"hello", b"longer payload"] {
            let len = write(&mut buf, A, B, payload).unwrap();
            assert_eq!(len, 28 + payload.len());
            let ip = Ipv4::parse(&buf[..len]).unwrap();
            assert!(ip.checksum_ok());
            let udp = Udp::parse(ip.payload()).unwrap();
            assert!(udp.checksum_ok(*A.ip(), *B.ip()));
            assert_eq!((udp.src_port(), udp.dst_port()), (53, 5353));
            assert_eq!(udp.payload(), payload);
            assert!(write(&mut buf[..len - 1], A, B, payload).is_none());
        }
    }

    /// Every payload word is tried, so the computed checksum passes through
    /// zero, both when writing and when editing.
    #[test]
    fn checksum_is_never_zero() {
        let mut buf = [0u8; 30];
        for v in 0..=u16::MAX {
            write(&mut buf, A, B, &v.to_be_bytes()).unwrap();
            assert_ne!(buf[26..28], [0, 0]);
            let delta = Delta::NONE.word(53, 1000);
            set_ports(&mut buf[20..], 1000, 5353, delta).unwrap();
            assert_ne!(buf[26..28], [0, 0]);
            assert!(
                Udp::parse(&buf[20..])
                    .unwrap()
                    .checksum_ok(*A.ip(), *B.ip())
            );
        }
        buf[26..28].fill(0);
        set_ports(&mut buf[20..], 1, 2, Delta::NONE.word(3, 4)).unwrap();
        assert_eq!(buf[26..28], [0, 0]);
    }

    #[test]
    fn rejects_bad_lengths() {
        let b = [0, 1, 0, 2, 0, 9, 0, 0, 7, 7];
        assert_eq!(Udp::parse(&b).unwrap().payload(), [7]);
        assert!(Udp::parse(&b[..8]).is_none());
        assert!(Udp::parse(&b[..7]).is_none());
        assert!(Udp::parse(&[0, 1, 0, 2, 0, 7, 0, 0]).is_none());
    }
}
