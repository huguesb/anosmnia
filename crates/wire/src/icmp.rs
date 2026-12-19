//! ICMP for IPv4 (RFC 792).

use crate::checksum::checksum;
use crate::ipv4::{self, Header, Ipv4};
use crate::proto;
use core::net::Ipv4Addr;

pub const HEADER_LEN: usize = 8;

/// Message types.
pub mod kind {
    pub const ECHO_REPLY: u8 = 0;
    pub const UNREACHABLE: u8 = 3;
    pub const SOURCE_QUENCH: u8 = 4;
    pub const REDIRECT: u8 = 5;
    pub const ECHO_REQUEST: u8 = 8;
    pub const TIME_EXCEEDED: u8 = 11;
    pub const PARAMETER_PROBLEM: u8 = 12;
}

/// A checked message.
#[derive(Clone, Copy, Debug)]
pub struct Icmp<'a> {
    head: &'a [u8; HEADER_LEN],
    message: &'a [u8],
}

impl<'a> Icmp<'a> {
    pub fn parse(message: &'a [u8]) -> Option<Self> {
        let head = message.first_chunk()?;
        Some(Self { head, message })
    }

    pub fn kind(&self) -> u8 {
        self.head[0]
    }

    pub fn code(&self) -> u8 {
        self.head[1]
    }

    /// Identifier of an echo message.
    pub fn echo_id(&self) -> u16 {
        u16::from_be_bytes([self.head[4], self.head[5]])
    }

    /// True for messages that report a problem with another packet, which
    /// they quote in their payload.
    pub fn is_error(&self) -> bool {
        matches!(
            self.kind(),
            kind::UNREACHABLE
                | kind::SOURCE_QUENCH
                | kind::REDIRECT
                | kind::TIME_EXCEEDED
                | kind::PARAMETER_PROBLEM
        )
    }

    pub fn payload(&self) -> &'a [u8] {
        self.message.get(HEADER_LEN..).unwrap_or(&[])
    }

    pub fn checksum_ok(&self) -> bool {
        checksum(self.message) == 0
    }
}

/// Recomputes the checksum of a message.
pub fn fill_checksum(message: &mut [u8]) -> Option<()> {
    message.get_mut(2..4)?.fill(0);
    let sum = checksum(message).to_be_bytes();
    message.get_mut(2..4)?.copy_from_slice(&sum);
    Some(())
}

/// The errors a router sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    HostUnreachable,
    PortUnreachable,
    /// The packet forbids fragmentation and the next link has this MTU.
    TooBig(u16),
    TimeExceeded,
}

/// Longest packet to send as an error (RFC 1812, section 4.3.2.3).
const MAX_ERROR: usize = 576;

/// Replaces the packet at the start of `buf` with an ICMP error from `src`
/// about it. `buf` needs 28 spare bytes behind the packet to quote a short one
/// in full. Returns the new length, or `None` if RFC 1812 forbids an answer:
/// to ICMP errors, later fragments, and anything not between two hosts. The
/// caller checks for subnet broadcasts and limits the rate.
pub fn make_error(buf: &mut [u8], error: Error, src: Ipv4Addr) -> Option<usize> {
    let ip = Ipv4::parse(buf)?;
    let (from, to) = (ip.src(), ip.dst());
    let host = |a: Ipv4Addr| !(a.is_multicast() || a.is_broadcast() || a.is_unspecified());
    if !host(from) || !host(to) || from.is_loopback() || ip.fragment_offset() != 0 {
        return None;
    }
    if ip.proto() == proto::ICMP && Icmp::parse(ip.payload()).is_none_or(|m| m.is_error()) {
        return None;
    }
    let start = ipv4::HEADER_LEN.checked_add(HEADER_LEN)?;
    let quoted = ip.total_len().min(MAX_ERROR.checked_sub(start)?);
    let end = start.checked_add(quoted)?;
    if buf.len() < end {
        return None;
    }
    buf.copy_within(..quoted, start);
    let total =
        Header::new(src, from, proto::ICMP).write(buf, end.checked_sub(ipv4::HEADER_LEN)?)?;
    let message = buf.get_mut(ipv4::HEADER_LEN..total)?;
    let h = message.first_chunk_mut::<HEADER_LEN>()?;
    *h = [0; HEADER_LEN];
    (h[0], h[1]) = match error {
        Error::HostUnreachable => (kind::UNREACHABLE, 1),
        Error::PortUnreachable => (kind::UNREACHABLE, 3),
        Error::TooBig(mtu) => {
            [h[6], h[7]] = mtu.to_be_bytes();
            (kind::UNREACHABLE, 4)
        }
        Error::TimeExceeded => (kind::TIME_EXCEEDED, 0),
    };
    fill_checksum(message)?;
    Some(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp;
    use core::net::SocketAddrV4;

    const A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1000);
    const B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 2000);
    const R: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 254);

    #[test]
    fn quotes_the_packet() {
        for payload in [0, 1, 100, 1400] {
            let mut buf = [7u8; 1500];
            let len = udp::write(&mut buf, A, B, &vec![9; payload]).unwrap();
            let original = buf[..len].to_vec();
            let out = make_error(&mut buf, Error::TooBig(1420), R).unwrap();
            assert_eq!(out, (28 + len).min(576));
            let ip = Ipv4::parse(&buf[..out]).unwrap();
            assert!(ip.checksum_ok());
            assert_eq!((ip.src(), ip.dst()), (R, *A.ip()));
            let m = Icmp::parse(ip.payload()).unwrap();
            assert!(m.checksum_ok() && m.is_error());
            assert_eq!((m.kind(), m.code()), (3, 4));
            assert_eq!(ip.payload()[4..8], [0, 0, 5, 0x8c]);
            assert_eq!(m.payload(), &original[..out - 28]);
            // Never an error about an error.
            assert!(make_error(&mut buf, Error::TimeExceeded, R).is_none());
        }
    }

    #[test]
    fn stays_silent_when_required() {
        let mut buf = [0u8; 100];
        for (src, dst) in [
            ([0, 0, 0, 0], [10, 0, 0, 2]),
            ([224, 0, 0, 1], [10, 0, 0, 2]),
            ([127, 0, 0, 1], [10, 0, 0, 2]),
            ([10, 0, 0, 1], [255, 255, 255, 255]),
            ([10, 0, 0, 1], [224, 0, 0, 251]),
        ] {
            let (s, d) = (
                SocketAddrV4::new(src.into(), 1),
                SocketAddrV4::new(dst.into(), 2),
            );
            udp::write(&mut buf, s, d, b"").unwrap();
            assert!(make_error(&mut buf, Error::TimeExceeded, R).is_none());
        }
        udp::write(&mut buf, A, B, b"").unwrap();
        buf[7] = 1;
        assert!(make_error(&mut buf, Error::TimeExceeded, R).is_none());
        buf[7] = 0;
        assert!(make_error(&mut buf[..55], Error::TimeExceeded, R).is_none());
        assert!(make_error(&mut buf[..56], Error::TimeExceeded, R).is_some());
    }
}
