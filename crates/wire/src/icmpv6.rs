//! ICMP for IPv6 (RFC 4443) and the messages by which neighbours find each other
//! (RFC 4861).

use crate::Mac;
use crate::checksum::transport_v6;
use crate::ipv6::{self, Header, Ipv6, MIN_MTU, solicited_node};
use crate::proto;
use core::net::Ipv6Addr;

pub const HEADER_LEN: usize = 8;

/// Message types.
pub mod kind {
    pub const UNREACHABLE: u8 = 1;
    pub const TOO_BIG: u8 = 2;
    pub const TIME_EXCEEDED: u8 = 3;
    pub const PARAMETER_PROBLEM: u8 = 4;
    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;
    pub const NEIGHBOUR_SOLICITATION: u8 = 135;
    pub const NEIGHBOUR_ADVERTISEMENT: u8 = 136;
    pub const REDIRECT: u8 = 137;
}

/// A message.
#[derive(Clone, Copy, Debug)]
pub struct Icmpv6<'a> {
    head: &'a [u8; HEADER_LEN],
    message: &'a [u8],
}

impl<'a> Icmpv6<'a> {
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

    /// The MTU in a message that a packet was too big.
    pub fn mtu(&self) -> u32 {
        u32::from_be_bytes([self.head[4], self.head[5], self.head[6], self.head[7]])
    }

    /// True for messages that report a problem with another packet, which
    /// they quote in their payload.
    pub fn is_error(&self) -> bool {
        self.kind() < 128
    }

    pub fn payload(&self) -> &'a [u8] {
        self.message.get(HEADER_LEN..).unwrap_or(&[])
    }

    pub fn checksum_ok(&self, src: Ipv6Addr, dst: Ipv6Addr) -> bool {
        transport_v6(src, dst, proto::ICMPV6, self.message) == 0
    }
}

/// Recomputes the checksum of a message.
pub fn fill_checksum(src: Ipv6Addr, dst: Ipv6Addr, message: &mut [u8]) -> Option<()> {
    message.get_mut(2..4)?.fill(0);
    let sum = transport_v6(src, dst, proto::ICMPV6, message).to_be_bytes();
    message.get_mut(2..4)?.copy_from_slice(&sum);
    Some(())
}

/// The errors a router sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NoRoute,
    /// A rule refuses it.
    Prohibited,
    AddressUnreachable,
    PortUnreachable,
    /// The next link has this MTU. Routers do not split packets.
    TooBig(u16),
    TimeExceeded,
}

/// Replaces the packet at the start of `buf` with an ICMP error from `src` about it.
/// `buf` needs 48 spare bytes behind the packet to quote a short one in full. Returns
/// the new length, or `None` if RFC 4443, section 2.4, forbids an answer: to ICMP errors
/// and redirects, and to packets that are not from one host or, but for `TooBig`, not to
/// one. Nor is there one to later fragments, which can be part of an error. The caller
/// limits the rate.
pub fn make_error(buf: &mut [u8], error: Error, src: Ipv6Addr) -> Option<usize> {
    let ip = Ipv6::parse(buf)?;
    let (from, to) = (ip.src(), ip.dst());
    if from.is_multicast() || from.is_unspecified() || from.is_loopback() {
        return None;
    }
    if to.is_multicast() && !matches!(error, Error::TooBig(_)) {
        return None;
    }
    let upper = ip.upper()?;
    if upper.fragment.is_some_and(|f| f.offset > 0) {
        return None;
    }
    if upper.proto == proto::ICMPV6 {
        let kind = *upper.payload.first()?;
        if kind < 128 || kind == kind::REDIRECT {
            return None;
        }
    }
    let start = ipv6::HEADER_LEN.checked_add(HEADER_LEN)?;
    let quoted = ip.total_len().min(MIN_MTU.checked_sub(start)?);
    let end = start.checked_add(quoted)?;
    if buf.len() < end {
        return None;
    }
    buf.copy_within(..quoted, start);
    let len = end.checked_sub(ipv6::HEADER_LEN)?;
    let total = Header::new(src, from, proto::ICMPV6).write(buf, len)?;
    let message = buf.get_mut(ipv6::HEADER_LEN..total)?;
    let h = message.first_chunk_mut::<HEADER_LEN>()?;
    *h = [0; HEADER_LEN];
    (h[0], h[1]) = match error {
        Error::NoRoute => (kind::UNREACHABLE, 0),
        Error::Prohibited => (kind::UNREACHABLE, 1),
        Error::AddressUnreachable => (kind::UNREACHABLE, 3),
        Error::PortUnreachable => (kind::UNREACHABLE, 4),
        Error::TooBig(mtu) => {
            [h[6], h[7]] = mtu.to_be_bytes();
            (kind::TOO_BIG, 0)
        }
        Error::TimeExceeded => (kind::TIME_EXCEEDED, 0),
    };
    fill_checksum(src, from, message)?;
    Some(total)
}

/// The hop limit of messages between neighbours. No router passes on a packet that still
/// has it, so one that arrives with it comes from this link.
const FROM_HERE: u8 = 255;

/// Options of these messages.
const SOURCE_MAC: u8 = 1;
const TARGET_MAC: u8 = 2;

/// Length of a message without options, and of an option with an Ethernet address.
const NEIGHBOUR_LEN: usize = 24;
const MAC_OPTION_LEN: usize = 8;

/// Length of the longest packet with such a message that is written here.
pub const NEIGHBOUR_PACKET_LEN: usize = ipv6::HEADER_LEN + NEIGHBOUR_LEN + MAC_OPTION_LEN;

/// Flags of an advertisement.
const ROUTER: u8 = 0x80;
const SOLICITED: u8 = 0x40;
const OVERRIDE: u8 = 0x20;

/// A question for the Ethernet address of a neighbour, or the answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Neighbour {
    /// Who has `target`? From an unspecified address, it means that somebody is about to
    /// take the address if nobody has it, and there is no `mac`.
    Solicitation { target: Ipv6Addr, mac: Option<Mac> },
    /// `target` is at `mac`.
    Advertisement {
        target: Ipv6Addr,
        mac: Option<Mac>,
        router: bool,
        /// Answers a question that went to the receiver alone.
        solicited: bool,
        /// Replaces another address that the receiver knows.
        replaces: bool,
    },
}

impl Neighbour {
    /// Reads such a message with all checks of RFC 4861, sections 7.1.1 and 7.1.2. `None`
    /// for others and for invalid ones.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        let ip = Ipv6::parse(packet)?;
        let (src, dst) = (ip.src(), ip.dst());
        let upper = ip.upper()?;
        // RFC 6980 forbids fragments.
        if ip.hop_limit() != FROM_HERE || upper.proto != proto::ICMPV6 || upper.fragment.is_some() {
            return None;
        }
        let icmp = Icmpv6::parse(upper.payload)?;
        let (body, options) = upper.payload.split_first_chunk::<NEIGHBOUR_LEN>()?;
        let target = Ipv6Addr::from(*body.last_chunk::<16>()?);
        if icmp.code() != 0 || !icmp.checksum_ok(src, dst) || target.is_multicast() {
            return None;
        }
        let find = |kind| mac_option(options, kind);
        match icmp.kind() {
            kind::NEIGHBOUR_SOLICITATION => {
                let mac = find(SOURCE_MAC)?;
                let claims = src.is_unspecified();
                if claims && (mac.is_some() || dst != solicited_node(target)) {
                    return None;
                }
                Some(Self::Solicitation { target, mac })
            }
            kind::NEIGHBOUR_ADVERTISEMENT => {
                let flags = body[4];
                let solicited = flags & SOLICITED != 0;
                if solicited && dst.is_multicast() {
                    return None;
                }
                Some(Self::Advertisement {
                    target,
                    mac: find(TARGET_MAC)?,
                    router: flags & ROUTER != 0,
                    solicited,
                    replaces: flags & OVERRIDE != 0,
                })
            }
            _ => None,
        }
    }

    /// Writes a packet with this message. Returns its length.
    pub fn write(&self, packet: &mut [u8], src: Ipv6Addr, dst: Ipv6Addr) -> Option<usize> {
        let (kind, flags, target, option, mac) = match *self {
            Self::Solicitation { target, mac } => {
                (kind::NEIGHBOUR_SOLICITATION, 0, target, SOURCE_MAC, mac)
            }
            Self::Advertisement {
                target,
                mac,
                router,
                solicited,
                replaces,
            } => {
                let flag = |on, bit| if on { bit } else { 0 };
                let flags =
                    flag(router, ROUTER) | flag(solicited, SOLICITED) | flag(replaces, OVERRIDE);
                (
                    kind::NEIGHBOUR_ADVERTISEMENT,
                    flags,
                    target,
                    TARGET_MAC,
                    mac,
                )
            }
        };
        let len = NEIGHBOUR_LEN.checked_add(mac.map_or(0, |_| MAC_OPTION_LEN))?;
        let header = Header {
            hop_limit: FROM_HERE,
            ..Header::new(src, dst, proto::ICMPV6)
        };
        let total = header.write(packet, len)?;
        let message = packet.get_mut(ipv6::HEADER_LEN..total)?;
        let (body, rest) = message.split_first_chunk_mut::<NEIGHBOUR_LEN>()?;
        *body = [0; NEIGHBOUR_LEN];
        (body[0], body[4]) = (kind, flags);
        *body.last_chunk_mut::<16>()? = target.octets();
        if let Some(Mac([a, b, c, d, e, f])) = mac {
            *rest.first_chunk_mut()? = [option, 1, a, b, c, d, e, f];
        }
        fill_checksum(src, dst, message)?;
        Some(total)
    }
}

/// The Ethernet address in the first option of this kind, if there is one. `None` if the
/// options are malformed.
#[expect(clippy::option_option, reason = "malformed is not the same as absent")]
fn mac_option(mut options: &[u8], kind: u8) -> Option<Option<Mac>> {
    let mut found = None;
    while let Some(&[this, len]) = options.first_chunk::<2>() {
        // In units of eight bytes. Zero would never end.
        let len = usize::from(len).wrapping_mul(8);
        let (option, rest) = options.split_at_checked(len).filter(|_| len > 0)?;
        if this == kind && found.is_none() {
            let &[_, _, a, b, c, d, e, f] = option.as_array::<MAC_OPTION_LEN>()?;
            found = Some(Mac([a, b, c, d, e, f])).filter(|m| m.is_unicast());
        }
        options = rest;
    }
    options.is_empty().then_some(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
    const B: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0xac10, 0x28);
    const R: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
    const MAC: Mac = Mac([2, 0, 0, 0, 0, 7]);

    /// A packet from A to `dst` with a payload.
    fn packet(proto: u8, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0; ipv6::HEADER_LEN];
        b.extend(payload);
        Header::new(A, dst, proto)
            .write(&mut b, payload.len())
            .unwrap();
        b
    }

    fn answer(packet: &[u8], error: Error) -> Option<Vec<u8>> {
        let mut buf = packet.to_vec();
        buf.resize(packet.len() + 48, 0);
        let len = make_error(&mut buf, error, R)?;
        Some(buf[..len].to_vec())
    }

    #[test]
    fn quotes_the_packet() {
        for payload in [0, 1, 100, 1400] {
            let original = packet(17, B, &vec![9; payload]);
            let out = answer(&original, Error::TooBig(1420)).unwrap();
            assert_eq!(out.len(), (original.len() + 48).min(1280));
            let ip = Ipv6::parse(&out).unwrap();
            assert_eq!((ip.src(), ip.dst()), (R, A));
            let m = Icmpv6::parse(ip.upper().unwrap().payload).unwrap();
            assert!(m.checksum_ok(R, A) && m.is_error());
            assert_eq!((m.kind(), m.code(), m.mtu()), (2, 0, 1420));
            assert_eq!(m.payload(), &original[..out.len() - 48]);
            assert!(answer(&out, Error::TimeExceeded).is_none());
        }
    }

    #[test]
    fn stays_silent_when_required() {
        let all: Ipv6Addr = "ff02::1".parse().unwrap();
        let echo = [128, 0, 0, 0, 0, 1, 0, 1];
        assert!(answer(&packet(58, B, &echo), Error::NoRoute).is_some());
        assert!(answer(&packet(58, all, &echo), Error::NoRoute).is_none());
        assert!(answer(&packet(58, all, &echo), Error::TooBig(1280)).is_some());
        assert!(answer(&packet(58, B, &[137, 0, 0, 0, 0, 0, 0, 0]), Error::NoRoute).is_none());
        for src in ["::", "::1", "ff02::1"] {
            let mut p = packet(17, B, &[0; 8]);
            p[8..24].copy_from_slice(&src.parse::<Ipv6Addr>().unwrap().octets());
            assert!(answer(&p, Error::NoRoute).is_none(), "{src}");
        }
        // A later fragment, and an error behind an extension header.
        let later = [17, 0, 0, 8, 0, 0, 0, 1, 1, 2, 3];
        assert!(answer(&packet(44, B, &later), Error::NoRoute).is_none());
        let hidden = [58, 0, 1, 4, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        assert!(answer(&packet(60, B, &hidden), Error::NoRoute).is_none());
    }

    fn written(m: Neighbour, src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
        let mut b = [0xaa; NEIGHBOUR_PACKET_LEN];
        let len = m.write(&mut b, src, dst).unwrap();
        b[..len].to_vec()
    }

    #[test]
    fn neighbours_round_trip() {
        let target = B;
        let group = solicited_node(B);
        for mac in [None, Some(MAC)] {
            let ask = Neighbour::Solicitation { target, mac };
            assert_eq!(Neighbour::parse(&written(ask, A, group)), Some(ask));
            for n in 0..8 {
                let tell = Neighbour::Advertisement {
                    target,
                    mac,
                    router: n & 1 != 0,
                    solicited: n & 2 != 0,
                    replaces: n & 4 != 0,
                };
                assert_eq!(Neighbour::parse(&written(tell, A, R)), Some(tell));
                // An answer to one host does not go to all.
                let to_all = Neighbour::parse(&written(tell, A, group));
                assert_eq!(to_all.is_some(), n & 2 == 0);
            }
        }
        // Somebody about to take an address does not have one to answer to.
        let none = Ipv6Addr::UNSPECIFIED;
        let claim = |mac| Neighbour::Solicitation { target, mac };
        assert!(Neighbour::parse(&written(claim(None), none, group)).is_some());
        assert!(Neighbour::parse(&written(claim(Some(MAC)), none, group)).is_none());
        assert!(Neighbour::parse(&written(claim(None), none, B)).is_none());
    }

    /// The checksum was computed by another program.
    #[test]
    fn known_solicitation() {
        let target = "fd00:0:0:a::ac10:28".parse().unwrap();
        let ask = Neighbour::Solicitation {
            target,
            mac: Some(MAC),
        };
        let src = "fe80::ff:fe00:7".parse().unwrap();
        let b = written(ask, src, solicited_node(target));
        assert_eq!(b[..8], [0x60, 0, 0, 0, 0, 32, 58, 255]);
        assert_eq!(b[40..48], [135, 0, 0xd0, 0x94, 0, 0, 0, 0]);
        assert_eq!(b[64..], [1, 1, 2, 0, 0, 0, 0, 7]);
    }

    #[test]
    fn neighbours_from_elsewhere_do_not_count() {
        let ask = Neighbour::Solicitation {
            target: B,
            mac: Some(MAC),
        };
        let good = written(ask, A, solicited_node(B));
        let change = |at: usize, to: u8, fix: bool| {
            let mut b = good.clone();
            b[at] = to;
            if fix {
                fill_checksum(A, solicited_node(B), &mut b[40..]).unwrap();
            }
            Neighbour::parse(&b)
        };
        assert_eq!(change(7, 255, false), Some(ask));
        assert_eq!(change(7, 254, false), None, "came through a router");
        assert_eq!(change(50, 1, false), None, "checksum");
        assert_eq!(change(41, 1, true), None, "code");
        assert_eq!(change(48, 0xff, true), None, "multicast target");
        assert_eq!(change(65, 0, true), None, "option without length");
        assert_eq!(change(65, 2, true), None, "option past the end");
        // Unknown options are passed over, and group addresses are nobody's.
        let without = Neighbour::Solicitation {
            target: B,
            mac: None,
        };
        assert_eq!(change(64, 14, true), Some(without));
        assert_eq!(change(66, 3, true), Some(without));
    }
}
