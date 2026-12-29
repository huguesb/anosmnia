//! Whole Ethernet frames.

use crate::HwAddr;
use core::net::Ipv6Addr;
use wire::checksum::transport_v6;
use wire::eth::{self, Frame, ethertype};
use wire::icmpv6::Icmpv6;
use wire::ipv6::{self, Header, Ipv6};
use wire::{Mac, proto};

const UDP_HEADER: usize = 8;
/// The longest frame that is written here.
pub const MAX_FRAME: usize = eth::HEADER_LEN + ipv6::HEADER_LEN + UDP_HEADER + crate::MAX_MESSAGE;

/// The Ethernet and IPv6 addresses of a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ends {
    pub from: (HwAddr, Ipv6Addr),
    pub to: (HwAddr, Ipv6Addr),
}

impl Ends {
    /// From our link-local address to a group on the link.
    pub fn to_group(own: HwAddr, group: Ipv6Addr) -> Self {
        Self {
            from: (own, Mac(own).link_local()),
            to: (Mac::group(group).0, group),
        }
    }

    /// Back to the sender, from our link-local address.
    pub fn answer(&self, own: HwAddr) -> Self {
        Self {
            from: (own, Mac(own).link_local()),
            to: self.from,
        }
    }
}

/// What a frame carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Content<'a> {
    /// The payload of a datagram to this port.
    Udp(u16, &'a [u8]),
    /// A message between neighbours, which has not come through a router.
    Icmp(&'a [u8]),
}

/// Takes a frame apart, if it is a datagram or an ICMP message with a good checksum.
pub fn read(frame: &[u8]) -> Option<(Ends, Content<'_>)> {
    let f = Frame::parse(frame)?;
    if f.ethertype != ethertype::IPV6 || !f.src.is_unicast() {
        return None;
    }
    let ip = Ipv6::parse(f.payload)?;
    let (src, dst) = (ip.src(), ip.dst());
    let ends = Ends {
        from: (f.src.0, src),
        to: (f.dst.0, dst),
    };
    let upper = ip.upper().filter(|u| u.fragment.is_none())?;
    let content = match upper.proto {
        proto::UDP => {
            let &[_, _, d0, d1, l0, l1, c0, c1] = upper.payload.first_chunk::<UDP_HEADER>()?;
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let datagram = upper.payload.get(..len)?;
            // IPv6 has no checksum of its own, so this one is not optional.
            if [c0, c1] == [0, 0] || transport_v6(src, dst, proto::UDP, datagram) != 0 {
                return None;
            }
            Content::Udp(u16::from_be_bytes([d0, d1]), datagram.get(UDP_HEADER..)?)
        }
        proto::ICMPV6 => {
            let good = Icmpv6::parse(upper.payload)?.checksum_ok(src, dst);
            if !good || ip.hop_limit() != 255 {
                return None;
            }
            Content::Icmp(upper.payload)
        }
        _ => return None,
    };
    Some((ends, content))
}

/// Writes the headers for `len` bytes of payload. Returns where that begins.
fn start(out: &mut [u8], ends: &Ends, proto: u8, len: usize) -> Option<usize> {
    let at = eth::write(out, Mac(ends.to.0), Mac(ends.from.0), ethertype::IPV6)?;
    let header = Header {
        hop_limit: 255,
        ..Header::new(ends.from.1, ends.to.1, proto)
    };
    let packet = out.get_mut(at..)?;
    header.write(packet, len)?;
    at.checked_add(ipv6::HEADER_LEN)
}

/// Writes a frame with a datagram. Returns its length.
pub fn udp(out: &mut [u8], ends: &Ends, ports: (u16, u16), message: &[u8]) -> Option<usize> {
    let len = message.len().checked_add(UDP_HEADER)?;
    let at = start(out, ends, proto::UDP, len)?;
    let end = at.checked_add(len)?;
    let datagram = out.get_mut(at..end)?;
    let (header, payload) = datagram.split_first_chunk_mut::<UDP_HEADER>()?;
    payload.copy_from_slice(message);
    let [s0, s1] = ports.0.to_be_bytes();
    let [d0, d1] = ports.1.to_be_bytes();
    let [l0, l1] = u16::try_from(len).ok()?.to_be_bytes();
    *header = [s0, s1, d0, d1, l0, l1, 0, 0];
    let sum = match transport_v6(ends.from.1, ends.to.1, proto::UDP, datagram) {
        0 => u16::MAX,
        sum => sum,
    };
    datagram.get_mut(6..8)?.copy_from_slice(&sum.to_be_bytes());
    Some(end)
}

/// Writes a frame with an ICMP message, and its checksum. Returns the length.
pub fn icmp(out: &mut [u8], ends: &Ends, message: &[u8]) -> Option<usize> {
    let at = start(out, ends, proto::ICMPV6, message.len())?;
    let end = at.checked_add(message.len())?;
    let body = out.get_mut(at..end)?;
    body.copy_from_slice(message);
    wire::icmpv6::fill_checksum(ends.from.1, ends.to.1, body)?;
    Some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let ends = Ends::to_group([2, 0, 0, 0, 0, 1], crate::SERVERS);
        assert_eq!(ends.to.0, [0x33, 0x33, 0, 1, 0, 2]);
        let mut b = [0xaa; MAX_FRAME];
        for n in [0, 1, 2, 77, crate::MAX_MESSAGE] {
            let message = vec![7; n];
            let len = udp(&mut b, &ends, (546, 547), &message).unwrap();
            assert_eq!(read(&b[..len]), Some((ends, Content::Udp(547, &message))));
            for at in 14..len {
                let mut bad = b[..len].to_vec();
                bad[at] ^= 0x10;
                if let Some((e, c)) = read(&bad) {
                    // Traffic class, flow label and hop limit have no checksum.
                    assert!((14..18).contains(&at) || at == 21, "byte {at}");
                    assert_eq!((e, c), (ends, Content::Udp(547, &message)));
                }
            }
        }
        let message = [133, 0, 0, 0, 0, 0, 0, 0];
        let len = icmp(&mut b, &ends, &message).unwrap();
        assert!(matches!(read(&b[..len]), Some((_, Content::Icmp(m))) if m[0] == 133));
        b[21] = 254;
        assert_eq!(read(&b[..len]), None, "through a router");
    }
}
