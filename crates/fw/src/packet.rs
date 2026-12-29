//! What the firewall needs to know about a packet.

use wire::icmp::{self, Icmp};
use wire::ipv4::Ipv4;
use wire::proto;
use wire::tcp::{Tcp, flags};

/// Protocol number in the key of an echo reply. It differs from that of the
/// request, so that a request cannot pass as the reply to another. The real
/// protocol 255 is reserved, and dropped.
pub const ECHO_REPLY: u8 = 255;

/// Port that stands for "echo" in keys. The other port is the identifier.
pub(crate) const ECHO_PORT: u32 = 0x0800;

/// Identifies one direction of a flow by the packets that belong to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Key {
    pub src: u32,
    pub dst: u32,
    /// Source port in the upper half, destination port in the lower.
    pub ports: u32,
    pub proto: u8,
}

impl Key {
    /// The key of packets that answer this one.
    pub fn reversed(self) -> Self {
        Self {
            src: self.dst,
            dst: self.src,
            ports: self.ports.rotate_left(16),
            proto: match self.proto {
                proto::ICMP => ECHO_REPLY,
                ECHO_REPLY => proto::ICMP,
                p => p,
            },
        }
    }

    pub fn sport(self) -> u16 {
        (self.ports >> 16) as u16
    }

    pub fn dport(self) -> u16 {
        self.ports as u16
    }

    pub fn has_ports(self) -> bool {
        matches!(self.proto, proto::TCP | proto::UDP)
    }
}

pub const fn ports(src: u16, dst: u16) -> u32 {
    (src as u32) << 16 | dst as u32
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Tcp {
        flags: u8,
        seq: u32,
        ack: u32,
        /// Bytes of data.
        len: u16,
    },
    Udp,
    Echo,
    /// Another protocol, tracked by addresses only.
    Other,
    /// An ICMP error. The key has no ports.
    IcmpError,
    /// A fragment other than the first. The key has no ports.
    LaterFragment,
}

/// Protocol and ports from the first eight bytes of a transport header, which
/// is all that an ICMP error is sure to quote.
fn transport_key(ip: &Ipv4) -> Option<(u8, u32)> {
    let p = ip.proto();
    match p {
        proto::TCP | proto::UDP => {
            let b = ip.payload().first_chunk::<8>()?;
            Some((p, u32::from_be_bytes([b[0], b[1], b[2], b[3]])))
        }
        proto::ICMP => {
            let m = Icmp::parse(ip.payload())?;
            let id = u32::from(m.echo_id());
            match m.kind() {
                icmp::kind::ECHO_REQUEST => Some((p, id << 16 | ECHO_PORT)),
                icmp::kind::ECHO_REPLY => Some((ECHO_REPLY, ECHO_PORT << 16 | id)),
                _ => None,
            }
        }
        ECHO_REPLY => None,
        _ => Some((p, 0)),
    }
}

/// The key of a packet quoted in an ICMP error.
pub fn quoted_key(ip: &Ipv4) -> Option<Key> {
    if ip.fragment_offset() != 0 {
        return None;
    }
    let (proto, ports) = transport_key(ip)?;
    Some(Key {
        src: ip.src().to_bits(),
        dst: ip.dst().to_bits(),
        ports,
        proto,
    })
}

/// Classifies a packet. `None` if it is malformed or of a kind that is never
/// let through.
#[inline]
pub fn classify(ip: &Ipv4) -> Option<(Key, Kind)> {
    if ip.header_len() != wire::ipv4::HEADER_LEN && !options_ok(ip) {
        return None;
    }
    let mut key = Key {
        src: ip.src().to_bits(),
        dst: ip.dst().to_bits(),
        ports: 0,
        proto: ip.proto(),
    };
    if ip.is_fragment() && ip.fragment_offset() != 0 {
        // The first fragment holds the whole transport header, so no other may
        // overwrite any of it (RFC 1858).
        let min = if key.proto == proto::TCP { 60 } else { 8 };
        // Nor may it reach beyond the largest packet: split again for a smaller link, its
        // end would come out at the front, as a packet that no rule has seen.
        let end = (ip.header_len().saturating_add(ip.fragment_offset()))
            .saturating_add(ip.payload().len());
        let fits = ip.fragment_offset() >= min && end <= usize::from(u16::MAX);
        return fits.then_some((key, Kind::LaterFragment));
    }
    let kind = match key.proto {
        proto::TCP => {
            let t = Tcp::parse(ip.payload())?;
            if !flags_ok(t.flags()) {
                return None;
            }
            Kind::Tcp {
                flags: t.flags(),
                seq: t.seq(),
                ack: t.ack(),
                // At most 65535, as the length of a packet has 16 bits.
                len: t.payload().len() as u16,
            }
        }
        proto::UDP => Kind::Udp,
        proto::ICMP if Icmp::parse(ip.payload())?.is_error() => {
            return (!ip.is_fragment()).then_some((key, Kind::IcmpError));
        }
        proto::ICMP => Kind::Echo,
        _ => Kind::Other,
    };
    (key.proto, key.ports) = transport_key(ip)?;
    Some((key, kind))
}

/// Refuses malformed options and source routing.
fn options_ok(ip: &Ipv4) -> bool {
    const LOOSE_SOURCE_ROUTE: u8 = 131;
    const STRICT_SOURCE_ROUTE: u8 = 137;
    ip.options()
        .all(|o| o.is_ok_and(|(k, _)| k != LOOSE_SOURCE_ROUTE && k != STRICT_SOURCE_ROUTE))
}

/// Refuses combinations that no real TCP sends.
pub(crate) fn flags_ok(f: u8) -> bool {
    match f & (flags::SYN | flags::RST | flags::FIN) {
        flags::SYN | flags::RST => true,
        0 | flags::FIN => f & flags::ACK != 0,
        // A reset may carry FIN, but SYN goes with neither.
        both => both & flags::SYN == 0,
    }
}
