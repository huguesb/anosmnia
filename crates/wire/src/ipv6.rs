//! IPv6 headers and extension headers (RFC 8200).

use core::net::Ipv6Addr;

/// Length of the header, without extension headers.
pub const HEADER_LEN: usize = 40;

/// Every link carries packets of this size.
pub const MIN_MTU: usize = 1280;

/// Kinds of extension header. The others count as what the packet carries.
mod extension {
    pub const HOP_BY_HOP: u8 = 0;
    pub const ROUTING: u8 = 43;
    pub const FRAGMENT: u8 = 44;
    pub const DESTINATION: u8 = 60;
}

/// More extension headers than this make a packet malformed. Hosts send one or two.
const MAX_EXTENSIONS: usize = 6;

const FRAGMENT_LEN: usize = 8;

/// Checks the version. Returns the total length.
#[inline]
fn total_len(b: &[u8]) -> Option<usize> {
    let h = b.first_chunk::<HEADER_LEN>()?;
    let payload = usize::from(u16::from_be_bytes([h[4], h[5]]));
    (h[0] >> 4 == 6).then_some(payload.wrapping_add(HEADER_LEN))
}

/// A packet with a checked header.
#[derive(Clone, Copy, Debug)]
pub struct Ipv6<'a> {
    head: &'a [u8; HEADER_LEN],
    payload: &'a [u8],
}

impl<'a> Ipv6<'a> {
    #[inline]
    pub fn parse(packet: &'a [u8]) -> Option<Self> {
        let (head, payload) = packet.get(..total_len(packet)?)?.split_first_chunk()?;
        Some(Self { head, payload })
    }

    /// Like `parse`, for a packet quoted in an ICMP error, which may be cut short
    /// behind the header.
    pub fn parse_quoted(packet: &'a [u8]) -> Option<Self> {
        let whole = packet.get(..total_len(packet)?).unwrap_or(packet);
        let (head, payload) = whole.split_first_chunk()?;
        Some(Self { head, payload })
    }

    #[inline]
    fn addr(&self, at: usize) -> Ipv6Addr {
        let bytes = self.head.get(at..).and_then(|b| b.first_chunk::<16>());
        bytes.map_or(Ipv6Addr::UNSPECIFIED, |b| Ipv6Addr::from(*b))
    }

    #[inline]
    pub fn src(&self) -> Ipv6Addr {
        self.addr(8)
    }

    #[inline]
    pub fn dst(&self) -> Ipv6Addr {
        self.addr(24)
    }

    #[inline]
    pub fn hop_limit(&self) -> u8 {
        self.head[7]
    }

    /// The byte that holds the DSCP and ECN fields.
    pub fn traffic_class(&self) -> u8 {
        self.head[0] << 4 | self.head[1] >> 4
    }

    /// The length of header and payload, as the header has it.
    #[inline]
    pub fn total_len(&self) -> usize {
        usize::from(u16::from_be_bytes([self.head[4], self.head[5]])).wrapping_add(HEADER_LEN)
    }

    /// All behind the header, extension headers included.
    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }

    /// What the packet carries, behind the extension headers. `None` if these are
    /// malformed, in a forbidden order or too many, or if one is a routing header of
    /// type 0, which RFC 5095 forbids.
    #[inline]
    pub fn upper(&self) -> Option<Upper<'a>> {
        let mut upper = Upper {
            proto: self.head[6],
            at: HEADER_LEN,
            payload: self.payload,
            fragment: None,
        };
        for n in 0..=MAX_EXTENSIONS {
            let b = upper.payload;
            let len = match upper.proto {
                extension::HOP_BY_HOP if n > 0 => return None,
                extension::ROUTING if *b.get(2)? == 0 => return None,
                extension::FRAGMENT if upper.fragment.is_some() => return None,
                extension::HOP_BY_HOP | extension::ROUTING | extension::DESTINATION => {
                    usize::from(*b.get(1)?).wrapping_add(1).wrapping_mul(8)
                }
                extension::FRAGMENT => {
                    let at = upper.at.wrapping_add(FRAGMENT_LEN);
                    upper.fragment = Some(Fragment::parse(b, at)?);
                    FRAGMENT_LEN
                }
                _ => return Some(upper),
            };
            upper.proto = *b.first()?;
            upper.payload = b.get(len..)?;
            upper.at = upper.at.wrapping_add(len);
            if upper.fragment.is_some_and(|f| f.offset > 0) {
                // The rest is from the middle of the original, not a header.
                return Some(upper);
            }
        }
        None
    }
}

/// What a packet carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Upper<'a> {
    /// In a later fragment, the kind of the first header behind the fragment header of
    /// the original packet. That can be an extension header.
    pub proto: u8,
    /// Where the payload begins in the packet.
    pub at: usize,
    pub payload: &'a [u8],
    pub fragment: Option<Fragment>,
}

/// The place of a fragment in the original packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fragment {
    pub id: u32,
    /// Where its data begins in the packet.
    pub at: usize,
    /// Where its data belongs in the original, in bytes.
    pub offset: usize,
    pub more: bool,
}

impl Fragment {
    fn parse(b: &[u8], at: usize) -> Option<Self> {
        let h = b.first_chunk::<FRAGMENT_LEN>()?;
        let word = u16::from_be_bytes([h[2], h[3]]);
        Some(Self {
            id: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
            at,
            offset: usize::from(word & !7),
            more: word & 1 != 0,
        })
    }
}

/// Reduces the hop limit of a packet, stopping at zero. No checksum covers it.
#[inline]
pub fn decrement_hop_limit(packet: &mut [u8]) -> Option<()> {
    let h = packet.first_chunk_mut::<HEADER_LEN>()?;
    h[7] = h[7].saturating_sub(1);
    Some(())
}

/// The fields of a header to write. It has no extension headers.
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub proto: u8,
    pub hop_limit: u8,
    pub traffic_class: u8,
}

impl Header {
    pub const fn new(src: Ipv6Addr, dst: Ipv6Addr, proto: u8) -> Self {
        Self {
            src,
            dst,
            proto,
            hop_limit: 64,
            traffic_class: 0,
        }
    }

    /// Writes the header in front of a payload of `payload_len` bytes, which
    /// must fit in `packet` too. Returns the total length.
    pub fn write(&self, packet: &mut [u8], payload_len: usize) -> Option<usize> {
        let total = HEADER_LEN.checked_add(payload_len)?;
        let h = packet.get_mut(..total)?.first_chunk_mut::<HEADER_LEN>()?;
        let len = u16::try_from(payload_len).ok()?.to_be_bytes();
        let class = self.traffic_class;
        let start = [0x60 | class >> 4, class << 4, 0, 0];
        let rest = [len[0], len[1], self.proto, self.hop_limit];
        let addrs = [self.src.octets(), self.dst.octets()];
        let fields = start.iter().chain(&rest).chain(addrs.as_flattened());
        for (to, from) in h.iter_mut().zip(fields) {
            *to = *from;
        }
        Some(total)
    }
}

/// The multicast address on which the owner of `a` hears who asks for it
/// (RFC 4291, section 2.7.1).
pub const fn solicited_node(a: Ipv6Addr) -> Ipv6Addr {
    let [.., high, low] = a.segments();
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00 | high & 0xff, low)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1);
    const B: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0xa, 0, 0, 0xac10, 0x28);

    /// A packet with these bytes behind the header, whose first is of kind `next`.
    fn packet(next: u8, payload: &[u8]) -> Vec<u8> {
        let mut b = vec![0u8; HEADER_LEN];
        b.extend(payload);
        Header::new(A, B, next)
            .write(&mut b, payload.len())
            .unwrap();
        b
    }

    /// An extension header of 8 or 16 bytes.
    fn ext(next: u8, long: bool) -> Vec<u8> {
        let mut b = vec![next, long.into(), 1, 4, 0, 0, 0, 0];
        b.resize(if long { 16 } else { 8 }, 0);
        b
    }

    #[test]
    fn round_trip() {
        let mut b = [0xaau8; 50];
        let h = Header {
            traffic_class: 0xb9,
            hop_limit: 7,
            ..Header::new(A, B, 17)
        };
        assert_eq!(h.write(&mut b, 8), Some(48));
        let p = Ipv6::parse(&b).unwrap();
        assert_eq!((p.src(), p.dst()), (A, B));
        assert_eq!((p.traffic_class(), p.hop_limit()), (0xb9, 7));
        // What is behind the packet is not payload.
        assert_eq!((p.total_len(), p.payload()), (48, &[0xaa; 8][..]));
        let upper = p.upper().unwrap();
        assert_eq!((upper.proto, upper.at, upper.fragment), (17, 40, None));
        assert!(h.write(&mut b, 11).is_none());
        for left in [6, 5, 4, 3, 2, 1, 0, 0] {
            decrement_hop_limit(&mut b).unwrap();
            assert_eq!(Ipv6::parse(&b).unwrap().hop_limit(), left);
        }
    }

    #[test]
    fn rejects_bad_lengths() {
        let good = packet(17, &[1; 8]);
        for len in 0..good.len() {
            assert!(Ipv6::parse(&good[..len]).is_none());
            let quoted = Ipv6::parse_quoted(&good[..len]);
            assert_eq!(quoted.map(|p| p.payload().len()), len.checked_sub(40));
        }
        let mut v4 = good;
        v4[0] = 0x45;
        assert!(Ipv6::parse(&v4).is_none());
    }

    #[test]
    fn extension_headers() {
        let upper = |next, parts: &[Vec<u8>]| {
            let b = packet(next, &parts.concat());
            let found = Ipv6::parse(&b).unwrap().upper()?;
            assert_eq!(&b[found.at..], found.payload);
            Some((found.proto, found.payload.to_vec()))
        };
        let end = vec![7; 8];
        let udp = Some((17, end.clone()));
        assert_eq!(upper(0, &[ext(17, false), end.clone()]), udp);
        let all = [ext(60, true), ext(43, false), ext(17, true), end.clone()];
        assert_eq!(upper(0, &all), udp);
        // Hop-by-hop options must come first.
        assert_eq!(
            upper(60, &[ext(0, false), ext(17, false), end.clone()]),
            None
        );
        // A header that says it is longer than the packet.
        assert_eq!(upper(60, &[ext(17, true)[..8].to_vec()]), None);
        assert_eq!(upper(60, &[vec![]]), None);
        // The old kind of source routing.
        let mut old = ext(17, false);
        old[2] = 0;
        assert_eq!(upper(43, &[old, end.clone()]), None);
        // Up to six, whatever they are.
        let many = |n: usize| {
            let mut parts = vec![ext(60, false); n - 1];
            parts.extend([ext(17, false), end.clone()]);
            upper(60, &parts)
        };
        assert_eq!((many(6), many(7)), (udp, None));
        // "No next header" and ESP are for the caller.
        assert_eq!(upper(59, &[]), Some((59, vec![])));
        assert_eq!(upper(50, std::slice::from_ref(&end)), Some((50, end)));
    }

    #[test]
    fn fragments() {
        let fragment = |offset: u16, more: u16| {
            let [a, b] = (offset | more).to_be_bytes();
            vec![60, 0, a, b, 1, 2, 3, 4]
        };
        let of = |offset, more, rest: Vec<u8>| {
            let b = packet(44, &[fragment(offset, more), rest].concat());
            Ipv6::parse(&b)
                .unwrap()
                .upper()
                .map(|u| (u.proto, u.at, u.fragment.unwrap()))
        };
        let place = |offset, more| Fragment {
            at: 48,
            id: 0x0102_0304,
            offset,
            more,
        };
        // In the first one, the headers behind it are read, in others there are none.
        let options = ext(17, false);
        assert_eq!(of(0, 1, options.clone()), Some((17, 56, place(0, true))));
        assert_eq!(of(1448, 0, vec![0xff]), Some((60, 48, place(1448, false))));
        // One within another.
        let twice = packet(
            44,
            &[vec![44; 1], fragment(0, 1)[1..].to_vec(), fragment(0, 1)].concat(),
        );
        assert_eq!(Ipv6::parse(&twice).unwrap().upper(), None);
    }

    #[test]
    fn solicited_node_address() {
        // The example of RFC 4291.
        let a: Ipv6Addr = "4037::1:800:200e:8c6c".parse().unwrap();
        assert_eq!(solicited_node(a).to_string(), "ff02::1:ff0e:8c6c");
    }
}
