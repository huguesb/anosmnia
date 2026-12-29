//! Ethernet II frames, with at most one 802.1Q tag.

use core::fmt;
use core::net::Ipv6Addr;

/// Length of an untagged header.
pub const HEADER_LEN: usize = 14;
/// Length that a VLAN tag adds.
pub const TAG_LEN: usize = 4;

pub mod ethertype {
    pub const IPV4: u16 = 0x0800;
    pub const ARP: u16 = 0x0806;
    pub const VLAN: u16 = 0x8100;
    pub const IPV6: u16 = 0x86dd;
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Self = Self([0xff; 6]);

    /// True for a group address, which includes broadcast.
    pub const fn is_multicast(self) -> bool {
        self.0[0] & 1 != 0
    }

    /// Where packets to an IPv6 multicast address go (RFC 2464, section 7).
    pub const fn group(to: Ipv6Addr) -> Self {
        let [.., a, b, c, d] = to.octets();
        Self([0x33, 0x33, a, b, c, d])
    }

    /// The link-local address that follows from this one (RFC 4291, appendix A).
    pub const fn link_local(self) -> Ipv6Addr {
        let [a, b, c, d, e, f] = self.0;
        Ipv6Addr::from_octets([
            0xfe,
            0x80,
            0,
            0,
            0,
            0,
            0,
            0,
            a ^ 2,
            b,
            c,
            0xff,
            0xfe,
            d,
            e,
            f,
        ])
    }

    /// True for an address that one station can have.
    pub fn is_unicast(self) -> bool {
        !self.is_multicast() && self.0 != [0; 6]
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A received frame.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    pub dst: Mac,
    pub src: Mac,
    /// Tag control information, if the frame is tagged. The VLAN number is the
    /// low 12 bits.
    pub tag: Option<u16>,
    /// Type of the payload, behind the tag if there is one.
    pub ethertype: u16,
    /// May include padding.
    pub payload: &'a [u8],
}

impl<'a> Frame<'a> {
    #[inline]
    pub fn parse(frame: &'a [u8]) -> Option<Self> {
        let (h, payload) = frame.split_first_chunk::<HEADER_LEN>()?;
        let mut f = Self {
            dst: Mac([h[0], h[1], h[2], h[3], h[4], h[5]]),
            src: Mac([h[6], h[7], h[8], h[9], h[10], h[11]]),
            tag: None,
            ethertype: u16::from_be_bytes([h[12], h[13]]),
            payload,
        };
        if f.ethertype == ethertype::VLAN {
            let (t, payload) = payload.split_first_chunk::<TAG_LEN>()?;
            f.tag = Some(u16::from_be_bytes([t[0], t[1]]));
            f.ethertype = u16::from_be_bytes([t[2], t[3]]);
            f.payload = payload;
        }
        Some(f)
    }
}

/// Whether a frame has a tag with a priority but no VLAN (IEEE 802.1Q: number 0). To its
/// receiver it is as good as a frame without a tag.
#[inline]
pub fn has_priority_only(frame: &[u8]) -> bool {
    let [t0, t1] = ethertype::VLAN.to_be_bytes();
    matches!(frame.get(12..16), Some(&[a, b, c, d]) if a == t0 && b == t1 && c & 0xf == 0 && d == 0)
}

/// Writes an untagged header at the start of `frame`. Returns its length.
#[inline]
pub fn write(frame: &mut [u8], dst: Mac, src: Mac, ethertype: u16) -> Option<usize> {
    let h = frame.first_chunk_mut::<HEADER_LEN>()?;
    let ([d, s], t) = h.split_first_chunk_mut::<12>().and_then(|(macs, t)| {
        let (macs, _) = macs.as_chunks_mut::<6>();
        Some((macs.first_chunk_mut::<2>()?, t))
    })?;
    *d = dst.0;
    *s = src.0;
    t.copy_from_slice(&ethertype.to_be_bytes());
    Some(HEADER_LEN)
}

/// Removes the tag. The frame then starts [`TAG_LEN`] bytes later; the result
/// is that shorter frame and the tag control information.
pub fn untag(frame: &mut [u8]) -> Option<(&mut [u8], u16)> {
    let tag = Frame::parse(frame)?.tag?;
    frame.copy_within(..12, TAG_LEN);
    Some((frame.get_mut(TAG_LEN..)?, tag))
}

/// Inserts a tag. `buf` has [`TAG_LEN`] spare bytes in front of an untagged
/// frame, and holds the tagged frame afterwards.
pub fn tag(buf: &mut [u8], tci: u16) -> Option<()> {
    if buf.len() < HEADER_LEN.checked_add(TAG_LEN)? {
        return None;
    }
    buf.copy_within(TAG_LEN..16, 0);
    let [t0, t1] = ethertype::VLAN.to_be_bytes();
    let [c0, c1] = tci.to_be_bytes();
    buf.get_mut(12..16)?.copy_from_slice(&[t0, t1, c0, c1]);
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Mac = Mac([2, 0, 0, 0, 0, 1]);
    const B: Mac = Mac([2, 0, 0, 0, 0, 2]);

    #[test]
    fn write_tag_untag() {
        let mut buf = [0u8; 24];
        write(&mut buf[4..], A, B, ethertype::IPV4).unwrap();
        buf[18..].copy_from_slice(b"hello!");
        let plain = buf[4..].to_vec();
        let f = Frame::parse(&buf[4..]).unwrap();
        assert_eq!((f.dst, f.src, f.tag), (A, B, None));
        assert_eq!((f.ethertype, f.payload), (ethertype::IPV4, &b"hello!"[..]));

        tag(&mut buf, 0x2005).unwrap();
        let f = Frame::parse(&buf).unwrap();
        assert_eq!((f.dst, f.src, f.tag), (A, B, Some(0x2005)));
        assert_eq!((f.ethertype, f.payload), (ethertype::IPV4, &b"hello!"[..]));

        assert!(!has_priority_only(&buf) && !has_priority_only(&buf[4..]));
        buf[14..16].copy_from_slice(&[0xe0, 0]);
        assert!(has_priority_only(&buf));
        buf[14..16].copy_from_slice(&[0x20, 5]);

        let (frame, tci) = untag(&mut buf).unwrap();
        assert_eq!((&*frame, tci), (&plain[..], 0x2005));
        assert!(untag(frame).is_none());
    }

    #[test]
    fn short_frames() {
        let mut buf = [0u8; 18];
        buf[12] = 0x81;
        for len in 0..18 {
            assert!(Frame::parse(&buf[..len]).is_none(), "{len}");
            assert!(!has_priority_only(&buf[..len.min(15)]));
            assert!(tag(&mut buf[..len], 1).is_none());
        }
        assert!(Frame::parse(&buf).is_some());
        assert!(write(&mut buf[..13], A, B, 0).is_none());
    }

    #[test]
    fn mac_kinds() {
        assert!(Mac::BROADCAST.is_multicast());
        assert!(A.is_unicast());
        assert!(!Mac([0; 6]).is_unicast());
        assert_eq!(A.to_string(), "02:00:00:00:00:01");
    }
}
