//! ARP for IPv4 over Ethernet (RFC 826).

use crate::Mac;
use crate::eth::{self, ethertype};
use core::net::Ipv4Addr;

pub const LEN: usize = 28;

/// Hardware type Ethernet, protocol type IPv4, and their address lengths.
const PREFIX: [u8; 6] = [0, 1, 8, 0, 6, 4];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Request,
    Reply,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Arp {
    pub op: Op,
    pub sender_mac: Mac,
    pub sender: Ipv4Addr,
    pub target_mac: Mac,
    pub target: Ipv4Addr,
}

impl Arp {
    pub fn parse(payload: &[u8]) -> Option<Self> {
        let b = payload.first_chunk::<LEN>()?;
        if *b.first_chunk::<6>()? != PREFIX {
            return None;
        }
        Some(Self {
            op: match [b[6], b[7]] {
                [0, 1] => Op::Request,
                [0, 2] => Op::Reply,
                _ => return None,
            },
            sender_mac: Mac([b[8], b[9], b[10], b[11], b[12], b[13]]),
            sender: Ipv4Addr::new(b[14], b[15], b[16], b[17]),
            target_mac: Mac([b[18], b[19], b[20], b[21], b[22], b[23]]),
            target: Ipv4Addr::new(b[24], b[25], b[26], b[27]),
        })
    }

    /// Writes a whole frame from `sender_mac` to `dst`. Returns its length.
    pub fn write_frame(&self, frame: &mut [u8], dst: Mac) -> Option<usize> {
        let start = eth::write(frame, dst, self.sender_mac, ethertype::ARP)?;
        let end = start.checked_add(LEN)?;
        let mut out = frame.get_mut(start..end)?;
        let op = match self.op {
            Op::Request => [0, 1],
            Op::Reply => [0, 2],
        };
        for part in [
            &PREFIX[..],
            &op,
            &self.sender_mac.0,
            &self.sender.octets(),
            &self.target_mac.0,
            &self.target.octets(),
        ] {
            let (to, rest) = out.split_at_mut_checked(part.len())?;
            to.copy_from_slice(part);
            out = rest;
        }
        Some(end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let arp = Arp {
            op: Op::Reply,
            sender_mac: Mac([2, 1, 2, 3, 4, 5]),
            sender: Ipv4Addr::new(192, 168, 1, 1),
            target_mac: Mac([2, 9, 8, 7, 6, 5]),
            target: Ipv4Addr::new(192, 168, 1, 77),
        };
        let mut buf = [0u8; 60];
        assert_eq!(arp.write_frame(&mut buf, arp.target_mac), Some(42));
        let f = eth::Frame::parse(&buf).unwrap();
        assert_eq!((f.ethertype, f.dst), (ethertype::ARP, arp.target_mac));
        assert_eq!(Arp::parse(f.payload), Some(arp));
        for len in 0..42 {
            assert!(arp.write_frame(&mut buf[..len], Mac::BROADCAST).is_none());
        }
        for (at, v) in [(14, 1), (16, 0x86), (18, 8), (19, 16), (21, 3)] {
            let mut bad = buf;
            bad[at] = v;
            assert_eq!(Arp::parse(&bad[14..]), None);
        }
    }
}
