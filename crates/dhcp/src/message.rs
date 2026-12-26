//! Message layout (RFC 2131 section 2) and options (RFC 2132).

use crate::HwAddr;
use core::net::Ipv4Addr;

/// Size of the buffer that messages are built in, and the size every DHCP
/// implementation must accept.
pub const MAX_MESSAGE: usize = 576;

/// Older relays and servers drop anything shorter than a BOOTP message.
const MIN_MESSAGE: usize = 300;
const OPTIONS_AT: usize = 240;
const COOKIE: [u8; 4] = [99, 130, 83, 99];
const ETHERNET: [u8; 2] = [1, 6];
const BROADCAST_FLAG: u16 = 0x8000;

pub(crate) const SUBNET_MASK: u8 = 1;
pub(crate) const ROUTER: u8 = 3;
pub(crate) const DNS_SERVER: u8 = 6;
pub(crate) const HOST_NAME: u8 = 12;
pub(crate) const DOMAIN_NAME: u8 = 15;
pub(crate) const INTERFACE_MTU: u8 = 26;
pub(crate) const NTP_SERVERS: u8 = 42;
pub(crate) const REQUESTED_ADDRESS: u8 = 50;
pub(crate) const LEASE_TIME: u8 = 51;
const OVERLOAD: u8 = 52;
const MESSAGE_TYPE: u8 = 53;
pub(crate) const SERVER_ID: u8 = 54;
pub(crate) const PARAMETER_LIST: u8 = 55;
pub(crate) const RENEWAL_TIME: u8 = 58;
pub(crate) const REBINDING_TIME: u8 = 59;
pub(crate) const CLIENT_FQDN: u8 = 81;
pub(crate) const ROUTES: u8 = 121;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Discover = 1,
    Offer,
    Request,
    Decline,
    Ack,
    Nak,
    Release,
    Inform,
}

impl Kind {
    fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Discover,
            2 => Self::Offer,
            3 => Self::Request,
            4 => Self::Decline,
            5 => Self::Ack,
            6 => Self::Nak,
            7 => Self::Release,
            8 => Self::Inform,
            _ => return None,
        })
    }
}

/// The fixed fields we use. The others are zero in what we send and ignored
/// in what we receive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub reply: bool,
    pub xid: u32,
    pub secs: u16,
    pub broadcast: bool,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub hwaddr: HwAddr,
}

pub(crate) struct Message<'a> {
    pub header: Header,
    pub kind: Kind,
    /// Options, then the boot file and server name fields if they hold more.
    areas: [&'a [u8]; 3],
}

fn array<const N: usize>(b: &[u8], at: usize) -> Option<[u8; N]> {
    b.get(at..)?.first_chunk().copied()
}

fn find(mut area: &[u8], code: u8) -> Option<&[u8]> {
    loop {
        let (&found, rest) = area.split_first()?;
        match found {
            0 => area = rest,
            255 => return None,
            _ => {
                let (&len, rest) = rest.split_first()?;
                let (value, rest) = rest.split_at_checked(len.into())?;
                if found == code {
                    return Some(value);
                }
                area = rest;
            }
        }
    }
}

impl<'a> Message<'a> {
    /// `None` for anything but a well-formed DHCP message about an Ethernet
    /// client.
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        let address = |at| array::<4>(b, at).map(Ipv4Addr::from);
        let reply = match b.first()? {
            1 => false,
            2 => true,
            _ => return None,
        };
        if array(b, 1)? != ETHERNET || array(b, 236)? != COOKIE {
            return None;
        }
        let options = b.get(OPTIONS_AT..)?;
        let overload = match find(options, OVERLOAD) {
            Some(&[v]) => v,
            _ => 0,
        };
        let extra = |bit, range| {
            if overload & bit != 0 {
                b.get(range).unwrap_or_default()
            } else {
                &[][..]
            }
        };
        let &[kind] = find(options, MESSAGE_TYPE)? else {
            return None;
        };
        Some(Self {
            header: Header {
                reply,
                xid: u32::from_be_bytes(array(b, 4)?),
                secs: u16::from_be_bytes(array(b, 8)?),
                broadcast: u16::from_be_bytes(array(b, 10)?) & BROADCAST_FLAG != 0,
                ciaddr: address(12)?,
                yiaddr: address(16)?,
                giaddr: address(24)?,
                hwaddr: array(b, 28)?,
            },
            kind: Kind::from_byte(kind)?,
            areas: [options, extra(1, 108..236), extra(2, 44..108)],
        })
    }

    pub fn option(&self, code: u8) -> Option<&'a [u8]> {
        self.areas.iter().find_map(|area| find(area, code))
    }

    /// The first address in an option.
    pub fn address(&self, code: u8) -> Option<Ipv4Addr> {
        array::<4>(self.option(code)?, 0).map(Ipv4Addr::from)
    }

    pub fn seconds(&self, code: u8) -> Option<u32> {
        Some(u32::from_be_bytes(self.option(code)?.try_into().ok()?))
    }
}

/// Writes a message. After an option that does not fit, `finish` yields `None`.
pub(crate) struct Builder<'b> {
    buf: &'b mut [u8; MAX_MESSAGE],
    len: Option<usize>,
}

impl<'b> Builder<'b> {
    pub fn new(buf: &'b mut [u8; MAX_MESSAGE], header: &Header, kind: Kind) -> Self {
        buf.fill(0);
        let op = if header.reply { 2 } else { 1 };
        let flags = if header.broadcast { BROADCAST_FLAG } else { 0 };
        let mut b = Self { buf, len: Some(0) };
        b.put(&[op]);
        b.put(&ETHERNET);
        b.put(&[0]);
        b.put(&header.xid.to_be_bytes());
        b.put(&header.secs.to_be_bytes());
        b.put(&flags.to_be_bytes());
        b.put(&header.ciaddr.octets());
        b.put(&header.yiaddr.octets());
        b.put(&[0; 4]);
        b.put(&header.giaddr.octets());
        b.put(&header.hwaddr);
        b.len = Some(236);
        b.put(&COOKIE);
        b.option(MESSAGE_TYPE, &[kind as u8]);
        b
    }

    fn put(&mut self, bytes: &[u8]) {
        self.len = self.len.and_then(|at| {
            let end = at.checked_add(bytes.len())?;
            self.buf.get_mut(at..end)?.copy_from_slice(bytes);
            Some(end)
        });
    }

    pub fn option(&mut self, code: u8, value: &[u8]) {
        match u8::try_from(value.len()) {
            Ok(len) => {
                self.put(&[code, len]);
                self.put(value);
            }
            Err(_) => self.len = None,
        }
    }

    pub fn address(&mut self, code: u8, value: Ipv4Addr) {
        self.option(code, &value.octets());
    }

    pub fn finish(mut self) -> Option<usize> {
        self.put(&[255]);
        Some(self.len?.max(MIN_MESSAGE))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        Header {
            reply: true,
            xid: 0x0102_0304,
            secs: 7,
            broadcast: true,
            ciaddr: Ipv4Addr::new(10, 0, 0, 1),
            yiaddr: Ipv4Addr::new(10, 0, 0, 2),
            giaddr: Ipv4Addr::new(10, 0, 0, 3),
            hwaddr: [2, 0, 0, 0, 0, 9],
        }
    }

    #[test]
    fn round_trip() {
        let mut buf = [0xaa; MAX_MESSAGE];
        let mut b = Builder::new(&mut buf, &header(), Kind::Ack);
        b.address(ROUTER, Ipv4Addr::new(10, 0, 0, 254));
        b.option(LEASE_TIME, &3600u32.to_be_bytes());
        let len = b.finish().unwrap();
        assert_eq!(len, MIN_MESSAGE);
        let m = Message::parse(&buf[..len]).unwrap();
        assert_eq!(m.header, header());
        assert_eq!(m.kind, Kind::Ack);
        assert_eq!(m.address(ROUTER), Some(Ipv4Addr::new(10, 0, 0, 254)));
        assert_eq!(m.seconds(LEASE_TIME), Some(3600));
        assert_eq!(m.option(DNS_SERVER), None);
    }

    #[test]
    fn options_that_do_not_fit_are_an_error() {
        let mut buf = [0; MAX_MESSAGE];
        let mut b = Builder::new(&mut buf, &header(), Kind::Ack);
        b.option(DOMAIN_NAME, &[b'a'; 255]);
        b.option(DOMAIN_NAME, &[b'a'; 255]);
        assert_eq!(b.finish(), None);
        let mut b = Builder::new(&mut buf, &header(), Kind::Ack);
        b.option(DOMAIN_NAME, &[b'a'; 256]);
        assert_eq!(b.finish(), None);
    }

    #[test]
    fn reads_overloaded_fields() {
        let mut buf = [0; MAX_MESSAGE];
        let mut b = Builder::new(&mut buf, &header(), Kind::Offer);
        b.option(OVERLOAD, &[3]);
        let len = b.finish().unwrap();
        buf[108..115].copy_from_slice(&[ROUTER, 4, 1, 2, 3, 4, 255]);
        buf[44..51].copy_from_slice(&[SERVER_ID, 4, 5, 6, 7, 8, 255]);
        let m = Message::parse(&buf[..len]).unwrap();
        assert_eq!(m.address(ROUTER), Some(Ipv4Addr::new(1, 2, 3, 4)));
        assert_eq!(m.address(SERVER_ID), Some(Ipv4Addr::new(5, 6, 7, 8)));
    }
}
