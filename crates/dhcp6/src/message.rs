//! The form of DHCPv6 messages.

use crate::HwAddr;
use core::net::Ipv6Addr;
use heapless::Vec;

pub mod kind {
    pub const SOLICIT: u8 = 1;
    pub const ADVERTISE: u8 = 2;
    pub const REQUEST: u8 = 3;
    pub const CONFIRM: u8 = 4;
    pub const RENEW: u8 = 5;
    pub const REBIND: u8 = 6;
    pub const REPLY: u8 = 7;
    pub const RELEASE: u8 = 8;
    pub const DECLINE: u8 = 9;
    pub const INFORMATION_REQUEST: u8 = 11;
}

pub mod option {
    pub const CLIENT_ID: u16 = 1;
    pub const SERVER_ID: u16 = 2;
    pub const IA_NA: u16 = 3;
    pub const IA_ADDRESS: u16 = 5;
    pub const REQUESTED: u16 = 6;
    pub const ELAPSED: u16 = 8;
    pub const STATUS: u16 = 13;
    pub const RAPID_COMMIT: u16 = 14;
    pub const IA_PD: u16 = 25;
    pub const IA_PREFIX: u16 = 26;
    pub const SOLICIT_MAX_RT: u16 = 82;
}

pub mod status {
    pub const SUCCESS: u16 = 0;
    pub const NO_ADDRESSES: u16 = 2;
    pub const NOT_ON_LINK: u16 = 4;
    pub const NO_PREFIX: u16 = 6;
}

/// How a client or a server is told from others, at most 130 bytes.
pub type Duid = Vec<u8, 130>;

/// The one that follows from an Ethernet address (RFC 8415, section 11.4). It stays the same
/// without being stored.
pub fn duid(mac: HwAddr) -> Duid {
    let [a, b, c, d, e, f] = mac;
    // It fits.
    Vec::from_slice(&[0, 3, 0, 1, a, b, c, d, e, f]).unwrap_or_default()
}

/// The options in a message or in another option. `None` stands for a malformed rest.
#[derive(Clone, Copy, Debug)]
pub struct Options<'a>(&'a [u8]);

impl<'a> Iterator for Options<'a> {
    type Item = Option<(u16, &'a [u8])>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.0.is_empty() {
            return None;
        }
        let rest = core::mem::take(&mut self.0);
        let mut read = || {
            let (&[c0, c1, l0, l1], rest) = rest.split_first_chunk::<4>()?;
            let len = usize::from(u16::from_be_bytes([l0, l1]));
            let (data, rest) = rest.split_at_checked(len)?;
            self.0 = rest;
            Some((u16::from_be_bytes([c0, c1]), data))
        };
        Some(read())
    }
}

impl<'a> Options<'a> {
    /// Those in `bytes`, if all are well formed.
    pub fn read(bytes: &'a [u8]) -> Option<Self> {
        let malformed = Self(bytes).any(|o| o.is_none());
        (!malformed).then_some(Self(bytes))
    }

    pub fn with(self, code: u16) -> impl Iterator<Item = &'a [u8]> {
        self.flatten().filter(move |o| o.0 == code).map(|o| o.1)
    }

    pub fn find(self, code: u16) -> Option<&'a [u8]> {
        self.with(code).next()
    }

    /// An error in the status option, if there is one.
    pub fn error(self) -> Option<u16> {
        let code = *self.find(option::STATUS)?.first_chunk::<2>()?;
        Some(u16::from_be_bytes(code)).filter(|s| *s != status::SUCCESS)
    }
}

pub struct Message<'a> {
    pub kind: u8,
    pub transaction: [u8; 3],
    pub options: Options<'a>,
}

impl<'a> Message<'a> {
    pub fn parse(bytes: &'a [u8]) -> Option<Self> {
        let (&[kind, a, b, c], rest) = bytes.split_first_chunk::<4>()?;
        Some(Self {
            kind,
            transaction: [a, b, c],
            options: Options::read(rest)?,
        })
    }
}

/// An association of addresses (IA_NA) or networks (IA_PD).
pub struct Association<'a> {
    pub id: [u8; 4],
    /// After so many seconds the client should ask the same server for more time.
    pub renew: u32,
    /// And after these, any.
    pub rebind: u32,
    pub options: Options<'a>,
}

impl<'a> Association<'a> {
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        let (&id, rest) = data.split_first_chunk::<4>()?;
        let (&renew, rest) = rest.split_first_chunk::<4>()?;
        let (&rebind, rest) = rest.split_first_chunk::<4>()?;
        Some(Self {
            id,
            renew: u32::from_be_bytes(renew),
            rebind: u32::from_be_bytes(rebind),
            options: Options::read(rest)?,
        })
    }

    /// The addresses in an IA_NA.
    pub fn addresses(&self) -> impl Iterator<Item = Ipv6Addr> {
        let all = self.options.with(option::IA_ADDRESS);
        all.filter_map(|a| Some(Ipv6Addr::from(*a.first_chunk::<16>()?)))
    }
}

/// Writes a message. After something did not fit, there is none.
pub struct Writer<'b> {
    out: &'b mut [u8],
    len: Option<usize>,
}

impl<'b> Writer<'b> {
    pub fn new(out: &'b mut [u8], kind: u8, [a, b, c]: [u8; 3]) -> Self {
        let mut w = Self { out, len: Some(0) };
        w.put(&[kind, a, b, c]);
        w
    }

    pub fn put(&mut self, bytes: &[u8]) {
        self.len = self.len.and_then(|at| {
            let end = at.checked_add(bytes.len())?;
            self.out.get_mut(at..end)?.copy_from_slice(bytes);
            Some(end)
        });
    }

    pub fn option(&mut self, code: u16, data: &[u8]) {
        self.nested(code, |w| w.put(data));
    }

    /// An option whose content is written by `inner`.
    pub fn nested(&mut self, code: u16, inner: impl FnOnce(&mut Self)) {
        self.put(&code.to_be_bytes());
        let at = self.len;
        self.put(&[0, 0]);
        let start = self.len;
        inner(self);
        let written = self.len.zip(start).zip(at);
        self.len = written.and_then(|((end, start), at)| {
            let len = u16::try_from(end.checked_sub(start)?).ok()?;
            let place = self.out.get_mut(at..)?.first_chunk_mut::<2>()?;
            *place = len.to_be_bytes();
            Some(end)
        });
    }

    pub fn status(&mut self, code: u16) {
        self.option(option::STATUS, &code.to_be_bytes());
    }

    pub fn finish(self) -> Option<usize> {
        self.len
    }
}
