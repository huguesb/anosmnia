//! Answers for the local suffix and the local reverse zone.

use crate::route::{Reverse, Reverse6};
use crate::server::Config;
use crate::wire::{
    CLASS_IN, HEADER_LEN, Question, Response, Writer, first_label, is_name, parent, qtype, rcode,
};
use core::net::{Ipv4Addr, Ipv6Addr};

/// Short, because clients come and go.
const TTL: u32 = 60;
pub(crate) const MAX_NAMES: usize = 1024;
/// Devices with an address from the pool, or a fixed one.
const MAX_IPV6: usize = MAX_NAMES + 64;

/// A name from the config. It wins over the same name claimed through DHCP.
#[derive(Clone, Copy, Debug)]
pub struct Host<'a> {
    /// One label, or empty for the suffix itself. A name with several
    /// addresses is listed several times.
    pub name: &'a str,
    pub address: Ipv4Addr,
    /// Whether it has the IPv6 address that belongs to this one, as the config says.
    pub ipv6: bool,
}

#[derive(Clone, Copy)]
struct Dynamic {
    address: Ipv4Addr,
    len: u8,
    label: [u8; 63],
}

/// Names of DHCP clients.
pub(crate) struct Names([Option<Dynamic>; MAX_NAMES], [Option<Ipv4Addr>; MAX_IPV6]);

impl Names {
    pub const fn new() -> Self {
        Self([None; MAX_NAMES], [None; MAX_IPV6])
    }

    pub fn clear(&mut self) {
        self.0 = [None; MAX_NAMES];
        self.1 = [None; MAX_IPV6];
    }

    /// Whether the device with this address has the IPv6 address that belongs to it.
    pub fn set_ipv6(&mut self, address: Ipv4Addr, has_it: bool) -> bool {
        let at = self.1.iter().position(|a| *a == Some(address));
        let slot = match (at, has_it) {
            (Some(_), true) | (None, false) => return true,
            (Some(at), false) => self.1.get_mut(at),
            (None, true) => self.1.iter_mut().find(|a| a.is_none()),
        };
        slot.map(|slot| *slot = has_it.then_some(address)).is_some()
    }

    pub fn set(&mut self, address: Ipv4Addr, name: &str) -> bool {
        let is_address = |d: &Option<Dynamic>| d.is_some_and(|d| d.address == address);
        if name.is_empty() {
            for slot in self.0.iter_mut().filter(|d| is_address(d)) {
                *slot = None;
            }
            return true;
        }
        let mut label = [0; 63];
        let valid = |c: u8| c.is_ascii_alphanumeric() || c == b'-';
        let (Some(place), Ok(len)) = (label.get_mut(..name.len()), u8::try_from(name.len())) else {
            return false;
        };
        if !name.bytes().all(valid) {
            return false;
        }
        place.copy_from_slice(name.as_bytes());
        place.make_ascii_lowercase();
        let slot = match self.0.iter().position(is_address) {
            Some(i) => self.0.get_mut(i),
            None => self.0.iter_mut().find(|d| d.is_none()),
        };
        slot.map(|slot| {
            *slot = Some(Dynamic {
                address,
                len,
                label,
            });
        })
        .is_some()
    }

    fn iter(&self) -> impl Iterator<Item = (&[u8], Ipv4Addr)> {
        self.0
            .iter()
            .flatten()
            .map(|d| (d.label.get(..d.len.into()).unwrap_or_default(), d.address))
    }
}

/// Fills in the answer to a question that was routed here.
pub(crate) fn answer(config: &Config, names: &Names, q: &Question, out: &mut Response) {
    out.set_empty(q, rcode::OK);
    if fill(config, names, q, out).is_none() {
        // Only possible with a suffix that is not a valid name.
        out.set_empty(q, rcode::SERVER_FAILURE);
    }
}

/// Answers for a name with an address of our choice. A blocked name gets one that no host
/// has. Of all other types, there is nothing.
pub(crate) fn refer_to(address: Ipv4Addr, ttl: u32, q: &Question, out: &mut Response) {
    out.set_empty(q, rcode::OK);
    if q.qtype() != qtype::A {
        return;
    }
    let mut w = Writer::new(&mut out.buf);
    w.len = out.len;
    let written = (|| {
        w.u16(POINTER | QUESTION_NAME)?;
        w.u16(qtype::A)?;
        w.u16(CLASS_IN)?;
        w.u32(ttl)?;
        w.u16(4)?;
        w.put(&address.octets())
    })();
    // There is always room for it behind the question.
    if written.is_some() {
        out.len = w.len;
        out.counts = [1, 0, 0];
    }
}

fn fill(config: &Config, names: &Names, q: &Question, out: &mut Response) -> Option<()> {
    let reverse = Reverse::parse(q.name());
    let reverse6 = Reverse6::parse(q.name()).zip(config.network6);
    let apex = match &reverse {
        _ if let Some((r, network)) = &reverse6 => {
            let mut zone = q.name();
            while Reverse6::parse(zone).is_none_or(|z| z.extra) {
                zone = parent(zone)?;
            }
            for _ in network.zone_digits()..r.digits {
                zone = parent(zone)?;
            }
            zone
        }
        Some(r) => {
            let mut zone = q.name();
            while Reverse::parse(zone).is_none_or(|z| z.extra) {
                zone = parent(zone)?;
            }
            for _ in config.network.zone_octets()..r.octets {
                zone = parent(zone)?;
            }
            zone
        }
        None => {
            let mut zone = q.name();
            while !is_name(zone, config.suffix) {
                zone = parent(zone)?;
            }
            zone
        }
    };
    let mut zone = Zone {
        // The zone is a suffix of the question, so all owner names point there.
        apex: u16::try_from(
            HEADER_LEN
                .checked_add(q.name().len())?
                .checked_sub(apex.len())?,
        )
        .ok()?,
        answers: 0,
        w: Writer::new(&mut out.buf),
    };
    zone.w.len = out.len;
    let wants = |kind| q.qtype() == kind || q.qtype() == qtype::ANY;
    let is_apex = apex.len() == q.name().len();
    if is_apex && wants(qtype::SOA) {
        zone.soa()?;
        zone.answers = 1;
    }
    if is_apex && wants(qtype::NS) {
        zone.record(QUESTION_NAME, qtype::NS, |w| suffix(w, config))?;
    }

    let found = match &reverse {
        _ if let Some((r, _)) = &reverse6 => {
            let name = (r.digits == 32 && !r.extra)
                .then(|| name_of6(config, names, r.address))
                .flatten();
            if let Some(name) = name
                && wants(qtype::PTR)
            {
                zone.pointer(config, name)?;
            }
            name.is_some() || (r.digits < 32 && !r.extra)
        }
        Some(r) => {
            let name = (r.octets == 4 && !r.extra)
                .then(|| name_of(config, names, r.address))
                .flatten();
            if let Some(name) = name
                && wants(qtype::PTR)
            {
                zone.pointer(config, name)?;
            }
            // A partial address is the parent of names that may exist.
            name.is_some() || (r.octets < 4 && !r.extra)
        }
        None => {
            let label = match first_label(q.name()) {
                _ if is_apex => Some(&b""[..]),
                Some(label) if is_name(parent(q.name())?, config.suffix) => Some(label),
                _ => None,
            };
            let mut found = is_apex;
            for address in label
                .into_iter()
                .flat_map(|l| addresses_of(config, names, l))
            {
                found = true;
                if wants(qtype::A) {
                    // Stop when full: some addresses are better than none.
                    let sent = zone.record(QUESTION_NAME, qtype::A, |w| w.put(&address.octets()));
                    if sent.is_none() {
                        break;
                    }
                }
                if wants(qtype::AAAA)
                    && let Some(address) = address6(config, names, address)
                {
                    let put = |w: &mut Writer| w.put(&address.octets());
                    if zone.record(QUESTION_NAME, qtype::AAAA, put).is_none() {
                        break;
                    }
                }
            }
            found
        }
    };

    let mut counts = [zone.answers, 0, 0];
    if zone.answers == 0 {
        zone.soa()?;
        counts = [0, 1, 0];
    }
    out.len = zone.w.len;
    out.counts = counts;
    out.authoritative = true;
    out.rcode = if found { rcode::OK } else { rcode::NAME_ERROR };
    Some(())
}

/// Addresses of a host. The config wins: DHCP names are only considered if it
/// does not have the name.
fn addresses_of<'n>(
    config: &'n Config,
    names: &'n Names,
    label: &'n [u8],
) -> impl Iterator<Item = Ipv4Addr> + 'n {
    let mut fixed = config
        .hosts
        .iter()
        .filter(|h| h.name.as_bytes().eq_ignore_ascii_case(label))
        .map(|h| h.address)
        .peekable();
    let dynamic = if fixed.peek().is_none() {
        names.iter().find(|(name, _)| *name == label)
    } else {
        None
    };
    fixed.chain(dynamic.map(|(_, address)| address))
}

/// The name of an address, provided the name leads back to it.
fn name_of<'n>(config: &'n Config, names: &'n Names, address: Ipv4Addr) -> Option<&'n [u8]> {
    if let Some(host) = config.hosts.iter().find(|h| h.address == address) {
        return Some(host.name.as_bytes());
    }
    let (name, _) = names.iter().find(|(_, a)| *a == address)?;
    addresses_of(config, names, name)
        .any(|a| a == address)
        .then_some(name)
}

/// The IPv6 address that belongs to an IPv4 address, if the device has it.
fn address6(config: &Config, names: &Names, address: Ipv4Addr) -> Option<Ipv6Addr> {
    let network = config.network6?;
    let mut fixed = config.hosts.iter();
    let has_it = names.1.contains(&Some(address)) || fixed.any(|h| h.ipv6 && h.address == address);
    let bits = network.address.to_bits() | u128::from(address.to_bits());
    (has_it && config.network.contains(address)).then_some(Ipv6Addr::from_bits(bits))
}

/// The same as [`name_of`] for an IPv6 address.
fn name_of6<'n>(config: &'n Config, names: &'n Names, address: Ipv6Addr) -> Option<&'n [u8]> {
    let ipv4 = Ipv4Addr::from_bits(address.to_bits() as u32);
    let same = address6(config, names, ipv4) == Some(address);
    same.then(|| name_of(config, names, ipv4)).flatten()
}

fn suffix(w: &mut Writer, config: &Config) -> Option<()> {
    w.name(config.suffix)?;
    w.u8(0)
}

/// Compression pointer flag, and the position of the question's name.
const POINTER: u16 = 0xc000;
const QUESTION_NAME: u16 = HEADER_LEN as u16;

struct Zone<'b> {
    apex: u16,
    answers: u16,
    w: Writer<'b>,
}

impl Zone<'_> {
    /// Says that the address in question has this name.
    fn pointer(&mut self, config: &Config, name: &[u8]) -> Option<()> {
        self.record(QUESTION_NAME, qtype::PTR, |w| {
            if !name.is_empty() {
                w.label(name)?;
            }
            suffix(w, config)
        })
    }

    fn record(
        &mut self,
        owner: u16,
        kind: u16,
        data: impl FnOnce(&mut Writer) -> Option<()>,
    ) -> Option<()> {
        let start = self.w.len;
        let done = self.write(owner, kind, data);
        match done {
            Some(()) => self.answers = self.answers.checked_add(1)?,
            None => self.w.len = start,
        }
        done
    }

    fn write(
        &mut self,
        owner: u16,
        kind: u16,
        data: impl FnOnce(&mut Writer) -> Option<()>,
    ) -> Option<()> {
        self.w.u16(POINTER | owner)?;
        self.w.u16(kind)?;
        self.w.u16(CLASS_IN)?;
        self.w.u32(TTL)?;
        let len_at = self.w.len;
        self.w.u16(0)?;
        let start = self.w.len;
        data(&mut self.w)?;
        let len = u16::try_from(self.w.len.checked_sub(start)?).ok()?;
        self.w.set_u16(len_at, len)
    }

    /// The zone's SOA record. It is only there to say how long a negative
    /// answer lasts; nobody transfers this zone.
    fn soa(&mut self) -> Option<()> {
        let apex = POINTER | self.apex;
        self.write(self.apex, qtype::SOA, |w| {
            w.u16(apex)?;
            w.label(b"hostmaster")?;
            w.u16(apex)?;
            for v in [1, 3600, 600, 86_400, TTL] {
                w.u32(v)?;
            }
            Some(())
        })
    }
}
