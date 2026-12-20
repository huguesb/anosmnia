//! Answers for the local suffix and the local reverse zone.

use crate::route::Reverse;
use crate::server::Config;
use crate::wire::{
    CLASS_IN, HEADER_LEN, Question, Response, Writer, first_label, is_name, parent, qtype, rcode,
};
use core::net::Ipv4Addr;

/// Short, because clients come and go.
const TTL: u32 = 60;
pub(crate) const MAX_NAMES: usize = 1024;

/// A name from the config. It wins over the same name claimed through DHCP.
#[derive(Clone, Copy, Debug)]
pub struct Host<'a> {
    /// One label, or empty for the suffix itself. A name with several
    /// addresses is listed several times.
    pub name: &'a str,
    pub address: Ipv4Addr,
}

#[derive(Clone, Copy)]
struct Dynamic {
    address: Ipv4Addr,
    len: u8,
    label: [u8; 63],
}

/// Names of DHCP clients.
pub(crate) struct Names([Option<Dynamic>; MAX_NAMES]);

impl Names {
    pub const fn new() -> Self {
        Self([None; MAX_NAMES])
    }

    pub fn clear(&mut self) {
        self.0 = [None; MAX_NAMES];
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

/// How long clients keep the answer for a blocked name. It ends soon after somebody has
/// allowed the name.
const BLOCKED_TTL: u32 = 30;

/// Answers for a blocked name. It has an address, but no host has that. Of all other
/// types, there is nothing.
pub(crate) fn refer_to_nobody(q: &Question, out: &mut Response) {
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
        w.u32(BLOCKED_TTL)?;
        w.u16(4)?;
        w.put(&lists::DEAD_END.octets())
    })();
    // There is always room for it behind the question.
    if written.is_some() {
        out.len = w.len;
        out.counts = [1, 0, 0];
    }
}

fn fill(config: &Config, names: &Names, q: &Question, out: &mut Response) -> Option<()> {
    let reverse = Reverse::parse(q.name());
    let apex = match &reverse {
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
        Some(r) => {
            let name = (r.octets == 4 && !r.extra)
                .then(|| name_of(config, names, r.address))
                .flatten();
            if let Some(name) = name
                && wants(qtype::PTR)
            {
                zone.record(QUESTION_NAME, qtype::PTR, |w| {
                    if !name.is_empty() {
                        w.label(name)?;
                    }
                    suffix(w, config)
                })?;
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
