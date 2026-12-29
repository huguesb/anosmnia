//! Message layout (RFC 1035 section 4, RFC 6891).
//!
//! Names in records are skipped, never expanded, so compression pointers are
//! not followed at all. The one name we interpret is that of the question,
//! which is first in the message and has nothing to point to.

use crate::route::{Network6, is_private};

/// Largest message handled, without our own OPT record. Longer answers, which
/// can only arrive over TCP, are treated as a failure of the server.
pub const MAX_MESSAGE: usize = 4096;
/// Largest UDP message we ask for and send, which avoids fragmentation.
pub(crate) const UDP_SIZE: u16 = 1232;
pub(crate) const HEADER_LEN: usize = 12;
pub(crate) const OPT_LEN: usize = 11;
/// Room for any message with an OPT record added.
pub(crate) const BUFFER_LEN: usize = MAX_MESSAGE + OPT_LEN;

const MAX_NAME: usize = 255;

pub(crate) mod qtype {
    pub const A: u16 = 1;
    pub const NS: u16 = 2;
    pub const SOA: u16 = 6;
    pub const PTR: u16 = 12;
    pub const OPT: u16 = 41;
    pub const DS: u16 = 43;
    pub const AAAA: u16 = 28;
    pub const DNSKEY: u16 = 48;
    pub const SVCB: u16 = 64;
    pub const HTTPS: u16 = 65;
    pub const ANY: u16 = 255;
}
pub(crate) const CLASS_IN: u16 = 1;

/// Flag bits of the second header word.
pub(crate) mod flag {
    pub const RESPONSE: u16 = 0x8000;
    pub const OPCODE: u16 = 0x7800;
    pub const AUTHORITATIVE: u16 = 0x0400;
    pub const TRUNCATED: u16 = 0x0200;
    pub const RECURSION_DESIRED: u16 = 0x0100;
    pub const RECURSION_AVAILABLE: u16 = 0x0080;
    pub const CHECKING_DISABLED: u16 = 0x0010;
}
/// The DNSSEC OK bit in an OPT record.
const DNSSEC_OK: u16 = 0x8000;

pub(crate) mod rcode {
    pub const OK: u16 = 0;
    pub const FORMAT_ERROR: u16 = 1;
    pub const SERVER_FAILURE: u16 = 2;
    pub const NAME_ERROR: u16 = 3;
    pub const NOT_IMPLEMENTED: u16 = 4;
    pub const REFUSED: u16 = 5;
    pub const BAD_VERSION: u16 = 16;
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*b.get(at..)?.first_chunk()?))
}

pub(crate) fn set_u16(b: &mut [u8], at: usize, v: u16) -> Option<()> {
    *b.get_mut(at..)?.first_chunk_mut()? = v.to_be_bytes();
    Some(())
}

pub(crate) fn set_u32(b: &mut [u8], at: usize, v: u32) -> Option<()> {
    *b.get_mut(at..)?.first_chunk_mut()? = v.to_be_bytes();
    Some(())
}

/// The name after its first label; `None` for the root.
pub(crate) fn parent(name: &[u8]) -> Option<&[u8]> {
    let (&len, rest) = name.split_first()?;
    if len == 0 {
        return None;
    }
    rest.get(len.into()..)
}

/// The first label; `None` for the root.
pub(crate) fn first_label(name: &[u8]) -> Option<&[u8]> {
    let (&len, rest) = name.split_first()?;
    rest.get(..len.into()).filter(|l| !l.is_empty())
}

/// Compares a lower-case wire name with a dotted one, ignoring case. An empty
/// dotted name matches nothing.
pub(crate) fn is_name(name: &[u8], dotted: &str) -> bool {
    let mut rest = name;
    for want in dotted.split('.') {
        match (first_label(rest), parent(rest)) {
            (Some(label), Some(next)) if label.eq_ignore_ascii_case(want.as_bytes()) => rest = next,
            _ => return false,
        }
    }
    first_label(rest).is_none()
}

/// Which letters of a question were in upper case. Some resolvers vary the
/// case and check that it comes back.
#[derive(Clone, Copy)]
pub(crate) struct Case([u8; 32]);

impl Case {
    pub const LOWER: Self = Self([0; 32]);

    fn take(name: &mut [u8]) -> Self {
        let mut case = Self::LOWER;
        for (bits, eight) in case.0.iter_mut().zip(name.chunks_mut(8)) {
            for (i, c) in (0u32..).zip(eight) {
                if c.is_ascii_uppercase() {
                    *bits |= 1u8.checked_shl(i).unwrap_or(0);
                    c.make_ascii_lowercase();
                }
            }
        }
        case
    }

    /// Applies the case to a lower-case name of the same length.
    fn apply(&self, name: &mut [u8]) {
        for (bits, eight) in self.0.iter().zip(name.chunks_mut(8)) {
            for (i, c) in (0u32..).zip(eight) {
                c.make_ascii_lowercase();
                if bits.checked_shr(i).unwrap_or(0) & 1 != 0 {
                    c.make_ascii_uppercase();
                }
            }
        }
    }
}

/// A question, with its name in lower case.
#[derive(Clone, Copy)]
pub(crate) struct Question {
    /// Name, type and class as in a message.
    bytes: [u8; MAX_NAME + 4],
    name_len: u8,
}

impl PartialEq for Question {
    fn eq(&self, other: &Self) -> bool {
        self.wire() == other.wire()
    }
}

impl Question {
    /// Reads a question at the start of `b`.
    pub fn parse(b: &[u8]) -> Option<(Self, Case)> {
        let mut len = 0usize;
        loop {
            // Zero ends the name; above 63 is a pointer or reserved.
            match *b.get(len)? {
                0 => break,
                label @ 1..64 => len = len.checked_add(usize::from(label))?.checked_add(1)?,
                _ => return None,
            }
            if len >= MAX_NAME {
                return None;
            }
        }
        let name_len = len.checked_add(1)?;
        let wire = b.get(..name_len.checked_add(4)?)?;
        let mut q = Self {
            bytes: [0; MAX_NAME + 4],
            name_len: u8::try_from(name_len).ok()?,
        };
        q.bytes.get_mut(..wire.len())?.copy_from_slice(wire);
        // Length bytes are below 64 and so not changed.
        let case = Case::take(q.bytes.get_mut(..name_len)?);
        Some((q, case))
    }

    /// A question of class IN for a dotted name; an empty one is the root.
    pub fn new(dotted: &str, qtype: u16) -> Option<Self> {
        let mut bytes = [0; MAX_NAME + 4];
        let mut w = Writer::new(&mut bytes);
        w.name(dotted)?;
        w.u8(0)?;
        let name_len = u8::try_from(w.len).ok()?;
        w.u16(qtype)?;
        w.u16(CLASS_IN)?;
        bytes.make_ascii_lowercase();
        Some(Self { bytes, name_len })
    }

    pub fn wire(&self) -> &[u8] {
        let len = usize::from(self.name_len).saturating_add(4);
        self.bytes.get(..len).unwrap_or_default()
    }

    pub fn name(&self) -> &[u8] {
        self.bytes.get(..self.name_len.into()).unwrap_or_default()
    }

    pub fn qtype(&self) -> u16 {
        u16_at(&self.bytes, self.name_len.into()).unwrap_or(0)
    }

    pub fn class(&self) -> u16 {
        let at = usize::from(self.name_len).saturating_add(2);
        u16_at(&self.bytes, at).unwrap_or(0)
    }

    /// Where the records start in a message with this question.
    pub fn end(&self) -> usize {
        self.wire().len().saturating_add(HEADER_LEN)
    }
}

/// A resource record at some place in a message.
pub(crate) struct Record {
    start: usize,
    pub kind: u16,
    class: u16,
    /// Position of the four TTL bytes.
    pub ttl_at: usize,
    pub ttl: u32,
    pub data: usize,
    pub end: usize,
}

impl Record {
    pub fn parse(msg: &[u8], start: usize) -> Option<Self> {
        let mut at = start;
        // Labels only move forward, so this ends with the message.
        let fields = loop {
            match *msg.get(at)? {
                0 => break at.checked_add(1)?,
                len @ 1..64 => at = at.checked_add(usize::from(len))?.checked_add(1)?,
                0xc0.. => break at.checked_add(2)?,
                _ => return None,
            }
        };
        let ttl_at = fields.checked_add(4)?;
        let data_len = u16_at(msg, fields.checked_add(8)?)?;
        let data = fields.checked_add(10)?;
        let end = data.checked_add(data_len.into())?;
        msg.get(data..end)?;
        Some(Self {
            start,
            kind: u16_at(msg, fields)?,
            class: u16_at(msg, fields.checked_add(2)?)?,
            ttl_at,
            // The top bit must be read as zero seconds (RFC 2181 section 8).
            ttl: Some(u32_at(msg, ttl_at)?)
                .filter(|&t| t <= i32::MAX.unsigned_abs())
                .unwrap_or(0),
            data,
            end,
        })
    }
}

/// Sets the TTL of `count` records.
pub(crate) fn set_ttls(msg: &mut [u8], mut at: usize, count: u32, ttl: u32) -> Option<()> {
    for _ in 0..count {
        let record = Record::parse(msg, at)?;
        set_u32(msg, record.ttl_at, ttl)?;
        at = record.end;
    }
    Some(())
}

/// Number of records in all sections.
pub(crate) fn record_count(msg: &[u8]) -> Option<u32> {
    [6, 8, 10]
        .iter()
        .try_fold(0u32, |n, &at| n.checked_add(u16_at(msg, at)?.into()))
}

/// What a client told us about its EDNS support.
#[derive(Clone, Copy)]
pub(crate) struct Edns {
    pub udp_size: u16,
    pub dnssec: bool,
}

pub(crate) struct Query {
    pub id: u16,
    pub flags: u16,
    pub question: Question,
    pub case: Case,
    pub edns: Option<Edns>,
    /// Set if the query cannot be processed further.
    pub error: Option<u16>,
}

pub(crate) enum BadQuery {
    /// Not a query at all. Answering could start a loop.
    Ignore,
    /// Answer with just a header.
    Reject { id: u16, flags: u16, rcode: u16 },
}

impl Query {
    pub fn parse(msg: &[u8]) -> Result<Self, BadQuery> {
        let (Some(id), Some(flags)) = (u16_at(msg, 0), u16_at(msg, 2)) else {
            return Err(BadQuery::Ignore);
        };
        if flags & flag::RESPONSE != 0 || msg.len() < HEADER_LEN {
            return Err(BadQuery::Ignore);
        }
        let reject = |rcode| BadQuery::Reject { id, flags, rcode };
        if flags & flag::OPCODE != 0 {
            return Err(reject(rcode::NOT_IMPLEMENTED));
        }
        Self::parse_body(msg, id, flags).ok_or(reject(rcode::FORMAT_ERROR))
    }

    fn parse_body(msg: &[u8], id: u16, flags: u16) -> Option<Self> {
        if u16_at(msg, 4)? != 1 {
            return None;
        }
        let (question, case) = Question::parse(msg.get(HEADER_LEN..)?)?;
        let mut query = Self {
            id,
            flags,
            question,
            case,
            edns: None,
            error: None,
        };
        let mut at = question.end();
        for _ in 0..record_count(msg)? {
            let r = Record::parse(msg, at)?;
            at = r.end;
            if r.kind == qtype::OPT {
                if query.edns.is_some() {
                    return None;
                }
                let [_, version, high, _] = *msg.get(r.ttl_at..)?.first_chunk()?;
                query.edns = Some(Edns {
                    udp_size: r.class,
                    dnssec: u16::from_be_bytes([high, 0]) & DNSSEC_OK != 0,
                });
                if version != 0 {
                    query.error = Some(rcode::BAD_VERSION);
                }
            }
        }
        Some(query)
    }
}

/// Facts about an answer from another server.
pub(crate) struct Answer {
    /// Length without the OPT record and anything after it.
    pub len: usize,
    pub rcode: u16,
    pub truncated: bool,
    /// Seconds it may be cached; zero if not at all.
    pub lifetime: u32,
    /// The first address in the answer section.
    pub address: Option<[u8; 4]>,
    /// Whether any record has an address that is not one of the internet, or of the LAN.
    pub private: bool,
}

/// Whether the data of a record has a private address, or one of the LAN's public ones.
fn has_private(kind: u16, data: &[u8], own: Option<Network6>) -> bool {
    match kind {
        qtype::A => data.try_into().is_ok_and(is_private_v4),
        qtype::AAAA => data.try_into().is_ok_and(|a| is_private_v6(a, own)),
        qtype::SVCB | qtype::HTTPS => has_private_hint(data, own).unwrap_or(false),
        _ => false,
    }
}

fn is_private_v4(address: [u8; 4]) -> bool {
    is_private(address.into())
}

fn is_private_v6(address: [u8; 16], own: Option<Network6>) -> bool {
    if own.is_some_and(|n| n.contains(address.into())) {
        return true;
    }
    let (net, v4) = address.split_at(12);
    // Mapped (RFC 4291) and translated (RFC 6052) addresses; the first also
    // stands for "::" and "::1", which are 0.0.0.0 and 0.0.0.1 here.
    let embedded = matches!(
        net,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            | [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff]
            | [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    let [a, b, ..] = address;
    // Unique local, link-local and the old site-local addresses.
    let local = a & 0xfe == 0xfc || (a == 0xfe && b & 0x80 != 0);
    local || (embedded && v4.try_into().is_ok_and(is_private_v4))
}

/// Looks at the address hints of a service record (RFC 9460 section 2.2).
fn has_private_hint(data: &[u8], own: Option<Network6>) -> Option<bool> {
    const IPV4: u16 = 4;
    const IPV6: u16 = 6;
    // After the priority comes the name of the target, never compressed.
    let mut rest = data.get(2..)?;
    while first_label(rest).is_some() {
        rest = parent(rest)?;
    }
    rest = rest.get(1..)?;
    while !rest.is_empty() {
        let (key, len) = (u16_at(rest, 0)?, u16_at(rest, 2)?);
        let (value, next) = rest.get(4..)?.split_at_checked(len.into())?;
        let found = match key {
            IPV4 => value.as_chunks().0.iter().any(|&a| is_private_v4(a)),
            IPV6 => value.as_chunks().0.iter().any(|&a| is_private_v6(a, own)),
            _ => false,
        };
        if found {
            return Some(true);
        }
        rest = next;
    }
    Some(false)
}

const MAX_LIFETIME: u32 = 86_400;
/// RFC 2308 section 5 suggests one to three hours.
const MAX_NEGATIVE_LIFETIME: u32 = 3600;

impl Answer {
    /// Checks that `msg` answers this query, and brings it into the form we
    /// store: without OPT, and with a lower-case question. `None` if it is not
    /// an answer to it or is malformed. `own` is the LAN's public network.
    pub fn parse(
        msg: &mut [u8],
        id: u16,
        question: &Question,
        own: Option<Network6>,
    ) -> Option<Self> {
        let flags = u16_at(msg, 2)?;
        let matches = u16_at(msg, 0)? == id
            && flags & flag::RESPONSE != 0
            && flags & flag::OPCODE == 0
            && u16_at(msg, 4)? == 1
            && Question::parse(msg.get(HEADER_LEN..)?)?.0 == *question;
        if !matches {
            return None;
        }
        let mut answer = Self {
            len: question.end(),
            rcode: flags & 0xf,
            truncated: flags & flag::TRUNCATED != 0,
            lifetime: 0,
            address: None,
            private: false,
        };
        msg.get_mut(HEADER_LEN..answer.len)?
            .copy_from_slice(question.wire());

        let answers = u16_at(msg, 6)?;
        let mut lifetime = MAX_LIFETIME;
        let mut negative = None;
        for (section, count_at) in [6, 8, 10].into_iter().enumerate() {
            for i in 0..u16_at(msg, count_at)? {
                let r = match Record::parse(msg, answer.len) {
                    Some(r) => r,
                    // A cut-off message may end in the middle of a record.
                    None if answer.truncated => return Some(answer),
                    None => return None,
                };
                if r.kind == qtype::OPT && section == 2 {
                    let high = *msg.get(r.ttl_at)?;
                    answer.rcode |= u16::from(high).checked_shl(4)?;
                    // It is usually last. Records after it are optional extras.
                    set_u16(msg, count_at, i)?;
                    answer.len = r.start;
                    break;
                }
                lifetime = lifetime.min(r.ttl);
                if section == 0 && r.kind == qtype::A && r.class == CLASS_IN {
                    let data = msg.get(r.data..r.end)?;
                    answer.address = answer.address.or(data.try_into().ok());
                }
                answer.private |= has_private(r.kind, msg.get(r.data..r.end)?, own);
                if section == 1 && r.kind == qtype::SOA {
                    negative = u32_at(msg, r.end.checked_sub(4)?);
                }
                answer.len = r.end;
            }
        }
        let cacheable = !answer.truncated && matches!(answer.rcode, rcode::OK | rcode::NAME_ERROR);
        // An SOA record in the authority section marks "no such name or type"
        // (RFC 2308). Without one such an answer must not be cached.
        answer.lifetime = match negative {
            _ if !cacheable => 0,
            Some(limit) => lifetime.min(limit).min(MAX_NEGATIVE_LIFETIME),
            None if answers == 0 || answer.rcode != rcode::OK => 0,
            None => lifetime,
        };
        Some(answer)
    }
}

/// Appends to a buffer. Every method yields `None` once something did not fit.
pub(crate) struct Writer<'b> {
    buf: &'b mut [u8],
    pub len: usize,
}

impl<'b> Writer<'b> {
    pub fn new(buf: &'b mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    pub fn put(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.len.checked_add(bytes.len())?;
        self.buf.get_mut(self.len..end)?.copy_from_slice(bytes);
        self.len = end;
        Some(())
    }

    pub fn u8(&mut self, v: u8) -> Option<()> {
        self.put(&[v])
    }

    pub fn u16(&mut self, v: u16) -> Option<()> {
        self.put(&v.to_be_bytes())
    }

    pub fn u32(&mut self, v: u32) -> Option<()> {
        self.put(&v.to_be_bytes())
    }

    pub fn label(&mut self, label: &[u8]) -> Option<()> {
        let len = u8::try_from(label.len())
            .ok()
            .filter(|l| (1..64).contains(l))?;
        self.u8(len)?;
        self.put(label)
    }

    /// The labels of a dotted name, without the root that ends it.
    pub fn name(&mut self, dotted: &str) -> Option<()> {
        if dotted.is_empty() {
            return Some(());
        }
        dotted.split('.').try_for_each(|l| self.label(l.as_bytes()))
    }

    /// Header and question of a message without records.
    pub fn header(&mut self, id: u16, flags: u16, question: &Question) -> Option<()> {
        for v in [id, flags, 1, 0, 0, 0] {
            self.u16(v)?;
        }
        self.put(question.wire())
    }

    pub fn opt(&mut self, extended_rcode: u8, dnssec: bool) -> Option<()> {
        self.u8(0)?;
        self.u16(qtype::OPT)?;
        self.u16(UDP_SIZE)?;
        self.u8(extended_rcode)?;
        self.u8(0)?;
        self.u16(if dnssec { DNSSEC_OK } else { 0 })?;
        self.u16(0)
    }

    pub fn set_u16(&mut self, at: usize, v: u16) -> Option<()> {
        set_u16(self.buf, at, v)
    }
}

/// The parts of a query that shape its answers.
#[derive(Clone, Copy)]
pub(crate) struct Asker {
    pub id: u16,
    pub flags: u16,
    pub case: Case,
    pub edns: Option<Edns>,
    pub tcp: bool,
}

/// A message to be sent to one or more clients. The header fields in `buf`
/// are filled in for each of them.
pub(crate) struct Response {
    pub buf: [u8; BUFFER_LEN],
    /// Length without an OPT record.
    pub len: usize,
    /// Records in each section.
    pub counts: [u16; 3],
    pub authoritative: bool,
    pub truncated: bool,
    pub rcode: u16,
}

impl Response {
    pub const fn new() -> Self {
        Self {
            buf: [0; BUFFER_LEN],
            len: 0,
            counts: [0; 3],
            authoritative: false,
            truncated: false,
            rcode: rcode::OK,
        }
    }

    /// Makes this an answer without records.
    pub fn set_empty(&mut self, question: &Question, rcode: u16) {
        self.len = question.end();
        self.counts = [0; 3];
        self.authoritative = false;
        self.truncated = false;
        self.rcode = rcode;
        if let Some(at) = self.buf.get_mut(HEADER_LEN..self.len) {
            at.copy_from_slice(question.wire());
        }
    }

    /// Takes over the message in `buf`.
    pub fn set_answer(&mut self, len: usize, rcode: u16, truncated: bool) {
        self.len = len;
        self.counts = [6, 8, 10].map(|at| u16_at(&self.buf, at).unwrap_or(0));
        self.authoritative = false;
        self.truncated = truncated;
        self.rcode = rcode;
    }

    /// Passes the message as this client should get it to `send`.
    pub fn send(
        &mut self,
        question: &Question,
        asker: &Asker,
        send: impl FnOnce(&[u8]),
    ) -> Option<()> {
        let limit = match (asker.tcp, asker.edns) {
            (true, _) => BUFFER_LEN,
            (false, Some(e)) => e.udp_size.clamp(512, UDP_SIZE).into(),
            (false, None) => 512,
        };
        let opt_len = asker.edns.map_or(0, |_| OPT_LEN);
        let cut = self.truncated || self.len.checked_add(opt_len)? > limit;

        let extended = u8::try_from(self.rcode >> 4).ok()?;
        let rcode = match asker.edns {
            None if extended != 0 => rcode::SERVER_FAILURE,
            _ => self.rcode & 0xf,
        };
        let mut flags = flag::RESPONSE | flag::RECURSION_AVAILABLE | rcode;
        flags |= asker.flags & (flag::RECURSION_DESIRED | flag::CHECKING_DISABLED);
        if self.authoritative {
            flags |= flag::AUTHORITATIVE;
        }

        // A cut message keeps only the question. It gets its own buffer
        // because the records may be needed for the next client.
        let mut short = [0; HEADER_LEN + MAX_NAME + 4 + OPT_LEN];
        let (buf, len, counts) = if cut {
            flags |= flag::TRUNCATED;
            (short.as_mut_slice(), question.end(), [0; 3])
        } else {
            (self.buf.as_mut_slice(), self.len, self.counts)
        };
        let mut w = Writer::new(buf);
        w.header(asker.id, flags, question)?;
        for (at, count) in [6, 8, 10].into_iter().zip(counts) {
            w.set_u16(at, count)?;
        }
        w.len = len;
        if let Some(edns) = asker.edns {
            let [_, _, additional] = counts;
            w.set_u16(10, additional.checked_add(1)?)?;
            w.opt(extended, edns.dnssec)?;
        }
        let total = w.len;
        let name_end = HEADER_LEN.checked_add(question.name().len())?;
        asker.case.apply(buf.get_mut(HEADER_LEN..name_end)?);
        send(buf.get(..total)?);
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_compare_by_label() {
        let q = Question::new("Www.Example.ORG", qtype::A).unwrap();
        assert_eq!(q.name(), b"\x03www\x07example\x03org\0");
        assert_eq!((q.qtype(), q.class()), (1, 1));
        assert!(is_name(q.name(), "www.EXAMPLE.org"));
        for other in [
            "example.org",
            "www.example",
            "www.example.org.",
            "",
            "a.www.example.org",
        ] {
            assert!(!is_name(q.name(), other), "{other}");
        }
        assert!(!is_name(b"\0", ""));
        assert!(Question::new("a..b", 1).is_none());
        assert!(Question::new(&"a".repeat(64), 1).is_none());
        assert!(Question::new(&["a"; 128].join("."), 1).is_none());
        assert!(Question::new(&["a"; 127].join("."), 1).is_some());
    }

    #[test]
    fn question_names_are_bounded() {
        let mut ok = [1, b'a'].repeat(127);
        ok.extend([0, 0, 1, 0, 1]);
        let (q, _) = Question::parse(&ok).unwrap();
        assert_eq!(q.name().len(), 255);
        let mut long = [1, b'a'].repeat(128);
        long.extend([0, 0, 1, 0, 1]);
        assert!(Question::parse(&long).is_none());
        for bad in [
            &b"\xc0\x0c\0\x01\0\x01"[..],
            b"\x40a",
            b"\x03ab",
            b"\0\0\x01\0",
        ] {
            assert!(Question::parse(bad).is_none());
        }
    }

    #[test]
    fn letter_case_survives() {
        let mixed = *b"\x03wWw\x0aeXaMpLe-0Z\x03oRG\0";
        let mut name = mixed;
        let case = Case::take(&mut name);
        assert_eq!(name, *b"\x03www\x0aexample-0z\x03org\0");
        case.apply(&mut name);
        assert_eq!(name, mixed);
        Case::LOWER.apply(&mut name);
        assert_eq!(name, *b"\x03www\x0aexample-0z\x03org\0");
    }
}
