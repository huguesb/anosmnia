//! NTP packets (RFC 5905) with the extension fields of NTS (RFC 8915, section 5).

use alloc::vec::Vec;

use crate::problem::Problem;
use crate::siv;

/// Where servers say what time it is, over UDP, unless they name another port.
pub const PORT: u16 = 123;
/// We keep as many cookies as servers usually give.
pub const COOKIES: usize = 8;

const HEADER: usize = 48;
/// Version 4, from a client.
const CLIENT: u8 = 4 << 3 | 3;
const SERVER: u8 = 4 << 3 | 4;
/// Leap indicator: the server is not synchronized.
const UNKNOWN: u8 = 3;

/// Kinds of extension fields.
pub const ID: u16 = 0x104;
pub const COOKIE: u16 = 0x204;
pub const PLACEHOLDER: u16 = 0x304;
pub const PROOF: u16 = 0x404;
pub const NONCE: usize = 16;

/// Whether a cookie can be used. Lengths differ, but not by much. With these, eight of
/// them fit into a packet that needs no fragments.
pub fn fits(cookie: &[u8]) -> bool {
    (16..=128).contains(&cookie.len()) && cookie.len().is_multiple_of(4)
}

/// What makes a question unlike all others.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Mark {
    pub id: [u8; 32],
    /// In the place of our time, which is nobody's business.
    pub time: [u8; 8],
}

/// The body must have a length that is a multiple of four.
pub fn field(out: &mut Vec<u8>, kind: u16, parts: &[&[u8]]) {
    let len = parts.iter().map(|p| p.len()).sum::<usize>();
    let len = u16::try_from(len.saturating_add(4)).unwrap_or(u16::MAX);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    parts.iter().for_each(|p| out.extend_from_slice(p));
}

/// The field that proves all before it, and its own text.
pub fn prove(out: &mut Vec<u8>, key: &siv::Key, nonce: &[u8; NONCE], text: &[u8]) -> Option<()> {
    let sealed = siv::seal(key, out, nonce, text)?;
    let len = u16::try_from(sealed.len()).ok()?.to_be_bytes();
    field(out, PROOF, &[&[0, NONCE as u8], &len, nonce, &sealed]);
    Some(())
}

/// A question. It asks for `more` cookies besides the one in place of its own.
pub fn question(
    mark: &Mark,
    cookie: &[u8],
    more: usize,
    key: &siv::Key,
    nonce: &[u8; NONCE],
) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    out.push(CLIENT);
    out.resize(HEADER.saturating_sub(mark.time.len()), 0);
    out.extend_from_slice(&mark.time);
    field(&mut out, ID, &[&mark.id]);
    field(&mut out, COOKIE, &[cookie]);
    let zeros = [0; 128];
    for _ in 0..more {
        field(&mut out, PLACEHOLDER, &[zeros.get(..cookie.len())?]);
    }
    prove(&mut out, key, nonce, &[])?;
    Some(out)
}

/// One field and all that follows.
pub fn next(bytes: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let &[a, b, c, d] = bytes.first_chunk()?;
    let len = u16::from_be_bytes([c, d]);
    let (all, rest) = bytes.split_at_checked(len.into())?;
    let body = all.get(4..)?;
    len.is_multiple_of(4).then_some(())?;
    Some((u16::from_be_bytes([a, b]), body, rest))
}

/// The nonce and the sealed text in the body of a proof.
pub fn proof(body: &[u8]) -> Option<(&[u8], &[u8])> {
    let (&[a, b, c, d], rest) = body.split_first_chunk()?;
    let len = usize::from(u16::from_be_bytes([a, b]));
    let (nonce, _) = rest.split_at_checked(len)?;
    let rest = rest.get(len.next_multiple_of(4)..)?;
    let sealed = rest.get(..u16::from_be_bytes([c, d]).into())?;
    (!nonce.is_empty()).then_some((nonce, sealed))
}

/// What a server says, with proof. Times are seconds since 1900 with 32 bits before and
/// after the point, delays the same with 16 bits.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    /// That of the server (RFC 5905): 1 if it has a clock of its own, and one more for each
    /// step from there.
    pub stratum: u8,
    pub received: u64,
    pub sent: u64,
    pub delay: u32,
    pub dispersion: u32,
    pub cookies: Vec<Vec<u8>>,
}

/// Reads a packet. `None` if it is not the answer to this question, or was changed on
/// its way: then the answer may still come.
pub fn answer(bytes: &[u8], mark: &Mark, key: &siv::Key) -> Result<Option<Answer>, Problem> {
    let Some((header, fields)) = bytes.split_first_chunk::<HEADER>() else {
        return Ok(None);
    };
    let word = |at: usize| {
        let word = header.get(at..).and_then(|b| b.first_chunk::<8>());
        word.copied().unwrap_or_default()
    };
    let [first, stratum, ..] = word(0);
    if first & 0x3f != SERVER || word(24) != mark.time {
        return Ok(None);
    }

    let mut rest = fields;
    let mut ours = false;
    let mut proven = None;
    while let Some((kind, body, after)) = next(rest) {
        match kind {
            ID => ours = *body == mark.id,
            // What follows it is not proven, so it does not count.
            PROOF => {
                let before = bytes.len().saturating_sub(rest.len());
                proven = bytes.get(..before).zip(proof(body));
                break;
            }
            _ => {}
        }
        rest = after;
    }
    if !ours {
        return Ok(None);
    }
    let [.., i, j, k, l] = word(8);
    let code = [i, j, k, l];
    let Some((before, (nonce, sealed))) = proven else {
        // Anyone on the way could say that too. It costs us a new exchange at most.
        return match (stratum, &code) {
            (0, b"NTSN") => Err(Problem::OldCookie),
            _ => Ok(None),
        };
    };
    let Some(text) = siv::open(key, before, nonce, sealed) else {
        return Ok(None);
    };

    // From here on it is the server who speaks.
    match stratum {
        1..=15 if first >> 6 != UNKNOWN => {}
        0 if matches!(&code, b"DENY" | b"RSTR" | b"RATE") => return Err(Problem::Refused),
        _ => return Err(Problem::NotSynchronized),
    }
    let mut cookies = Vec::new();
    let mut rest = text.as_slice();
    while let Some((kind, body, after)) = next(rest) {
        if kind == COOKIE && fits(body) && cookies.len() < COOKIES {
            cookies.push(body.to_vec());
        }
        rest = after;
    }
    let [a, b, c, d, e, f, g, h] = word(4);
    Ok(Some(Answer {
        stratum,
        received: u64::from_be_bytes(word(32)),
        sent: u64::from_be_bytes(word(40)),
        delay: u32::from_be_bytes([a, b, c, d]),
        dispersion: u32::from_be_bytes([e, f, g, h]),
        cookies,
    }))
}
