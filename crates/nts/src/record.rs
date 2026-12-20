//! The records inside TLS (RFC 8915, section 4).

use alloc::string::String;
use alloc::vec::Vec;

use crate::problem::Problem;
use crate::{packet, siv};

pub const CRITICAL: u16 = 0x8000;
pub const END: u16 = 0;
pub const PROTOCOL: u16 = 1;
pub const ERROR: u16 = 2;
pub const WARNING: u16 = 3;
pub const CIPHER: u16 = 4;
pub const COOKIE: u16 = 5;
pub const SERVER: u16 = 6;
pub const SERVER_PORT: u16 = 7;
/// The only protocol.
pub const NTP: [u8; 2] = [0, 0];

/// What we ask for: NTP, with the one cipher that every server has.
pub fn request() -> Vec<u8> {
    let mut out = Vec::new();
    add(&mut out, CRITICAL | PROTOCOL, &NTP);
    add(&mut out, CRITICAL | CIPHER, &siv::ID);
    add(&mut out, CRITICAL | END, &[]);
    out
}

pub fn add(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    let len = u16::try_from(body.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body.get(..len.into()).unwrap_or(body));
}

/// What the server gives us.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Answer {
    pub cookies: Vec<Vec<u8>>,
    /// Another host that has the time: a name, or an address as text.
    pub host: Option<String>,
    pub port: u16,
}

/// Splits the first record off. `None` if it is not complete.
fn next(bytes: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (&[a, b, c, d], rest) = bytes.split_first_chunk()?;
    let len = u16::from_be_bytes([c, d]);
    let (body, rest) = rest.split_at_checked(len.into())?;
    Some((u16::from_be_bytes([a, b]), body, rest))
}

/// Reads the server's answer. `None` if more must follow.
pub fn answer(mut bytes: &[u8]) -> Result<Option<Answer>, Problem> {
    let mut answer = Answer {
        cookies: Vec::new(),
        host: None,
        port: packet::PORT,
    };
    let (mut protocol, mut cipher) = (false, false);
    while let Some((kind, body, rest)) = next(bytes) {
        bytes = rest;
        match kind & !CRITICAL {
            END => {
                // With another protocol or cipher there is nothing that we could use.
                let good = protocol && cipher && !answer.cookies.is_empty();
                return good.then_some(Some(answer)).ok_or(Problem::BadExchange);
            }
            PROTOCOL if !protocol && body == NTP => protocol = true,
            CIPHER if !cipher && body == siv::ID => cipher = true,
            ERROR => return Err(Problem::Refused),
            COOKIE if packet::fits(body) => {
                if answer.cookies.len() < packet::COOKIES {
                    answer.cookies.push(body.to_vec());
                }
            }
            SERVER if answer.host.is_none() => answer.host = Some(host(body)?),
            SERVER_PORT => {
                let port = <[u8; 2]>::try_from(body).map_or(0, u16::from_be_bytes);
                (port != 0).then_some(()).ok_or(Problem::BadExchange)?;
                answer.port = port;
            }
            PROTOCOL | CIPHER | COOKIE | SERVER | WARNING => return Err(Problem::BadExchange),
            _ if kind & CRITICAL != 0 => return Err(Problem::BadExchange),
            _ => {}
        }
    }
    Ok(None)
}

/// A name or an address, of characters that are in either.
fn host(body: &[u8]) -> Result<String, Problem> {
    let good = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':');
    let fits = (1..=253).contains(&body.len()) && body.iter().all(good);
    let text = str::from_utf8(body).ok().filter(|_| fits);
    text.map(String::from).ok_or(Problem::BadExchange)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn usual() -> Vec<u8> {
        let mut out = Vec::new();
        add(&mut out, CRITICAL | PROTOCOL, &NTP);
        add(&mut out, CIPHER, &siv::ID);
        for n in 0..9 {
            add(&mut out, COOKIE, &[n; 100]);
        }
        add(&mut out, CRITICAL | SERVER, b"time.example");
        add(&mut out, SERVER_PORT, &[1, 2]);
        add(&mut out, 0x4000, b"not known, not critical");
        out
    }

    #[test]
    fn a_usual_answer() {
        let mut bytes = usual();
        assert_eq!(answer(&bytes), Ok(None));
        add(&mut bytes, CRITICAL | END, &[]);
        for cut in 0..bytes.len() {
            assert_eq!(answer(&bytes[..cut]), Ok(None));
        }
        let read = answer(&bytes).unwrap().unwrap();
        assert_eq!(read.cookies.len(), 8);
        assert_eq!(read.host.as_deref(), Some("time.example"));
        assert_eq!(read.port, 0x102);
    }

    #[test]
    fn answers_that_do_not_count() {
        let with = |kind, body: &[u8]| {
            let mut bytes = usual();
            add(&mut bytes, kind, body);
            add(&mut bytes, CRITICAL | END, &[]);
            answer(&bytes)
        };
        assert!(with(0x4001, &[]).is_ok());
        let bad = Err(Problem::BadExchange);
        assert_eq!(with(CRITICAL | 0x4001, &[]), bad);
        assert_eq!(with(CRITICAL | ERROR, &[0, 1]), Err(Problem::Refused));
        assert_eq!(with(CRITICAL | WARNING, &[0, 1]), bad);
        assert_eq!(with(COOKIE, &[]), bad);
        assert_eq!(with(COOKIE, &[1; 999]), bad);
        assert_eq!(with(CIPHER, &[0, 30]), bad);
        assert_eq!(with(SERVER_PORT, &[0, 0]), bad);
        assert_eq!(with(SERVER, b"twice"), bad);
        assert_eq!(answer(&[0x80, 0, 0, 0]), bad);
    }

    #[test]
    fn names_have_no_surprises() {
        for name in [&b""[..], b"a b", b"a\n", b"\xff", &[b'a'; 254]] {
            assert_eq!(host(name), Err(Problem::BadExchange));
        }
    }
}
