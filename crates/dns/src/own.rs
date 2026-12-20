//! For a service of the router that needs the address of a name. It asks [`Server`] like a
//! client on the LAN, so the same rules hold for it.
//!
//! [`Server`]: crate::Server

use core::net::Ipv4Addr;

use crate::wire::{HEADER_LEN, Question, Record, Writer, flag, qtype, u16_at};

/// Room for [`question`].
pub const QUESTION_LEN: usize = HEADER_LEN + 255 + 4;

/// Writes a message that asks for the address of a name. Returns the length, or `None` if
/// this cannot be a name.
pub fn question(id: u16, name: &str, out: &mut [u8; QUESTION_LEN]) -> Option<usize> {
    let question = Question::new(name, qtype::A).filter(|_| !name.is_empty())?;
    let mut w = Writer::new(out);
    w.header(id, flag::RECURSION_DESIRED, &question)?;
    Some(w.len)
}

/// The number of the question that the server has answered, and the first address.
pub fn address(answer: &[u8]) -> Option<(u16, Option<Ipv4Addr>)> {
    let id = u16_at(answer, 0)?;
    Some((id, first(answer)))
}

fn first(answer: &[u8]) -> Option<Ipv4Addr> {
    let mut at = Question::parse(answer.get(HEADER_LEN..)?)?.0.end();
    for _ in 0..u16_at(answer, 6)? {
        let record = Record::parse(answer, at)?;
        if record.kind == qtype::A {
            let data: [u8; 4] = answer.get(record.data..record.end)?.try_into().ok()?;
            return Some(data.into());
        }
        at = record.end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_first_address() {
        let mut out = [0; QUESTION_LEN];
        for bad in ["", "a..b", ".", &"x".repeat(64), &"abc.".repeat(80)] {
            assert_eq!(question(7, bad, &mut out), None, "{bad}");
        }
        let len = question(7, "time.example", &mut out).unwrap();
        let mut answer = out[..len].to_vec();
        assert_eq!(address(&answer), Some((7, None)));
        (answer[2], answer[7]) = (0x81, 3);
        let record = |kind: u8, data: &[u8]| {
            let head = [0xc0, 12, 0, kind, 0, 1, 0, 0, 0, 9, 0, data.len() as u8];
            [&head, data].concat()
        };
        answer.extend(record(5, b"\x01x\0"));
        answer.extend(record(1, &[192, 0, 2, 7]));
        answer.extend(record(1, &[192, 0, 2, 8]));
        assert_eq!(address(&answer), Some((7, Some([192, 0, 2, 7].into()))));
        for len in 0..answer.len() {
            let found = address(&answer[..len]).and_then(|(_, a)| a);
            assert!(found.is_none() || len >= answer.len() - 16);
        }
    }
}
