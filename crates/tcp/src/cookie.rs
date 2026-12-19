//! Answers to those who ask for a connection, without keeping anything about them
//! (SYN cookies, RFC 4987, section 3.6). Our first sequence number is his plus a hash
//! of who he is, so whoever repeats it has received our answer, and has not invented
//! his address. It also tells how much he has sent before.

use core::net::SocketAddrV4;
use sha2::{Digest, Sha256};

/// How long a key makes numbers. They are valid for one more such time at most.
const PERIOD_MS: u64 = 60_000;

/// Nobody sends more before our first answer. It is the largest window.
const LONGEST: u32 = 1 << 16;

type Key = [u32; 4];

/// The two ends, and the tag.
pub struct Request {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub tag: u8,
}

pub struct Cookies {
    /// The current key and the one before.
    keys: [Key; 2],
    /// When to change them. `None` if there are none yet.
    renew_ms: Option<u64>,
}

impl Cookies {
    pub const NONE: Self = Self {
        keys: [[0; 4]; 2],
        renew_ms: None,
    };

    /// Changes the keys if it is time. Call it before the others.
    pub fn renew(&mut self, now_ms: u64, mut random: impl FnMut() -> u32) {
        let late = match self.renew_ms {
            Some(at) if now_ms < at => return,
            at => at.map(|at| now_ms.saturating_sub(at)),
        };
        let mut fresh = || [(); 4].map(|()| random());
        let [current, _] = self.keys;
        let is_recent = late.is_some_and(|late| late < PERIOD_MS);
        self.keys = [fresh(), if is_recent { current } else { fresh() }];
        self.renew_ms = Some(now_ms.saturating_add(PERIOD_MS));
    }

    /// The answer to someone whose first sequence number is `seq`.
    pub fn make(&self, request: &Request, seq: u32) -> u32 {
        let [current, _] = &self.keys;
        hash(current, request).wrapping_add(seq)
    }

    /// How many bytes came before the segment with this sequence number, if its sender
    /// has received this answer and nothing else.
    pub fn sent_before(&self, request: &Request, seq: u32, cookie: u32) -> Option<u32> {
        let sent = |key| {
            let first = cookie.wrapping_sub(hash(key, request));
            seq.wrapping_sub(first.wrapping_add(1))
        };
        self.keys.iter().map(sent).find(|sent| *sent < LONGEST)
    }
}

fn hash(key: &Key, r: &Request) -> u32 {
    let mut hash = Sha256::new();
    for word in key {
        hash.update(word.to_be_bytes());
    }
    for end in [r.local, r.remote] {
        hash.update(end.ip().octets());
        hash.update(end.port().to_be_bytes());
    }
    hash.update([r.tag]);
    let [a, b, c, d, ..] = <[u8; 32]>::from(hash.finalize());
    u32::from_be_bytes([a, b, c, d])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_number_is_valid_for_one_request_and_a_short_time() {
        let mut n = 0;
        let mut random = || {
            n += 1;
            n
        };
        let request = |tag, port| Request {
            local: "10.1.0.1:4747".parse().unwrap(),
            remote: SocketAddrV4::new([10, 1, 0, 2].into(), port),
            tag,
        };
        let mut c = Cookies::NONE;
        c.renew(5, &mut random);
        // The key before the first one is not a known one.
        assert!(c.keys.iter().all(|k| *k != [0; 4]));
        for first in [1, u32::MAX] {
            let cookie = c.make(&request(0, 9), first);
            let sent = |c: &Cookies, r, seq| c.sent_before(&r, first.wrapping_add(seq), cookie);
            assert_eq!(sent(&c, request(0, 9), 1), Some(0));
            assert_eq!(sent(&c, request(0, 9), 1449), Some(1448));
            assert_eq!(sent(&c, request(0, 9), 0), None);
            assert_eq!(sent(&c, request(0, 9), 1 << 20), None);
            assert_eq!(sent(&c, request(1, 9), 1), None);
            assert_eq!(sent(&c, request(0, 8), 1), None);
        }
        let cookie = c.make(&request(0, 9), 1);
        c.renew(PERIOD_MS + 5, &mut random);
        assert_eq!(c.sent_before(&request(0, 9), 2, cookie), Some(0));
        c.renew(2 * PERIOD_MS + 5, &mut random);
        assert_eq!(c.sent_before(&request(0, 9), 2, cookie), None);
        let cookie = c.make(&request(0, 9), 1);
        c.renew(9 * PERIOD_MS, &mut random);
        assert_eq!(c.sent_before(&request(0, 9), 2, cookie), None);
    }
}
