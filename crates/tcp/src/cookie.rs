//! Answers to those who ask for a connection, without keeping anything about them
//! (SYN cookies, RFC 4987, section 3.6). Our first sequence number is a hash of who
//! asked, so whoever repeats it has received our answer, and has not invented his
//! address.

use core::net::SocketAddrV4;
use sha2::{Digest, Sha256};

/// How long a key makes numbers. They are valid for one more such time at most.
const PERIOD_MS: u64 = 60_000;

type Key = [u32; 4];

/// The two ends, the first sequence number of the other one, and the tag.
pub struct Request {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub seq: u32,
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

    pub fn make(&self, request: &Request) -> u32 {
        let [current, _] = &self.keys;
        hash(current, request)
    }

    pub fn is_valid(&self, request: &Request, cookie: u32) -> bool {
        self.keys.iter().any(|key| hash(key, request) == cookie)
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
    hash.update(r.seq.to_be_bytes());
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
        let request = |seq, tag, port| Request {
            local: "10.1.0.1:4747".parse().unwrap(),
            remote: SocketAddrV4::new([10, 1, 0, 2].into(), port),
            seq,
            tag,
        };
        let mut c = Cookies::NONE;
        c.renew(5, &mut random);
        // The key before the first one is not a known one.
        assert!(c.keys.iter().all(|k| *k != [0; 4]));
        let cookie = c.make(&request(1, 0, 9));
        assert!(c.is_valid(&request(1, 0, 9), cookie));
        for other in [request(2, 0, 9), request(1, 1, 9), request(1, 0, 8)] {
            assert!(!c.is_valid(&other, cookie));
        }
        c.renew(PERIOD_MS + 5, &mut random);
        assert!(c.is_valid(&request(1, 0, 9), cookie));
        c.renew(2 * PERIOD_MS + 5, &mut random);
        assert!(!c.is_valid(&request(1, 0, 9), cookie));
        let cookie = c.make(&request(1, 0, 9));
        c.renew(9 * PERIOD_MS, &mut random);
        assert!(!c.is_valid(&request(1, 0, 9), cookie));
    }
}
