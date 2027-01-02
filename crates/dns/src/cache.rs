//! Answers of other servers, kept until their shortest TTL has passed.
//!
//! Messages are stored whole in a ring of bytes. A new one overwrites the
//! oldest, so there is no free list and nothing can fragment.

use crate::wire::{HEADER_LEN, Question, record_count, set_ttls};

const SLOTS: usize = 2048;

#[derive(Clone, Copy)]
struct Slot {
    start: usize,
    /// Zero if unused.
    len: usize,
    /// Query flags that change the answer.
    variant: u8,
    public: bool,
    rcode: u16,
    stored_ms: u64,
    expiry_ms: u64,
}

impl Slot {
    const EMPTY: Self = Self {
        start: 0,
        len: 0,
        variant: 0,
        public: false,
        rcode: 0,
        stored_ms: 0,
        expiry_ms: 0,
    };

    fn end(&self) -> usize {
        self.start.saturating_add(self.len)
    }
}

pub(crate) struct Cache<'a> {
    ring: &'a mut [u8],
    /// Where the next message goes.
    head: usize,
    slots: [Slot; SLOTS],
    /// The hash of the question in each slot, and no more: what every question looks through.
    hashes: [u32; SLOTS],
}

/// FNV-1a. Collisions cost time only: the full question is compared.
fn hash(question: &Question) -> u32 {
    question.wire().iter().fold(0x811c_9dc5, |h, &b| {
        (h ^ u32::from(b)).wrapping_mul(0x0100_0193)
    })
}

impl<'a> Cache<'a> {
    pub fn new(ring: &'a mut [u8]) -> Self {
        Self {
            ring,
            head: 0,
            slots: [Slot::EMPTY; SLOTS],
            hashes: [0; SLOTS],
        }
    }

    /// Copies an answer to `out`, with the time it is still valid as the TTL
    /// of all records. Returns its length and response code.
    pub fn get(
        &self,
        now_ms: u64,
        question: &Question,
        variant: u8,
        out: &mut [u8],
    ) -> Option<(usize, u16)> {
        let hash = hash(question);
        let same = self.hashes.iter().zip(&self.slots);
        same.filter(|(h, _)| **h == hash)
            .map(|(_, s)| s)
            .filter(|s| s.len != 0 && s.variant == variant)
            .find_map(|s| {
                let left = s.expiry_ms.checked_sub(now_ms)? / 1000;
                let ttl = u32::try_from(left).ok().filter(|&t| t > 0)?;
                let stored = self.ring.get(s.start..s.end())?;
                if stored.get(HEADER_LEN..question.end())? != question.wire() {
                    return None;
                }
                let out = out.get_mut(..s.len)?;
                out.copy_from_slice(stored);
                set_ttls(out, question.end(), record_count(out)?, ttl)?;
                Some((s.len, s.rcode))
            })
    }

    /// Stores an answer for `lifetime` seconds, replacing any earlier one.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        now_ms: u64,
        question: &Question,
        variant: u8,
        message: &[u8],
        rcode: u16,
        lifetime: u32,
        public: bool,
    ) {
        let hash = hash(question);
        for (_, s) in self
            .hashes
            .iter()
            .zip(&mut self.slots)
            .filter(|(h, _)| **h == hash)
        {
            let stored = self.ring.get(s.start..s.end()).unwrap_or_default();
            if s.variant == variant
                && stored.get(HEADER_LEN..question.end()) == Some(question.wire())
            {
                s.len = 0;
            }
        }
        let mut start = self.head;
        if start.saturating_add(message.len()) > self.ring.len() {
            start = 0;
        }
        let end = start.saturating_add(message.len());
        let Some(place) = self.ring.get_mut(start..end) else {
            return;
        };
        for s in &mut self.slots {
            if s.start < end && start < s.end() {
                s.len = 0;
            }
        }
        // An unused slot, else the oldest message.
        let Some((slot, its_hash)) = self
            .slots
            .iter_mut()
            .zip(&mut self.hashes)
            .min_by_key(|(s, _)| (s.len != 0, s.stored_ms))
        else {
            return;
        };
        place.copy_from_slice(message);
        self.head = end;
        *its_hash = hash;
        *slot = Slot {
            start,
            len: message.len(),
            variant,
            public,
            rcode,
            stored_ms: now_ms,
            expiry_ms: now_ms.saturating_add(u64::from(lifetime).saturating_mul(1000)),
        };
    }

    /// Forgets everything learned from public resolvers.
    pub fn discard_public(&mut self) {
        for s in self.slots.iter_mut().filter(|s| s.public) {
            s.len = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Writer, qtype, u32_at};

    fn message(q: &Question, padding: usize) -> Vec<u8> {
        let mut buf = vec![0; 2000];
        let mut w = Writer::new(&mut buf);
        w.header(0, 0, q).unwrap();
        w.set_u16(6, 1).unwrap();
        w.put(&[0xc0, 12, 0, 16, 0, 1, 0, 0, 0, 99]).unwrap();
        w.u16(padding as u16).unwrap();
        w.put(&vec![q.name()[1]; padding]).unwrap();
        let len = w.len;
        buf.truncate(len);
        buf
    }

    fn question(i: usize) -> Question {
        Question::new(&format!("n{i}.example"), qtype::A).unwrap()
    }

    #[test]
    fn lifetime_counts_down() {
        let mut ring = [0; 1000];
        let mut cache = Cache::new(&mut ring);
        let (q, mut out) = (question(1), [0; 1000]);
        let m = message(&q, 10);
        cache.insert(5000, &q, 0, &m, 0, 99, false);
        let (len, _) = cache.get(5000, &q, 0, &mut out).unwrap();
        assert_eq!(out[..len], m);
        cache.get(45_500, &q, 0, &mut out).unwrap();
        assert_eq!(u32_at(&out, q.end() + 6), Some(58));
        assert!(cache.get(103_500, &q, 0, &mut out).is_none());
        assert!(cache.get(5000, &q, 1, &mut out).is_none(), "other variant");
        assert!(cache.get(5000, &question(2), 0, &mut out).is_none());
    }

    #[test]
    fn replaces_the_oldest() {
        let mut ring = [0; 1000];
        let mut cache = Cache::new(&mut ring);
        let mut out = [0; 1000];
        for i in 0..200 {
            let q = question(i);
            cache.insert(i as u64, &q, 0, &message(&q, i % 90), 0, 99, false);
            let mut present = 0;
            for j in 0..=i {
                let q = question(j);
                if let Some((len, _)) = cache.get(i as u64, &q, 0, &mut out) {
                    let mut want = message(&q, j % 90);
                    set_ttls(&mut want, q.end(), 1, 98).unwrap();
                    set_ttls(&mut out[..len], q.end(), 1, 98).unwrap();
                    assert_eq!(out[..len], want);
                    present += 1;
                }
            }
            assert!(present >= 5.min(i + 1), "{present} at {i}");
        }
        // Too large for the ring: dropped without harm.
        let q = question(500);
        cache.insert(0, &q, 0, &message(&q, 1500), 0, 99, false);
        assert!(cache.get(0, &q, 0, &mut out).is_none());
    }

    #[test]
    fn more_messages_than_slots() {
        let mut ring = vec![0; 100_000];
        let mut cache = Cache::new(&mut ring);
        let mut out = [0; 1000];
        for i in 0..SLOTS + 10 {
            let q = question(i);
            cache.insert(i as u64, &q, 0, &message(&q, 1), 0, 99, i % 2 == 0);
        }
        let mut count = || {
            (0..SLOTS + 10)
                .filter(|&i| cache.get(0, &question(i), 0, &mut out).is_some())
                .count()
        };
        assert_eq!(count(), SLOTS);
        cache.discard_public();
        let mut count = || {
            (0..SLOTS + 10)
                .filter(|&i| cache.get(0, &question(i), 0, &mut out).is_some())
                .count()
        };
        assert_eq!(count(), SLOTS / 2);
    }
}
