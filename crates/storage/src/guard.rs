//! What somebody may do who may only bring blocklists. His key is on a computer that nobody
//! looks after, so a thief must neither empty the lists step by step nor wear the disk.

/// How long the router has to run before he may do more, in microseconds.
pub(crate) const DAY: u64 = 86_400_000_000;
const SECOND: u64 = 1_000_000;
/// Lists that he can bring in this time.
const PUSHES: usize = 4;
/// Bytes on the disk.
pub(crate) const SAVED: usize = 32;

/// Names, and address ranges.
pub(crate) type Size = [u32; 2];

/// Who brings lists.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sender {
    /// Somebody who may do nothing else.
    Lists,
    Admin,
    /// An administrator who knows that they are unusual.
    Insisting,
}

/// Times are those of the router's clock and a day more, so that 0 is always long ago.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Guard {
    /// What new lists are compared with, and since when. An administrator's lists set it at
    /// once. Otherwise it follows those in use, but only once in a day.
    size: Option<Size>,
    since: u64,
    /// When the last ones came that were not an administrator's.
    pushes: [u64; PUSHES],
}

/// How long ago that was, or a day.
fn age(time: u64, now: u64) -> u64 {
    now.saturating_add(DAY).saturating_sub(time).min(DAY)
}

impl Guard {
    /// For lists that are there and have no such record.
    pub fn new(size: Size, now: u64) -> Self {
        Self {
            size: Some(size),
            since: now.saturating_add(DAY),
            pushes: [0; PUSHES],
        }
    }

    pub fn is(&self, size: Size) -> bool {
        self.size == Some(size)
    }

    /// Call it before asking anything.
    pub fn follow(&mut self, in_use: Size, now: u64) {
        if age(self.since, now) == DAY {
            (self.size, self.since) = (Some(in_use), now.saturating_add(DAY));
        }
    }

    /// Whether lists have about as much as there should be. None at all are only usual if
    /// there were none, and then others are not.
    pub fn is_usual(&self, new: Size) -> bool {
        let usual = |(old, new): (u32, u32)| match (old, new) {
            (0, new) => new == 0,
            (_, 0) => false,
            _ => old / 2 <= new && new / 2 <= old,
        };
        self.size
            .is_none_or(|old| old.into_iter().zip(new).all(usual))
    }

    /// Whether somebody else than an administrator may bring any.
    pub fn is_open(&self, now: u64) -> bool {
        self.pushes.iter().any(|time| age(*time, now) == DAY)
    }

    /// New lists are in use.
    pub fn accepted(&mut self, sender: Sender, size: Size, now: u64) {
        let time = now.saturating_add(DAY);
        if sender != Sender::Lists || self.size.is_none() {
            (self.size, self.since) = (Some(size), time);
        }
        if sender != Sender::Lists {
            // After a theft, the owner's new key works at once.
            self.pushes = [0; PUSHES];
        } else if let Some(oldest) = self.pushes.iter_mut().min() {
            *oldest = time;
        }
    }

    /// All numbers, with how long ago the times were in seconds. The clock begins anew with
    /// each start, and what runs until then does not count.
    pub fn encode(&self, now: u64) -> [u8; SAVED] {
        let [names, ranges] = self.size.unwrap_or_default();
        let [a, b, c, d] = self.pushes;
        let [since, a, b, c, d] = [self.since, a, b, c, d]
            .map(|time| u32::try_from(age(time, now) / SECOND).unwrap_or(0));
        let words = [1, names, ranges, since, a, b, c, d];
        let mut out = [0; SAVED];
        let places = out.as_chunks_mut::<4>().0.iter_mut();
        places.zip(words).for_each(|(to, w)| *to = w.to_le_bytes());
        out
    }

    /// `None` if that is no such record.
    pub fn decode(bytes: &[u8; SAVED], now: u64) -> Option<Self> {
        let mut words = [0; SAVED / 4];
        let places = words.iter_mut().zip(bytes.as_chunks::<4>().0);
        places.for_each(|(to, b)| *to = u32::from_le_bytes(*b));
        let [1, names, ranges, since, pushes @ ..] = words else {
            return None;
        };
        let time = |age: u32| {
            let age = u64::from(age).checked_mul(SECOND)?;
            now.saturating_add(DAY)
                .checked_sub(age)
                .filter(|_| age <= DAY)
        };
        let mut guard = Self::new([names, ranges], now);
        guard.since = time(since)?;
        for (to, age) in guard.pushes.iter_mut().zip(pushes) {
            *to = time(age)?;
        }
        Some(guard)
    }
}
