//! Token bucket for packet rates.

/// A rate limit: `per_minute` on average, up to `burst` at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limit {
    pub per_minute: u32,
    pub burst: u16,
}

/// What one packet costs. A millisecond then earns `per_minute`.
const COST: u64 = 60_000;

/// Full at first use.
#[derive(Clone, Copy, Debug)]
pub struct Bucket {
    tokens: u64,
    last: Option<u64>,
}

impl Bucket {
    pub const NEW: Self = Self {
        tokens: 0,
        last: None,
    };

    /// Takes one packet's worth. False if the limit is exceeded.
    pub fn take(&mut self, limit: Limit, now: u64) -> bool {
        let full = u64::from(limit.burst).saturating_mul(COST);
        self.tokens = match self.last {
            None => full,
            Some(last) => now
                .saturating_sub(last)
                .saturating_mul(u64::from(limit.per_minute))
                .saturating_add(self.tokens)
                .min(full),
        };
        self.last = Some(now);
        let left = self.tokens.checked_sub(COST);
        self.tokens = left.unwrap_or(self.tokens);
        left.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_rate() {
        let limit = Limit {
            per_minute: 60,
            burst: 5,
        };
        let mut b = Bucket::NEW;
        let mut passed = |now| (0..10).filter(|_| b.take(limit, now)).count();
        assert_eq!(passed(0), 5);
        assert_eq!(passed(999), 0);
        assert_eq!(passed(1000), 1);
        assert_eq!(passed(4000), 3);
        assert_eq!(passed(u64::MAX), 5);
        assert_eq!(passed(0), 0);
    }
}
