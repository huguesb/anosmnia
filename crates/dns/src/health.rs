//! Decides whether the hub's DNS server is up.

const FAILURES_TO_DOWN: u8 = 3;
const SUCCESSES_TO_UP: u8 = 2;
const PROBE_INTERVAL: u64 = 10_000;
/// After a first success while down, confirm it soon.
const CONFIRM_INTERVAL: u64 = 1000;

pub(crate) struct Health {
    up: bool,
    /// Failures in a row while up; successes in a row while down.
    streak: u8,
    /// When the streak last changed or the hub last answered.
    changed_ms: u64,
    next_probe_ms: u64,
    probed_ms: Option<u64>,
}

impl Health {
    /// A hub counts as up until shown otherwise, and is probed at once. If
    /// it does not exist, it is down forever.
    pub fn new(now_ms: u64, exists: bool) -> Self {
        Self {
            up: exists,
            streak: 0,
            changed_ms: now_ms,
            next_probe_ms: if exists { now_ms } else { u64::MAX },
            probed_ms: None,
        }
    }

    pub fn is_up(&self) -> bool {
        self.up
    }

    pub fn next_probe_ms(&self) -> u64 {
        self.next_probe_ms
    }

    pub fn delay_probe(&mut self, now_ms: u64) {
        self.next_probe_ms = now_ms.saturating_add(CONFIRM_INTERVAL);
    }

    /// Probes soon, but not more often than usual while things settle. What a client has
    /// asked proves nothing, as the fault may be with those the hub has to ask.
    pub fn suspect(&mut self, now_ms: u64) {
        let soon = self
            .probed_ms
            .map_or(now_ms, |at| at.saturating_add(CONFIRM_INTERVAL));
        self.next_probe_ms = self.next_probe_ms.min(soon.max(now_ms));
    }

    /// A probe leaves.
    pub fn probed(&mut self, now_ms: u64) {
        self.probed_ms = Some(now_ms);
    }

    /// The hub answered a query. Only probes can end an outage.
    pub fn answered(&mut self, now_ms: u64) {
        if self.up {
            self.streak = 0;
            self.changed_ms = now_ms;
            self.next_probe_ms = now_ms.saturating_add(PROBE_INTERVAL);
        }
    }

    /// The hub answered a probe. Returns whether this ended an outage.
    pub fn probe_answered(&mut self, now_ms: u64) -> bool {
        if self.up {
            self.answered(now_ms);
            return false;
        }
        self.streak = self.streak.saturating_add(1);
        self.next_probe_ms = now_ms.saturating_add(CONFIRM_INTERVAL);
        self.up = self.streak >= SUCCESSES_TO_UP;
        if self.up {
            self.answered(now_ms);
        }
        self.up
    }

    /// A query or probe sent at `sent_ms` got no answer. Returns whether this
    /// began an outage.
    ///
    /// Failures count as consecutive only if they do not overlap. Otherwise a
    /// page with three names from one slow domain would mark the hub down. The
    /// probe that follows each failure settles the question.
    pub fn failed(&mut self, sent_ms: u64, now_ms: u64) -> bool {
        if !self.up {
            self.streak = 0;
            self.next_probe_ms = now_ms.saturating_add(PROBE_INTERVAL);
            return false;
        }
        if sent_ms < self.changed_ms {
            return false;
        }
        self.streak = self.streak.saturating_add(1);
        self.changed_ms = now_ms;
        self.next_probe_ms = now_ms;
        if self.streak >= FAILURES_TO_DOWN {
            self.up = false;
            self.streak = 0;
            self.next_probe_ms = now_ms.saturating_add(PROBE_INTERVAL);
        }
        !self.up
    }
}
