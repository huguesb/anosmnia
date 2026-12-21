//! A change that is taken back unless the admin confirms it.

use abi::admin::SAVED;
use config::{Hash, Name};
use serde::{Deserialize, Serialize};

use crate::message::{HashText, Health, Refusal, TrialStatus};
use crate::work::Context;

/// A config that runs but is not stored. It knows nothing about connections
/// except the order in which they were made.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Trial {
    hash: Hash,
    /// Who applied it.
    pub by: Name,
    /// What worked before the change.
    baseline: Health,
    /// The newest connection when the change was made. After a failure of the service
    /// all are newer.
    #[serde(skip)]
    connection: u32,
    deadline_ms: u64,
}

impl Trial {
    pub fn new(context: &Context, seconds: u16, hash: Hash, baseline: Health) -> Self {
        let now_ms = context.now_ms;
        Self {
            hash,
            by: context.who.name.clone(),
            baseline,
            connection: context.newest,
            deadline_ms: now_ms.saturating_add(u64::from(seconds).saturating_mul(1000)),
        }
    }

    /// Goes back to work after a failure, if this is still what runs.
    pub fn resume(remembered: &[u8], running: &Hash) -> Option<Self> {
        let trial: Self = postcard::from_bytes(remembered).ok()?;
        (trial.hash == *running).then_some(trial)
    }

    pub fn remember<'a>(&self, out: &'a mut [u8; SAVED]) -> &'a [u8] {
        postcard::to_slice(self, out).map_or(&[], |used| used)
    }

    pub fn is_of(&self, hash: &Hash) -> bool {
        self.hash == *hash
    }

    pub fn deadline_ms(&self) -> u64 {
        self.deadline_ms
    }

    pub fn expired(&self, now_ms: u64) -> bool {
        now_ms >= self.deadline_ms
    }

    /// Whether a client on this connection may make the change permanent. An
    /// older connection proves nothing: it may survive a change that stops new
    /// ones.
    pub fn confirm(
        &self,
        now_ms: u64,
        connection: u32,
        hash: &Hash,
        health: &Health,
        force: bool,
    ) -> Result<(), Refusal> {
        let lost = self.baseline.lost(health);
        if self.expired(now_ms) {
            Err(Refusal::NoTrial)
        } else if !self.is_of(hash) {
            Err(Refusal::OtherConfig)
        } else if connection <= self.connection {
            Err(Refusal::OldConnection)
        } else if lost != Health::default() && !force {
            Err(Refusal::Unhealthy(lost))
        } else {
            Ok(())
        }
    }

    pub fn status(&self, now_ms: u64, health: &Health) -> TrialStatus {
        let left = self.deadline_ms.saturating_sub(now_ms).div_ceil(1000);
        TrialStatus {
            hash: HashText(self.hash),
            applied_by: self.by.clone(),
            seconds_left: u16::try_from(left).unwrap_or(u16::MAX),
            lost: self.baseline.lost(health),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What does not fit would be lost when the service fails, and the trial with it.
    #[test]
    fn the_longest_one_can_be_remembered() {
        let trial = Trial {
            hash: [0xff; 32],
            by: "x".repeat(32).as_str().try_into().unwrap(),
            baseline: Health {
                wan: true,
                hub: true,
                site: true,
            },
            connection: 0,
            deadline_ms: u64::MAX,
        };
        let mut room = [0; SAVED];
        let same = Trial::resume(trial.remember(&mut room), &[0xff; 32]).unwrap();
        assert_eq!((same.by, same.deadline_ms), (trial.by, u64::MAX));
    }
}
