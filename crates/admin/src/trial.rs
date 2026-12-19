//! A change that is taken back unless the admin confirms it.

use abi::admin::SAVED;
use config::Hash;
use serde::{Deserialize, Serialize};

use crate::message::{HashText, Health, Refusal, TrialStatus};

/// A config that runs but is not stored. It knows nothing about connections
/// except the order in which they were made.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct Trial {
    hash: Hash,
    /// What worked before the change.
    baseline: Health,
    /// The newest connection when the change was made. After a failure of the service
    /// all are newer.
    #[serde(skip)]
    connection: u32,
    deadline_ms: u64,
}

impl Trial {
    pub fn new(now_ms: u64, seconds: u16, hash: Hash, baseline: Health, connection: u32) -> Self {
        Self {
            hash,
            baseline,
            connection,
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
        } else if *hash != self.hash {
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
            seconds_left: u16::try_from(left).unwrap_or(u16::MAX),
            lost: self.baseline.lost(health),
        }
    }
}
