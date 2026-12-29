//! Which slot to start.
//!
//! | Slot | Started | Leaves this state when |
//! |---|---|---|
//! | `Trial`, not started | once, before the active slot | the admin confirms it, or it was started |
//! | `Trial`, started | only if the active slot fails, once at a time | the admin confirms it |
//! | `Confirmed` | up to [`TRIES`] times without becoming healthy | another image is written |
//! | `Empty`, `Bad` | never, unless the check finds a good image after all | an image is written |

use serde::{Deserialize, Serialize};

/// Starts in a row that may fail before the other slot is tried.
pub const TRIES: u8 = 3;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum SlotState {
    /// Nothing complete was written.
    Empty,
    /// Correctly signed, not confirmed by the admin.
    Trial {
        started: bool,
    },
    Confirmed {
        tries: u8,
    },
    /// The check before a start failed.
    Bad,
}

const FULL: SlotState = SlotState::Confirmed { tries: TRIES };

/// What the loader must remember. Every change is stored before it takes effect.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct BootState {
    /// The slot in normal use.
    pub active: Slot,
    pub a: SlotState,
    pub b: SlotState,
}

/// The operation needs a confirmed running system.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotReady;

impl BootState {
    pub const SIZE: usize = 8;

    /// Used when nothing valid is stored. The check before each start sorts
    /// out the slots without an image.
    pub const UNKNOWN: Self = Self {
        active: Slot::A,
        a: FULL,
        b: FULL,
    };

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let slot = |state| match state {
            SlotState::Empty => [0, 0],
            SlotState::Trial { started } => [1, started.into()],
            SlotState::Confirmed { tries } => [2, tries],
            SlotState::Bad => [3, 0],
        };
        let ([a0, a1], [b0, b1]) = (slot(self.a), slot(self.b));
        [1, (self.active == Slot::B).into(), a0, a1, b0, b1, 0, 0]
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let slot = |kind, value| {
            Some(match (kind, value) {
                (0, 0) => SlotState::Empty,
                (1, 0 | 1) => SlotState::Trial {
                    started: value == 1,
                },
                (2, 0..=TRIES) => SlotState::Confirmed { tries: value },
                (3, 0) => SlotState::Bad,
                _ => return None,
            })
        };
        let &[1, active @ (0 | 1), a0, a1, b0, b1, 0, 0] = bytes else {
            return None;
        };
        Some(Self {
            active: if active == 0 { Slot::A } else { Slot::B },
            a: slot(a0, a1)?,
            b: slot(b0, b1)?,
        })
    }

    pub fn get(&self, slot: Slot) -> SlotState {
        match slot {
            Slot::A => self.a,
            Slot::B => self.b,
        }
    }

    fn with(mut self, slot: Slot, state: SlotState) -> Self {
        match slot {
            Slot::A => self.a = state,
            Slot::B => self.b = state,
        }
        self
    }

    /// The running system is healthy: its starts no longer count against it.
    pub fn healthy(self, running: Slot) -> Self {
        match self.get(running) {
            SlotState::Confirmed { .. } => self.with(running, FULL),
            _ => self,
        }
    }

    /// The admin keeps the running system.
    pub fn confirm(self, running: Slot) -> Self {
        Self {
            active: running,
            ..self.with(running, FULL)
        }
    }

    /// Before the slot that is not running is overwritten. Refused while the
    /// running system is on trial, since the other slot is its way back.
    pub fn begin_update(self, running: Slot) -> Result<Self, NotReady> {
        match self.get(running) {
            SlotState::Confirmed { .. } => Ok(Self {
                active: running,
                ..self.with(running.other(), SlotState::Empty)
            }),
            _ => Err(NotReady),
        }
    }

    /// After the new image was written and read back.
    pub fn finish_update(self, running: Slot) -> Self {
        self.with(running.other(), SlotState::Trial { started: false })
    }

    /// Whether a slot is confirmed, or an update waits for its first start.
    fn has_candidate(&self) -> bool {
        let confirmed = |s| matches!(s, SlotState::Confirmed { .. });
        confirmed(self.a)
            || confirmed(self.b)
            || self.get(self.active.other()) == SlotState::Trial { started: false }
    }

    /// The slot to try first, and the state to store before trying it.
    fn choose(self) -> (Slot, Self) {
        let (active, other) = (self.active, self.active.other());
        let last_try = SlotState::Confirmed { tries: TRIES - 1 };
        let started = SlotState::Trial { started: true };
        match (self.get(active), self.get(other)) {
            (_, SlotState::Trial { started: false }) => {
                // The active slot gets all its tries for the way back.
                (other, self.healthy(active).with(other, started))
            }
            (SlotState::Confirmed { tries: 0 }, SlotState::Confirmed { .. }) => {
                let state = self.with(active, FULL).with(other, last_try);
                (
                    other,
                    Self {
                        active: other,
                        ..state
                    },
                )
            }
            // Give an image that nobody confirmed one start, then return to the
            // active slot. If there is none, the check finds out at once.
            (SlotState::Confirmed { tries: 0 }, _) => (other, self.with(active, FULL)),
            (SlotState::Confirmed { tries }, _) => {
                let tries = tries.saturating_sub(1);
                (active, self.with(active, SlotState::Confirmed { tries }))
            }
            (_, SlotState::Confirmed { .. }) => {
                let state = Self {
                    active: other,
                    ..self
                };
                (other, state.with(other, last_try))
            }
            _ => (active, self),
        }
    }
}

/// The result of loading an image and checking its signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Check {
    Good,
    /// Certainly not a correctly signed image.
    Bad,
    /// The device failed, which says nothing about the image.
    Unreadable,
}

/// What [`boot`] needs from the machine.
pub trait Loader {
    /// Stores the state; false if that failed.
    fn save(&mut self, state: &BootState) -> bool;
    /// Loads the image of a slot into memory and checks it there.
    fn check(&mut self, slot: Slot) -> Check;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Start {
    /// Start the image that was checked last. On trial, the system must reset
    /// itself unless the admin confirms it in time.
    Image { slot: Slot, trial: bool },
    /// Neither slot holds a correctly signed image.
    Rescue,
    /// The storage could not be read. Reset and try again.
    Retry,
}

/// What the loader tells the system it starts, as the value of register r1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Started {
    pub slot: Slot,
    pub trial: bool,
}

impl Started {
    /// In the upper half, so that a value left there by U-Boot is not mistaken
    /// for ours.
    const MAGIC: u32 = 0x4f42 << 16;

    pub fn encode(self) -> u32 {
        Self::MAGIC | u32::from(self.trial) << 1 | u32::from(self.slot == Slot::B)
    }

    /// `None` if the system was not started by the loader.
    pub fn decode(value: u32) -> Option<Self> {
        (value & !3 == Self::MAGIC).then_some(Self {
            slot: if value & 1 == 0 { Slot::A } else { Slot::B },
            trial: value & 2 != 0,
        })
    }
}

/// Decides what to start. `stored` is the state found on the device, if any.
pub fn boot(stored: Option<BootState>, loader: &mut impl Loader) -> Start {
    // If no slot is known to be good, both must get their turn.
    let mut state = stored
        .filter(BootState::has_candidate)
        .unwrap_or(BootState::UNKNOWN);
    let (mut first, mut chosen) = state.choose();
    if !loader.save(&chosen) && is_trial(&chosen, first) {
        // Without a record of this start it could be repeated forever.
        (first, chosen) = (first.other(), state);
    }
    state = chosen;

    let mut unreadable = false;
    for slot in [first, first.other()] {
        // One wrong bit on the way from the disk must not cost a slot its place, nor confirm
        // the other one. So it takes two looks to find an image bad.
        let mut check = loader.check(slot);
        if check == Check::Bad {
            check = loader.check(slot);
        }
        match check {
            Check::Good => {
                let other = state.get(slot.other());
                let alone = !unreadable && matches!(other, SlotState::Bad | SlotState::Empty);
                if is_trial(&state, slot) && alone {
                    // There is nothing to go back to.
                    state = state.confirm(slot);
                    loader.save(&state);
                }
                let trial = is_trial(&state, slot);
                return Start::Image { slot, trial };
            }
            Check::Bad => {
                state = state.with(slot, SlotState::Bad);
                loader.save(&state);
            }
            Check::Unreadable => unreadable = true,
        }
    }
    if unreadable {
        Start::Retry
    } else {
        Start::Rescue
    }
}

fn is_trial(state: &BootState, slot: Slot) -> bool {
    !matches!(state.get(slot), SlotState::Confirmed { .. })
}
