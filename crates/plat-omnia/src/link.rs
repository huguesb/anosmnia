//! Link state.

/// Link speed in Mbit/s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Speed {
    M10,
    M100,
    M1000,
}

/// State of a link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    /// Whether frames can pass.
    pub up: bool,
    /// Meaningful only when up.
    pub speed: Speed,
    /// Meaningful only when up.
    pub full_duplex: bool,
}

impl Link {
    /// In Mbit/s, or 0 when down.
    pub fn mbit(self) -> u16 {
        match self.speed {
            _ if !self.up => 0,
            Speed::M10 => 10,
            Speed::M100 => 100,
            Speed::M1000 => 1000,
        }
    }

    /// No link.
    pub const DOWN: Self = Self {
        up: false,
        speed: Speed::M10,
        full_duplex: false,
    };
    /// The fixed link between the SoC and the switch.
    pub const GIGABIT: Self = Self {
        up: true,
        speed: Speed::M1000,
        full_duplex: true,
    };
}
