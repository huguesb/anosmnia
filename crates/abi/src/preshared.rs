//! The preshared keys of the tunnels. The admin service can change them but not read
//! them; the tunnel service can read one whose name it knows.

/// Longest name, in bytes. Shorter ones are filled up with zeros.
pub const PRESHARED_NAME: usize = 32;
/// Most keys at one time.
const KEYS: usize = 4;
/// Length of an encoded [`Preshared`].
pub const PRESHARED_LEN: usize = 1 + KEYS * PRESHARED_NAME;

/// Which keys there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Preshared {
    /// Something is stored, but it cannot be read.
    pub damaged: bool,
    /// Their names. A free place is all zeros.
    pub names: [[u8; PRESHARED_NAME]; KEYS],
}

impl Preshared {
    /// One byte for the damage, then the names.
    pub fn encode(&self) -> [u8; PRESHARED_LEN] {
        let mut out = [0; PRESHARED_LEN];
        out[0] = self.damaged.into();
        out[1..].copy_from_slice(self.names.as_flattened());
        out
    }

    /// The reverse.
    pub fn decode(b: &[u8; PRESHARED_LEN]) -> Self {
        Self {
            damaged: b[0] != 0,
            names: core::array::from_fn(|i| {
                core::array::from_fn(|k| b[1 + i * PRESHARED_NAME + k])
            }),
        }
    }
}

/// A change of the preshared keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PresharedChange {
    /// Add a key.
    Add = 0,
    /// Remove one that no config uses.
    Remove = 1,
    /// Give up all keys because they cannot be read.
    DiscardDamaged = 2,
    /// Ask whether the last change is stored.
    Finish = 3,
}

/// The answer to a [`PresharedChange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum PresharedAnswer {
    /// It is done, and would survive losing power.
    Done = 0,
    /// It has begun. Ask with [`PresharedChange::Finish`] until it is done.
    Wait = 1,
    /// There is no disk, or no code to write to it.
    CannotStore = 2,
    /// Another key has this name.
    Exists = 3,
    /// There is no room for more.
    Full = 4,
    /// There is no key with this name.
    Unknown = 5,
    /// The running or the stored config needs it.
    InUse = 6,
    /// What is stored cannot be read. It stays as it is.
    Damaged = 7,
    /// It is not damaged.
    NotDamaged = 8,
    /// Not a usable name.
    BadName = 9,
    /// The disk failed, or has not finished an earlier change. A change that has begun
    /// may still be made later.
    Disk = 10,
    /// The key is all zeros, which is the same as none.
    NoKey = 11,
}

impl PresharedAnswer {
    /// The reverse of `as u32`.
    pub fn from_number(n: u32) -> Self {
        match n {
            0 => Self::Done,
            1 => Self::Wait,
            2 => Self::CannotStore,
            3 => Self::Exists,
            4 => Self::Full,
            5 => Self::Unknown,
            6 => Self::InUse,
            7 => Self::Damaged,
            8 => Self::NotDamaged,
            9 => Self::BadName,
            11 => Self::NoKey,
            _ => Self::Disk,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_survives_encoding() {
        let some = Preshared {
            damaged: true,
            names: core::array::from_fn(|i| [i as u8; PRESHARED_NAME]),
        };
        assert_eq!(Preshared::decode(&some.encode()), some);
        for n in 0..=11 {
            assert_eq!(PresharedAnswer::from_number(n) as u32, n);
        }
    }
}
