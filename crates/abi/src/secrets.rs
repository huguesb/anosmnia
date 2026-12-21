//! The secrets that an administrator brings. The admin service can change them but not read
//! them. The tunnel service can read a preshared key whose name it knows, and the telemetry
//! service the login that its config names.

/// Longest name, in bytes. Shorter ones are filled up with zeros.
pub const SECRET_NAME: usize = 32;
/// The size of a login, which is a line of text and filled up with zeros.
pub const LOGIN_LEN: usize = 192;
/// Most secrets of one kind at one time.
const PLACES: usize = 4;
/// Length of encoded [`SecretNames`].
pub const SECRET_NAMES_LEN: usize = 1 + PLACES * SECRET_NAME;

/// Which secrets of one kind there are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SecretNames {
    /// Something is stored, but it cannot be read.
    pub damaged: bool,
    /// Their names. A free place is all zeros.
    pub names: [[u8; SECRET_NAME]; PLACES],
}

impl SecretNames {
    /// One byte for the damage, then the names.
    pub fn encode(&self) -> [u8; SECRET_NAMES_LEN] {
        let mut out = [0; SECRET_NAMES_LEN];
        out[0] = self.damaged.into();
        out[1..].copy_from_slice(self.names.as_flattened());
        out
    }

    /// The reverse.
    pub fn decode(b: &[u8; SECRET_NAMES_LEN]) -> Self {
        Self {
            damaged: b[0] != 0,
            names: core::array::from_fn(|i| core::array::from_fn(|k| b[1 + i * SECRET_NAME + k])),
        }
    }
}

/// A change of the secrets of one kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SecretChange {
    /// Add one.
    Add = 0,
    /// Remove one that no config uses.
    Remove = 1,
    /// Give up all of them because they cannot be read.
    DiscardDamaged = 2,
    /// Ask whether the last change is stored.
    Finish = 3,
    /// Say what adding this one would do: [`SecretAnswer::Done`] if it is possible.
    WouldAdd = 4,
    /// The same for removing one.
    WouldRemove = 5,
}

/// The answer to a [`SecretChange`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SecretAnswer {
    /// It is done, and would survive losing power.
    Done = 0,
    /// It has begun. Ask with [`SecretChange::Finish`] until it is done.
    Wait = 1,
    /// There is no disk, or no code to write to it.
    CannotStore = 2,
    /// Another one has this name.
    Exists = 3,
    /// There is no room for more.
    Full = 4,
    /// There is none with this name.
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
    /// It is all zeros, which is the same as none.
    NoSecret = 11,
    /// This very secret had this name already, so nothing was written.
    Same = 12,
}

impl SecretAnswer {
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
            11 => Self::NoSecret,
            12 => Self::Same,
            _ => Self::Disk,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_survives_encoding() {
        let some = SecretNames {
            damaged: true,
            names: core::array::from_fn(|i| [i as u8; SECRET_NAME]),
        };
        assert_eq!(SecretNames::decode(&some.encode()), some);
        for n in 0..=12 {
            assert_eq!(SecretAnswer::from_number(n) as u32, n);
        }
    }
}
