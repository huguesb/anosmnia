//! The running system and its storage, for the admin service.

/// Length of an encoded [`System`].
pub const SYSTEM_LEN: usize = 16 + LAST_START_LEN + 1 + 32 + 1 + 32 + 12 + 32;
/// Room for why the router started.
pub const LAST_START_LEN: usize = 64;

/// The state of the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Disk {
    /// The last operation succeeded.
    Good = 0,
    /// The last operation failed.
    Failing = 1,
    /// There is none, or not one that was set up for this system.
    Missing = 2,
    /// The kernel was built without the code to write to it.
    ReadOnly = 3,
}

/// Where the router's own keys come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Keys {
    /// There are none, or not yet. The log says why.
    None = 0,
    /// The router has made them, and they are on its disk.
    Own = 1,
    /// They are part of the image, as in builds for tests.
    Image = 2,
}

/// An image that was written and checked, and that the next start tries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Waiting {
    /// As in [`System`].
    pub version: [u32; 3],
    /// As in [`System`].
    pub image: [u8; 32],
}

/// The running system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct System {
    /// 0 for A and 1 for B, unless something other than our loader started it.
    pub slot: Option<u8>,
    /// Whether it still waits to be confirmed.
    pub on_trial: bool,
    /// Major, minor and patch, if it was started from a slot.
    pub version: Option<[u32; 3]>,
    /// The SHA-256 of that image without its header, or zeros.
    pub image: [u8; 32],
    /// State of the disk.
    pub disk: Disk,
    /// Why the router started, as text padded with zeros. A long one is cut off.
    pub last_start: [u8; LAST_START_LEN],
    /// The router's own keys.
    pub keys: Keys,
    /// The public key of its tunnels. Zero if there is none.
    pub tunnel_key: [u8; 32],
    /// The config that is running is not the one that is stored.
    pub config_on_trial: bool,
    /// The one that is stored is the copy for older systems, without what they do not know.
    pub config_is_older_form: bool,
    /// Another image, which the next start tries.
    pub waiting: Option<Waiting>,
}

impl System {
    /// Slot or 255, trial, disk, whether there is a version, the version with the
    /// low bytes first, the text, the keys, in two bits what is said of the config and in a
    /// third whether something waits, the image, and the version and image of what waits.
    pub fn encode(&self) -> [u8; SYSTEM_LEN] {
        let mut out = [0; SYSTEM_LEN];
        out[0] = self.slot.unwrap_or(u8::MAX);
        out[1] = self.on_trial.into();
        out[2] = self.disk as u8;
        out[3] = self.version.is_some().into();
        let numbers = |out: &mut [u8], version: [u32; 3]| {
            for (out, n) in out.as_chunks_mut().0.iter_mut().zip(version) {
                *out = n.to_le_bytes();
            }
        };
        numbers(&mut out[4..16], self.version.unwrap_or_default());
        let (last_start, keys) = out[16..].split_at_mut(LAST_START_LEN);
        last_start.copy_from_slice(&self.last_start);
        keys[0] = self.keys as u8;
        keys[1..33].copy_from_slice(&self.tunnel_key);
        keys[33] = u8::from(self.config_on_trial) | u8::from(self.config_is_older_form) << 1;
        keys[34..66].copy_from_slice(&self.image);
        if let Some(waiting) = &self.waiting {
            keys[33] |= 4;
            numbers(&mut keys[66..78], waiting.version);
            keys[78..].copy_from_slice(&waiting.image);
        }
        out
    }

    /// The reverse.
    pub fn decode(b: &[u8; SYSTEM_LEN]) -> Self {
        let version = |at: usize| {
            core::array::from_fn(|i| {
                u32::from_le_bytes(core::array::from_fn(|k| b[at + 4 * i + k]))
            })
        };
        Self {
            slot: (b[0] < 2).then_some(b[0]),
            on_trial: b[1] != 0,
            version: (b[3] != 0).then(|| version(4)),
            disk: match b[2] {
                0 => Disk::Good,
                1 => Disk::Failing,
                2 => Disk::Missing,
                _ => Disk::ReadOnly,
            },
            last_start: core::array::from_fn(|i| b[16 + i]),
            keys: match b[16 + LAST_START_LEN] {
                1 => Keys::Own,
                2 => Keys::Image,
                _ => Keys::None,
            },
            tunnel_key: core::array::from_fn(|i| b[17 + LAST_START_LEN + i]),
            config_on_trial: b[49 + LAST_START_LEN] & 1 != 0,
            config_is_older_form: b[49 + LAST_START_LEN] & 2 != 0,
            image: core::array::from_fn(|i| b[50 + LAST_START_LEN + i]),
            waiting: (b[49 + LAST_START_LEN] & 4 != 0).then(|| Waiting {
                version: version(82 + LAST_START_LEN),
                image: core::array::from_fn(|i| b[94 + LAST_START_LEN + i]),
            }),
        }
    }
}

/// A step of an update of the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum UpdateStep {
    /// Begin with the first block of an image, which has the signature. An update
    /// that is not complete is given up.
    Begin = 0,
    /// The same, but accept an older version than the running one.
    BeginOlder = 1,
    /// Take the next part of the payload, or some of it.
    Data = 2,
    /// Ask whether everything is written, checked, and marked for the next start.
    Finish = 3,
    /// Keep the running system. Repeat it until the answer is not `Wait`.
    Confirm = 4,
    /// Do not start the image that waits for the next start. The slot is empty then. Repeat
    /// it until the answer is not `Wait`.
    Discard = 5,
}

/// The answer to an [`UpdateStep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum UpdateAnswer {
    /// It is done, and would survive losing power where that matters.
    Done = 0,
    /// Ask again later.
    Wait = 1,
    /// There is no disk, no code to write to it, no key to check an image with, or
    /// the system was not started from a slot.
    Unsupported = 2,
    /// The running system must be confirmed first.
    OnTrial = 3,
    /// The image is older than the running system.
    Older = 4,
    /// The first block is not that of an image.
    NotAnImage = 5,
    /// Not signed with a key that this router accepts.
    WrongSignature = 6,
    /// For another kind of router.
    WrongPlatform = 7,
    /// What is on the disk is not what was signed, or it is too large.
    WrongPayload = 8,
    /// More data than announced, or no update has begun.
    WrongLength = 9,
    /// The disk failed.
    Disk = 10,
}

impl UpdateAnswer {
    /// The reverse of `as u32`.
    pub fn from_number(n: u32) -> Self {
        match n {
            0 => Self::Done,
            1 => Self::Wait,
            2 => Self::Unsupported,
            3 => Self::OnTrial,
            4 => Self::Older,
            5 => Self::NotAnImage,
            6 => Self::WrongSignature,
            7 => Self::WrongPlatform,
            8 => Self::WrongPayload,
            9 => Self::WrongLength,
            _ => Self::Disk,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_system_survives_encoding() {
        let some = System {
            slot: Some(1),
            on_trial: true,
            version: Some([1, 2, 70_000]),
            image: [9; 32],
            disk: Disk::ReadOnly,
            last_start: [b'x'; LAST_START_LEN],
            keys: Keys::Own,
            tunnel_key: core::array::from_fn(|i| i as u8),
            config_on_trial: true,
            config_is_older_form: false,
            waiting: Some(Waiting {
                version: [3, 70_000, 4],
                image: core::array::from_fn(|i| 200 - i as u8),
            }),
        };
        let none = System {
            slot: None,
            version: None,
            disk: Disk::Missing,
            keys: Keys::None,
            config_on_trial: false,
            config_is_older_form: true,
            waiting: None,
            ..some
        };
        for system in [some, none] {
            assert_eq!(System::decode(&system.encode()), system);
        }
    }

    #[test]
    fn answers_survive_as_numbers() {
        for n in 0..=10 {
            assert_eq!(UpdateAnswer::from_number(n) as u32, n);
        }
    }
}
