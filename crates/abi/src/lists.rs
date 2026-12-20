//! Blocklists, for the admin and telemetry services.

/// Categories in the lists.
pub const LIST_CATEGORIES: usize = 4;
/// Longest name of one.
pub const LIST_CATEGORY_NAME: usize = 16;
const CATEGORY_LEN: usize = LIST_CATEGORY_NAME + 4 * 4;
/// Length of encoded [`Lists`].
pub const LISTS_LEN: usize = 32 + LIST_CATEGORIES * CATEGORY_LEN;

/// The lists in use, and new ones on their way.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Lists {
    /// The router has started and still reads those on its disk, so nothing is blocked.
    pub loading: bool,
    /// How far the last new ones have got.
    pub arrival: ListsArrival,
    /// Whether those in use are on the disk.
    pub kept: ListsKept,
    /// When their oldest part was current, in seconds since 1970. 0 if there are none.
    pub made: u64,
    /// How many names there are, and address ranges.
    pub names: u32,
    #[allow(missing_docs)]
    pub ranges: u32,
    /// Those without a name do not exist.
    pub categories: [ListCategory; LIST_CATEGORIES],
}

/// One bit in what is said about a name or an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct ListCategory {
    /// Filled up with zeros.
    pub name: [u8; LIST_CATEGORY_NAME],
    /// How many names and addresses have it.
    pub names: u32,
    #[allow(missing_docs)]
    pub addresses: u32,
    /// Whether the config wants it blocked.
    pub wanted: bool,
    /// It is not blocked for so many seconds. 0 if it is, or if nobody wants that.
    pub off_seconds: u32,
}

/// What became of new lists. It is also the answer to a [`ListsStep`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ListsArrival {
    /// There were none since the start.
    #[default]
    None = 0,
    /// More data is needed.
    Receiving = 1,
    /// All is here.
    Checking = 2,
    /// They are in use.
    Used = 3,
    /// Refused: others are being read, checked or stored. Try again later.
    Busy = 4,
    /// Not a file with lists.
    NotLists = 5,
    /// Less than half or more than twice as much as before, or nothing.
    Unusual = 6,
    /// More than a sixteenth of all addresses, or more than a /8 in one piece.
    TooManyAddresses = 7,
    /// More or less data than it should be.
    WrongLength = 8,
    /// The contents do not fit together.
    Damaged = 9,
    /// The router has no disk that it can use.
    Unavailable = 10,
    /// Somebody who may only bring lists has brought enough of them for a day.
    TooOften = 11,
    /// With an address that is never listed.
    Special = 12,
}

/// Whether the lists in use will be there after a restart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
#[allow(missing_docs)]
pub enum ListsKept {
    #[default]
    No = 0,
    Writing = 1,
    Yes = 2,
    /// The disk did not take them.
    Failed = 3,
    /// The disk has no room for them, or cannot be written.
    NoRoom = 4,
}

/// A step of bringing new lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ListsStep {
    /// Begin with the header, which is the first 512 bytes. Somebody has sent it who may
    /// do nothing else.
    Begin = 0,
    /// The same from an administrator.
    BeginAsAdmin = 1,
    /// The same from one who knows that the lists are unusual.
    BeginForced = 2,
    /// Take the next part.
    Data = 3,
    /// Nothing more will come.
    End = 4,
}

/// What to look for in the lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Listed {
    /// A name as in a DNS message, in lower case.
    Name = 0,
    /// Four bytes.
    Address = 1,
}

impl ListsArrival {
    /// The reverse of `as u8`.
    pub fn from_number(n: u8) -> Self {
        match n {
            0 => Self::None,
            1 => Self::Receiving,
            2 => Self::Checking,
            3 => Self::Used,
            4 => Self::Busy,
            5 => Self::NotLists,
            6 => Self::Unusual,
            7 => Self::TooManyAddresses,
            8 => Self::WrongLength,
            9 => Self::Damaged,
            11 => Self::TooOften,
            12 => Self::Special,
            _ => Self::Unavailable,
        }
    }
}

impl ListCategory {
    /// Empty if there is no such category.
    pub fn name(&self) -> &str {
        let mut parts = self.name.split(|b| *b == 0);
        core::str::from_utf8(parts.next().unwrap_or_default()).unwrap_or_default()
    }
}

/// Reads or writes one field after the other.
struct Fields<B>(B, usize);

impl Fields<&mut [u8; LISTS_LEN]> {
    fn put(&mut self, bytes: &[u8]) {
        self.0[self.1..][..bytes.len()].copy_from_slice(bytes);
        self.1 += bytes.len();
    }
}

impl Fields<&[u8; LISTS_LEN]> {
    fn take<const N: usize>(&mut self) -> [u8; N] {
        let at = self.1;
        self.1 += N;
        core::array::from_fn(|i| self.0[at + i])
    }

    fn number(&mut self) -> u32 {
        u32::from_le_bytes(self.take())
    }
}

impl Lists {
    /// All fields in their order, and then the same for each category. Numbers have the
    /// low bytes first, and the first four fields take 16 bytes.
    pub fn encode(&self) -> [u8; LISTS_LEN] {
        let mut out = [0; LISTS_LEN];
        let mut fields = Fields(&mut out, 0);
        let flags = [self.loading.into(), self.arrival as u8, self.kept as u8, 0];
        fields.put(&flags);
        fields.put(&[0; 4]);
        fields.put(&self.made.to_le_bytes());
        fields.put(&self.names.to_le_bytes());
        fields.put(&self.ranges.to_le_bytes());
        fields.put(&[0; 8]);
        for c in &self.categories {
            fields.put(&c.name);
            for n in [c.names, c.addresses, c.wanted.into(), c.off_seconds] {
                fields.put(&n.to_le_bytes());
            }
        }
        out
    }

    /// The reverse.
    pub fn decode(bytes: &[u8; LISTS_LEN]) -> Self {
        let mut fields = Fields(bytes, 0);
        let [loading, arrival, kept, _] = fields.take();
        let _: [u8; 4] = fields.take();
        let made = u64::from_le_bytes(fields.take());
        let (names, ranges) = (fields.number(), fields.number());
        let _: [u8; 8] = fields.take();
        Self {
            loading: loading != 0,
            arrival: ListsArrival::from_number(arrival),
            kept: match kept {
                0 => ListsKept::No,
                1 => ListsKept::Writing,
                2 => ListsKept::Yes,
                3 => ListsKept::Failed,
                _ => ListsKept::NoRoom,
            },
            made,
            names,
            ranges,
            categories: core::array::from_fn(|_| ListCategory {
                name: fields.take(),
                names: fields.number(),
                addresses: fields.number(),
                wanted: fields.number() != 0,
                off_seconds: fields.number(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_survive_encoding() {
        let mut lists = Lists {
            loading: true,
            arrival: ListsArrival::Unusual,
            kept: ListsKept::Failed,
            made: 1 << 40 | 7,
            names: 2_000_000,
            ranges: 500_000,
            categories: [ListCategory::default(); LIST_CATEGORIES],
        };
        lists.categories[0].name = *b"sixteen-letters.";
        lists.categories[3] = ListCategory {
            name: *b"ads\0\0\0\0\0\0\0\0\0\0\0\0\0",
            names: 5,
            addresses: 6,
            wanted: true,
            off_seconds: 7,
        };
        assert_eq!(Lists::decode(&lists.encode()), lists);
        assert_eq!(lists.categories[3].name(), "ads");
        assert_eq!(lists.categories[1].name(), "");
        assert_eq!(Lists::decode(&[0; LISTS_LEN]), Lists::default());
    }

    #[test]
    fn answers_survive_as_numbers() {
        for n in 0..=12 {
            assert_eq!(ListsArrival::from_number(n) as u8, n);
        }
    }
}
