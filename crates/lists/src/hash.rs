//! SipHash-1-3 over the labels of a name, from the right, so that one pass gives the hash
//! of each name that it is below.

use crate::MAX_LABELS;

/// Unknown to others until the file exists, so nobody can choose names for one bucket or
/// one that is taken for a listed one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Salt(pub [u64; 2]);

#[derive(Clone, Copy)]
struct Sip([u64; 4]);

impl Sip {
    fn new(Salt([a, b]): Salt) -> Self {
        Self([
            a ^ 0x736f_6d65_7073_6575,
            b ^ 0x646f_7261_6e64_6f6d,
            a ^ 0x6c79_6765_6e65_7261,
            b ^ 0x7465_6462_7974_6573,
        ])
    }

    fn round(&mut self) {
        let [a, b, c, d] = &mut self.0;
        *a = a.wrapping_add(*b);
        *b = b.rotate_left(13) ^ *a;
        *a = a.rotate_left(32);
        *c = c.wrapping_add(*d);
        *d = d.rotate_left(16) ^ *c;
        *a = a.wrapping_add(*d);
        *d = d.rotate_left(21) ^ *a;
        *c = c.wrapping_add(*b);
        *b = b.rotate_left(17) ^ *c;
        *c = c.rotate_left(32);
    }

    /// A label with its length in front, filled up with zeros.
    fn label(&mut self, label: &[u8]) {
        for part in label.chunks(8) {
            let mut word = [0; 8];
            word.iter_mut().zip(part).for_each(|(w, p)| *w = *p);
            let word = u64::from_le_bytes(word);
            self.0[3] ^= word;
            self.round();
            self.0[0] ^= word;
        }
    }

    fn end(mut self) -> u64 {
        self.0[2] ^= 0xff;
        (0..3).for_each(|_| self.round());
        let [a, b, c, d] = self.0;
        a ^ b ^ c ^ d
    }
}

/// The hashes of all names that `name` is or is below, the shortest first, but none of a
/// single label.
pub(crate) struct Suffixes<'a> {
    name: &'a [u8],
    /// Where the last labels begin.
    starts: [u8; MAX_LABELS],
    left: usize,
    state: Sip,
}

impl<'a> Suffixes<'a> {
    /// The name is as in a DNS message, in lower case. The zero at its end may be missing.
    pub fn new(salt: Salt, name: &'a [u8]) -> Self {
        let mut starts = [0; MAX_LABELS];
        let (mut left, mut at) = (0usize, 0u8);
        while let Some(&len @ 1..) = name.get(usize::from(at)) {
            if left == MAX_LABELS {
                starts.copy_within(1.., 0);
                left = MAX_LABELS.saturating_sub(1);
            }
            if let Some(start) = starts.get_mut(left) {
                *start = at;
            }
            left = left.saturating_add(1);
            let Some(next) = at.checked_add(len).and_then(|n| n.checked_add(1)) else {
                break;
            };
            at = next;
        }
        let mut new = Self {
            name,
            starts,
            left,
            state: Sip::new(salt),
        };
        new.add();
        new
    }

    /// Adds the next label.
    fn add(&mut self) -> Option<()> {
        self.left = self.left.checked_sub(1)?;
        let label = self.name.get(usize::from(*self.starts.get(self.left)?)..)?;
        let len = usize::from(*label.first()?).saturating_add(1);
        self.state.label(label.get(..len).unwrap_or(label));
        Some(())
    }
}

impl Iterator for Suffixes<'_> {
    type Item = u64;

    fn next(&mut self) -> Option<u64> {
        self.add()?;
        Some(self.state.end())
    }
}
