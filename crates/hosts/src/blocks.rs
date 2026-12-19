//! The list of blocked hosts, as it is stored.
//!
//! The router has no clock. So a block with an end counts the time that the router runs,
//! and so does its age. See docs/architecture.md, section 5.6.

use heapless::{String, Vec};

use crate::{BLOCKED, Mac, is_device};

/// How long a block for a time may be.
pub const MIN_SECONDS: u32 = 10;
pub const MAX_SECONDS: u32 = 366 * 86_400;
/// The time left is stored this often, as long as some block has an end. Else only the age
/// changes, which matters less.
const SAVE_SECS: u32 = 600;
const SAVE_AGE_SECS: u32 = 86_400;
const VERSION: u8 = 1;

pub type Text = String<32>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    pub mac: Mac,
    /// Seconds until it ends. `None`: when somebody ends it.
    pub left: Option<u32>,
    /// Seconds since it began.
    pub age: u32,
    /// Which administrator did it.
    pub by: Text,
    /// What the host was called. May be empty.
    pub name: Text,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Replaces an earlier block of the same host.
    Block(Block),
    Unblock(Mac),
}

/// Why a command changes nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Nobody can have this address, or the time makes no sense.
    Invalid,
    Full,
    NotBlocked,
}

#[derive(Default)]
pub struct Blocks {
    list: Vec<Block, BLOCKED>,
    /// Seconds since this was last taken to be stored.
    unsaved: u32,
    changed: bool,
}

fn put_text(out: &mut [u8], text: &Text) {
    let len = u8::try_from(text.len()).unwrap_or(0);
    for (to, from) in out.iter_mut().zip([len].iter().chain(text.as_bytes())) {
        *to = *from;
    }
}

/// A length, and room for the text. Only what can be printed counts as text.
fn take_text(bytes: &[u8]) -> Option<Text> {
    let (len, rest) = bytes.split_first()?;
    let text = str::from_utf8(rest.get(..usize::from(*len))?).ok()?;
    let good = text.bytes().all(|b| matches!(b, b' '..=b'~'));
    good.then(|| text.try_into().ok())?
}

impl Block {
    pub const LEN: usize = 6 + 4 + 4 + 33 + 33;

    fn is_valid(&self) -> bool {
        is_device(self.mac) && self.left.is_none_or(|s| s <= MAX_SECONDS)
    }

    fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        let (mac, rest) = out.split_at_mut(6);
        mac.copy_from_slice(&self.mac);
        let (left, rest) = rest.split_at_mut(4);
        left.copy_from_slice(&self.left.unwrap_or(u32::MAX).to_le_bytes());
        let (age, rest) = rest.split_at_mut(4);
        age.copy_from_slice(&self.age.to_le_bytes());
        let (by, name) = rest.split_at_mut(33);
        put_text(by, &self.by);
        put_text(name, &self.name);
        out
    }

    fn decode(bytes: &[u8; Self::LEN]) -> Option<Self> {
        let (mac, rest) = bytes.split_first_chunk::<6>()?;
        let (left, rest) = rest.split_first_chunk::<4>()?;
        let (age, rest) = rest.split_first_chunk::<4>()?;
        let (by, name) = rest.split_at_checked(33)?;
        let new = Self {
            mac: *mac,
            left: Some(u32::from_le_bytes(*left)).filter(|s| *s != u32::MAX),
            age: u32::from_le_bytes(*age),
            by: take_text(by)?,
            name: take_text(name)?,
        };
        new.is_valid().then_some(new)
    }
}

impl Command {
    pub const LEN: usize = 1 + Block::LEN;

    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0; Self::LEN];
        let (kind, rest) = out.split_at_mut(1);
        match self {
            Self::Block(block) => {
                kind.fill(1);
                rest.copy_from_slice(&block.encode());
            }
            Self::Unblock(mac) => {
                kind.fill(2);
                rest.iter_mut().zip(mac).for_each(|(to, b)| *to = *b);
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (kind, rest) = bytes.split_first()?;
        let rest: &[u8; Block::LEN] = rest.try_into().ok()?;
        match kind {
            1 => Block::decode(rest).map(Self::Block),
            2 => rest.first_chunk().copied().map(Self::Unblock),
            _ => None,
        }
    }
}

impl Blocks {
    /// Bytes on the disk.
    pub const SIZE: usize = 2 + BLOCKED * Block::LEN;

    /// What was stored. A list with any mistake counts as none.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let [VERSION, count, rest @ ..] = bytes else {
            return None;
        };
        let (blocks, rest) = rest.as_chunks();
        if blocks.len() != usize::from(*count) || !rest.is_empty() {
            return None;
        }
        let mut new = Self::default();
        for block in blocks {
            let block = Block::decode(block)?;
            if new.find(block.mac).is_some() {
                return None;
            }
            new.list.push(block).ok()?;
        }
        Some(new)
    }

    pub fn encode(&self) -> Vec<u8, { Self::SIZE }> {
        let mut out = Vec::new();
        let count = u8::try_from(self.list.len()).unwrap_or(0);
        // It is large enough for all.
        let _ = out.extend_from_slice(&[VERSION, count]);
        for block in &self.list {
            let _ = out.extend_from_slice(&block.encode());
        }
        out
    }

    fn find(&self, mac: Mac) -> Option<usize> {
        self.list.iter().position(|b| b.mac == mac)
    }

    pub fn list(&self) -> &[Block] {
        &self.list
    }

    pub fn macs(&self) -> Vec<Mac, BLOCKED> {
        self.list.iter().map(|b| b.mac).collect()
    }

    pub fn change(&mut self, command: Command) -> Result<(), Refused> {
        match command {
            Command::Block(block) => {
                if !block.is_valid() || block.left.is_some_and(|s| s < MIN_SECONDS) {
                    return Err(Refused::Invalid);
                }
                let known = self.find(block.mac);
                match known.and_then(|n| self.list.get_mut(n)) {
                    Some(old) => *old = block,
                    None => self.list.push(block).map_err(|_| Refused::Full)?,
                }
            }
            Command::Unblock(mac) => {
                let n = self.find(mac).ok_or(Refused::NotBlocked)?;
                self.list.remove(n);
            }
        }
        self.changed = true;
        Ok(())
    }

    /// The router has run for so many seconds more. Calls `ended` for each block that ends
    /// with that.
    pub fn pass(&mut self, seconds: u32, mut ended: impl FnMut(&Block)) {
        self.unsaved = self.unsaved.saturating_add(seconds);
        let before = self.list.len();
        self.list.retain_mut(|b| {
            b.age = b.age.saturating_add(seconds);
            b.left = b.left.map(|s| s.saturating_sub(seconds));
            let over = b.left == Some(0);
            if over {
                ended(b);
            }
            !over
        });
        self.changed |= self.list.len() != before;
    }

    /// Whether it is time to store the list, and then to call [`Blocks::saved`].
    pub fn is_due(&self) -> bool {
        let every = match self.list.iter().any(|b| b.left.is_some()) {
            true => SAVE_SECS,
            false => SAVE_AGE_SECS,
        };
        self.changed || !self.list.is_empty() && self.unsaved >= every
    }

    /// Makes it due now, if anything has changed at all.
    pub fn hurry(&mut self) {
        self.changed |= !self.list.is_empty() && self.unsaved > 0;
    }

    pub fn saved(&mut self) {
        (self.changed, self.unsaved) = (false, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(n: u8, left: Option<u32>) -> Block {
        Block {
            mac: [2, 0, 0, 0, 0, n],
            left,
            age: 0,
            by: "laptop".try_into().unwrap(),
            name: "tv".try_into().unwrap(),
        }
    }

    fn ended(blocks: &mut Blocks, seconds: u32) -> usize {
        let mut count = 0;
        blocks.pass(seconds, |_| count += 1);
        count
    }

    #[test]
    fn a_block_ends_after_its_time_whatever_happens_in_between() {
        let mut blocks = Blocks::default();
        blocks.change(Command::Block(block(1, Some(3600)))).unwrap();
        blocks.change(Command::Block(block(2, None))).unwrap();
        let (mut ran, mut disk) = (0, blocks.encode());
        // Power is cut now and then, at any time after something was stored.
        for cut in 0..1000 {
            let mut now = Blocks::decode(&disk).unwrap();
            for _ in 0..600 + cut * 7 % 900 {
                ran += 1;
                assert!(ran >= 3600 || now.list().len() == 2, "too early");
                ended(&mut now, 1);
                if now.is_due() {
                    disk = now.encode();
                    now.saved();
                }
            }
            if now.list().len() == 1 {
                break;
            }
        }
        // Each cut repeats less than ten minutes.
        assert!(ran < 3600 * 3, "{ran}");
        let left = Blocks::decode(&disk).unwrap();
        assert_eq!(left.list()[0].mac, [2, 0, 0, 0, 0, 2]);
        assert_eq!(left.list()[0].left, None);
    }

    #[test]
    fn commands() {
        let mut blocks = Blocks::default();
        let bad = [
            block(1, Some(0)),
            block(1, Some(9)),
            block(1, Some(MAX_SECONDS + 1)),
            Block {
                mac: [0xff; 6],
                ..block(1, None)
            },
            Block {
                mac: [0; 6],
                ..block(1, None)
            },
        ];
        for b in bad {
            assert_eq!(blocks.change(Command::Block(b)), Err(Refused::Invalid));
        }
        assert!(!blocks.is_due());
        for n in 0..BLOCKED as u8 {
            blocks.change(Command::Block(block(n, None))).unwrap();
        }
        assert!(blocks.is_due());
        blocks.saved();
        assert!(!blocks.is_due());
        assert_eq!(
            blocks.change(Command::Block(block(99, None))),
            Err(Refused::Full)
        );
        // A new time for one that is blocked.
        blocks.change(Command::Block(block(5, Some(60)))).unwrap();
        assert_eq!(blocks.list().len(), BLOCKED);
        assert_eq!(ended(&mut blocks, 60), 1);
        assert_eq!(
            blocks.change(Command::Unblock(block(5, None).mac)),
            Err(Refused::NotBlocked)
        );
        blocks.change(Command::Unblock(block(6, None).mac)).unwrap();
        assert_eq!(blocks.macs().len(), BLOCKED - 2);
    }

    #[test]
    fn only_a_perfect_list_is_used() {
        let mut blocks = Blocks::default();
        blocks.change(Command::Block(block(1, Some(3600)))).unwrap();
        blocks.change(Command::Block(block(2, None))).unwrap();
        let good = blocks.encode();
        assert_eq!(Blocks::decode(&good).unwrap().list(), blocks.list());
        assert!(Blocks::decode(&[]).is_none());
        for len in 0..good.len() {
            assert!(Blocks::decode(&good[..len]).is_none());
        }
        // Anything else is read or refused, and never panics.
        for (at, bit) in (0..good.len()).flat_map(|at| (0..8).map(move |bit| (at, bit))) {
            let mut bad = good.clone();
            bad[at] ^= 1 << bit;
            if let Some(list) = Blocks::decode(&bad) {
                assert!(list.list().iter().all(Block::is_valid));
            }
        }
        for command in [
            Command::Block(block(3, Some(50))),
            Command::Block(block(3, None)),
            Command::Unblock([2; 6]),
        ] {
            assert_eq!(Command::decode(&command.encode()), Some(command));
        }
        assert_eq!(Command::decode(&[0; Command::LEN]), None);
        assert_eq!(Command::decode(&[1; 5]), None);
    }
}
