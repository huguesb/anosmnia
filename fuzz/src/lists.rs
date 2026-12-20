//! The file with blocklists, made by somebody who knows its hash. What the check accepts
//! must be what the description of the file allows, and looking something up must find
//! that, whatever the check says without a panic.
use std::sync::LazyLock;

use lists::{Category, Check, HEADER, Header, Lists, Salt, Wrong, build};
use sha2::{Digest, Sha256};

use crate::input::{Input, random};

/// As in the description of the file.
const INDEX: usize = 65_537;
const LINE: usize = 56;
const BUCKETS: usize = 1 << 20;
const LINES: usize = BUCKETS.div_ceil(LINE);

type Names = Vec<(Vec<u8>, u8)>;

struct Base {
    header: [u8; HEADER],
    words: Vec<u32>,
    names: Names,
}

fn base(names: Names, ranges: &[(u32, u8)]) -> Base {
    let categories = ["ads", "malware", "own", "x"].map(|n| Category::new(n).unwrap());
    let mut salt = 7u64;
    let file = build::file(1_797_000_000, categories, &names, ranges, || {
        salt = salt.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        Salt([salt, !salt])
    });
    let file = file.unwrap();
    let (_, words) = build::read(&file).unwrap();
    Base {
        header: *file.first_chunk().unwrap(),
        words,
        names,
    }
}

static BASES: LazyLock<[Base; 2]> = LazyLock::new(|| {
    let names = (0..300u32).map(|n| {
        let name = match n % 3 {
            0 => format!("n{n}.example"),
            1 => format!("a.n{}.example", n - 1),
            _ => format!("x.y.{n}.org"),
        };
        (build::wire(&name).unwrap(), 1 + (n % 15) as u8)
    });
    // Close together, far apart, and at both ends.
    let listed: Vec<_> = (0..60u32)
        .map(|n| {
            let first = (n % 4) * 0x5000_0000 + n * n * 31;
            (first, first + n * 9, 1 + (n % 15) as u8)
        })
        .chain([(0x0a00_0000, 0x0aff_ffff, 2), (0xffff_ff00, 0xffff_fffe, 9)])
        .collect();
    [
        base(names.collect(), &build::ranges(&listed, &[])),
        base(Vec::new(), &[]),
    ]
});

/// A file in parts that can be changed.
struct File {
    header: [u8; HEADER],
    lines: Vec<u32>,
    names: Vec<u32>,
    index: Vec<u32>,
    starts: Vec<u32>,
    sets: Vec<u32>,
}

const NAMES: usize = 32;
const RANGES: usize = 36;
const CATEGORY: usize = 40;

impl File {
    fn new(base: &Base) -> Self {
        let mut rest = &base.words[..];
        let header = Header::decode(&base.header).unwrap();
        let mut take = |n| rest.split_off(..n).unwrap().to_vec();
        Self {
            header: base.header,
            lines: take(LINES * 8),
            names: take(header.names as usize),
            index: take(INDEX),
            starts: take(header.ranges as usize),
            sets: take(header.ranges.div_ceil(8) as usize),
        }
    }

    fn put(&mut self, at: usize, value: u32) {
        self.header[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn set(&self, at: usize) -> u8 {
        (self.sets[at / 8] >> (at % 8 * 4)) as u8 & 15
    }

    /// The categories of an address, by looking at every range.
    fn address(&self, address: u32) -> u8 {
        let last = self.starts.iter().rposition(|s| *s <= address);
        last.map_or(0, |at| self.set(at))
    }

    /// How many names and addresses each category has.
    fn seen(&self) -> [[u32; 2]; 4] {
        [0, 1, 2, 3].map(|bit| {
            let has = |set: u8| set >> bit & 1 != 0;
            let names = self.names.iter().filter(|n| has(**n as u8)).count();
            let next = self.starts.iter().skip(1);
            let parts = self.starts.iter().zip(next).enumerate();
            let len = |(at, (a, b)): (usize, (&u32, &u32))| match has(self.set(at)) {
                true => u64::from(b.saturating_sub(*a)),
                false => 0,
            };
            [names as u32, parts.map(len).sum::<u64>() as u32]
        })
    }

    /// Makes what follows from other parts right again.
    fn count_again(&mut self, what: u8) {
        if what & 1 != 0 {
            let mut total = 0u32;
            for line in self.lines.as_chunks_mut::<8>().0 {
                line[0] = total;
                let counts = line[1..].iter().flat_map(|w| w.to_le_bytes());
                total += counts
                    .map(|b| u32::from(b & 15) + u32::from(b >> 4))
                    .sum::<u32>();
            }
        }
        if what & 2 != 0 {
            for (part, below) in (0u64..).zip(&mut self.index) {
                let starts = self.starts.iter();
                *below = starts.filter(|s| u64::from(**s) < part << 16).count() as u32;
            }
        }
        if what & 4 != 0 {
            for (n, [names, addresses]) in self.seen().into_iter().enumerate() {
                self.put(CATEGORY + 24 * n + 16, names);
                self.put(CATEGORY + 24 * n + 20, addresses);
            }
        }
    }

    /// Whether everything fits together, straight from the description.
    fn is_right(&self, header: &Header) -> bool {
        let mut total = 0;
        for line in self.lines.as_chunks::<8>().0 {
            if u64::from(line[0]) != total {
                return false;
            }
            let digits = line[1..]
                .iter()
                .flat_map(|w| (0..8).map(move |n| w >> (4 * n) & 15));
            total += digits.map(u64::from).sum::<u64>();
        }
        let last = &self.lines[(LINES - 1) * 8 + 1..];
        let used = BUCKETS - (LINES - 1) * LINE;
        let behind = last.iter().skip(used.div_ceil(8));
        let names = total == self.names.len() as u64
            && behind.copied().all(|w| w == 0)
            && self.names.iter().all(|n| n & 15 != 0);
        let ascending = self.starts.windows(2).all(|w| w[0] < w[1]);
        if !names || !ascending {
            return false;
        }
        let index = (0u64..).zip(&self.index).all(|(part, below)| {
            *below as usize == self.starts.partition_point(|s| u64::from(*s) < part << 16)
        });
        let mut before = 0;
        let sets = (0..self.starts.len()).all(|at| {
            let set = self.set(at);
            std::mem::replace(&mut before, set) != set
        });
        let says = header.categories.map(|c| [c.names, c.addresses]);
        index && sets && before == 0 && says == self.seen()
    }

    fn change(&mut self, i: &mut Input) {
        let op = i.u8();
        match op {
            0..32 => {
                let at = usize::from(i.u16()) % (HEADER - 32);
                self.header[at] ^= i.u8();
            }
            // More or less of something, as the header says, or not.
            32..64 => {
                let n = usize::from(i.u8()) % 40;
                let (at, all) = match op & 1 {
                    0 => (NAMES, &mut self.names),
                    _ => (RANGES, &mut self.starts),
                };
                let old = all.len();
                let new = if op & 2 == 0 {
                    old + n
                } else {
                    old.saturating_sub(n)
                };
                let value = i.u32();
                all.resize(new, value);
                for (k, late) in (1u32..).zip(all.iter_mut().skip(old)) {
                    *late = late.wrapping_add(k * 16);
                }
                self.sets.resize(self.starts.len().div_ceil(8), value);
                if op & 4 == 0 {
                    self.put(at, new as u32);
                }
            }
            64..96 => self.count_again(i.u8()),
            _ => {
                let words = match op % 5 {
                    0 => &mut self.lines,
                    1 => &mut self.names,
                    2 => &mut self.index,
                    3 => &mut self.starts,
                    _ => &mut self.sets,
                };
                if words.is_empty() {
                    return;
                }
                // Often at one of the ends.
                let len = words.len();
                let at = match i.u8() {
                    n @ 0..100 => usize::from(n) % len,
                    n @ 100..200 => len - 1 - usize::from(n - 100) % len,
                    _ => i.u32() as usize % len,
                };
                let value = match i.u8() % 6 {
                    0 => words[at] ^ 1 << (i.u8() % 32),
                    1 => words[at].wrapping_add(1),
                    2 => words[at].wrapping_sub(1),
                    3 => words[(at + 1) % len],
                    4 => i.u32(),
                    _ => {
                        words.swap(at, (at + 1) % len);
                        words[at]
                    }
                };
                words[at] = value;
            }
        }
    }

    fn words(&self) -> Vec<u32> {
        [
            &self.lines[..],
            &self.names,
            &self.index,
            &self.starts,
            &self.sets,
        ]
        .concat()
    }
}

pub fn run(data: &[u8]) {
    let mut i = Input(data);
    let how = i.u8();
    let base = &BASES[usize::from(how & 7 == 0)];
    let mut file = File::new(base);
    let asked = i.bytes(40);
    for _ in 0..24 {
        if !i.is_empty() {
            file.change(&mut i);
        }
    }
    let words = file.words();
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let hashed = [&file.header[..HEADER - 32], &bytes].concat();
    let hash = Sha256::digest(&hashed);
    let is_known = how >= 16;
    if is_known {
        file.header[HEADER - 32..].copy_from_slice(&hash);
    }

    let Some(header) = Header::decode(&file.header) else {
        return;
    };
    assert_eq!(header.encode(), file.header);
    assert!(header.words() <= lists::MAX_WORDS);
    let whole = [&file.header[..], &bytes].concat();
    let fits = header.words() == words.len();
    assert_eq!(build::read(&whole).is_some(), fits);
    let Some(lists) = Lists::new(&header, &words) else {
        assert!(header.words() > words.len());
        return;
    };

    // Looking something up does no harm, also in what is not accepted.
    // The shortest listed name that it is below counts.
    let set = |name: &[u8]| {
        let above = base.names.iter().filter(|(n, _)| name.ends_with(n));
        above
            .min_by_key(|(n, _)| n.len())
            .map_or(0, |(_, set)| *set)
    };
    let names = || base.names.iter().step_by(7).map(|(n, _)| (&n[..], set(n)));
    let found: Vec<u8> = names().map(|(n, _)| lists.name(n, 15)).collect();
    let any = lists.name(asked, how | 1);
    assert_eq!(any & !(how | 1), 0);
    let near = file
        .starts
        .iter()
        .flat_map(|s| [s.wrapping_sub(1), *s, s.wrapping_add(1)]);
    let far = asked.as_chunks().0.iter().map(|b| u32::from_le_bytes(*b));
    let addresses: Vec<u32> = near.chain(far).chain([0, u32::MAX]).collect();
    let sets: Vec<u8> = addresses.iter().map(|a| lists.address(*a)).collect();

    let mut check = Check::new(&lists);
    let most = words.len() / 128 + LINES / 128 + words.len() / 256 + 10;
    let result = (0..most)
        .find_map(|_| check.step(&lists))
        .expect("it does not end");
    // Words behind the end do not matter, neither to the check.
    let mut used = Sha256::new_with_prefix(&file.header[..HEADER - 32]);
    used.update(&bytes[..header.words() * 4]);
    let is_right_hash = used.finalize()[..] == header.hash;
    assert_eq!(result == Err(Wrong::Hash), !is_right_hash);
    if !is_right_hash || !fits {
        return;
    }
    // Both lengths may be wrong and make up for each other.
    let lens = [&file.names, &file.starts].map(|v| v.len() as u32);
    if lens != [header.names, header.ranges] {
        return;
    }
    assert_eq!(result.is_ok(), file.is_right(&header), "{result:?}");
    if result.is_err() {
        return;
    }
    let expected: Vec<u8> = addresses.iter().map(|a| file.address(*a)).collect();
    assert_eq!(sets, expected, "{addresses:x?}");
    let old = File::new(base);
    if old.lines == file.lines
        && old.names == file.names
        && header.salt == Header::decode(&base.header).unwrap().salt
    {
        assert!(names().map(|n| n.1).eq(found));
    }
    let parts = file.starts.windows(2).enumerate();
    let listed = parts
        .filter(|(at, _)| file.set(*at) != 0)
        .map(|(_, w)| w[1] - w[0]);
    assert_eq!(check.listed(), listed.sum::<u32>());
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut all = random(100, 90);
    // Files with few changes, or none, of which some are accepted.
    all.extend([vec![16], vec![17]]);
    all.extend(random(100, 50).into_iter().map(|mut input| {
        input[0] |= 16;
        input
    }));
    all
}
