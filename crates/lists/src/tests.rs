use std::collections::{BTreeMap, BTreeSet};

use crate::build::{self, Range, Refused};
use crate::*;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 32) % n
    }

    /// Few different labels, so that names are often below each other.
    fn name(&mut self) -> String {
        let labels = 1 + self.below(5);
        let mut label = || ["a", "bb", "longer-label", "x_1", "com"][self.below(5) as usize];
        (0..labels).map(|_| label()).collect::<Vec<_>>().join(".")
    }
}

fn check(header: &Header, words: &[u32]) -> Result<u32, Wrong> {
    let lists = Lists::new(header, words).unwrap();
    let mut check = Check::new(&lists);
    loop {
        if let Some(result) = check.step(&lists) {
            return result.map(|()| check.listed());
        }
    }
}

fn categories() -> [Category; 4] {
    ["ads", "malware", "own", "d-4"].map(|name| Category::new(name).unwrap())
}

fn make(rng: &mut Rng, names: &BTreeMap<String, u8>, ranges: &[(u32, u8)]) -> Vec<u8> {
    let names: Vec<_> = names
        .iter()
        .map(|(n, s)| (build::wire(n).unwrap(), *s))
        .collect();
    let salt = || Salt([rng.next(), rng.next()]);
    build::file(1_797_000_000, categories(), &names, ranges, salt).unwrap()
}

#[test]
fn finds_what_a_simple_model_finds() {
    let mut rng = Rng(0x1234_5678);
    for round in 0..60 {
        let mut names = BTreeMap::new();
        for _ in 0..rng.below(80) {
            let name = rng.name();
            if name.contains('.') {
                names.insert(name, 1 + rng.below(15) as u8);
            }
        }
        // Often next to each other, and around where the index changes.
        let base = [0, 0x0a01_fff0, 0xffff_ff00][round % 3];
        let some = |rng: &mut Rng| -> Range {
            let first = base + rng.below(200) as u32;
            let last = first.saturating_add(rng.below(40) as u32).min(0xffff_fffe);
            (first, last, 1 + rng.below(15) as u8)
        };
        let listed: Vec<Range> = (0..rng.below(30)).map(|_| some(&mut rng)).collect();
        let never: Vec<Range> = (0..rng.below(4)).map(|_| some(&mut rng)).collect();
        let ranges = build::ranges(&listed, &never);

        let file = make(&mut rng, &names, &ranges);
        let (header, words) = build::read(&file).unwrap();
        assert_eq!(header.file_len(), file.len());
        assert_eq!(header.encode()[..], file[..HEADER]);
        let lists = Lists::new(&header, &words).unwrap();

        for _ in 0..300 {
            let (name, active) = (rng.name(), rng.below(16) as u8);
            let labels: Vec<_> = name.split('.').collect();
            let suffixes = (0..labels.len()).rev().map(|n| labels[n..].join("."));
            let mut sets = suffixes.filter_map(|s| names.get(&s)).map(|s| s & active);
            let expected = sets.find(|s| *s != 0).unwrap_or(0);
            let parts = labels
                .iter()
                .map(|l| [&[l.len() as u8], l.as_bytes()].concat());
            let wire = parts.collect::<Vec<_>>().concat();
            assert_eq!(lists.name(&wire, active), expected, "{name}");
            let whole = [&wire[..], &[0]].concat();
            assert_eq!(lists.name(&whole, active), expected, "{name}.");
        }

        let in_range = |a: u32, r: &Range| (r.0..=r.1).contains(&a);
        let set = |a: u32| match never.iter().any(|r| in_range(a, r)) {
            true => 0,
            false => listed
                .iter()
                .filter(|r| in_range(a, r))
                .fold(0, |s, r| s | r.2),
        };
        let window = base.saturating_sub(5)..base.saturating_add(255);
        for address in window.clone().chain([0x0a02_0000, u32::MAX]) {
            assert_eq!(lists.address(address), set(address), "{address:#x}");
        }
        let total = window.filter(|a| set(*a) != 0).count() as u32;
        assert_eq!(check(&header, &words), Ok(total));
    }
}

#[test]
fn only_the_last_labels_count() {
    let mut rng = Rng(5);
    let listed = BTreeMap::from([("ads.example".into(), 1)]);
    let file = make(&mut rng, &listed, &[]);
    let (header, words) = build::read(&file).unwrap();
    let lists = Lists::new(&header, &words).unwrap();
    for labels in 0..120 {
        let name = [&b"\x01x".repeat(labels)[..], b"\x03ads\x07example\0"].concat();
        assert_eq!(lists.name(&name, 15), 1, "{labels}");
    }
    // What cannot be a name does no harm either.
    for name in [&[][..], &[0], &[63], &[255, 1, 1], &[1; 300], &[200; 300]] {
        assert_eq!(lists.name(name, 15), 0);
    }
}

#[test]
fn any_change_is_noticed() {
    let mut rng = Rng(99);
    let names = (0..500u32)
        .map(|n| (format!("n{n}.example"), 1 + (n % 15) as u8))
        .collect();
    let listed = [(0x0102_0300, 0x0102_03ff, 1), (0x0102_0380, 0x0909_0909, 6)];
    let file = make(&mut rng, &names, &build::ranges(&listed, &[]));
    let mut seen = BTreeSet::new();
    for round in 0..400 {
        let mut bad = file.clone();
        let at = match round % 4 {
            0 => rng.below(HEADER as u64) as usize,
            1 => bad.len() - 1 - rng.below(24) as usize,
            _ => HEADER + rng.below((file.len() - HEADER) as u64) as usize,
        };
        bad[at] ^= 1 << rng.below(8);
        let Some((mut header, words)) = build::read(&bad) else {
            continue;
        };
        assert_eq!(check(&header, &words), Err(Wrong::Hash), "byte {at}");
        // With the right hash, somebody made it on purpose. It may be good, but looking
        // something up must not fail in either case.
        let hasher = sha2::Digest::chain_update(header.hasher(), &bad[HEADER..]);
        header.hash = sha2::Digest::finalize(hasher).into();
        seen.insert(format!("{:?}", check(&header, &words).map(|_| ())));
        let lists = Lists::new(&header, &words).unwrap();
        for _ in 0..50 {
            lists.entry(rng.next());
            lists.address(rng.next() as u32);
        }
    }
    assert!(seen.len() >= 3, "{seen:?}");
}

#[test]
fn refuses_what_cannot_be_listed() {
    let deep = |labels| ["x"].repeat(labels).join(".");
    for bad in [
        "",
        "com",
        "a..b",
        ".a.b",
        "a.b.",
        "A.b",
        "a b.c",
        "\u{e9}.fr",
        &deep(17),
    ] {
        assert_eq!(build::wire(bad), None, "{bad}");
    }
    assert!(build::wire(&deep(16)).is_some());
    let long = |last| {
        let labels = [63, 63, 63, last].map(|n| "x".repeat(n));
        build::wire(&labels.join("."))
    };
    assert!(long(61).is_some() && long(62).is_none());
    assert!(build::wire(&format!("{}.a", "x".repeat(64))).is_none());

    for bad in ["", "A", "-a", "a-", "a b", "seventeen-letters"] {
        assert_eq!(Category::new(bad), None, "{bad}");
    }
    let longest = Category::new("sixteen-letters1").unwrap();
    assert_eq!(longest.name(), "sixteen-letters1");

    let many: Vec<_> = (0..=MAX_RANGES).map(|n| (n * 2, (n % 2) as u8)).collect();
    let file = build::file(0, categories(), &[], &many, || Salt([1, 2]));
    assert_eq!(file, Err(Refused::TooManyRanges(many.len())));
}

/// The largest file that is allowed: one salt is enough, and all names are found.
#[test]
fn two_million_names() {
    let names: Vec<_> = (0..MAX_NAMES)
        .map(|n| {
            (
                build::wire(&format!("host{n}.example")).unwrap(),
                1 + (n % 15) as u8,
            )
        })
        .collect();
    let mut rng = Rng(77);
    let mut salts = 0;
    let many: Vec<_> = (0..MAX_RANGES)
        .map(|n| (n * 8000 + 7, 1 - (n % 2) as u8))
        .collect();
    let file = build::file(9, categories(), &names, &many, || {
        salts += 1;
        Salt([rng.next(), rng.next()])
    })
    .unwrap();
    let (header, words) = build::read(&file).unwrap();
    assert_eq!((salts, words.len()), (1, MAX_WORDS));
    assert!(check(&header, &words).is_ok());
    let lists = Lists::new(&header, &words).unwrap();
    for (name, set) in names.iter().step_by(37) {
        assert_eq!(lists.name(name, 15), *set);
    }
    let wrong = (0..3_000_000)
        .filter(|_| lists.entry(rng.next()) != 0)
        .count();
    assert!(wrong <= 1, "{wrong} wrong hits, 0.02 expected");
}

#[test]
fn a_category_cannot_be_there_twice() {
    let file = make(&mut Rng(5), &BTreeMap::new(), &[]);
    let mut header = Header::decode(file.first_chunk().unwrap()).unwrap();
    header.categories[3] = header.categories[1];
    assert!(Header::decode(&header.encode()).is_none());
    // Places without a name are no such thing.
    header.categories[1..].fill(Category::default());
    assert!(Header::decode(&header.encode()).is_some());
}

/// "All" is all, whatever comes later.
#[test]
fn categories_are_off_until_their_time_is_over() {
    let header = |names: [&str; 4]| {
        let file = make(&mut Rng(5), &BTreeMap::new(), &[]);
        let mut header = Header::decode(file.first_chunk().unwrap()).unwrap();
        header.categories = names.map(|n| Category::new(n).unwrap_or_default());
        header
    };
    let until = |off: &Off, name, now| off.until(&Category::new(name).unwrap(), now);
    let [old, new] = [["ads", "own", "", ""], ["x", "own", "malware", "y"]].map(header);
    let mut off = Off::default();
    assert_eq!(until(&off, "ads", 0), None);
    off.set(&old.categories[0], 50, &old);
    off.set(&old.categories[1], 60, &old);
    assert_eq!(until(&off, "ads", 49), Some(50));
    assert_eq!(until(&off, "ads", 50), None);
    assert_eq!(until(&off, "malware", 0), None);
    // Each of those that come has a place.
    for c in &new.categories {
        off.set(c, 70, &new);
    }
    assert!(new.categories.iter().all(|c| off.until(c, 69) == Some(70)));
    assert_eq!(until(&off, "ads", 0), None);

    off.set_all(100);
    for name in ["ads", "own", "malware", "never-seen"] {
        assert_eq!(until(&off, name, 99), Some(100));
        assert_eq!(until(&off, name, 100), None);
    }
    // One of them is blocked again.
    off.set(&new.categories[1], 0, &new);
    assert_eq!(until(&off, "own", 1), None);
    assert_eq!(until(&off, "x", 1), Some(100));
    off.set_all(0);
    assert_eq!(until(&off, "x", 1), None);
}
