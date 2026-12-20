use ::lists::{Category, HEADER, Header, Lists, Salt, build};

use super::*;

/// Memory for two small lists.
struct Memory {
    places: [(Option<Header>, Vec<u32>); 2],
    in_use: Option<usize>,
    /// Somebody still reads the other place.
    busy: bool,
}

impl Memory {
    fn new() -> Self {
        Self {
            places: [0; 2].map(|_| (None, vec![0x5555_5555; 230_000])),
            in_use: None,
            busy: false,
        }
    }

    fn other(&self) -> usize {
        self.in_use.map_or(0, |n| 1 - n)
    }

    /// What tells the lists in use from others.
    fn made(&self) -> Option<u64> {
        self.current().map(|l| l.header.made)
    }
}

impl Places for Memory {
    fn free(&mut self) -> Option<(&mut Option<Header>, &mut [u32])> {
        let (header, words) = &mut self.places[self.other()];
        (!self.busy).then_some((header, words))
    }

    fn current(&self) -> Option<Lists<'_>> {
        let (header, words) = &self.places[self.in_use?];
        Lists::new(header.as_ref()?, words)
    }

    fn publish(&mut self) {
        self.in_use = Some(self.other());
    }
}

fn file(made: u64, names: usize, last: u32) -> Vec<u8> {
    file_with(made, names, &[(1 << 24, last, 1)])
}

fn file_with(made: u64, names: usize, ranges: &[build::Range]) -> Vec<u8> {
    let mut categories = [Category::default(); 4];
    categories[0] = Category::new("ads").unwrap();
    let names: Vec<_> = (0..names)
        .map(|n| (build::wire(&format!("n{n}.example")).unwrap(), 1))
        .collect();
    let ranges = build::ranges(ranges, &[]);
    let mut salt = made;
    build::file(made, categories, &names, &ranges, || {
        salt = salt.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(11);
        Salt([salt, !salt])
    })
    .unwrap()
}

const END: u32 = (1 << 24) + 99;

fn large() -> Disk {
    Disk::with(layout::BLOCKS)
}

/// Runs both parts until neither has anything to do, or the power fails.
fn settle(s: &mut Storage<Disk>, m: &mut Memory, disk: &Disk, now: &mut u64) {
    for _ in 0..200_000 {
        let lists = s.work_on_lists(m, *now);
        let rest = s.poll(*now).filter(|at| *at < *now + 1_000_000);
        if disk.is_off() || lists.or(rest).is_none() {
            return;
        }
        *now += 200;
    }
    panic!("it does not end");
}

/// By an administrator.
fn push(s: &mut Storage<Disk>, m: &mut Memory, file: &[u8], forced: bool) -> Result<(), Refused> {
    let sender = match forced {
        true => Sender::Insisting,
        false => Sender::Admin,
    };
    push_by(sender, 0, s, m, file)
}

fn push_by(
    sender: Sender,
    now: u64,
    s: &mut Storage<Disk>,
    m: &mut Memory,
    file: &[u8],
) -> Result<(), Refused> {
    let (header, rest) = file.split_first_chunk::<HEADER>().unwrap();
    s.begin_lists(m, header, sender, now)?;
    // In parts that do not fit anything.
    rest.chunks(1337)
        .try_for_each(|part| s.add_to_lists(m, part))?;
    s.end_lists();
    Ok(())
}

fn start(disk: &Disk) -> (Storage<'static, Disk>, Memory) {
    let (mut s, mut m) = (open(disk, Some(A)), Memory::new());
    assert!(s.is_loading_lists());
    settle(&mut s, &mut m, disk, &mut 0);
    assert!(disk.is_off() || !s.is_loading_lists());
    (s, m)
}

#[test]
fn lists_survive_a_restart() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    assert_eq!((m.made(), s.lists()), (None, (Arrival::None, Kept::No)));
    for made in 1..6 {
        push(&mut s, &mut m, &file(made, 500, END), false).unwrap();
        assert_eq!(s.lists().0, Arrival::Checking);
        assert_eq!(m.made().unwrap_or(0), made - 1, "used before it is checked");
        settle(&mut s, &mut m, &disk, &mut 0);
        assert_eq!(s.lists(), (Arrival::Used, Kept::Yes));
        assert_eq!(m.made(), Some(made));
        disk.restart(Cut::Lost);
        if made % 2 == 0 {
            (s, m) = start(&disk);
            assert_eq!((m.made(), s.lists().1), (Some(made), Kept::Yes));
        }
    }
    let lists = m.current().unwrap();
    assert_eq!(lists.name(b"\x01x\x04n499\x07example\0", 15), 1);
    assert_eq!((lists.address(END), lists.address(END + 1)), (1, 0));
}

/// Whenever that happens, the lists are the old or the new ones, and once they are said to
/// be kept, the new ones.
#[test]
fn power_may_fail_while_lists_are_stored() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    push(&mut s, &mut m, &file(1, 500, END), false).unwrap();
    settle(&mut s, &mut m, &disk, &mut 0);
    push(&mut s, &mut m, &file(2, 500, END), false).unwrap();
    settle(&mut s, &mut m, &disk, &mut 0);
    let before = disk.0.borrow().blocks.clone();
    let new = file(3, 500, END);
    let blocks = (new.len() - HEADER).div_ceil(BLOCK) as u32;
    let mut seen = [0; 2];
    // The mark away, the words, the header, and the new mark, with three flushes.
    let all = blocks + 6;
    let points = (0..5).chain([all / 2]).chain(all - 6..=all + 1);
    for (after, cut) in points.flat_map(|n| [Cut::Kept, Cut::Lost, Cut::Some(21)].map(|c| (n, c))) {
        let disk = Disk::with(layout::BLOCKS);
        disk.0.borrow_mut().blocks = before.clone();
        let (mut s, mut m) = start(&disk);
        assert_eq!(m.made(), Some(2));
        push(&mut s, &mut m, &new, false).unwrap();
        disk.set_power(after);
        settle(&mut s, &mut m, &disk, &mut 0);
        let kept = s.lists() == (Arrival::Used, Kept::Yes);
        // The last flush has to come back first.
        assert_eq!(kept, after > all, "{after}");
        disk.restart(cut);
        let made = start(&disk).1.made().expect("no lists");
        assert!(made == 3 || made == 2 && !kept, "{after} {cut:?}: {made}");
        seen[usize::from(made == 3)] += 1;
    }
    assert!(seen.iter().all(|n| *n > 3), "{seen:?}");
}

#[test]
fn a_damaged_copy_is_not_used() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    for made in [1, 2] {
        push(&mut s, &mut m, &file(made, 500, END), false).unwrap();
        settle(&mut s, &mut m, &disk, &mut 0);
    }
    let first = FIRST + layout::LEAST as usize;
    let half = 65_536;
    // Reading fails now and then, which does not matter.
    disk.0.borrow_mut().flaky = vec![first as u32, (first + half + 40) as u32];
    assert_eq!(start(&disk).1.made(), Some(2));
    // One bit of the newer one.
    disk.0.borrow_mut().blocks[first + half + 900][17] ^= 4;
    let (mut s, mut m) = start(&disk);
    assert_eq!(m.made(), Some(1));
    // The next one goes over the damaged one.
    push(&mut s, &mut m, &file(3, 500, END), false).unwrap();
    disk.set_power(40);
    settle(&mut s, &mut m, &disk, &mut 0);
    disk.restart(Cut::Kept);
    assert_eq!(start(&disk).1.made(), Some(1));
    disk.0.borrow_mut().bad = vec![(first + 700) as u32];
    let (s, m) = start(&disk);
    assert_eq!((m.made(), s.lists().1), (None, Kept::No));
}

#[test]
fn unsuitable_lists_are_refused() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    let mut now = 0;
    push(&mut s, &mut m, &file(1, 500, END), false).unwrap();
    let good = file(2, 500, END);
    let begin = |s: &mut Storage<Disk>, m: &mut Memory, file: &[u8]| {
        s.begin_lists(m, file.first_chunk().unwrap(), Sender::Admin, 0)
    };
    // They are complete, so others can take their place until they are used.
    settle(&mut s, &mut m, &disk, &mut now);
    for (names, forced, end) in [
        (200, false, Err(Refused::Unusual)),
        (1100, false, Err(Refused::Unusual)),
        (1100, true, Ok(())),
        (560, false, Ok(())),
    ] {
        let result = push(&mut s, &mut m, &file(names as u64, names, END), forced);
        assert_eq!(result, end, "{names}");
        settle(&mut s, &mut m, &disk, &mut now);
        assert_eq!(m.made() == Some(names as u64), end.is_ok());
    }
    let wrong = |s: &Storage<Disk>, why| assert_eq!(s.lists().0, Arrival::Refused(why));
    // Too much of the internet, unless somebody insists.
    let most = file_with(7, 500, &[(0x2000_0000, 0x5fff_ffff, 1)]);
    push(&mut s, &mut m, &most, false).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    wrong(&s, Refused::TooManyAddresses);
    assert_eq!(m.made(), Some(560));
    push(&mut s, &mut m, &most, true).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    assert_eq!(m.made(), Some(7));

    assert_eq!(begin(&mut s, &mut m, &[7; HEADER]), Err(Refused::NotLists));
    assert_eq!(s.add_to_lists(&mut m, &[1]), Err(Refused::WrongLength));
    push(&mut s, &mut m, &good[..good.len() - 4], false).unwrap();
    wrong(&s, Refused::WrongLength);
    let long = [&good[..], &[0]].concat();
    assert_eq!(
        push(&mut s, &mut m, &long, false),
        Err(Refused::WrongLength)
    );
    let mut bad = good.clone();
    bad[5000] ^= 1;
    push(&mut s, &mut m, &bad, false).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    wrong(&s, Refused::Damaged);
    assert_eq!(m.made(), Some(7), "the old ones stay");

    // Somebody still reads the other place.
    m.busy = true;
    assert_eq!(begin(&mut s, &mut m, &good), Err(Refused::Busy));
    m.busy = false;
    push(&mut s, &mut m, &good, false).unwrap();
    while s.lists().0 != Arrival::Used {
        s.work_on_lists(&mut m, now);
    }
    assert_eq!(s.lists().1, Kept::Writing);
    assert_eq!(begin(&mut s, &mut m, &good), Err(Refused::Busy));
    settle(&mut s, &mut m, &disk, &mut now);
    assert_eq!(begin(&mut s, &mut m, &good), Ok(()));
}

#[test]
fn lists_do_without_the_disk() {
    // A partition without room, a disk that fails, and a system that only reads.
    let small = Disk::new();
    let broken = large();
    let mut cases = vec![(open(&small, Some(A)), small, Kept::NoRoom)];
    let s = open(&broken, Some(A));
    broken.0.borrow_mut().broken = true;
    cases.push((s, broken, Kept::Failed));
    let quiet = large();
    let s = try_open(&quiet, Some(A), false).ok().unwrap();
    cases.push((s, quiet, Kept::NoRoom));
    for (mut s, disk, kept) in cases {
        let mut m = Memory::new();
        settle(&mut s, &mut m, &disk, &mut 0);
        push(&mut s, &mut m, &file(1, 500, END), false).unwrap();
        settle(&mut s, &mut m, &disk, &mut 0);
        assert_eq!((m.made(), s.lists()), (Some(1), (Arrival::Used, kept)));
    }
}

/// Copies that cannot be read when the router starts must not come back later instead of
/// newer ones.
#[test]
fn unreadable_lists_do_not_come_back() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    for made in 1..5 {
        push(&mut s, &mut m, &file(made, 500, END), false).unwrap();
        settle(&mut s, &mut m, &disk, &mut 0);
    }
    let first = (FIRST + layout::LEAST as usize) as u32;
    // The first blocks of both copies, and only this time.
    disk.0.borrow_mut().bad = vec![first, first + 65_536];
    let (mut s, mut m) = start(&disk);
    assert_eq!(m.made(), None);
    disk.0.borrow_mut().bad.clear();
    push(&mut s, &mut m, &file(9, 500, END), false).unwrap();
    settle(&mut s, &mut m, &disk, &mut 0);
    assert_eq!(s.lists().1, Kept::Yes);
    assert_eq!(start(&disk).1.made(), Some(9));
}

/// Brings lists as somebody who may do nothing else, and waits until they are stored.
fn nightly(
    s: &mut Storage<Disk>,
    m: &mut Memory,
    disk: &Disk,
    now: &mut u64,
    file: &[u8],
) -> Result<(), Refused> {
    push_by(Sender::Lists, *now, s, m, file)?;
    settle(s, m, disk, now);
    match s.lists().0 {
        Arrival::Refused(why) => Err(why),
        _ => Ok(()),
    }
}

const HOUR: u64 = 3_600_000_000;

/// Whoever has stolen a key for lists cannot empty them step by step within a day, not
/// even with restarts in between.
#[test]
fn a_thief_cannot_empty_the_lists() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    let mut now = 0;
    push(&mut s, &mut m, &file(1, 4000, END), false).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    let bring = |s: &mut _, m: &mut _, now: &mut _, made, names| {
        nightly(s, m, &disk, now, &file(made, names, END))
    };
    assert_eq!(bring(&mut s, &mut m, &mut now, 2, 2000), Ok(()));
    let unusual = Err(Refused::Unusual);
    assert_eq!(bring(&mut s, &mut m, &mut now, 3, 1999), unusual);
    assert_eq!(bring(&mut s, &mut m, &mut now, 3, 0), unusual);
    disk.restart(Cut::Lost);
    let (mut s, mut m) = start(&disk);
    now = 23 * HOUR;
    assert_eq!(bring(&mut s, &mut m, &mut now, 3, 1999), unusual);
    // They are compared with 4000, so these are welcome.
    assert_eq!(bring(&mut s, &mut m, &mut now, 4, 8000), Ok(()));
    // After a day it follows those in use, once.
    now += 2 * HOUR;
    assert_eq!(bring(&mut s, &mut m, &mut now, 5, 3999), unusual);
    assert_eq!(bring(&mut s, &mut m, &mut now, 5, 4000), Ok(()));
    assert_eq!(bring(&mut s, &mut m, &mut now, 6, 3999), unusual);
    // An administrator changes that at once, also with the same lists.
    push(&mut s, &mut m, &file(5, 4000, END), false).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    assert_eq!(bring(&mut s, &mut m, &mut now, 7, 2000), Ok(()));

    // No names are only usual where there were none, and then others are not.
    push(&mut s, &mut m, &file(8, 0, END), true).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    now += 25 * HOUR;
    assert_eq!(bring(&mut s, &mut m, &mut now, 9, 1), unusual);
    assert_eq!(bring(&mut s, &mut m, &mut now, 9, 0), Ok(()));
}

#[test]
fn a_thief_cannot_wear_the_disk() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    let mut now = 0;
    // The first ones of all are welcome.
    for made in 1..=4 {
        now += HOUR;
        let new = file(made, 500, END);
        assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &new), Ok(()));
    }
    let before = s.requests;
    let fifth = file(5, 500, END);
    let often = Err(Refused::TooOften);
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &fifth), often);
    // The same ones are fine, and nothing happens.
    let fourth = file(4, 500, END);
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &fourth), Ok(()));
    assert_eq!(s.lists(), (Arrival::Used, Kept::Yes));
    let short = nightly(&mut s, &mut m, &disk, &mut now, &fourth[..900]);
    assert_eq!(short, Err(Refused::WrongLength));
    let long = [&fourth[..], &[0]].concat();
    let long = nightly(&mut s, &mut m, &disk, &mut now, &long);
    assert_eq!(long, Err(Refused::WrongLength));
    assert_eq!(s.requests, before);

    disk.restart(Cut::Lost);
    let (mut s, mut m) = start(&disk);
    // The first one was three hours before the last was stored.
    now = 20 * HOUR;
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &fourth), Ok(()));
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &fifth), often);
    now = 21 * HOUR + HOUR / 60;
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &fifth), Ok(()));
    let sixth = file(6, 500, END);
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &sixth), often);
    // An administrator has no limit.
    for made in 7..20 {
        push(&mut s, &mut m, &file(made, 500, END), false).unwrap();
        settle(&mut s, &mut m, &disk, &mut now);
        assert_eq!(m.made(), Some(made));
    }
    // After that the key that replaces the stolen one works at once, also if he only
    // brought the same lists again.
    for made in 20..24 {
        let new = file(made, 500, END);
        assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &new), Ok(()));
    }
    let next = file(24, 500, END);
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &next), often);
    push_by(Sender::Admin, now, &mut s, &mut m, &file(23, 500, END)).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    assert_eq!(nightly(&mut s, &mut m, &disk, &mut now, &next), Ok(()));
}

/// Neither with rubbish nor with other lists.
#[test]
fn a_thief_does_not_end_a_check() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    let new = file(2, 500, END);
    push_by(Sender::Lists, 0, &mut s, &mut m, &new).unwrap();
    assert_eq!(s.lists().0, Arrival::Checking);
    let rubbish = push_by(Sender::Lists, 0, &mut s, &mut m, &[7; HEADER]);
    assert_eq!(rubbish, Err(Refused::NotLists));
    let other = push_by(Sender::Lists, 0, &mut s, &mut m, &file(3, 500, END));
    assert_eq!(other, Err(Refused::Busy));
    settle(&mut s, &mut m, &disk, &mut 0);
    assert_eq!(m.made(), Some(2));
}

#[test]
fn a_thief_does_not_replace_what_an_administrator_brings() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    let (old, new) = (file(1, 500, END), file(2, 500, END));
    push_by(Sender::Lists, 0, &mut s, &mut m, &old).unwrap();
    push(&mut s, &mut m, &new, false).unwrap();
    assert_eq!(s.lists().0, Arrival::Checking);
    let result = push_by(Sender::Lists, 0, &mut s, &mut m, &old);
    assert_eq!(result, Err(Refused::Busy));
    settle(&mut s, &mut m, &disk, &mut 0);
    assert_eq!(m.made(), Some(2));
}

/// What `omniactl` leaves out. A thief does not use it.
#[test]
fn the_router_itself_refuses_what_is_never_listed() {
    // Two networks next to each other count as one, whatever their categories.
    let wide = [(0x2000_0000, 0x20ff_ffff, 1), (0x2100_0000, 0x2100_0000, 2)];
    let gap = [(0x09ff_ffff, 0x09ff_ffff, 1), (0x0b00_0000, 0x0b00_0000, 1)];
    let special = Err(Refused::Special);
    let bring = |sender, ranges: &[build::Range]| {
        let mut categories = [Category::default(); 4];
        categories[..2].copy_from_slice(&["a", "b"].map(|n| Category::new(n).unwrap()));
        let ranges = build::ranges(ranges, &[]);
        let new = build::file(1, categories, &[], &ranges, || Salt([3, 4])).unwrap();
        let disk = large();
        let (mut s, mut m) = start(&disk);
        push_by(sender, 0, &mut s, &mut m, &new).unwrap();
        settle(&mut s, &mut m, &disk, &mut 0);
        match s.lists().0 {
            Arrival::Refused(why) => Err(why),
            _ => Ok(()),
        }
    };
    assert_eq!(bring(Sender::Lists, &wide[..1]), Ok(()));
    let too_many = Err(Refused::TooManyAddresses);
    assert_eq!(bring(Sender::Lists, &wide), too_many);
    assert_eq!(bring(Sender::Insisting, &wide), Ok(()));
    assert_eq!(bring(Sender::Lists, &gap), Ok(()));
    for ranges in [
        (0x0a01_0203, 0x0a01_0203, 1),
        (0xdfff_ffff, 0xe000_0000, 1),
        (0xffff_fffe, 0xffff_fffe, 1),
    ] {
        assert_eq!(bring(Sender::Lists, &[ranges]), special);
        assert_eq!(bring(Sender::Insisting, &[ranges]), special);
    }
}

/// Lists that an older system has stored are used, and the next ones compared with them.
#[test]
fn lists_without_a_record_are_used() {
    let disk = large();
    let (mut s, mut m) = start(&disk);
    let mut now = 0;
    push(&mut s, &mut m, &file(1, 500, END), false).unwrap();
    settle(&mut s, &mut m, &disk, &mut now);
    let mark = FIRST + layout::LEAST as usize + 1;
    let change = |at: std::ops::Range<usize>, bits: Option<u8>| {
        let block = &mut disk.0.borrow_mut().blocks[mark];
        block[at]
            .iter_mut()
            .for_each(|b| *b = bits.map_or(0, |x| *b ^ x));
    };
    // Nobody writes such a record.
    for (at, bits) in [(48, 2), (63, 1), (80, 1)] {
        change(at..at + 1, Some(bits));
        assert_eq!(start(&disk).1.made(), None);
        change(at..at + 1, Some(bits));
    }
    change(48..80, None);
    let (mut s, mut m) = start(&disk);
    assert_eq!(m.made(), Some(1));
    let result = nightly(&mut s, &mut m, &disk, &mut now, &file(2, 249, END));
    assert_eq!(result, Err(Refused::Unusual));
}
