//! The blocklists in memory. The first core reads and writes them, and looks up names for
//! the services; whoever forwards packets looks up addresses.
//!
//! There are two places, of which one is in use. `STATE` says which. New lists go into the
//! other one, but not before the forwarder has said in `USED` that it reads the current
//! one.

use crate::path::Path;
use abi::{Error, ListCategory, ListsArrival, ListsKept};
use config::Name;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use heapless::{String, Vec};
use lists::{CATEGORIES, Header, Lists, MAX_WORDS};
use storage::{Arrival, Kept, Places, Refused};

const _: () = assert!(CATEGORIES == abi::LIST_CATEGORIES);

struct Place {
    header: UnsafeCell<Option<Header>>,
    words: &'static Words,
}

#[repr(transparent)]
struct Words(UnsafeCell<[u32; MAX_WORDS]>);
// SAFETY: `Memory` and `follow` take turns, as described above.
unsafe impl Sync for Words {}
// SAFETY: as above.
unsafe impl Sync for Place {}

// Not zeroed at the start, which would take some milliseconds.
#[unsafe(link_section = ".lists")]
static WORDS: [Words; 2] = [const { Words(UnsafeCell::new([0; MAX_WORDS])) }; 2];
static PLACES: [Place; 2] = [
    Place {
        header: UnsafeCell::new(None),
        words: &WORDS[0],
    },
    Place {
        header: UnsafeCell::new(None),
        words: &WORDS[1],
    },
];

/// The number of the lists in use, times 256, and the categories that are blocked. The
/// first lists have the number 1, and their place is the rest of a division by two.
static STATE: AtomicU32 = AtomicU32::new(0);
/// The number of those that the forwarder uses.
static USED: AtomicU32 = AtomicU32::new(0);

/// # Safety
/// Nobody may write to the place of these lists as long as the result is in use.
unsafe fn lists(number: u32) -> Option<Lists<'static>> {
    let place = &PLACES[number as usize % 2];
    // SAFETY: promised by the caller.
    let (header, words) = unsafe { (&*place.header.get(), &*place.words.0.get()) };
    Lists::new(header.as_ref()?, words)
}

/// Have the router use the current lists. `seen` is for this function alone. Only for the
/// forwarder.
pub fn follow(seen: &mut u32, router: Option<&mut Path>) {
    let state = STATE.load(Ordering::Acquire);
    if core::mem::replace(seen, state) == state {
        return;
    }
    let number = state >> 8;
    if let Some(router) = router {
        // SAFETY: `Memory` does not write there before `USED` has a higher number, and
        // then the router has got other lists here.
        router.set_lists(unsafe { lists(number) }, state as u8);
    }
    USED.store(number, Ordering::Release);
}

/// Both places, for the first core. There is only one of this.
struct Memory(());

impl Places for Memory {
    fn free(&mut self) -> Option<(&mut Option<Header>, &mut [u32])> {
        let number = STATE.load(Ordering::Relaxed) >> 8;
        (USED.load(Ordering::Acquire) == number).then(|| -> (_, &mut [u32]) {
            let place = &PLACES[(number as usize + 1) % 2];
            // SAFETY: the forwarder uses the other one, and will not come back to this
            // before `publish`. On this core, `self` is borrowed.
            unsafe { (&mut *place.header.get(), &mut *place.words.0.get()) }
        })
    }

    fn current(&self) -> Option<Lists<'_>> {
        match STATE.load(Ordering::Relaxed) >> 8 {
            0 => None,
            // SAFETY: `free` returns the other place, and `publish` needs `self`.
            number => unsafe { lists(number) },
        }
    }

    fn publish(&mut self) {
        let number = (STATE.load(Ordering::Relaxed) >> 8) + 1;
        // Which categories count is known in a moment.
        STATE.store(number << 8, Ordering::Release);
    }
}

pub struct Blocklists {
    memory: Memory,
    /// Categories that are not blocked for some time, and until when, in microseconds.
    off: Vec<(String<{ abi::LIST_CATEGORY_NAME }>, u64), CATEGORIES>,
    /// What `refresh` has seen.
    number: u32,
    stale: bool,
}

impl Blocklists {
    /// # Safety
    /// Must be called once.
    pub unsafe fn new() -> Self {
        Self {
            memory: Memory(()),
            off: Vec::new(),
            number: 0,
            stale: false,
        }
    }

    pub fn places(&mut self) -> &mut impl Places {
        &mut self.memory
    }

    /// Whether `refresh` has something to do.
    pub fn is_stale(&self) -> bool {
        self.stale || self.number != STATE.load(Ordering::Relaxed) >> 8
    }

    /// The config is another one, or time has passed.
    pub fn touch(&mut self) {
        self.stale = true;
    }

    fn is_off(&self, category: &str, now: u64) -> bool {
        let mut off = self.off.iter();
        off.any(|(name, until)| name == category && *until > now)
    }

    /// Find out which categories count. Returns whether the forwarder has to know.
    pub fn refresh(&mut self, wanted: &[Name], now: u64) -> bool {
        self.stale = false;
        self.off.retain(|(_, until)| *until > now);
        let state = STATE.load(Ordering::Relaxed);
        let new = core::mem::replace(&mut self.number, state >> 8) != state >> 8;
        let Some(lists) = self.memory.current() else {
            return false;
        };
        let mut blocked = 0;
        for (bit, category) in lists.header.categories.iter().enumerate() {
            let name = category.name();
            let is_wanted = !name.is_empty() && wanted.iter().any(|w| w == name);
            blocked |= u32::from(is_wanted && !self.is_off(name, now)) << bit;
        }
        if new {
            let header = lists.header;
            log!(
                "blocklists: in use, with {} names and {} address ranges",
                header.names,
                header.ranges
            );
        }
        let next = state & !0xff | blocked;
        STATE.store(next, Ordering::Release);
        new || next != state
    }

    /// The categories of a name or an address, and which of them are blocked.
    pub fn look_up(&self, what: u32, value: &[u8]) -> Result<(u8, u8), &'static str> {
        const NAME: u32 = abi::Listed::Name as u32;
        const ADDRESS: u32 = abi::Listed::Address as u32;
        let blocked = STATE.load(Ordering::Relaxed) as u8;
        let lists = self.memory.current();
        Ok(match what {
            // Nobody may have us read forever.
            NAME if value.len() > 255 => return Err("length"),
            NAME => {
                let find = |active| lists.map_or(0, |l| l.name(value, active));
                // One that is not blocked may be below one that is.
                let found = find(blocked);
                (find(u8::MAX) | found, found)
            }
            ADDRESS => {
                let address = value.try_into().map_err(|_| "length")?;
                let address = u32::from_be_bytes(address);
                let all = lists.map_or(0, |l| l.address(address));
                (all, all & blocked)
            }
            _ => return Err("kind"),
        })
    }

    /// How long looking something up takes. Each name and address is another one, so what
    /// it needs is not in the cache.
    #[cfg(feature = "dev")]
    pub fn measure(&self) {
        use crate::platform::now_us;
        use core::hint::black_box;
        const COUNT: u32 = 2000;
        let Some(lists) = self.memory.current() else {
            log!("blocklists: none to look into");
            return;
        };
        let mut n = now_us() as u32 | 1;
        let mut next = || {
            n ^= n << 13;
            n ^= n >> 17;
            n ^= n << 5;
            n
        };
        // Three labels, of which two names are looked for.
        let mut name = *b"\x08aaaaaaaa\x08bbbbbbbb\x03com\0";
        let mut time = |work: &mut dyn FnMut(u32)| {
            let began = now_us();
            for _ in 0..COUNT {
                work(next());
            }
            now_us() - began
        };
        let names = time(&mut |n| {
            for (at, byte) in name[1..9].iter_mut().enumerate() {
                *byte = b'a' + (n >> (4 * at) & 15) as u8;
            }
            name.copy_within(1..9, 10);
            black_box(lists.name(black_box(&name), u8::MAX));
        });
        let addresses = time(&mut |n| {
            black_box(lists.address(black_box(n)));
        });
        log!(
            "blocklists: looking up {COUNT} names took {names} us, {COUNT} addresses {addresses} us"
        );
    }

    /// Do not block one category, or none, for some time.
    pub fn switch(&mut self, category: u32, seconds: u32, now: u64) -> Result<(), Error> {
        let lists = self.memory.current().ok_or(Error::Refused)?;
        let names = lists.header.categories.each_ref().map(|c| c.name());
        let known = |name: &str| !name.is_empty() && names.contains(&name);
        let until = now + u64::from(seconds) * 1_000_000;
        // Those of earlier lists would take the places.
        self.off.retain(|(name, _)| known(name));
        let mut any = false;
        for (bit, name) in (0..).zip(names) {
            if name.is_empty() || (category != u8::MAX.into() && category != bit) {
                continue;
            }
            any = true;
            self.off.retain(|(n, _)| n != name);
            if seconds > 0
                && let Ok(name) = name.try_into()
            {
                let _ = self.off.push((name, until)); // one place for each
            }
        }
        self.stale = true;
        any.then_some(()).ok_or(Error::Refused)
    }

    /// Without what only the storage knows.
    pub fn status(&self, wanted: &[Name], now: u64) -> abi::Lists {
        let Some(lists) = self.memory.current() else {
            return abi::Lists::default();
        };
        let header = lists.header;
        let categories = header.categories.each_ref().map(|c| {
            let name = c.name();
            let mut off = self.off.iter().filter(|(n, _)| n == name);
            let until = off.next().map_or(0, |(_, until)| *until);
            let mut bytes = [0; abi::LIST_CATEGORY_NAME];
            bytes[..name.len()].copy_from_slice(name.as_bytes());
            ListCategory {
                name: bytes,
                names: c.names,
                addresses: c.addresses,
                wanted: wanted.iter().any(|w| w == name),
                off_seconds: until.saturating_sub(now).div_ceil(1_000_000) as u32,
            }
        });
        abi::Lists {
            made: header.made,
            names: header.names,
            ranges: header.ranges,
            categories,
            ..abi::Lists::default()
        }
    }
}

/// How far new lists are, for a service.
pub fn arrival(arrival: Arrival) -> ListsArrival {
    match arrival {
        Arrival::None => ListsArrival::None,
        Arrival::Receiving(_) => ListsArrival::Receiving,
        Arrival::Checking => ListsArrival::Checking,
        Arrival::Used => ListsArrival::Used,
        Arrival::Refused(why) => refused(why),
    }
}

pub fn refused(why: Refused) -> ListsArrival {
    match why {
        Refused::Busy => ListsArrival::Busy,
        Refused::NotLists => ListsArrival::NotLists,
        Refused::Unusual => ListsArrival::Unusual,
        Refused::TooManyAddresses => ListsArrival::TooManyAddresses,
        Refused::WrongLength => ListsArrival::WrongLength,
        Refused::Damaged => ListsArrival::Damaged,
        Refused::TooOften => ListsArrival::TooOften,
        Refused::Special => ListsArrival::Special,
    }
}

pub fn kept(kept: Kept) -> ListsKept {
    match kept {
        Kept::No => ListsKept::No,
        Kept::Writing => ListsKept::Writing,
        Kept::Yes => ListsKept::Yes,
        Kept::Failed => ListsKept::Failed,
        Kept::NoRoom => ListsKept::NoRoom,
    }
}
