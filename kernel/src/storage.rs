//! What the kernel keeps on the disk, and the state of its own image. The crate
//! `storage` does the work; without a disk the router runs all the same.

use crate::platform::{self, Disk};
use crate::restart::{self, Previous};
use crate::sync::{Lock, Once};
use image::{Started, Trust};
use storage::{Area, MEMORY, Refusal, Storage};

/// The public keys given to the build in IMAGE_KEYS.
#[cfg_attr(
    not(feature = "dev"),
    expect(dead_code, reason = "for the admin service")
)]
const KEYS: Option<[[u8; 32]; 2]> = include!(concat!(env!("OUT_DIR"), "/keys.rs"));

const _: () = assert!(config::MAX_DOCUMENT <= storage::CONFIG_SIZE);

#[unsafe(link_section = ".noinit")]
static BUFFERS: Once<[u8; MEMORY]> = Once::new([0; MEMORY]);

/// A broken disk must not hold up a restart for longer.
const FINISH_LIMIT_US: u64 = 1_000_000;

/// In microseconds.
#[derive(Clone, Copy)]
struct Limits {
    /// The system counts as healthy after all services have run for this long.
    healthy: u64,
    /// A new system that nobody confirms goes away after this time.
    trial: u64,
}

/// Only changed by tests.
static LIMITS: Lock<Limits> = Lock::new(Limits {
    healthy: 30_000_000,
    trial: 600_000_000,
});

#[cfg(feature = "dev")]
pub use test::configure;

pub struct Keeper {
    storage: Option<Storage<'static, Disk>>,
    #[cfg_attr(
        not(feature = "dev"),
        expect(dead_code, reason = "for the admin service")
    )]
    previous: Previous,
    /// Whether a stored config exists that this system cannot use.
    config_refused: bool,
    /// Since when all services have been running.
    well_since: Option<u64>,
    healthy: bool,
    limits: Limits,
    #[cfg(feature = "dev")]
    test: test::Test,
}

impl Keeper {
    /// Read what is stored. This may take some seconds if the disk is broken.
    ///
    /// # Safety
    /// Must be called once, with the final page tables active. `r1` is what the
    /// loader left there.
    pub unsafe fn open(r1: usize) -> Self {
        // SAFETY: promised by the caller.
        let (previous, disk, buffers) =
            unsafe { (restart::open(), platform::disk(), BUFFERS.take()) };
        log!("last start: {previous}");
        let started = Started::decode(r1 as u32);
        let storage = disk.and_then(|disk| {
            let writable = platform::CAN_WRITE;
            Storage::open(disk, writable, started, buffers, platform::now_us)
                .inspect_err(|e| log!("storage: {e:?}"))
                .ok()
        });
        if let Some(storage) = &storage {
            let status = storage.status();
            match (started, status.version) {
                (Some(s), Some(version)) => {
                    let trial = if s.trial { ", on trial" } else { "" };
                    log!("version {version} in slot {:?}{trial}", s.slot);
                }
                _ => log!("not started from a slot"),
            }
            if !status.writable {
                log!("storage: this build only reads");
            }
        }
        Self {
            storage,
            previous,
            config_refused: false,
            well_since: None,
            healthy: false,
            limits: *LIMITS.lock(),
            #[cfg(feature = "dev")]
            test: test::Test::default(),
        }
    }

    /// The config that was confirmed last.
    pub fn config(&self) -> Option<&[u8]> {
        self.storage.as_ref()?.read(Area::Config)
    }

    /// This system cannot use the stored config.
    pub fn refuse_config(&mut self) {
        self.config_refused = true;
    }

    /// What a service saved, possibly in an earlier run.
    pub fn saved(&self, area: Area) -> &[u8] {
        let storage = self.storage.as_ref();
        storage.and_then(|s| s.read(area)).unwrap_or(&[])
    }

    /// Store this soon. Returns false if that has to wait for an earlier write:
    /// then try again.
    pub fn save(&mut self, area: Area, data: &[u8]) -> bool {
        let storage = self.storage.as_mut();
        storage.is_none_or(|s| s.write(area, data) != Err(Refusal::Busy))
    }

    /// Whether this will be there after losing power, or nothing can be done for
    /// that.
    pub fn is_safe(&self, area: Area, data: &[u8]) -> bool {
        self.storage.as_ref().is_none_or(|s| {
            let status = s.status();
            !status.writable || status.failing || s.is_stored(area, data)
        })
    }

    /// Let the disk work. Returns when to come back.
    pub fn poll(&mut self, now: u64) -> u64 {
        let next = self.storage.as_mut().and_then(|s| s.poll(now));
        #[cfg(feature = "dev")]
        self.watch_test(now);
        next.unwrap_or(u64::MAX)
    }

    /// Once a second. `well` is whether all services are running.
    pub fn check(&mut self, now: u64, well: bool) {
        restart::alive(now);
        let Some(storage) = &mut self.storage else {
            return;
        };
        if !well {
            self.well_since = None;
        }
        let since = *self.well_since.get_or_insert(now);
        if !self.healthy && well && now - since >= self.limits.healthy && !self.config_refused {
            self.healthy = true;
            log!("all is well");
            storage.healthy();
        }
        if storage.on_trial() && now >= self.limits.trial {
            self.restart(format_args!("nobody has confirmed this system"));
        }
    }

    /// Restart the router, after writing what has not been stored yet.
    pub fn restart(&mut self, why: core::fmt::Arguments) -> ! {
        if let Some(storage) = &mut self.storage {
            storage.finish();
            let end = platform::now_us() + FINISH_LIMIT_US;
            while storage.poll(platform::now_us()).is_some() && platform::now_us() < end {}
        }
        restart::restart(why)
    }
}

/// Which images this router accepts.
#[cfg_attr(
    not(feature = "dev"),
    expect(dead_code, reason = "for the admin service")
)]
fn trust() -> Option<Trust> {
    Some(Trust {
        platform: image::platform(platform::NAME)?,
        keys: KEYS?,
    })
}

/// Lines on the console with which the tests drive the storage, until the admin
/// service can.
#[cfg(feature = "dev")]
mod test {
    use super::*;
    use storage::Update;

    #[derive(Default)]
    pub struct Test {
        last: Option<Update>,
        began: u64,
        steps: u32,
        spent: u64,
        longest: u64,
    }

    /// Take "trial=SECONDS" and "healthy=SECONDS" from the kernel command line.
    pub fn configure(command_line: &str) {
        let mut limits = LIMITS.lock();
        for word in command_line.split_ascii_whitespace() {
            let us = |s: &str| Some(u64::from(s.parse::<u32>().ok()?) * 1_000_000);
            if let Some(us) = word.strip_prefix("trial=").and_then(us) {
                limits.trial = us;
            }
            if let Some(us) = word.strip_prefix("healthy=").and_then(us) {
                limits.healthy = us;
            }
        }
    }

    impl Keeper {
        /// "update BLOCK": install the image that begins there. "confirm": keep
        /// this system. "keep": store the config of the image. "storage": print the state.
        pub fn command(&mut self, line: &str) {
            let Some(storage) = &mut self.storage else {
                return;
            };
            match line.split_once(' ').unwrap_or((line, "")) {
                ("update", first) => {
                    if let (Ok(first), Some(trust)) = (first.parse(), trust()) {
                        self.test = Test {
                            began: platform::now_us(),
                            ..Test::default()
                        };
                        storage.update_from(first, trust);
                    } else {
                        log!("update: no block or no keys");
                    }
                }
                ("keep", _) => {
                    let result = storage.write(Area::Config, crate::config::IN_IMAGE);
                    log!("keep: {result:?}");
                }
                ("confirm", _) => log!("confirm: {:?}", storage.confirm()),
                ("storage", _) => {
                    log!("last start: {}", self.previous);
                    log!("{:?}, trial {}", storage.status(), storage.on_trial());
                }
                _ => {}
            }
        }

        pub(super) fn watch_test(&mut self, now: u64) {
            let Some(storage) = &mut self.storage else {
                return;
            };
            if let Some(refusal) = storage.take_refusal() {
                log!("update: {refusal:?}");
            }
            let update = storage.update();
            let test = &mut self.test;
            if matches!(update, Update::Receiving(..) | Update::Checking) {
                let took = platform::now_us() - now;
                test.steps += 1;
                test.spent += took;
                test.longest = test.longest.max(took);
            }
            if test.last == Some(update) || matches!(update, Update::Receiving(1.., _)) {
                return;
            }
            test.last = Some(update);
            if update != Update::None {
                log!(
                    "update: {update:?} after {} ms, {} steps took {} ms, the longest {} us",
                    (now - test.began) / 1000,
                    test.steps,
                    test.spent / 1000,
                    test.longest
                );
            }
        }
    }
}
