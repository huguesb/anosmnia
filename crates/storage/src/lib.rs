//! What the running system keeps on the disk: config, leases, the time mark, the
//! state for the loader, and new images.
//!
//! The state is read once, before the system starts. After that every operation
//! only asks for something, and [`Storage::poll`] does the work in steps that never
//! wait for the disk. If the disk fails, the system goes on without it.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::arithmetic_side_effects,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic,
        clippy::unwrap_used
    )
)]

mod area;
#[cfg(feature = "fetch")]
mod fetch;
mod guard;
pub mod keyring;
mod shelf;
#[cfg(test)]
mod tests;

use core::task::Poll;

use area::{Pace, Stored};
use image::{BootState, Claim, Header, Install, Need, Proof, Slot, Started, Trust, Version};
use keyring::{KINDS, Keyring, Kind};
use layout::Layout;
use shelf::Shelf;
use store::{ATTEMPTS, BLOCK, Block, BlockDev, Record, Request, StepDev};
use zeroize::Zeroize;

pub use area::Progress;
pub use guard::Sender;
pub use shelf::{Arrival, Kept, Places, Refused};

/// The things that are stored as records, the most urgent first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Area {
    /// Written by this crate itself; see [`BootState`].
    Boot,
    TimeMark,
    Config,
    /// The same config for an older system in the other slot.
    OlderConfig,
    Leases,
    /// Where the other ends of the tunnels were last.
    Addresses,
    /// The hosts on the LAN that an administrator has blocked.
    Blocks,
    /// The [`keyring`] for the tunnels; see [`Storage::change_ring`].
    Preshared,
    /// The one with the logins for servers.
    Logins,
    /// Those with private keys that an administrator brings.
    TunnelKeys,
    /// See [`Kind::Router`].
    RouterKeys,
    /// The router's own keys. Written once; see [`Storage::create_secrets`].
    Secrets,
}

/// Where the ring of this kind is.
pub const fn area_of(kind: Kind) -> Area {
    match kind {
        Kind::Preshared => Area::Preshared,
        Kind::Login => Area::Logins,
        Kind::Tunnel => Area::TunnelKeys,
        Kind::Router => Area::RouterKeys,
    }
}

const AREAS: usize = 12;
/// Most bytes in each of them.
const SIZES: [usize; AREAS] = [
    BootState::SIZE,
    64,
    CONFIG_SIZE,
    CONFIG_SIZE,
    LEASES_SIZE,
    ADDRESSES_SIZE,
    BLOCKS_SIZE,
    Kind::Preshared.size(),
    Kind::Login.size(),
    Kind::Tunnel.size(),
    Kind::Router.size(),
    SECRETS_SIZE,
];
pub const CONFIG_SIZE: usize = 64 << 10;
pub const LEASES_SIZE: usize = 96 << 10;
pub const ADDRESSES_SIZE: usize = 128;
pub const BLOCKS_SIZE: usize = 5122;
pub const SECRETS_SIZE: usize = 65;
const fn pace(gather_s: u64, interval_s: u64, reserve: u8) -> Pace {
    Pace {
        gather: gather_s.saturating_mul(1_000_000),
        interval: interval_s.saturating_mul(1_000_000),
        reserve,
    }
}
const AT_ONCE: Pace = pace(0, 0, 0);
/// Leases change often, addresses may go back and forth, and writes wear out the card. When
/// one tunnel has a new address, the other one should be up too after the time that it
/// waits, so that both are written at once. With the reserve, a right address soon replaces
/// a wrong one, and a disk that has failed once gets another try.
const PACES: [Pace; AREAS] = [
    AT_ONCE,
    pace(0, 1, 0),
    AT_ONCE,
    AT_ONCE,
    pace(0, 300, 1),
    pace(30, 600, 2),
    AT_ONCE,
    AT_ONCE,
    AT_ONCE,
    AT_ONCE,
    AT_ONCE,
    AT_ONCE,
];
/// Space for the parts of an image that wait to be written.
const INPUT: usize = 16 << 10;

/// Memory that a [`Storage`] needs.
pub const MEMORY: usize = SIZES[0]
    + SIZES[1]
    + SIZES[2]
    + SIZES[3]
    + SIZES[4]
    + SIZES[5]
    + SIZES[6]
    + SIZES[7]
    + SIZES[8]
    + SIZES[9]
    + SIZES[10]
    + SIZES[11]
    + INPUT;

/// How often to look whether the disk has finished, in microseconds.
const POLL_US: u64 = 50;
/// Reading the state must not hold up the start for longer than this. U-Boot's watchdog
/// allows a minute, from before the loader.
const OPEN_LIMIT_US: u64 = 25_000_000;
/// One area must not use up the time of the others. The driver needs up to 3 s to give up
/// on a block, so there is time for two of those.
const AREA_LIMIT_US: u64 = 7_000_000;
/// What took longer than this to fail is not tried again: that would only cost time.
const SLOW_US: u64 = 100_000;
/// The order in which the areas are read, those first that the router cannot do without.
const BY_NEED: [Area; AREAS] = [
    Area::Boot,
    Area::Config,
    Area::Secrets,
    Area::TunnelKeys,
    Area::RouterKeys,
    Area::Preshared,
    Area::OlderConfig,
    Area::Logins,
    Area::Blocks,
    Area::TimeMark,
    Area::Addresses,
    Area::Leases,
];

/// Why there is no storage.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Missing {
    /// The disk cannot be read.
    Unreadable,
    /// It has no partition for us.
    NoPartition,
}

/// Why a request was not accepted.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// This build cannot write to the disk.
    ReadOnly,
    /// Something else is in progress. Try again later.
    Busy,
    /// The running system waits to be confirmed.
    OnTrial,
    /// The loader did not start this system, so its slot is unknown.
    UnknownSlot,
    TooLong,
    Image(image::Reject),
    /// Older than the running version.
    Older,
    /// The version of the running system could not be read, so nobody knows whether
    /// this one is older.
    UnknownVersion,
    /// No update has begun.
    NoUpdate,
}

/// Whether there are secrets of one kind. Damaged ones are never replaced unless
/// somebody asks for that: the disk may only be hard to read this time.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Secrets {
    /// There were never any here.
    Blank,
    /// They are being written.
    Pending,
    /// Both copies have been written, or one was found at the start.
    Stored,
    /// Something is there, but it cannot be read.
    Damaged,
}

/// Something of which there should be two copies on the disk.
#[derive(Clone, Copy)]
struct Twice {
    state: Secrets,
    /// Copies known to be good, of two.
    copies: u8,
}

impl Twice {
    /// What was found at the start: the number of copies, and whether one was read.
    fn found(copies: Option<u8>, read: bool) -> Self {
        let state = match copies {
            _ if read => Secrets::Stored,
            Some(_) => Secrets::Damaged,
            None => Secrets::Blank,
        };
        let copies = copies.unwrap_or(0);
        Self { state, copies }
    }

    const NEW: Self = Self {
        state: Secrets::Pending,
        copies: 0,
    };

    /// Counts the copies, and writes one that is missing.
    fn look_after(&mut self, area: &mut Stored) {
        if self.copies >= 2 || area.progress() != Progress::Stored {
            return;
        }
        match self.state {
            Secrets::Blank | Secrets::Damaged => return,
            // The write that was asked for has ended.
            Secrets::Pending => self.copies = self.copies.saturating_add(1),
            // One was found. The other is written again.
            Secrets::Stored => self.copies = 2,
        }
        if self.state == Secrets::Stored || self.copies < 2 {
            area.repeat();
        } else {
            self.state = Secrets::Stored;
        }
    }
}

/// Why an update has ended without a new image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Failure {
    /// The disk refused something.
    Disk,
    /// What was read back is not the image that was announced.
    Image(image::Reject),
}

/// How far an update has got.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Update {
    None,
    /// Bytes accepted after the first block, and how many there are.
    Receiving(u32, u32),
    /// All is there, but not yet written and checked.
    Checking,
    /// The next start tries the new image.
    Ready,
    Failed(Failure),
}

/// What there is to say about the storage.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Status {
    pub started: Option<Started>,
    /// Versions of the running image and of what is in the other slot.
    pub version: Option<Version>,
    /// The SHA-256 of the running image without its header.
    pub image: Option<[u8; 32]>,
    pub other: Option<Version>,
    pub boot: BootState,
    /// Operations that failed for good.
    pub failures: u32,
    /// Whether the last operation failed.
    pub failing: bool,
    pub writable: bool,
    /// Blocks read and written, and flushes, since `Storage::open`.
    pub requests: [u32; 3],
}

enum Stage {
    None,
    /// The second signature comes with the data. Until it is checked, nothing changes.
    Prove(Claim),
    /// The loader must not start the slot any more. That has to be stored first.
    Empty(Install),
    /// The data that the image still needs for its next step, if any.
    Write(Install, usize),
    /// The loader has to know about the new image.
    Mark,
    Ready,
    Failed(Failure),
}

/// Whose request the disk works on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Job {
    Area(usize),
    Image,
    Lists,
    #[cfg(feature = "fetch")]
    Fetch,
}

pub struct Storage<'m, D> {
    dev: D,
    writable: bool,
    layout: Layout,
    areas: [Stored<'m>; AREAS],
    started: Option<Started>,
    /// Of the images in the slots.
    headers: [Option<Header>; 2],
    /// What the loader should find, and whether we had a reason to change it.
    boot: BootState,
    boot_changed: bool,
    config: Twice,
    secrets: Twice,
    /// As in [`Kind::ALL`].
    rings: [Twice; KINDS],

    stage: Stage,
    image_block: Block,
    /// Data for the update that is not written yet, from the start.
    input: &'m mut [u8],
    waiting: usize,
    accepted: u32,

    job: Option<Job>,
    area_block: Block,
    failures: u32,
    failing: bool,
    requests: [u32; 3],
    out_of_time: bool,
    shelf: Shelf,
    #[cfg(feature = "fetch")]
    fetch: fetch::Fetch,
}

impl<'m, D: StepDev> Storage<'m, D> {
    /// Reads what is stored. This waits for the disk, but not for long. `started`
    /// is what the loader said, and `memory` has [`MEMORY`] bytes. Unless the
    /// device is `writable`, nothing is ever stored.
    pub fn open(
        mut dev: D,
        writable: bool,
        started: Option<Started>,
        memory: &'m mut [u8],
        now_us: impl Fn() -> u64,
    ) -> Result<Self, Missing> {
        let mut disk = Waiting::new(&mut dev, now_us);
        let mut block = [0; BLOCK];
        disk.read(0, &mut block).map_err(|()| Missing::Unreadable)?;
        let layout = Layout::find(&block).ok_or(Missing::NoPartition)?;

        let regions = [
            layout.boot_state,
            layout.time_mark,
            layout.config,
            layout.older_config,
            layout.leases,
            layout.addresses,
            layout.blocks,
            layout.preshared,
            layout.logins,
            layout.tunnel_keys,
            layout.router_keys,
            layout.secrets,
        ];
        let mut rest = memory;
        let mut parts = SIZES.map(|size| rest.split_off_mut(..size).unwrap_or_default());
        // Of those that there should be twice, how many there are.
        let mut copies = [None; AREAS];
        let mut opened = [const { None }; AREAS];
        for area in BY_NEED {
            let i = area as usize;
            let (Some(region), Some(own)) = (regions.get(i), parts.get_mut(i)) else {
                continue;
            };
            disk.begin_area();
            let twice = matches!(area, Area::Config | Area::Secrets)
                || Kind::ALL.map(area_of).contains(&area);
            if twice && let Some(copies) = copies.get_mut(i) {
                *copies = Record::copies(&mut disk, *region, own.len());
            }
            if let Some(place) = opened.get_mut(i) {
                *place = Some(Stored::open(&mut disk, *region, core::mem::take(own)));
            }
        }
        // All of them are there, as BY_NEED has every area.
        let areas = opened.map(|a| a.unwrap_or_else(|| Stored::nothing(layout.leases)));
        let copies = |area: Area| copies.get(area as usize).copied().flatten();
        disk.begin_area();
        let mut header = |slot| {
            let mut block = [0; BLOCK];
            let first = layout.slot(slot).first;
            (0..ATTEMPTS).find(|_| disk.read(first, &mut block).is_ok())?;
            Header::parse(&block)
        };
        let headers = [header(Slot::A), header(Slot::B)];
        let out_of_time = disk.out_of_time;
        let mut storage = Self {
            dev,
            writable,
            layout,
            areas,
            started,
            headers,
            boot: BootState::UNKNOWN,
            boot_changed: false,
            config: Twice::NEW,
            secrets: Twice::NEW,
            rings: [Twice::NEW; KINDS],
            stage: Stage::None,
            image_block: [0; BLOCK],
            input: rest,
            waiting: 0,
            accepted: 0,
            job: None,
            area_block: [0; BLOCK],
            failures: 0,
            failing: false,
            requests: [0; 3],
            out_of_time,
            shelf: Shelf::new(layout.lists, writable),
            #[cfg(feature = "fetch")]
            fetch: fetch::Fetch::NONE,
        };
        if let Some(state) = storage.read(Area::Boot).and_then(BootState::decode) {
            storage.boot = state;
        }
        storage.config = Twice::found(copies(Area::Config), storage.read(Area::Config).is_some());
        storage.secrets =
            Twice::found(copies(Area::Secrets), storage.read(Area::Secrets).is_some());
        storage.rings = Kind::ALL.map(|kind| {
            let area = area_of(kind);
            Twice::found(copies(area), storage.read(area).is_some())
        });
        Ok(storage)
    }

    /// Whether the time was over before everything was read. What is missing then may
    /// well be intact.
    pub fn ran_out_of_time(&self) -> bool {
        self.out_of_time
    }

    /// Whether the partition is large enough for blocklists.
    pub fn has_room_for_lists(&self) -> bool {
        self.layout.lists.is_some()
    }

    /// Goes on with the blocklists. Call it with each [`Storage::poll`], which has to
    /// follow it if this returns a time or nothing. It returns when to call again.
    pub fn work_on_lists(&mut self, places: &mut impl Places, now_us: u64) -> Option<u64> {
        self.shelf.work(places, now_us)
    }

    /// Whether blocklists from the disk may still come into use.
    pub fn is_loading_lists(&self) -> bool {
        self.shelf.is_loading()
    }

    /// Begins to take new blocklists, whose file starts with `header`. Unless somebody
    /// insists, they must not differ too much from those before.
    pub fn begin_lists(
        &mut self,
        places: &mut impl Places,
        header: &Block,
        sender: Sender,
        now_us: u64,
    ) -> Result<(), Refused> {
        self.shelf.begin(places, header, sender, now_us)
    }

    /// The next part of the file.
    pub fn add_to_lists(&mut self, places: &mut impl Places, data: &[u8]) -> Result<(), Refused> {
        self.shelf.add(places, data)
    }

    /// There is no other part.
    pub fn end_lists(&mut self) {
        self.shelf.end();
    }

    /// How far the last new ones have got, and whether those in use are on the disk.
    pub fn lists(&self) -> (Arrival, Kept) {
        (self.shelf.arrival(), self.shelf.kept())
    }

    /// What was stored, or what will be. `None` if there is nothing valid.
    pub fn read(&self, area: Area) -> Option<&[u8]> {
        self.areas.get(area as usize)?.data()
    }

    /// Whether a newer version of this may have been lost, because its copy cannot be
    /// read. Then an older one is in use.
    pub fn is_outdated(&self, area: Area) -> bool {
        let area = self.areas.get(area as usize);
        area.is_some_and(Stored::is_outdated)
    }

    pub fn secrets(&self) -> Secrets {
        self.secrets.state
    }

    /// About the ring of this kind.
    pub fn ring(&self, kind: Kind) -> Secrets {
        let [preshared, logins, tunnel, router] = &self.rings;
        match kind {
            Kind::Preshared => preshared.state,
            Kind::Login => logins.state,
            Kind::Tunnel => tunnel.state,
            Kind::Router => router.state,
        }
    }

    /// Replaces the ring of the same kind, twice. Until [`Storage::ring`] says that it is
    /// stored, losing power may bring back the one before. One that cannot be read is
    /// only given up if `discard_damaged` says so.
    pub fn change_ring(&mut self, ring: &Keyring, discard_damaged: bool) -> Result<(), Refusal> {
        self.check_writable()?;
        if self.ring(ring.kind()) == Secrets::Damaged && !discard_damaged {
            return Err(Refusal::ReadOnly);
        }
        let [.., preshared, logins, tunnel, router, _] = &mut self.areas;
        let [preshared_state, logins_state, tunnel_state, router_state] = &mut self.rings;
        let (area, state) = match ring.kind() {
            Kind::Preshared => (preshared, preshared_state),
            Kind::Login => (logins, logins_state),
            Kind::Tunnel => (tunnel, tunnel_state),
            Kind::Router => (router, router_state),
        };
        if area.data() == Some(ring.bytes()) {
            return Ok(());
        }
        area.replace(ring.bytes())?;
        *state = Twice::NEW;
        Ok(())
    }

    /// Stores the first and only secrets of this router, twice. They must not be
    /// used before [`Storage::secrets`] says that they are stored.
    pub fn create_secrets(&mut self, data: &[u8; SECRETS_SIZE]) -> Result<(), Refusal> {
        self.check_writable()?;
        let [.., area] = &mut self.areas;
        if self.secrets.state != Secrets::Blank {
            return Err(Refusal::ReadOnly);
        }
        area.replace(data)?;
        self.secrets = Twice::NEW;
        Ok(())
    }

    fn look_after_secrets(&mut self) {
        if self.writable {
            let [.., preshared, logins, tunnel, router, secrets] = &mut self.areas;
            let areas = [preshared, logins, tunnel, router];
            for (ring, area) in self.rings.iter_mut().zip(areas) {
                ring.look_after(area);
            }
            self.secrets.look_after(secrets);
        }
    }

    /// Replaces what is stored in an area. The write may wait some minutes, as
    /// they are limited, and only the latest contents are written.
    pub fn write(&mut self, area: Area, data: &[u8]) -> Result<(), Refusal> {
        self.check_writable()?;
        if area == Area::Secrets || Kind::ALL.map(area_of).contains(&area) {
            return Err(Refusal::ReadOnly);
        }
        let stored = self.areas.get_mut(area as usize).ok_or(Refusal::TooLong)?;
        if stored.data() == Some(data) {
            return Ok(());
        }
        stored.replace(data)?;
        if area == Area::Config {
            self.config = Twice::NEW;
        }
        Ok(())
    }

    /// Writes the config over the older copy too, once it is stored, so that no damage to one
    /// copy brings back the config before. Ask for this again and again, but not while
    /// somebody waits for the config: it counts as stored without this.
    pub fn copy_config(&mut self) {
        if self.writable
            && let Some(area) = self.areas.get_mut(Area::Config as usize)
        {
            self.config.look_after(area);
        }
    }

    /// Stores an area again as it is, for tests.
    #[cfg(feature = "fetch")]
    pub fn repeat(&mut self, area: Area) {
        if self.writable
            && let Some(area) = self.areas.get_mut(area as usize)
        {
            area.repeat();
        }
    }

    fn check_writable(&self) -> Result<(), Refusal> {
        self.writable.then_some(()).ok_or(Refusal::ReadOnly)
    }

    pub fn progress(&self, area: Area) -> Progress {
        let area = self.areas.get(area as usize);
        area.map_or(Progress::Failed, Stored::progress)
    }

    /// Whether exactly this would survive losing power.
    pub fn is_stored(&self, area: Area, data: &[u8]) -> bool {
        self.progress(area) == Progress::Stored && self.read(area) == Some(data)
    }

    pub fn status(&self) -> Status {
        let slot = self.started.map_or(self.boot.active, |s| s.slot);
        let [a, b] = self.headers;
        let (own, other) = if slot == Slot::A { (a, b) } else { (b, a) };
        let own = own.filter(|_| self.started.is_some());
        Status {
            started: self.started,
            version: own.map(|h| h.version),
            image: own.map(|h| *h.hash()),
            other: other.map(|h| h.version),
            boot: self.boot,
            failures: self.failures,
            failing: self.failing,
            writable: self.writable,
            requests: self.requests,
        }
    }

    /// The image that the next start tries, if there is one.
    pub fn waiting(&self) -> Option<Header> {
        let started = self.started?;
        let new = image::SlotState::Trial { started: false };
        let [a, b] = self.headers;
        let other = if started.slot == Slot::A { b } else { a };
        other.filter(|_| self.boot.get(started.slot.other()) == new)
    }

    /// Whether the running system still has to be confirmed.
    pub fn on_trial(&self) -> bool {
        self.started.is_some_and(|s| s.trial)
            && !self.started.is_some_and(|s| self.is_confirmed(s.slot))
    }

    fn is_confirmed(&self, slot: Slot) -> bool {
        self.boot_is_stored() && matches!(self.boot.get(slot), image::SlotState::Confirmed { .. })
    }

    fn boot_is_stored(&self) -> bool {
        self.is_stored(Area::Boot, &self.boot.encode())
    }

    fn set_boot(&mut self, boot: BootState) {
        self.boot_changed |= self.writable && boot != self.boot;
        self.boot = boot;
    }

    /// The system works: its starts no longer count against it.
    pub fn healthy(&mut self) {
        if let Some(started) = self.started {
            self.set_boot(self.boot.healthy(started.slot));
        }
    }

    /// The admin keeps the running system. [`Self::on_trial`] tells when that is
    /// stored.
    pub fn confirm(&mut self) -> Result<(), Refusal> {
        self.check_writable()?;
        let started = self.started.ok_or(Refusal::UnknownSlot)?;
        self.set_boot(self.boot.confirm(started.slot));
        self.boot_changed = true; // even if the stored state was lost
        Ok(())
    }

    /// Begins to replace the image in the other slot, which stays as it is until
    /// [`Self::update_data`] has brought the second signature. Checking the first one, in
    /// the first block of the image, takes a while, and so does the other.
    pub fn begin_update(
        &mut self,
        first: &Block,
        trust: &Trust,
        allow_older: bool,
    ) -> Result<(), Refusal> {
        self.check_writable()?;
        if self.job == Some(Job::Image) {
            return Err(Refusal::Busy);
        }
        let started = self.started.ok_or(Refusal::UnknownSlot)?;
        if self.on_trial() {
            return Err(Refusal::OnTrial);
        }
        let ready = self.boot.begin_update(started.slot);
        ready.map_err(|_| Refusal::OnTrial)?;
        let running = self.status().version;
        if running.is_none() && !allow_older {
            return Err(Refusal::UnknownVersion);
        }
        let oldest = running.filter(|_| !allow_older);
        let slot = self.layout.slot(started.slot.other());
        let claim = Claim::check(first, trust).map_err(Refusal::Image)?;
        claim.suits::<()>(slot, oldest).map_err(|e| match e {
            image::Error::Rejected(reject) => Refusal::Image(reject),
            image::Error::Older | image::Error::Device(()) => Refusal::Older,
        })?;
        (self.waiting, self.accepted) = (0, 0);
        self.stage = Stage::Prove(claim);
        Ok(())
    }

    /// With the second signature, the image may replace the one in the other slot.
    fn prove(&mut self, claim: &Claim) -> Stage {
        let reject = |reject| Stage::Failed(Failure::Image(reject));
        let Some(proof) = self.input.first_chunk::<{ size_of::<Proof>() }>() else {
            return reject(image::Reject::WrongSignature);
        };
        let image = match claim.prove(proof) {
            Ok(image) => image,
            Err(why) => return reject(why),
        };
        let Some(started) = self.started else {
            return Stage::None;
        };
        // Something may have changed meanwhile, but nobody can have begun a trial.
        let Ok(boot) = self.boot.begin_update(started.slot) else {
            return Stage::None;
        };
        self.set_boot(boot);
        *self.other_header(started) = None;
        let slot = self.layout.slot(started.slot.other());
        Stage::Empty(Install::new(slot, image))
    }

    fn other_header(&mut self, started: Started) -> &mut Option<Header> {
        let [a, b] = &mut self.headers;
        if started.slot == Slot::A { b } else { a }
    }

    /// Takes the next part of what follows the first block. Returns how much of it, which is less
    /// than all if the disk cannot keep up.
    pub fn update_data(&mut self, data: &[u8]) -> Result<usize, Refusal> {
        let header = match &self.stage {
            Stage::Prove(claim) => claim.header(),
            Stage::Empty(install) | Stage::Write(install, _) => install.header(),
            _ => return Err(Refusal::NoUpdate),
        };
        let left = header.rest().saturating_sub(self.accepted);
        if usize::try_from(left).is_ok_and(|left| data.len() > left) {
            return Err(Refusal::TooLong);
        }
        let room = self.input.get_mut(self.waiting..).unwrap_or_default();
        let taken = room.len().min(data.len());
        room.iter_mut().zip(data).for_each(|(o, b)| *o = *b);
        self.waiting = self.waiting.saturating_add(taken);
        let taken_u32 = u32::try_from(taken).unwrap_or(left);
        self.accepted = self.accepted.saturating_add(taken_u32);
        Ok(taken)
    }

    /// Gives up an update that is not complete. If any of it was written, the other slot
    /// stays empty.
    pub fn abort_update(&mut self) {
        if matches!(
            self.stage,
            Stage::Prove(_) | Stage::Empty(_) | Stage::Write(..)
        ) {
            self.stage = Stage::None;
        }
    }

    /// Sees to it that the image that waits is not started. Its slot is empty then, as the
    /// image has replaced what was there. Returns whether that is stored.
    pub fn discard_update(&mut self) -> Result<bool, Refusal> {
        self.check_writable()?;
        if self.waiting().is_none() {
            // Without a change nobody would store it.
            return Ok(!self.boot_changed || self.boot_is_stored());
        }
        let started = self.started.ok_or(Refusal::UnknownSlot)?;
        let boot = self.boot.begin_update(started.slot);
        self.set_boot(boot.map_err(|_| Refusal::OnTrial)?);
        *self.other_header(started) = None;
        self.stage = Stage::None;
        Ok(false)
    }

    pub fn update(&self) -> Update {
        let progress = |header: &Header| match header.rest() {
            all if self.accepted < all => Update::Receiving(self.accepted, all),
            _ => Update::Checking,
        };
        match &self.stage {
            Stage::None => Update::None,
            Stage::Prove(claim) => progress(claim.header()),
            Stage::Empty(install) | Stage::Write(install, _) => progress(install.header()),
            Stage::Mark => Update::Checking,
            Stage::Ready => Update::Ready,
            Stage::Failed(failure) => Update::Failed(*failure),
        }
    }

    fn fail_update(&mut self, failure: Failure) {
        self.stage = Stage::Failed(failure);
        if let Some(started) = self.started
            && let Ok(boot) = self.boot.begin_update(started.slot)
        {
            self.set_boot(boot);
        }
    }

    /// Before a restart: from now on, `poll` until it returns `None`, which writes
    /// what would have waited for its turn.
    pub fn finish(&mut self) {
        self.areas.iter_mut().for_each(Stored::hurry);
        // Those can wait until the next time.
        self.shelf.stop();
    }

    /// Does what is possible without waiting. Returns when to call again, unless
    /// there is nothing to do.
    pub fn poll(&mut self, now_us: u64) -> Option<u64> {
        if let Some(job) = self.job {
            let block = match job {
                Job::Area(_) => &mut self.area_block,
                Job::Image => &mut self.image_block,
                Job::Lists => &mut self.shelf.block,
                #[cfg(feature = "fetch")]
                Job::Fetch => &mut self.fetch.block,
            };
            let Poll::Ready(result) = self.dev.poll(block) else {
                return Some(now_us.saturating_add(POLL_US));
            };
            if matches!(job, Job::Area(_)) {
                self.area_block.zeroize(); // it may have been a key
            }
            self.job = None;
            self.failing = result.is_err();
            if result.is_err() {
                self.failures = self.failures.saturating_add(1);
                match job {
                    Job::Area(i) => {
                        if let Some(area) = self.areas.get_mut(i) {
                            area.failed(now_us, PACES.get(i).copied().unwrap_or(AT_ONCE));
                        }
                        // The update cannot go on without the loader's state.
                        if i == Area::Boot as usize
                            && matches!(self.stage, Stage::Empty(_) | Stage::Mark)
                        {
                            self.fail_update(Failure::Disk);
                        }
                    }
                    Job::Image => self.fail_update(Failure::Disk),
                    Job::Lists => {}
                    #[cfg(feature = "fetch")]
                    Job::Fetch => {
                        self.fetch = fetch::Fetch::NONE;
                        self.abort_update();
                    }
                }
            }
            if job == Job::Lists {
                self.shelf.finished(!self.failing);
            }
            #[cfg(feature = "fetch")]
            if job == Job::Fetch {
                self.fetch.loaded = !self.failing;
            }
        }
        // Twice, because the end of an update is a reason to write the state.
        let next = self.next(now_us).or_else(|| self.next(now_us));
        #[cfg(feature = "fetch")]
        let next = next.or_else(|| Some((Job::Fetch, self.next_fetch()?)));
        // Everything else is more urgent.
        let next = next.or_else(|| Some((Job::Lists, self.shelf.next()?)));
        if let Some((job, request)) = next {
            self.job = Some(job);
            let [reads, writes, flushes] = &mut self.requests;
            let count = match request {
                Request::Read(_) => reads,
                Request::Write(_) => writes,
                Request::Flush => flushes,
            };
            *count = count.wrapping_add(1);
            self.dev.start(request);
            return Some(now_us);
        }
        let lists = self.shelf.is_due().then_some(now_us);
        self.areas.iter().filter_map(Stored::due).chain(lists).min()
    }

    /// The next request, and whose it is.
    fn next(&mut self, now_us: u64) -> Option<(Job, Request)> {
        if self.boot_changed {
            let state = self.boot.encode();
            let [boot, ..] = &mut self.areas;
            // If it is being written, the change follows later.
            let _ = boot.replace(&state);
        }
        self.look_after_secrets();

        // First finish the write that has begun.
        for writing in [true, false] {
            for (i, area) in self.areas.iter_mut().enumerate() {
                if area.is_writing() != writing {
                    continue;
                }
                let pace = PACES.get(i).copied().unwrap_or(AT_ONCE);
                let request = area.next(&mut self.area_block, now_us, pace);
                if let Some(request) = request {
                    return Some((Job::Area(i), request));
                }
            }
        }
        self.next_of_image().map(|request| (Job::Image, request))
    }

    fn next_of_image(&mut self) -> Option<Request> {
        let boot_is_stored = self.boot_is_stored();
        loop {
            match core::mem::replace(&mut self.stage, Stage::None) {
                Stage::Prove(claim) if self.waiting >= size_of::<Proof>() => {
                    // The next call stores that the slot is empty.
                    self.stage = self.prove(&claim);
                    return None;
                }
                Stage::Empty(install) if boot_is_stored => {
                    self.stage = Stage::Write(install, 0);
                }
                Stage::Write(install, wanted) if wanted > self.waiting => {
                    self.stage = Stage::Write(install, wanted);
                    return None;
                }
                Stage::Write(mut install, wanted) => {
                    self.take_input(wanted);
                    match install.step(&mut self.image_block) {
                        Ok(Need::Device(request)) => {
                            self.stage = Stage::Write(install, 0);
                            return Some(request);
                        }
                        Ok(Need::Payload(len)) => self.stage = Stage::Write(install, len),
                        Ok(Need::Done) => {
                            let started = self.started?;
                            self.set_boot(self.boot.finish_update(started.slot));
                            *self.other_header(started) = Some(*install.header());
                            self.stage = Stage::Mark;
                            // The new state is stored first.
                            return None;
                        }
                        Err(reject) => {
                            self.fail_update(Failure::Image(reject));
                            return None;
                        }
                    }
                }
                Stage::Mark if boot_is_stored => {
                    self.stage = Stage::Ready;
                    return None;
                }
                other => {
                    self.stage = other;
                    return None;
                }
            }
        }
    }

    /// Moves the start of the input into the block for the image.
    fn take_input(&mut self, len: usize) {
        if len == 0 {
            return;
        }
        let part = self.input.get(..len).unwrap_or_default();
        self.image_block
            .iter_mut()
            .zip(part)
            .for_each(|(o, b)| *o = *b);
        self.input.copy_within(len.min(self.input.len()).., 0);
        self.waiting = self.waiting.saturating_sub(len);
    }
}

/// Reads and waits for the result, within limits.
struct Waiting<'a, D, F> {
    dev: &'a mut D,
    now_us: F,
    /// When there is no time left at all, and none for this area.
    end: u64,
    area_end: u64,
    out_of_time: bool,
    /// Blocks that took long to fail.
    bad: [Option<u32>; 8],
}

impl<'a, D: StepDev, F: Fn() -> u64> Waiting<'a, D, F> {
    fn new(dev: &'a mut D, now_us: F) -> Self {
        let end = now_us().saturating_add(OPEN_LIMIT_US);
        Self {
            dev,
            now_us,
            end,
            area_end: end,
            out_of_time: false,
            bad: [None; 8],
        }
    }

    fn begin_area(&mut self) {
        self.area_end = (self.now_us)().saturating_add(AREA_LIMIT_US).min(self.end);
    }
}

impl<D: StepDev, F: Fn() -> u64> BlockDev for Waiting<'_, D, F> {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        for (at, block) in (first..).zip(data.as_chunks_mut::<BLOCK>().0) {
            if self.bad.contains(&Some(at)) {
                return Err(());
            }
            let began = (self.now_us)();
            if began >= self.area_end {
                self.out_of_time = true;
                return Err(());
            }
            self.dev.start(Request::Read(at));
            let result = loop {
                if let Poll::Ready(result) = self.dev.poll(block) {
                    break result;
                }
            };
            if result.is_err() {
                if (self.now_us)().saturating_sub(began) > SLOW_US
                    && let Some(free) = self.bad.iter_mut().find(|b| b.is_none())
                {
                    *free = Some(at);
                }
                return Err(());
            }
        }
        Ok(())
    }

    fn write(&mut self, _: u32, _: &[u8]) -> Result<(), ()> {
        Err(())
    }

    fn flush(&mut self) -> Result<(), ()> {
        Err(())
    }
}
