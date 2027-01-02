//! What the kernel keeps on the disk, and the state of its own image. The crate
//! `storage` does the work; without a disk the router runs all the same.

use crate::lists::{self, Blocklists};
use crate::platform::{self, Disk};
use crate::random;
use crate::restart::{self, Previous, Text};
use crate::sync::{Lock, Once};
use abi::{Error, ListsArrival, ListsStep, SecretAnswer, SecretChange, UpdateAnswer, UpdateStep};
use core::fmt::Write;
use hosts::Blocks;
use image::{Reject, Slot, SlotState, Started, Trust};
use noise::SecretKey;
use storage::keyring::{self, Keyring, Kind, Refused};
use storage::{
    Area, MEMORY, Progress, Refusal, SECRETS_SIZE, Secrets, Sender, Storage, Update, area_of,
};
use zeroize::Zeroizing;

/// What IMAGE_KEYS has for this build: the hashes of two pairs of public keys.
const KEYS: Option<[[u8; 32]; 2]> = include!(concat!(env!("OUT_DIR"), "/keys.rs"));

const _: () = assert!(config::MAX_DOCUMENT <= storage::CONFIG_SIZE);
const _: () = assert!(Blocks::SIZE == storage::BLOCKS_SIZE);

#[unsafe(link_section = ".noinit")]
static BUFFERS: Once<[u8; MEMORY]> = Once::new([0; MEMORY]);

/// A broken disk must not hold up a restart for longer.
const FINISH_LIMIT_US: u64 = 1_000_000;

/// So many times as long as usual is enough if only the admin service runs all the time.
const LONG: u64 = 20;

/// Which services are running.
#[derive(Clone, Copy)]
pub struct Well {
    pub all: bool,
    pub admin: bool,
}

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
    /// What the loader said. It holds without a disk as well: a new system that cannot
    /// open the disk is the one that most needs to go away again.
    started: Option<Started>,
    /// When this system began. The clock may have run on since the one before.
    since: u64,
    previous: Previous,
    public: Option<PublicKeys>,
    /// The name of the key for the tunnels, if the config that runs has one.
    tunnel_key: Option<config::Name>,
    /// Whether a stored config exists that this system cannot use.
    config_refused: bool,
    /// The hosts on the LAN that an administrator has blocked, and until when their time
    /// has been counted.
    blocks: Blocks,
    counted_until: u64,
    lists: Blocklists,
    /// Since when all services have been running.
    well_since: Option<u64>,
    healthy: bool,
    limits: Limits,
    #[cfg(feature = "dev")]
    test: test::Test,
}

/// Which of the router's own keys.
#[derive(Clone, Copy)]
#[allow(dead_code)] // the isolation test set has no use for them
pub enum Key {
    Tunnel,
    Admin,
}

impl Key {
    /// Those that an administrator has brought.
    fn kind(self) -> Kind {
        match self {
            Self::Tunnel => Kind::Tunnel,
            Self::Admin => Kind::Router,
        }
    }

    /// The one in the image. Only builds for tests have it, and those for a router
    /// that must not store anything.
    fn in_image(self) -> Option<&'static [u8; 32]> {
        let bytes: &[u8] = match self {
            Self::Tunnel => include_bytes!(concat!(env!("SERVICE_DIR"), "/tunnel.key")),
            Self::Admin => include_bytes!(concat!(env!("SERVICE_DIR"), "/admin.key")),
        };
        bytes.try_into().ok()
    }
}

/// Why the router starts again, once.
const NO_DISK: &str = "the disk cannot be used";

/// How the keys are stored: this number, then one after the other.
const KEYS_VERSION: u8 = 1;

/// The public keys, once there are private ones.
struct PublicKeys {
    origin: abi::Keys,
    tunnel: [u8; 32],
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
        crate::log::kernel_line(format_args!("last start: {previous}"), previous.is_fault());
        let started = Started::decode(r1 as u32);
        #[cfg(feature = "dev")]
        let disk = disk.filter(|_| !test::no_disk(started.is_some_and(|s| s.trial)));
        let mut storage = disk.and_then(|disk| {
            let writable = platform::CAN_WRITE;
            Storage::open(disk, writable, started, buffers, platform::now_us)
                .inspect_err(|e| warn!("storage: {e:?}"))
                .ok()
        });
        // The loader has just read this system from there. Without its config the router is
        // of no use, so a reset is worth a try, but only one. It also ends a trial.
        if storage.is_none() && started.is_some() {
            if previous.kind != restart::Kind::Planned || previous.text() != NO_DISK {
                restart::restart(format_args!("{NO_DISK}"));
            }
            warn!("storage: NONE, also after another start");
        }
        // The loader counts starts that did not last. If the power was off, that says nothing
        // about this system, or a few short failures of the power would bring back the one
        // before it. After one that has failed there is a note.
        if previous.kind == restart::Kind::Power
            && let Some(storage) = &mut storage
        {
            storage.healthy();
        }
        if let Some(storage) = &storage {
            if storage.ran_out_of_time() {
                warn!("storage: NOT EVERYTHING COULD BE READ IN TIME");
            }
            let status = storage.status();
            match (started, status.version) {
                (Some(s), Some(version)) => {
                    let trial = if s.trial { ", on trial" } else { "" };
                    log!("version {version} in slot {:?}{trial}", s.slot);
                }
                (Some(s), None) => warn!("slot {:?}, but its version cannot be read", s.slot),
                (None, _) => log!("not started from a slot"),
            }
            if let (Some(version), Some(other)) = (status.version, status.other)
                && let Some(s) = started
                && !s.trial
                && matches!(status.boot.get(s.slot.other()), SlotState::Confirmed { .. })
                && other > version
            {
                warn!(
                    "THIS IS THE OLDER SYSTEM: {other} was confirmed. Unless somebody went back, it failed to start"
                );
            }
            for area in [
                Area::Boot,
                Area::TimeMark,
                Area::Config,
                Area::OlderConfig,
                Area::Leases,
                Area::Addresses,
                Area::Blocks,
                Area::Preshared,
                Area::Logins,
                Area::TunnelKeys,
                Area::RouterKeys,
                Area::Secrets,
            ] {
                if storage.is_outdated(area) {
                    warn!("storage: {area:?}: the newest copy may be damaged, using the older one");
                }
            }
            if !status.writable {
                log!("storage: this build only reads");
            }
            if !storage.has_room_for_lists() {
                log!(
                    "storage: the partition has the older, smaller size, without room for blocklists"
                );
            }
        }
        let blocks = match storage.as_ref().and_then(|s| s.read(Area::Blocks)) {
            Some(stored) => Blocks::decode(stored).unwrap_or_else(|| {
                warn!("blocked hosts: the list cannot be read, NOBODY is blocked");
                Blocks::default()
            }),
            None => Blocks::default(),
        };
        if !blocks.list().is_empty() {
            log!("{} hosts are blocked", blocks.list().len());
        }
        let keeper = Self {
            blocks,
            counted_until: platform::now_us(),
            // SAFETY: as for this function.
            lists: unsafe { Blocklists::new() },
            storage,
            started,
            since: platform::now_us(),
            public: None,
            tunnel_key: None,
            previous,
            config_refused: false,
            well_since: None,
            healthy: false,
            limits: *LIMITS.lock(),
            #[cfg(feature = "dev")]
            test: test::Test::default(),
        };
        if keeper.secrets() == Some(Secrets::Damaged) {
            warn!("keys: DAMAGED. They stay as they are; see docs/install.md");
        }
        for kind in Kind::ALL {
            let name = match kind {
                Kind::Preshared => "preshared keys",
                Kind::Login => "logins",
                Kind::Tunnel => "tunnel keys",
                Kind::Router => "router keys",
            };
            if keeper.secret_names(kind).damaged {
                warn!("{name}: DAMAGED. They stay as they are; see docs/install.md");
            }
        }
        keeper
    }

    pub fn blocks(&self) -> &Blocks {
        &self.blocks
    }

    pub fn change_block(&mut self, command: hosts::Command) -> Result<(), Error> {
        self.blocks
            .change(command)
            .map_err(|refused| match refused {
                hosts::Refused::Invalid => Error::Refused,
                hosts::Refused::Full => Error::Full,
                hosts::Refused::NotBlocked => Error::Empty,
            })?;
        self.save_blocks();
        Ok(())
    }

    /// Whether the last change of the blocks would survive losing power.
    pub fn blocks_stored(&self) -> Result<(), Error> {
        let storage = self.storage.as_ref().filter(|s| s.status().writable);
        match storage.ok_or(Error::Unavailable)?.progress(Area::Blocks) {
            Progress::Failed => Err(Error::Unavailable),
            Progress::Stored if !self.blocks.is_due() => Ok(()),
            _ => Err(Error::Pending),
        }
    }

    /// Returns whether nothing is left to hand to the storage.
    fn save_blocks(&mut self) -> bool {
        if self.blocks.is_due() && self.save(Area::Blocks, &self.blocks.encode()) {
            self.blocks.saved();
        }
        !self.blocks.is_due()
    }

    /// Once a second. Returns whether a block has ended.
    pub fn look_after_blocks(&mut self, now: u64) -> bool {
        let seconds = (now - self.counted_until) / 1_000_000;
        self.counted_until += seconds * 1_000_000;
        let mut any = false;
        self.blocks.pass(seconds as u32, |block| {
            any = true;
            log!("the block of {} has ended", config::Mac(block.mac));
        });
        self.save_blocks();
        any
    }

    pub fn lists(&mut self) -> &mut Blocklists {
        &mut self.lists
    }

    /// A step of bringing new blocklists.
    pub fn change_lists(&mut self, step: u32, data: &[u8], now: u64) -> ListsArrival {
        const BEGIN: u32 = ListsStep::Begin as u32;
        const BEGIN_AS_ADMIN: u32 = ListsStep::BeginAsAdmin as u32;
        const BEGIN_FORCED: u32 = ListsStep::BeginForced as u32;
        const DATA: u32 = ListsStep::Data as u32;
        let Some(storage) = &mut self.storage else {
            return ListsArrival::Unavailable;
        };
        let places = self.lists.places();
        let mut begin = |sender| {
            let header = data.as_array().ok_or(storage::Refused::NotLists)?;
            storage.begin_lists(places, header, sender, now)
        };
        let result = match step {
            BEGIN => begin(Sender::Lists),
            BEGIN_AS_ADMIN => begin(Sender::Admin),
            BEGIN_FORCED => begin(Sender::Insisting),
            DATA => storage.add_to_lists(places, data),
            _ => {
                storage.end_lists();
                Ok(())
            }
        };
        match result {
            Ok(()) => lists::arrival(storage.lists().0),
            Err(why) => lists::refused(why),
        }
    }

    pub fn lists_status(&self, wanted: &[config::Name], now: u64) -> abi::Lists {
        let lists = self.lists.status(wanted, now);
        let Some(storage) = &self.storage else {
            return lists;
        };
        let (arrival, kept) = storage.lists();
        abi::Lists {
            loading: storage.is_loading_lists(),
            arrival: lists::arrival(arrival),
            kept: lists::kept(kept),
            ..lists
        }
    }

    fn ring(&self, kind: Kind) -> Option<&[u8]> {
        self.storage.as_ref()?.read(area_of(kind))
    }

    /// The secret with this name. It must only go to the service that uses its kind.
    pub fn secret(&self, kind: Kind, name: &[u8]) -> Result<&[u8], Error> {
        if self.storage.is_none() || self.secret_names(kind).damaged {
            return Err(Error::Unavailable);
        }
        let ring = self.ring(kind);
        let secret = ring.and_then(|ring| keyring::find(kind, ring, name));
        secret.ok_or(Error::Empty)
    }

    /// Which secrets of this kind there are.
    pub fn secret_names(&self, kind: Kind) -> abi::SecretNames {
        let names = self.ring(kind).and_then(|ring| keyring::names(kind, ring));
        let state = self.storage.as_ref().map(|s| s.ring(kind));
        let readable = names.is_some() || matches!(state, None | Some(Secrets::Blank));
        let mut out = abi::SecretNames {
            damaged: !readable,
            names: [[0; abi::SECRET_NAME]; _],
        };
        let places = out.names.iter_mut();
        places
            .zip(names.into_iter().flatten())
            .for_each(|(to, name)| *to = *name);
        out
    }

    /// Begin a change of the secrets of this kind, or ask how far it is. `used` is whether
    /// a config needs the one with this name.
    pub fn change_secret(
        &mut self,
        kind: Kind,
        change: u32,
        name: &[u8],
        secret: &[u8],
        used: bool,
    ) -> SecretAnswer {
        const ADD: u32 = SecretChange::Add as u32;
        const REMOVE: u32 = SecretChange::Remove as u32;
        const DISCARD: u32 = SecretChange::DiscardDamaged as u32;
        const WOULD_ADD: u32 = SecretChange::WouldAdd as u32;
        const WOULD_REMOVE: u32 = SecretChange::WouldRemove as u32;
        let (change, only_look) = match change {
            WOULD_ADD => (ADD, true),
            WOULD_REMOVE => (REMOVE, true),
            _ => (change, false),
        };
        let damaged = self.secret_names(kind).damaged;
        let Some(storage) = self.storage.as_mut().filter(|s| s.status().writable) else {
            return SecretAnswer::CannotStore;
        };
        let pending = storage.ring(kind) == Secrets::Pending;
        let ring = storage.read(area_of(kind));
        let mut ring = match ring.and_then(|ring| Keyring::parse(kind, ring)) {
            Some(ring) => ring,
            None if damaged && matches!(change, ADD | REMOVE) => return SecretAnswer::Damaged,
            None => Keyring::new(kind),
        };
        let changed = match change {
            ADD | REMOVE | DISCARD if pending => return SecretAnswer::Disk,
            ADD => ring.add(name, secret),
            REMOVE if used => return SecretAnswer::InUse,
            REMOVE => ring.remove(name),
            DISCARD if !damaged => return SecretAnswer::NotDamaged,
            DISCARD => Ok(()),
            _ if storage.progress(area_of(kind)) == Progress::Failed => {
                return SecretAnswer::Disk;
            }
            _ if pending => return SecretAnswer::Wait,
            _ => return SecretAnswer::Done,
        };
        match changed {
            Ok(()) if change == ADD && storage.read(area_of(kind)) == Some(ring.bytes()) => {
                return SecretAnswer::Same;
            }
            Ok(()) if only_look => return SecretAnswer::Done,
            Ok(()) => {}
            Err(Refused::BadName) => return SecretAnswer::BadName,
            Err(Refused::NoSecret) => return SecretAnswer::NoSecret,
            Err(Refused::Exists) => return SecretAnswer::Exists,
            Err(Refused::Full) => return SecretAnswer::Full,
            Err(Refused::Unknown) => return SecretAnswer::Unknown,
        }
        match storage.change_ring(&ring, change == DISCARD) {
            Ok(()) => SecretAnswer::Wait,
            Err(_) => SecretAnswer::Disk,
        }
    }

    fn secrets(&self) -> Option<Secrets> {
        self.storage.as_ref().map(Storage::secrets)
    }

    /// A private key of this router. It must only go to the service that uses it. `name` is
    /// what the config says.
    pub fn key(&self, which: Key, name: Option<&config::Name>) -> Result<&[u8; 32], Error> {
        if let Some(name) = name {
            let key = self.secret(which.kind(), name.as_bytes());
            let key = key.and_then(|key| key.try_into().map_err(|_| Error::Unavailable));
            // Without a key for the admin interface nobody could store what is missing. So
            // our own one, whose public key the console shows, stands in for it.
            if key.is_ok() || matches!(which, Key::Tunnel) {
                return key;
            }
        }
        if let Some(key) = which.in_image() {
            return Ok(key);
        }
        let storage = self.storage.as_ref().ok_or(Error::Unavailable)?;
        match storage.secrets() {
            Secrets::Stored => {}
            Secrets::Blank | Secrets::Pending if storage.status().writable => {
                return Err(Error::Pending);
            }
            _ => return Err(Error::Unavailable),
        }
        let keys = match storage.read(Area::Secrets) {
            Some([KEYS_VERSION, keys @ ..]) => keys.as_chunks().0,
            _ => &[],
        };
        keys.get(which as usize).ok_or(Error::Unavailable)
    }

    /// Make the keys at the first start. That needs random numbers.
    fn make_keys(&mut self) {
        let in_image = Key::Tunnel.in_image().is_some() || Key::Admin.in_image().is_some();
        let Some(storage) = &mut self.storage else {
            return;
        };
        if in_image || storage.secrets() != Secrets::Blank || !storage.status().writable {
            return;
        }
        let mut keys = Zeroizing::new([KEYS_VERSION; SECRETS_SIZE]);
        if random::fill(&mut keys[1..]) {
            log!("keys: this is the first start, making new ones");
            if let Err(e) = storage.create_secrets(&keys) {
                warn!("keys: {e:?}");
            }
        }
    }

    /// Another config runs, with this name for the key of the tunnels.
    pub fn use_tunnel_key(&mut self, name: Option<config::Name>) {
        if name != self.tunnel_key {
            (self.tunnel_key, self.public) = (name, None);
        }
        self.announce_keys();
    }

    /// The public key of the tunnel key with this name, or of the router's own.
    pub fn public_tunnel_key(&self, name: Option<&config::Name>) -> Option<[u8; 32]> {
        let key = self.key(Key::Tunnel, name).ok()?;
        Some(SecretKey::from_bytes(*key).public().0)
    }

    /// Say on the console who this router is to the other tunnels, once that is certain.
    /// The admin service does the same with its key.
    fn announce_keys(&mut self) {
        if self.public.is_some() {
            return;
        }
        let Some(tunnel) = self.public_tunnel_key(self.tunnel_key.as_ref()) else {
            return;
        };
        let origin = match Key::Admin.in_image() {
            Some(_) => abi::Keys::Image,
            None => abi::Keys::Own,
        };
        log!("public keys: tunnel {}", config::Key(tunnel));
        self.public = Some(PublicKeys { origin, tunnel });
    }

    /// The config that was confirmed last. `area` is where it is for this system or
    /// for an older one.
    pub fn config(&self, area: Area) -> Option<&[u8]> {
        self.storage.as_ref()?.read(area)
    }

    /// Whether a config that was confirmed later may be lost.
    pub fn is_config_outdated(&self) -> bool {
        let storage = self.storage.as_ref();
        storage.is_some_and(|s| s.is_outdated(Area::Config))
    }

    /// This system cannot use the stored config.
    pub fn refuse_config(&mut self) {
        self.config_refused = true;
    }

    /// Store a config. `Pending` means that this has begun: ask again until it is
    /// done, which means that the config would survive losing power.
    pub fn keep_config(&mut self, area: Area, document: &[u8]) -> Result<(), Error> {
        let storage = self.storage.as_mut().ok_or(Error::Unavailable)?;
        if Kind::ALL
            .map(|k| storage.ring(k))
            .contains(&Secrets::Pending)
        {
            return Err(Error::Pending); // this config may need the new secret
        }
        if storage.is_stored(area, document) {
            self.config_refused &= area != Area::Config;
            return Ok(());
        }
        match storage.write(area, document) {
            Ok(()) if storage.progress(area) != Progress::Failed => Err(Error::Pending),
            Err(Refusal::Busy) => Err(Error::Pending),
            _ => Err(Error::Unavailable),
        }
    }

    /// Store a second copy of the config, or go on with that.
    pub fn copy_config(&mut self) {
        if let Some(storage) = &mut self.storage {
            storage.copy_config();
        }
    }

    /// Blocks read and written, flushes, and failures.
    pub fn counters(&self) -> [u32; 4] {
        let status = self.storage.as_ref().map(Storage::status);
        status.map_or([0; 4], |s| {
            let [reads, writes, flushes] = s.requests;
            [reads, writes, flushes, s.failures]
        })
    }

    pub fn system(&self) -> abi::System {
        let status = self.storage.as_ref().map(Storage::status);
        let started = self.started;
        let mut last_start = Text::<{ abi::LAST_START_LEN }>::new();
        let _ = write!(last_start, "{}", self.previous);
        abi::System {
            slot: started.map(|s| u8::from(s.slot == Slot::B)),
            on_trial: self.on_trial(),
            version: status
                .and_then(|s| s.version)
                .map(|v| [v.major.into(), v.minor.into(), v.patch]),
            image: status.and_then(|s| s.image).unwrap_or_default(),
            disk: match status {
                None => abi::Disk::Missing,
                Some(s) if s.failing => abi::Disk::Failing,
                Some(s) if !s.writable => abi::Disk::ReadOnly,
                Some(_) => abi::Disk::Good,
            },
            last_start: last_start.0,
            keys: self.public.as_ref().map_or(abi::Keys::None, |k| k.origin),
            tunnel_key: self.public.as_ref().map_or([0; 32], |k| k.tunnel),
            config_on_trial: false, // see `Store`
            config_is_older_form: false,
            waiting: self.storage.as_ref().and_then(Storage::waiting).map(|h| {
                let (version, image) = (h.version, *h.hash());
                let version = [version.major.into(), version.minor.into(), version.patch];
                abi::Waiting { version, image }
            }),
        }
    }

    /// A step of an update, with the number of bytes taken from `data`. The first
    /// one checks a signature, which takes 2 ms on the Omnia. The other signature is checked
    /// by `poll`, once it has arrived.
    pub fn update(&mut self, step: u32, data: &[u8]) -> (UpdateAnswer, usize) {
        let (Some(storage), Some(trust)) = (&mut self.storage, trust()) else {
            return (UpdateAnswer::Unsupported, 0);
        };
        const BEGIN: u32 = UpdateStep::Begin as u32;
        const BEGIN_OLDER: u32 = UpdateStep::BeginOlder as u32;
        const DATA: u32 = UpdateStep::Data as u32;
        const CONFIRM: u32 = UpdateStep::Confirm as u32;
        const DISCARD: u32 = UpdateStep::Discard as u32;
        let done = |result: Result<(), Refusal>| match result {
            Ok(()) => UpdateAnswer::Done,
            Err(refusal) => answer(refusal),
        };
        match step {
            BEGIN | BEGIN_OLDER => {
                let Some(header) = data.as_array() else {
                    return (UpdateAnswer::NotAnImage, 0);
                };
                let begun = storage.begin_update(header, &trust, step == BEGIN_OLDER);
                (done(begun), data.len())
            }
            DATA => match (storage.update(), storage.update_data(data)) {
                (Update::Failed(failure), _) => (failed(failure), 0),
                (_, Ok(taken)) => (UpdateAnswer::Done, taken),
                (_, Err(refusal)) => (answer(refusal), 0),
            },
            CONFIRM => {
                #[cfg(feature = "guard")]
                platform::end_guard();
                if !storage.on_trial() {
                    return (UpdateAnswer::Done, 0);
                }
                let begun = done(storage.confirm());
                let answer = match storage.progress(Area::Boot) {
                    _ if begun != UpdateAnswer::Done => begun,
                    Progress::Failed => UpdateAnswer::Disk,
                    _ => UpdateAnswer::Wait,
                };
                (answer, 0)
            }
            DISCARD => {
                let answer = match (storage.discard_update(), storage.progress(Area::Boot)) {
                    (Err(refusal), _) => answer(refusal),
                    (Ok(true), _) => UpdateAnswer::Done,
                    (Ok(false), Progress::Failed) => UpdateAnswer::Disk,
                    (Ok(false), _) => UpdateAnswer::Wait,
                };
                (answer, 0)
            }
            _ => {
                let answer = match storage.update() {
                    Update::Ready => UpdateAnswer::Done,
                    Update::Checking => UpdateAnswer::Wait,
                    Update::Failed(failure) => failed(failure),
                    Update::None | Update::Receiving(..) => UpdateAnswer::WrongLength,
                };
                (answer, 0)
            }
        }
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
        let storage = self.storage.as_mut();
        let next = storage.and_then(|s| {
            let lists = s.work_on_lists(self.lists.places(), now);
            s.poll(now).into_iter().chain(lists).min()
        });
        #[cfg(feature = "dev")]
        self.watch_test(now);
        next.unwrap_or(u64::MAX)
    }

    /// Whether this system goes away unless somebody confirms it.
    fn on_trial(&self) -> bool {
        #[cfg(feature = "guard")]
        if platform::is_guarded() {
            return true;
        }
        match &self.storage {
            Some(storage) => storage.on_trial(),
            None => self.started.is_some_and(|s| s.trial),
        }
    }

    /// Once a second.
    pub fn check(&mut self, now: u64, well: Well) {
        restart::alive(now);
        // Before anything that needs the disk.
        if self.on_trial() && now.saturating_sub(self.since) >= self.limits.trial {
            self.restart(format_args!("nobody has confirmed this system"));
        }
        self.make_keys();
        self.announce_keys();
        let Some(storage) = &mut self.storage else {
            return;
        };
        if !well.all {
            self.well_since = None;
        }
        let since = *self.well_since.get_or_insert(now);
        let all = well.all && now - since >= self.limits.healthy;
        // Somebody in the LAN may know how to make a service fail. That must not use up the
        // tries of this system, or he could bring back an older one.
        let enough = well.admin && now >= self.limits.healthy.saturating_mul(LONG);
        if !self.healthy && (all || enough) && !self.config_refused {
            self.healthy = true;
            log!(
                "{}",
                if all {
                    "all is well"
                } else {
                    "well enough: it runs for long"
                }
            );
            storage.healthy();
        }
    }

    /// Restart the router, after writing what has not been stored yet.
    pub fn restart(&mut self, why: core::fmt::Arguments) -> ! {
        // The time left counts from here.
        self.blocks.hurry();
        let end = platform::now_us() + FINISH_LIMIT_US;
        while platform::now_us() < end {
            let saved = self.save_blocks();
            let Some(storage) = &mut self.storage else {
                break;
            };
            storage.finish();
            if storage.poll(platform::now_us()).is_none() && saved {
                break;
            }
        }
        restart::restart(why)
    }
}

fn answer(refusal: Refusal) -> UpdateAnswer {
    match refusal {
        Refusal::ReadOnly | Refusal::UnknownSlot => UpdateAnswer::Unsupported,
        Refusal::Busy => UpdateAnswer::Wait,
        Refusal::OnTrial => UpdateAnswer::OnTrial,
        Refusal::Older | Refusal::UnknownVersion => UpdateAnswer::Older,
        Refusal::Image(reject) => rejected(reject),
        Refusal::TooLong | Refusal::NoUpdate => UpdateAnswer::WrongLength,
    }
}

fn failed(failure: storage::Failure) -> UpdateAnswer {
    match failure {
        storage::Failure::Disk => UpdateAnswer::Disk,
        storage::Failure::Image(reject) => rejected(reject),
    }
}

fn rejected(reject: Reject) -> UpdateAnswer {
    match reject {
        Reject::NotAnImage => UpdateAnswer::NotAnImage,
        Reject::WrongSignature => UpdateAnswer::WrongSignature,
        Reject::WrongPlatform => UpdateAnswer::WrongPlatform,
        Reject::WrongPayload => UpdateAnswer::WrongPayload,
    }
}

/// Which images this router accepts.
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
    use core::sync::atomic::{AtomicBool, Ordering};

    #[derive(Default)]
    pub struct Test {
        last: Option<Update>,
        began: u64,
        steps: u32,
        spent: u64,
        longest: u64,
        /// Store the config again and again.
        repeat: bool,
        /// When it was stored last.
        stored_at: Option<u64>,
    }

    /// Whoever waits for a config to be stored must have time to see it.
    const REPEAT_US: u64 = 3_000;

    static NO_DISK: AtomicBool = AtomicBool::new(false);
    static NO_DISK_ON_TRIAL: AtomicBool = AtomicBool::new(false);

    /// Whether this system must do without its disk, as if the driver did not work.
    pub fn no_disk(on_trial: bool) -> bool {
        NO_DISK.load(Ordering::Relaxed) || on_trial && NO_DISK_ON_TRIAL.load(Ordering::Relaxed)
    }

    /// Take "trial=SECONDS", "healthy=SECONDS", "no-disk" and "no-disk-on-trial" from
    /// the kernel command line.
    pub fn configure(command_line: &str) {
        let mut limits = LIMITS.lock();
        for word in command_line.split_ascii_whitespace() {
            if word == "no-disk" {
                NO_DISK.store(true, Ordering::Relaxed);
            }
            if word == "no-disk-on-trial" {
                NO_DISK_ON_TRIAL.store(true, Ordering::Relaxed);
            }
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
        /// "repeat": from now on, store the config again and again.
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
                ("repeat", _) => self.test.repeat = true,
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
            if test.repeat {
                if storage.progress(Area::Config) != Progress::Stored {
                    test.stored_at = None;
                } else if now - *test.stored_at.get_or_insert(now) >= REPEAT_US {
                    storage.repeat(Area::Config);
                }
            }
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
