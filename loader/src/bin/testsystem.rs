//! A minimal system for testing the loader and updates. It does what a real one
//! does with the storage, and misbehaves on request.
//!
//! What it does while on trial is written into the program by the test. If there
//! is a signed image on a second disk, or on a router in space outside the
//! partitions, it gets installed unless it is older than the running system or has
//! already failed.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

use image::{BootState, Claim, Header, Slot, SlotState, Started, Update};
use layout::Layout;
use loader::platform::{self, Disk};
use loader::{println, trust};
use store::{BLOCK, BlockDev, Record};

loader::entry!(main);

const MARK: &[u8; 16] = b"TRIAL-ACTION-IS:";

/// Changed by tools/test-loader in the finished program.
static ACTION: [u8; 32] = *b"TRIAL-ACTION-IS:confirm         ";

/// Reads what the test wrote, which the compiler cannot know.
fn action() -> [u8; 32] {
    // SAFETY: an ordinary read of a static.
    unsafe { (&raw const ACTION).read_volatile() }
}

struct Storage {
    disk: Disk,
    /// The disk with an update, if it is another one, and the block where it starts.
    update: (Option<Disk>, u32),
    record: Record,
    state: BootState,
}

impl Storage {
    fn save(&mut self, state: BootState) {
        self.record
            .write(&mut self.disk, &state.encode())
            .expect("boot state");
        self.state = state;
    }

    fn read_update(&mut self, block: u32, data: &mut [u8]) {
        let (other, first) = &mut self.update;
        let disk = other.as_mut().unwrap_or(&mut self.disk);
        disk.read(*first + block, data).expect("update");
    }
}

fn main(started: u32, _: usize) -> ! {
    let Some(Started { slot, trial }) = Started::decode(started) else {
        panic!("not started by the loader: {started:#x}");
    };
    // SAFETY: the only use of the first disk.
    let mut disk = unsafe { platform::disk(0) }.expect("disk");
    let mut first = [0; BLOCK];
    disk.read(0, &mut first).expect("partition table");
    let layout = Layout::find(&first).expect("layout");
    let running = image::verify(&mut disk, layout.slot(slot), &trust()).expect("own image");

    let action = action();
    let action = action.strip_prefix(MARK).unwrap_or(b"");
    let action = str::from_utf8(action).unwrap_or("").trim_ascii();
    println!("system {} in slot {slot:?}, trial {trial}", running.version);
    let mut buffer = [0; BootState::SIZE];
    let record = Record::open(&mut disk, layout.boot_state, BootState::SIZE);
    let stored = record.read(&mut disk, &mut buffer).expect("boot state");
    // The loader starts a system even if nothing valid is stored.
    let state = stored
        .and_then(BootState::decode)
        .unwrap_or(BootState::UNKNOWN);
    // SAFETY: the only use of the second disk.
    let second = unsafe { platform::disk(1) }.ok();
    let update_at = match second {
        Some(_) => Some(0),
        None => platform::SPARE,
    };
    let mut storage = Storage {
        disk,
        update: (second, update_at.unwrap_or(0)),
        record,
        state,
    };

    // Install the update again and again, and get reset at random times.
    let churn: Option<u32> = action.strip_prefix("churn ").and_then(|ms| ms.parse().ok());
    let endless = churn.is_some();
    #[cfg(feature = "omnia")]
    if let Some(ms) = churn {
        reset_within(ms);
    }

    match action {
        "always-panic" => panic!("on request"),
        _ if !trial => storage.save(state.healthy(slot)),
        "confirm" => storage.save(state.confirm(slot)),
        _ if endless => storage.save(state.confirm(slot)),
        "hang" => {
            println!("hanging");
            #[allow(clippy::empty_loop)]
            loop {}
        }
        "panic" => panic!("on request"),
        "wait" => {
            println!("nobody confirmed");
            platform::reset()
        }
        _ => panic!("unknown action {action:?}"),
    }

    if update_at.is_some() {
        update(&mut storage, &layout, slot, &running, endless);
    }
    println!("system {} idle: {:?}", running.version, storage.state);
    let mut typed = platform::Typed::default();
    while !typed.reboot() {
        platform::feed();
    }
    platform::reset()
}

/// Resets the board at a random time, most likely while something is written.
#[cfg(feature = "omnia")]
fn reset_within(ms: u32) {
    // Waiting for the card has made the lowest bits of the time unpredictable.
    let random = (plat_omnia::timer::ticks() as u32).wrapping_mul(0x9e37_79b9) >> 8;
    let us = random % (ms * 1000);
    println!("reset in {us} us");
    plat_omnia::wdt::feed_us(us);
}

/// Installs the update and restarts, if it is new or `always`.
fn update(storage: &mut Storage, layout: &Layout, slot: Slot, running: &Header, always: bool) {
    let mut block = [0; BLOCK];
    storage.read_update(0, &mut block);
    let claim = Claim::check(&block, &trust());
    let header = match claim.map(|claim| *claim.header()) {
        Ok(header) if always || header.version > running.version => header,
        Ok(_) => return,
        Err(reject) => {
            println!("update refused: {reject:?}");
            return;
        }
    };
    if !always && storage.state.get(slot.other()) == (SlotState::Trial { started: true }) {
        println!("update to {} was rolled back", header.version);
        return;
    }
    println!("updating to {}", header.version);
    storage.save(storage.state.begin_update(slot).expect("not on trial"));
    let target = layout.slot(slot.other());
    let oldest = (!always).then_some(running.version);
    let mut update = Update::begin::<()>(target, &block, &trust(), oldest).expect("begin");
    for n in 0..header.rest().div_ceil(BLOCK as u32) {
        storage.read_update(1 + n, &mut block);
        let left = (header.rest() - update.received()) as usize;
        let part = &block[..left.min(BLOCK)];
        if let Err(error) = update.write(&mut storage.disk, part) {
            println!("update failed: {error:?}");
            return;
        }
        if !always {
            platform::feed();
        }
    }
    if let Err(error) = update.finish() {
        println!("update failed: {error:?}");
        return;
    }
    storage.save(storage.state.finish_update(slot));
    println!("restarting for the update");
    platform::reset()
}
