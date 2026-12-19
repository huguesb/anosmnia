//! A minimal system for testing the loader and updates. It does what a real one
//! does with the storage, and misbehaves on request.
//!
//! What it does while on trial is written into the program by the test. If there
//! is a second disk, it holds a signed image, which gets installed unless it is
//! older than the running system or has already failed.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

use image::{BootState, Header, Slot, SlotState, Started, Update};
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
    let record = Record::open(&mut disk, layout.boot_state);
    let stored = record.read(&mut disk, &mut buffer).expect("boot state");
    // The loader starts a system even if nothing valid is stored.
    let state = stored
        .and_then(BootState::decode)
        .unwrap_or(BootState::UNKNOWN);
    let mut storage = Storage {
        disk,
        record,
        state,
    };

    match action {
        "always-panic" => panic!("on request"),
        _ if !trial => storage.save(state.healthy(slot)),
        "confirm" => storage.save(state.confirm(slot)),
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

    // SAFETY: the only use of the second disk.
    if let Ok(source) = unsafe { platform::disk(1) } {
        update(&mut storage, &layout, slot, &running, source);
    }
    println!("system {} idle: {:?}", running.version, storage.state);
    loop {
        platform::feed();
    }
}

/// Installs the image on `source` and restarts, if it is new.
fn update(storage: &mut Storage, layout: &Layout, slot: Slot, running: &Header, mut source: Disk) {
    let mut block = [0; BLOCK];
    source.read(0, &mut block).expect("update");
    let header = match Header::check(&block, &trust()) {
        Ok(header) if header.version > running.version => header,
        Ok(_) => return,
        Err(reject) => {
            println!("update refused: {reject:?}");
            return;
        }
    };
    if storage.state.get(slot.other()) == (SlotState::Trial { started: true }) {
        println!("update to {} was rolled back", header.version);
        return;
    }
    println!("updating to {}", header.version);
    storage.save(storage.state.begin_update(slot).expect("not on trial"));
    let target = layout.slot(slot.other());
    let disk = &mut storage.disk;
    let oldest = Some(running.version);
    let mut update = Update::begin(disk, target, &block, &trust(), oldest).expect("begin");
    for n in 0..header.len.div_ceil(BLOCK as u32) {
        source.read(1 + n, &mut block).expect("update");
        let left = (header.len - update.received()) as usize;
        let part = &block[..left.min(BLOCK)];
        update.write(disk, part).expect("write");
        platform::feed();
    }
    if let Err(error) = update.finish(disk, &trust()) {
        println!("update failed: {error:?}");
        return;
    }
    storage.save(storage.state.finish_update(slot));
    println!("restarting for the update");
    platform::reset()
}
