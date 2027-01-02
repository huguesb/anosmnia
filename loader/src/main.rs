//! The loader: U-Boot starts it, and it starts one of two system images
//! (docs/architecture.md, section 10).
//!
//! The rules are in `image::boot`. This program connects them to the disk, loads
//! the image and hands over. It never starts anything that is not correctly
//! signed.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

use image::{BootState, Check, Error, Slot, Start, Started, Trust};
use layout::Layout;
use loader::platform::{self, Disk};
use loader::{cache, println, run, trust};
use store::{BLOCK, BlockDev, Record};

loader::entry!(main);

/// Beyond this time the watchdog is left to end whatever is going on.
const LIMIT_US: u64 = 300_000_000;
const PART: usize = 64;

/// A disk that keeps the watchdog from resetting us, but only as long as
/// requests succeed.
struct Watched {
    disk: Disk,
    start: u64,
}

impl Watched {
    fn progress(&self) {
        if platform::now_us() - self.start < LIMIT_US {
            platform::feed();
        }
    }
}

impl BlockDev for Watched {
    type Error = platform::Error;

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), Self::Error> {
        for (at, part) in (first..).step_by(PART).zip(data.chunks_mut(PART * BLOCK)) {
            self.disk.read(at, part)?;
            self.progress();
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), Self::Error> {
        self.disk.write(first, data)?;
        self.progress();
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        self.disk.flush()
    }
}

struct Machine {
    disk: Watched,
    layout: Layout,
    state: Record,
    /// What the record had at the start, if anything.
    stored: Option<BootState>,
    trust: Trust,
    /// Where the system will run.
    memory: &'static mut [u8],
}

impl image::Loader for Machine {
    fn save(&mut self, state: &BootState) -> bool {
        let result = self.state.write(&mut self.disk, &state.encode());
        if let Err(error) = &result {
            println!("cannot store the boot state: {error:?}");
        }
        result.is_ok()
    }

    fn check(&mut self, slot: Slot) -> Check {
        let region = self.layout.slot(slot);
        match image::load(&mut self.disk, region, &self.trust, self.memory) {
            Ok(header) => {
                println!("slot {slot:?}: version {}", header.version);
                Check::Good
            }
            Err(Error::Device(error)) => {
                println!("slot {slot:?}: cannot be read: {error:?}");
                Check::Unreadable
            }
            Err(error) => {
                println!("slot {slot:?}: {error:?}");
                Check::Bad
            }
        }
    }
}

/// Everything needed to boot, or why not.
fn prepare(start: u64) -> Result<Machine, &'static str> {
    // SAFETY: called once.
    let disk = unsafe { platform::disk(0) }.map_err(|error| {
        println!("{error:?}");
        "no disk"
    })?;
    let mut disk = Watched { disk, start };
    let mut first = [0; BLOCK];
    disk.read(0, &mut first)
        .map_err(|_| "the partition table cannot be read")?;
    let layout = Layout::find(&first).ok_or("the disk has no partition for us")?;
    let mut buffer = [0; BootState::SIZE];
    let (state, len) = Record::load(&mut disk, layout.boot_state, &mut buffer);
    let stored = len.and_then(|n| BootState::decode(buffer.get(..n)?));
    // SAFETY: free memory on both platforms, by their memory maps: the loader has
    // moved out of it, and `main` checked that the device tree is elsewhere.
    // Called once, so this is the only reference.
    let memory = unsafe {
        core::slice::from_raw_parts_mut(platform::SYSTEM as *mut u8, platform::SYSTEM_SIZE)
    };
    Ok(Machine {
        disk,
        layout,
        state,
        stored,
        trust: trust(),
        memory,
    })
}

fn main(_: u32, dtb: usize) -> ! {
    let start = platform::now_us();
    println!("\nloader {}", env!("CARGO_PKG_VERSION"));
    if cfg!(feature = "guard") {
        leave_message();
        println!("unless somebody confirms this system, the recovery system comes next");
    }
    platform::start_network();
    if !platform::CAN_WRITE {
        println!("this build cannot write to the disk");
    }
    // Device trees are far smaller than the margin.
    let system = platform::SYSTEM - (1 << 20)..platform::SYSTEM + platform::SYSTEM_SIZE;
    assert!(!system.contains(&dtb), "device tree at {dtb:#x}");

    let mut machine = match prepare(start) {
        Ok(machine) => machine,
        Err(reason) => restart(reason),
    };
    let stored = machine.stored;
    println!("state: {stored:?}");
    match image::boot(stored, &mut machine) {
        Start::Image { slot, trial } => {
            let ms = (platform::now_us() - start) / 1000;
            let kind = if trial { ", on trial" } else { "" };
            println!("starting slot {slot:?}{kind} after {ms} ms");
            platform::feed();
            // SAFETY: `boot` has just loaded this image and checked its signature
            // and platform.
            unsafe { run(platform::SYSTEM, Started { slot, trial }.encode(), dtb) }
        }
        Start::Rescue => {
            request_rescue();
            restart("no slot has a good image: asking for rescue")
        }
        Start::Retry => restart("the disk cannot be read"),
    }
}

/// Tells the boot script, after the reset, to start the rescue system.
///
/// Memory keeps its contents during a reset, but not without power. So nothing
/// stored can make a router start its rescue system again and again.
fn request_rescue() {
    // The reset would discard what is only in the cache.
    cache::off();
    leave_message();
}

fn leave_message() {
    // SAFETY: free memory, as `prepare` says about the memory for the system.
    unsafe {
        for (n, word) in platform::RESCUE.into_iter().enumerate() {
            (platform::MESSAGE as *mut u32).add(n).write_volatile(word);
        }
    };
}

fn restart(reason: &str) -> ! {
    println!("{reason}; restarting");
    platform::reset()
}
