//! Writes to a part of the eMMC that belongs to no partition, in many ways, and
//! reads everything back. Destroys what is there. Needs the feature `write`.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(feature = "omnia")]
use loader::cache;
use loader::platform::{self, Disk, now_us};
use loader::println;
use store::{BLOCK, BlockDev};

loader::entry!(main);

const FIRST: u32 = 4_000_000;
const BLOCKS: usize = 131_072;
const MOST: usize = 16_384;
const BUFFER: usize = platform::SYSTEM + (16 << 20);
const VERSIONS: usize = BUFFER + MOST * BLOCK;

type Words = [u32; BLOCK / 4];

struct Random(u32);

impl Random {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        self.next() as usize % limit
    }
}

struct Test {
    disk: Disk,
    buffer: &'static mut [u8],
    /// Which data each block was last given.
    versions: &'static mut [u32],
    version: u32,
    /// Time spent in the driver, and the longest single call.
    us: u64,
    worst: u64,
    blocks: usize,
    /// Whether to let each write fail before it is done properly.
    #[cfg(feature = "omnia")]
    disturb: bool,
    /// How many did fail.
    #[cfg(feature = "omnia")]
    failures: u32,
    #[cfg(feature = "omnia")]
    boot_timing: u32,
}

/// SDIO3 configuration: clock edge and feedback.
#[cfg(feature = "omnia")]
const TIMING: *mut u32 = 0xf101_8454 as *mut u32;

#[cfg(feature = "omnia")]
fn timing() -> u32 {
    // SAFETY: a register that can be read at any time.
    unsafe { TIMING.read_volatile() }
}

#[cfg(feature = "omnia")]
fn set_timing(value: u32) {
    // SAFETY: only affects transfers to the card, and none is running.
    unsafe { TIMING.write_volatile(value) }
}

/// The words of a block, all different from other blocks and versions.
fn pattern(block: usize, version: u32) -> impl Iterator<Item = u32> {
    let mut random = Random((block as u32 + 1).wrapping_mul(0x9e37_79b9) ^ version << 7 | 1);
    core::iter::once(block as u32).chain(core::iter::from_fn(move || Some(random.next())))
}

impl Test {
    fn write(&mut self, at: usize, count: usize) -> Result<(), platform::Error> {
        self.version += 1;
        let data = &mut self.buffer[..count * BLOCK];
        for (i, block) in (at..).zip(data.as_chunks_mut::<BLOCK>().0) {
            for (word, value) in block
                .as_chunks_mut()
                .0
                .iter_mut()
                .zip(pattern(i, self.version))
            {
                *word = value.to_le_bytes();
            }
            self.versions[i] = self.version;
        }
        let start = now_us();
        #[cfg(feature = "omnia")]
        if self.disturb {
            // Nearly every write fails with the clock setting of U-Boot if the data
            // also comes slowly.
            let ours = timing();
            cache::off();
            set_timing(self.boot_timing);
            let result = self.disk.write(FIRST + at as u32, data);
            set_timing(ours);
            // SAFETY: just turned off, and there is only this core.
            unsafe { cache::on() };
            self.failures += u32::from(result.is_err());
        }
        self.disk.write(FIRST + at as u32, data)?;
        self.disk.flush()?;
        self.count(start, count);
        Ok(())
    }

    fn count(&mut self, start: u64, blocks: usize) {
        let us = now_us() - start;
        self.us += us;
        self.worst = self.worst.max(us);
        self.blocks += blocks;
        platform::feed();
    }

    /// Reads all blocks and counts the wrong ones.
    fn verify(&mut self) -> Result<(), platform::Error> {
        let mut wrong = 0;
        for at in (0..BLOCKS).step_by(MOST) {
            let start = now_us();
            self.disk.read(FIRST + at as u32, self.buffer)?;
            self.count(start, MOST);
            for (i, block) in (at..).zip(self.buffer.as_chunks::<BLOCK>().0) {
                let expected = pattern(i, self.versions[i]);
                let words = block.as_chunks().0.iter().map(|w| u32::from_le_bytes(*w));
                if !words.eq(expected.take(size_of::<Words>() / 4)) {
                    wrong += 1;
                }
            }
            platform::feed();
        }
        println!(
            "verified {BLOCKS} blocks: {wrong} wrong{}",
            if wrong > 0 { ", FAILED" } else { "" }
        );
        Ok(())
    }

    fn report(&mut self, what: &str, calls: usize) {
        let kb = self.blocks as u64 / 2;
        let rate = kb * 1000 / self.us.max(1);
        println!(
            "{what}: {calls} calls, {kb} KiB, {rate} MB/s, {} us each, {} us at most",
            self.us / calls as u64,
            self.worst
        );
        #[cfg(feature = "omnia")]
        println!("  {:?} so far", self.disk.faults());
        (self.us, self.worst, self.blocks) = (0, 0, 0);
    }

    fn all(&mut self) -> Result<(), platform::Error> {
        let mut random = Random(now_us() as u32 | 1);
        for at in (0..BLOCKS).step_by(MOST) {
            self.write(at, MOST)?;
        }
        self.report("large writes", BLOCKS / MOST);
        self.verify()?;
        self.report("large reads", BLOCKS / MOST);
        for _ in 0..3000 {
            self.write(random.below(BLOCKS), 1)?;
        }
        self.report("single blocks", 3000);
        self.verify()?;
        self.report("reads", BLOCKS / MOST);
        self.mixed(&mut random, 400, 1500, "good timing")?;

        #[cfg(feature = "omnia")]
        {
            self.disturb = true;
            let result = self.mixed(&mut random, 400, 100, "after failures");
            self.disturb = false;
            println!("{} writes were made to fail", self.failures);
            result?;
            self.mixed(&mut random, 400, 1500, "good timing again")?;
        }
        Ok(())
    }

    /// Writes of up to `most` blocks, in random order.
    fn mixed(
        &mut self,
        random: &mut Random,
        calls: usize,
        most: usize,
        what: &str,
    ) -> Result<(), platform::Error> {
        for _ in 0..calls {
            let count = 1 + random.below(most);
            self.write(random.below(BLOCKS - count), count)?;
        }
        self.report(what, calls);
        self.verify()?;
        self.report("reads", BLOCKS / MOST);
        Ok(())
    }
}

/// Whether the blocks used here, and one on each side, are in no partition.
fn is_free(disk: &mut Disk) -> bool {
    let mut first = [0; BLOCK];
    if disk.read(0, &mut first).is_err() {
        return false;
    }
    let used = layout::partitions(&first).map(|all| {
        all.iter().any(|p| {
            let end = u64::from(p.region.first) + u64::from(p.region.blocks);
            p.kind != 0 && end > u64::from(FIRST)
        })
    });
    used == Some(false)
}

fn main(_: u32, _: usize) -> ! {
    println!("\nwritetest: blocks {FIRST}+{BLOCKS}");
    #[cfg(feature = "omnia")]
    let boot_timing = timing();
    // SAFETY: called once.
    let mut disk = unsafe { platform::disk(0) }.expect("disk");
    assert!(is_free(&mut disk), "these blocks may be in use");
    let mut around = [[0; BLOCK]; 4];
    let sides = [FIRST - 1, FIRST + BLOCKS as u32];
    for (side, block) in sides.iter().zip(&mut around) {
        disk.read(*side, block).expect("read");
    }
    // SAFETY: memory that nothing else uses on either platform, in two parts.
    let (buffer, versions) = unsafe {
        (
            core::slice::from_raw_parts_mut(BUFFER as *mut u8, MOST * BLOCK),
            core::slice::from_raw_parts_mut(VERSIONS as *mut u32, BLOCKS),
        )
    };
    let mut test = Test {
        disk,
        buffer,
        versions,
        version: 0,
        us: 0,
        worst: 0,
        blocks: 0,
        #[cfg(feature = "omnia")]
        disturb: false,
        #[cfg(feature = "omnia")]
        failures: 0,
        #[cfg(feature = "omnia")]
        boot_timing,
    };
    #[cfg(feature = "omnia")]
    println!(
        "clock setting: {boot_timing:#x} from U-Boot, {:#x} ours",
        timing()
    );
    if let Err(error) = test.all() {
        println!("FAILED: {error:?} at write {}", test.version);
        #[cfg(feature = "omnia")]
        println!("  {:?}", test.disk.faults());
    }
    let (before, after) = around.split_at_mut(2);
    for (side, block) in sides.iter().zip(&mut *after) {
        test.disk.read(*side, block).expect("read");
    }
    println!(
        "neighbours {}",
        if before == after {
            "unchanged"
        } else {
            "FAILED"
        }
    );
    println!("writetest done");
    platform::wait_for_reboot()
}
