//! Test of the disk drivers.
//!
//! On a router it only reads: it describes the card and its partitions, prints
//! hashes to compare with what other software reads, and measures speed. In
//! QEMU it also writes to every disk.
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

use core::fmt;
use core::task::Poll;

use loader::platform::{self, Disk, now_us};
use loader::println;
use sha2::{Digest, Sha256};
use store::{BLOCK, Block, BlockDev, Request, StepDev};

loader::entry!(main);

/// Memory for transfers, behind this program.
const BUFFER: usize = platform::SYSTEM + (16 << 20);
const BUFFER_SIZE: usize = 8 << 20;

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

/// Hashes `count` blocks and reports the time that reading them took.
fn hash(disk: &mut Disk, first: u32, count: u32, buffer: &mut [u8]) {
    let mut hash = Sha256::new();
    let (mut at, mut left, mut reading) = (first, count as usize, 0);
    let start = now_us();
    while left > 0 {
        let blocks = left.min(buffer.len() / BLOCK);
        let part = &mut buffer[..blocks * BLOCK];
        let before = now_us();
        if let Err(error) = disk.read(at, part) {
            println!("FAILED to read {blocks} blocks from {at}: {error:?}");
            return;
        }
        reading += now_us() - before;
        hash.update(part);
        at += blocks as u32;
        left -= blocks;
        platform::feed();
    }
    let hashing = now_us() - start - reading;
    let rate = |us: u64| u64::from(count) * 512 / us.max(1);
    println!("blocks {first}+{count}: sha256 {}", Hex(&hash.finalize()));
    println!(
        "  read at {} MB/s, hashed at {} MB/s",
        rate(reading),
        rate(hashing)
    );
}

fn table(disk: &mut Disk, buffer: &mut [u8]) {
    let mut first: Block = [0; BLOCK];
    if let Err(error) = disk.read(0, &mut first) {
        println!("FAILED to read the partition table: {error:?}");
        return;
    }
    let Some(partitions) = layout::partitions(&first) else {
        println!("no partition table");
        return;
    };
    for (n, p) in (1..).zip(partitions).filter(|(_, p)| p.kind != 0) {
        println!(
            "partition {n}: type {:#04x}, blocks {}+{}",
            p.kind, p.region.first, p.region.blocks
        );
        // OpenWrt changes what follows its root image, so also hash less.
        for limit in [8192, 32_768] {
            hash(disk, p.region.first, p.region.blocks.min(limit), buffer);
        }
    }
}

/// Reading in small and odd pieces must give the same as reading at once.
fn compare(disk: &mut Disk, buffer: &mut [u8]) -> Result<bool, platform::Error> {
    const BLOCKS: usize = 3000;
    let (whole, rest) = buffer.split_at_mut(BLOCKS * BLOCK);
    disk.read(1, whole)?;
    let mut at = 0;
    for blocks in [1, 2, 7, 64, 500, 1024, 1, 1025, 1].into_iter().cycle() {
        let blocks: usize = blocks.min(BLOCKS - at);
        if blocks == 0 {
            break;
        }
        let part = &mut rest[..blocks * BLOCK];
        disk.read(1 + at as u32, part)?;
        if *part != whole[at * BLOCK..][..part.len()] {
            return Ok(false);
        }
        at += blocks;
    }
    Ok(true)
}

/// Runs a request in steps. Adds up the time spent in them, and keeps the longest.
fn steps(
    disk: &mut Disk,
    request: Request,
    block: &mut Block,
    spent: &mut (u64, u64),
) -> Result<(), platform::Error> {
    disk.start(request);
    loop {
        let start = now_us();
        let result = disk.poll(block);
        let took = now_us() - start;
        *spent = (spent.0 + took, spent.1.max(took));
        if let Poll::Ready(result) = result {
            return result;
        }
    }
}

/// The same in steps that do not wait for the disk.
fn compare_steps(disk: &mut Disk, buffer: &mut [u8]) -> Result<bool, platform::Error> {
    const BLOCKS: u32 = 1000;
    let whole = &mut buffer[..BLOCKS as usize * BLOCK];
    disk.read(1, whole)?;
    let (mut good, mut spent, start) = (true, (0, 0), now_us());
    for (at, expected) in (1..).zip(whole.as_chunks::<BLOCK>().0) {
        let mut block = [0; BLOCK];
        steps(disk, Request::Read(at), &mut block, &mut spent)?;
        good &= block == *expected;
    }
    println!(
        "{BLOCKS} blocks in steps took {} us, {} of them in steps of at most {}",
        now_us() - start,
        spent.0,
        spent.1
    );
    Ok(good)
}

fn speed(disk: &mut Disk, buffer: &mut [u8]) -> Result<bool, platform::Error> {
    // QEMU's card is slow, and its speed says nothing.
    const MB: usize = if cfg!(feature = "virt") { 8 } else { 64 };
    let start = now_us();
    for n in 0..MB * 2048 / (buffer.len() / BLOCK) {
        disk.read(8192 + (n * buffer.len() / BLOCK) as u32, buffer)?;
    }
    let us = now_us() - start;
    println!(
        "read {MB} MiB in {us} us: {} MB/s",
        (MB << 20) as u64 / us.max(1)
    );
    Ok(true)
}

#[cfg(feature = "virt")]
fn write(disk: &mut Disk, buffer: &mut [u8]) -> Result<bool, platform::Error> {
    const FIRST: u32 = 5000;
    const BLOCKS: usize = 2500;
    let (data, rest) = buffer.split_at_mut(BLOCKS * BLOCK);
    let around = &mut [[0; BLOCK]; 2];
    disk.read(FIRST - 1, &mut around[0])?;
    disk.read(FIRST + BLOCKS as u32, &mut around[1])?;
    let mut x = now_us() as u32 | 1;
    data.fill_with(|| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as u8
    });
    let start = now_us();
    disk.write(FIRST, data)?;
    disk.flush()?;
    println!("wrote {BLOCKS} blocks in {} us", now_us() - start);
    let back = &mut rest[..data.len()];
    disk.read(FIRST, back)?;
    let mut good = back == data;
    // Some blocks in the middle, and the neighbours of the whole.
    for at in 700..800 {
        let block = &mut [0xa5; BLOCK];
        steps(disk, Request::Write(FIRST + at), block, &mut (0, 0))?;
    }
    steps(disk, Request::Flush, &mut [0; BLOCK], &mut (0, 0))?;
    data[700 * BLOCK..800 * BLOCK].fill(0xa5);
    disk.read(FIRST, back)?;
    good &= back == data;
    let mut block = [0; BLOCK];
    disk.read(FIRST - 1, &mut block)?;
    good &= block == around[0];
    disk.read(FIRST + BLOCKS as u32, &mut block)?;
    Ok(good && block == around[1])
}

fn report(what: &str, result: Result<bool, platform::Error>) {
    match result {
        Ok(true) => println!("{what}: good"),
        Ok(false) => println!("{what}: FAILED, wrong data"),
        Err(error) => println!("{what}: FAILED: {error:?}"),
    }
}

fn describe(disk: &Disk) {
    #[cfg(feature = "omnia")]
    let info = disk.info();
    #[cfg(feature = "virt")]
    let info = match disk {
        Disk::Emmc(disk) => disk.info(),
        Disk::Virtio(disk) => {
            println!("virtio disk: {} blocks", disk.blocks());
            return;
        }
    };
    println!("{info:?}");
    println!("name: {}", str::from_utf8(&info.name).unwrap_or("?"));
}

fn main(_: u32, _: usize) -> ! {
    println!(
        "\ndisktest, {}",
        if platform::CAN_WRITE {
            "with writing"
        } else {
            "read-only"
        }
    );
    // SAFETY: memory that nothing else uses on either platform.
    let buffer = unsafe { core::slice::from_raw_parts_mut(BUFFER as *mut u8, BUFFER_SIZE) };
    for index in 0..3 {
        let start = now_us();
        // SAFETY: once for each index.
        let mut disk = match unsafe { platform::disk(index) } {
            Ok(disk) => disk,
            Err(error) => {
                println!("disk {index}: {error:?}");
                break;
            }
        };
        println!("disk {index}: ready after {} us", now_us() - start);
        describe(&disk);
        report("compare", compare(&mut disk, buffer));
        report("steps", compare_steps(&mut disk, buffer));
        table(&mut disk, buffer);
        report("speed", speed(&mut disk, buffer));
        #[cfg(feature = "virt")]
        report("write", write(&mut disk, buffer));
    }
    println!("disktest done");
    platform::wait_for_reboot()
}
