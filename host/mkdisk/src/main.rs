//! Builds a complete disk: partition table, boot files, slots and storage areas.
//!
//! The first partition has the place and size that OpenWrt gives it, and the
//! space of OpenWrt's second partition stays free. Ours is the third entry.
#![forbid(unsafe_code)]

mod script;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use config::{Config, Document, MAX_DOCUMENT};
use image::{BootState, Slot, SlotState, TRIES};
use layout::Layout;
use store::{BLOCK, Block, BlockDev, Record, Region};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

/// FAT, with the boot script and the loader.
const BOOT: Region = Region {
    first: 2048,
    blocks: 33_280,
};
/// At 128 MiB, a multiple of any erase unit, after OpenWrt's second partition.
const OURS: Region = Region {
    first: 262_144,
    blocks: layout::BLOCKS,
};
const FAT16_LBA: u8 = 0x0e;
const BOOTABLE: u8 = 0x80;

/// Build the complete disk image of a router.
#[derive(Parser)]
struct Options {
    /// The image to create.
    disk: PathBuf,
    /// The program that chooses a slot (tools/build-loader).
    #[arg(long)]
    loader: PathBuf,
    /// Signed image for slot A, which becomes the confirmed one.
    #[arg(long)]
    slot_a: PathBuf,
    /// Signed image for slot B, also marked as confirmed.
    #[arg(long)]
    slot_b: Option<PathBuf>,
    /// The router's first config. Without it, the router offers nothing until
    /// someone installs a disk with one: only a config says who may change it.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Size of the disk in MiB; larger than needed is fine. Only what is used takes up
    /// space. QEMU's cards must have a power of two.
    #[arg(long, default_value_t = 2048)]
    size: u64,
}

struct Disk(File);

impl BlockDev for Disk {
    type Error = io::Error;

    fn read(&mut self, first: u32, data: &mut [u8]) -> io::Result<()> {
        self.0.seek(SeekFrom::Start(offset(first)))?;
        self.0.read_exact(data)
    }

    fn write(&mut self, first: u32, data: &[u8]) -> io::Result<()> {
        self.0.seek(SeekFrom::Start(offset(first)))?;
        self.0.write_all(data)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.sync_data()
    }
}

fn offset(block: u32) -> u64 {
    u64::from(block) * BLOCK as u64
}

fn partition_table() -> Block {
    let mut block = [0; BLOCK];
    let entries = [
        (BOOTABLE, FAT16_LBA, BOOT),
        (
            0,
            0,
            Region {
                first: 0,
                blocks: 0,
            },
        ),
        (0, layout::KIND, OURS),
    ];
    for (i, (flag, kind, region)) in entries.into_iter().enumerate() {
        // The old cylinder numbers say "use the block numbers instead".
        let chs = if kind == 0 {
            [0; 3]
        } else {
            [0xfe, 0xff, 0xff]
        };
        let entry = &mut block[446 + 16 * i..][..16];
        entry[0] = flag;
        entry[1..4].copy_from_slice(&chs);
        entry[4] = kind;
        entry[5..8].copy_from_slice(&chs);
        entry[8..12].copy_from_slice(&region.first.to_le_bytes());
        entry[12..].copy_from_slice(&region.blocks.to_le_bytes());
    }
    block[510..].copy_from_slice(&[0x55, 0xaa]);
    block
}

/// A FAT file system with these files.
fn boot_files(files: &[(&str, &[u8])]) -> Result<Vec<u8>> {
    let mut space = io::Cursor::new(vec![0; offset(BOOT.blocks) as usize]);
    let options = fatfs::FormatVolumeOptions::new()
        .fat_type(fatfs::FatType::Fat16)
        .volume_label(*b"OMNIA BOOT ");
    fatfs::format_volume(&mut space, options)?;
    let system = fatfs::FileSystem::new(&mut space, fatfs::FsOptions::new())?;
    for (name, data) in files {
        let mut file = system.root_dir().create_file(name)?;
        file.write_all(data)?;
        file.flush()?;
    }
    system.unmount()?;
    Ok(space.into_inner())
}

fn first_config(path: &Path) -> Result<Vec<u8>> {
    let text = std::fs::read_to_string(path)?;
    let config: Config = toml::from_str(&text)?;
    config.check().map_err(|e| e.to_string())?;
    let mut document = vec![0; MAX_DOCUMENT];
    let len = Document::write(1, &config, &text, &mut document)?;
    document.truncate(len);
    Ok(document)
}

fn build(options: &Options) -> Result<()> {
    let size = options.size << 20;
    if size < offset(OURS.first + OURS.blocks) {
        return Err("the disk is too small".into());
    }
    let read = |path: &Path| {
        std::fs::read(path).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
    };
    let loader = read(&options.loader)?;
    let script = script::boot_script();
    let files = boot_files(&[("boot.scr", &script), ("loader.bin", &loader)])?;

    let file = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(&options.disk)?;
    file.set_len(size)?;
    let mut disk = Disk(file);
    disk.write(0, &partition_table())?;
    disk.write(BOOT.first, &files)?;

    let layout = Layout::new(OURS).ok_or("the partition is too small")?;
    let full = SlotState::Confirmed { tries: TRIES };
    let mut state = BootState {
        active: Slot::A,
        a: full,
        b: SlotState::Empty,
    };
    let mut fill = |slot, path: &Path| -> Result<()> {
        let image = read(path)?;
        let region = layout.slot(slot);
        if image.len() as u64 > offset(region.blocks) {
            return Err(format!("{}: larger than a slot", path.display()).into());
        }
        Ok(disk.write(region.first, &image)?)
    };
    fill(Slot::A, &options.slot_a)?;
    if let Some(path) = &options.slot_b {
        fill(Slot::B, path)?;
        state.b = full;
    }
    Record::open(&mut disk, layout.boot_state, BootState::SIZE)
        .write(&mut disk, &state.encode())
        .map_err(|e| format!("boot state: {e:?}"))?;
    if let Some(path) = &options.config {
        let document = first_config(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Record::open(&mut disk, layout.config, MAX_DOCUMENT)
            .write(&mut disk, &document)
            .map_err(|e| format!("config: {e:?}"))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    match build(&Options::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("mkdisk: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_has_everything_in_its_place() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name| dir.path().join(name);
        std::fs::write(path("loader"), [7; 70_000]).unwrap();
        std::fs::write(path("image"), [9; 1500]).unwrap();
        let options = Options {
            disk: path("disk"),
            loader: path("loader"),
            slot_a: path("image"),
            slot_b: None,
            config: Some("../../crates/config/example.toml".into()),
            size: 2048,
        };
        build(&options).unwrap();

        let mut disk = Disk(File::open(path("disk")).unwrap());
        let mut first = [0; BLOCK];
        disk.read(0, &mut first).unwrap();
        let table = layout::partitions(&first).unwrap();
        assert_eq!((table[0].region, table[1].kind), (BOOT, 0));
        let layout = Layout::find(&first).unwrap();

        let record = Record::open(&mut disk, layout.boot_state, BootState::SIZE);
        let mut buffer = [0; BootState::SIZE];
        let state = record.read(&mut disk, &mut buffer).unwrap().unwrap();
        let state = BootState::decode(state).unwrap();
        assert_eq!((state.active, state.b), (Slot::A, SlotState::Empty));

        let mut document = vec![0; MAX_DOCUMENT];
        let record = Record::open(&mut disk, layout.config, MAX_DOCUMENT);
        let document = record.read(&mut disk, &mut document).unwrap().unwrap();
        assert_eq!(Document::parse(document).unwrap().generation, 1);
        // The router makes its keys itself.
        assert_eq!(Record::copies(&mut disk, layout.secrets, BLOCK), None);

        let mut slot = [0; 3 * BLOCK];
        disk.read(layout.slot_a.first, &mut slot).unwrap();
        assert!(slot[..1500] == [9; 1500] && slot[1500..] == [0; 36]);

        let mut files = vec![0; offset(BOOT.blocks) as usize];
        disk.read(BOOT.first, &mut files).unwrap();
        let options = fatfs::FsOptions::new();
        let system = fatfs::FileSystem::new(io::Cursor::new(files), options).unwrap();
        let mut found = Vec::new();
        let mut file = system.root_dir().open_file("loader.bin").unwrap();
        file.read_to_end(&mut found).unwrap();
        assert!(found == [7; 70_000]);
    }
}
