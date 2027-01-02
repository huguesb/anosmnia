//! Builds a complete disk: partition table, boot files, slots and storage areas.
//!
//! The first partition has the place and size that OpenWrt gives it, and the
//! space of OpenWrt's second partition stays free. Ours is the third entry.
//!
//! For the Linksys E8450, which has raw flash, the disk is the contents of a volume of UBI, and
//! the loader goes into another one: see `--uboot-image`.
#![forbid(unsafe_code)]

mod fit;
mod script;
mod secrets;

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
/// On the E8450 it begins with the second piece of the volume, and has no room for blocklists.
const ON_FLASH: Region = Region {
    first: ubi::PIECE / BLOCK as u32,
    blocks: layout::LEAST,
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
    #[command(flatten)]
    secrets: secrets::Files,
    /// Make the disk for a Linksys E8450: the contents of the volume "anosmnia", and this file
    /// with the loader for the volume "fit", which its U-Boot starts.
    #[arg(long)]
    uboot_image: Option<PathBuf>,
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

fn partition_table(boot: Option<Region>, ours: Region) -> Block {
    let mut block = [0; BLOCK];
    let unused = (
        0,
        0,
        Region {
            first: 0,
            blocks: 0,
        },
    );
    let entries = [
        boot.map_or(unused, |region| (BOOTABLE, FAT16_LBA, region)),
        unused,
        (0, layout::KIND, ours),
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

fn first_config(path: &Path) -> Result<(Config, Vec<u8>)> {
    let text = std::fs::read_to_string(path)?;
    let config: Config = toml::from_str(&text)?;
    let at = |e: &str| format!("{}: {e}", path.display());
    // The router has nobody to tell if it cannot use its first config.
    usable::check(&config).map_err(|e| at(&e))?;
    for warning in config.warnings() {
        eprintln!("{}", at(&format!("warning: {warning}")));
    }
    for rule in config.open_to_ipv6() {
        eprintln!(
            "{}",
            at(&format!("warning: {}", usable::not_for_ipv6(rule)))
        );
    }
    let mut document = vec![0; MAX_DOCUMENT];
    let len = Document::write(1, &config, &text, &mut document)?;
    document.truncate(len);
    Ok((config, document))
}

fn build(options: &Options) -> Result<()> {
    let on_flash = options.uboot_image.is_some();
    let ours = if on_flash { ON_FLASH } else { OURS };
    let end = offset(ours.first + ours.blocks);
    let size = if on_flash { end } else { options.size << 20 };
    if size < end {
        return Err("the disk is too small".into());
    }
    let read = |path: &Path| {
        std::fs::read(path).map_err(|e| io::Error::other(format!("{}: {e}", path.display())))
    };
    let loader = read(&options.loader)?;
    let files = if on_flash {
        vec![]
    } else {
        let script = script::boot_script();
        boot_files(&[("boot.scr", &script), ("loader.bin", &loader)])?
    };

    let config = options.config.as_deref();
    let config =
        config.map(|path| first_config(path).map_err(|e| format!("{}: {e}", path.display())));
    let config = config.transpose()?;
    // What is wrong with one of them must not leave half a disk.
    let secrets = secrets::Secrets::read(&options.secrets)?;
    if let Some((config, _)) = &config {
        secrets.check(config)?;
    }
    for missing in secrets.missing(config.as_ref().map(|(config, _)| config)) {
        eprintln!("warning: the config names the {missing}, which is not on this disk");
    }

    let layout = Layout::new(ours).ok_or("the partition is too small")?;
    let slot = |slot, path: &Path| -> Result<(Region, Vec<u8>)> {
        let (image, region) = (read(path)?, layout.slot(slot));
        if image.len() as u64 > offset(region.blocks) {
            return Err(format!("{}: larger than a slot", path.display()).into());
        }
        Ok((region, image))
    };
    let slot_b = options.slot_b.as_deref().map(|path| slot(Slot::B, path));
    let slots = (slot(Slot::A, &options.slot_a)?, slot_b.transpose()?);

    // All that can be wrong with what we were given is known now.
    let mut file = File::options();
    file.read(true).write(true);
    let file = if secrets.are_none() {
        file.create(true).truncate(true).open(&options.disk)?
    } else {
        // Whoever has opened an older file there must not see them.
        match std::fs::remove_file(&options.disk) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let file = file.create_new(true).mode(0o600).open(&options.disk)?;
        file.set_permissions(PermissionsExt::from_mode(0o600))?;
        file
    };
    file.set_len(size)?;
    let mut disk = Disk(file);
    if on_flash {
        disk.write(0, &partition_table(None, ours))?;
    } else {
        disk.write(0, &partition_table(Some(BOOT), ours))?;
        disk.write(BOOT.first, &files)?;
    }

    let full = SlotState::Confirmed { tries: TRIES };
    let mut state = BootState {
        active: Slot::A,
        a: full,
        b: SlotState::Empty,
    };
    let (slot_a, slot_b) = slots;
    disk.write(slot_a.0.first, &slot_a.1)?;
    if let Some((region, image)) = slot_b {
        disk.write(region.first, &image)?;
        state.b = full;
    }
    Record::open(&mut disk, layout.boot_state, BootState::SIZE)
        .write(&mut disk, &state.encode())
        .map_err(|e| format!("boot state: {e:?}"))?;
    if let Some((_, document)) = &config {
        Record::open(&mut disk, layout.config, MAX_DOCUMENT)
            .write(&mut disk, document)
            .map_err(|e| format!("config: {e:?}"))?;
    }
    secrets.write(&mut disk, &layout)?;
    if let Some(path) = &options.uboot_image {
        let blocks = invert(&mut disk, size)?;
        disk.0.set_len(offset(blocks))?;
        std::fs::write(path, fit::image(&loader))?;
    }
    if !secrets.are_none() {
        print!("{}", secrets.public);
        eprintln!(
            "warning: {} HAS PRIVATE KEYS OR PASSWORDS. Only you can read it. Delete it, and \
             every copy, once the router has it.",
            options.disk.display()
        );
    }
    Ok(())
}

/// Turns each bit around, as `ubi::Disk` has it on the flash: pieces without anything need no
/// place there. Returns where the last one with something ends.
fn invert(disk: &mut Disk, size: u64) -> io::Result<u32> {
    let mut all = vec![0; size as usize];
    disk.read(0, &mut all)?;
    all.iter_mut().for_each(|b| *b = !*b);
    disk.write(0, &all)?;
    let piece = ubi::PIECE as usize;
    let used = all
        .chunks(piece)
        .rposition(|p| p.iter().any(|b| *b != 0xff));
    let end = used.map_or(0, |n| (n + 1) * piece).min(all.len());
    Ok((end / BLOCK) as u32)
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
    use std::os::unix::fs::MetadataExt;

    use storage::keyring::{self, Kind};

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
            secrets: secrets::Files::default(),
            uboot_image: None,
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

    #[test]
    fn a_disk_for_raw_flash_is_short_and_empty_where_nothing_is() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name| dir.path().join(name);
        std::fs::write(path("loader"), [7; 70_000]).unwrap();
        std::fs::write(path("image"), [9; 200_000]).unwrap();
        let options = Options {
            disk: path("disk"),
            loader: path("loader"),
            slot_a: path("image"),
            slot_b: None,
            config: Some("../../crates/config/example.toml".into()),
            secrets: secrets::Files::default(),
            uboot_image: Some(path("fit")),
            size: 2048,
        };
        build(&options).unwrap();
        let mut bytes = std::fs::read(path("disk")).unwrap();
        let (pieces, rest) = bytes.as_chunks::<{ ubi::PIECE as usize }>();
        assert!(rest.is_empty());
        // The table, the boot state, the config, and two or three of the image.
        let used = pieces.iter().filter(|p| p.iter().any(|b| *b != 0xff));
        assert!((5..=8).contains(&used.count()));
        let count = pieces.len();
        bytes.iter_mut().for_each(|b| *b = !*b);
        let layout = Layout::find(bytes.first_chunk().unwrap()).unwrap();
        assert!(layout.lists.is_none());
        let at = offset(layout.slot_a.first) as usize;
        assert!(bytes[at..at + 200_000] == [9; 200_000]);
        assert_eq!(count, (at + 200_000).div_ceil(ubi::PIECE as usize));
        let end = offset(ON_FLASH.first + ON_FLASH.blocks);
        assert!(end <= 712 * u64::from(ubi::PIECE));
        assert!(std::fs::read(path("fit")).unwrap().len() > 70_000);
    }

    #[test]
    fn a_config_that_the_router_would_refuse_is_refused_here() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let good = std::fs::read_to_string("../../crates/config/example.toml").unwrap();
        std::fs::write(&path, &good).unwrap();
        first_config(&path).unwrap();
        let rule = "[[firewall.rule]]\nname = \"odd\"\nfrom = \"lan\"\nto = \"wan\"\nstate = \"established\"\nverdict = \"reject\"\n";
        std::fs::write(&path, format!("{good}\n{rule}")).unwrap();
        let why = first_config(&path).unwrap_err().to_string();
        assert!(why.contains("established"), "{why}");
    }

    /// Release builds would not notice.
    #[test]
    fn the_command_line_makes_sense() {
        <Options as clap::CommandFactory>::command().debug_assert();
        let options = Options::parse_from([
            "mkdisk",
            "disk",
            "--loader",
            "l",
            "--slot-a",
            "a",
            "--login",
            "m-1=me:file",
        ]);
        assert_eq!(options.secrets.login.len(), 1);
    }

    #[test]
    fn secrets_are_on_the_disk_twice_and_for_nobody_else() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name| dir.path().join(name);
        for (name, text) in [
            ("image", "an image"),
            // Somebody has made a disk before, which all can read.
            ("disk", "old"),
            ("psk", "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU="),
            ("tunnel", "cAdtCnMYpX08FsFyUbJmRd9ML5LrwJkqwXf7pR25LGo="),
            ("password", "pass word:1"),
        ] {
            std::fs::write(path(name), text).unwrap();
        }
        let mode = |name, mode| {
            std::fs::set_permissions(path(name), PermissionsExt::from_mode(mode)).unwrap();
        };
        let from = |name: &str, file| format!("{name}={}", path(file).display()).parse().unwrap();
        let login = format!("metrics-1=router:{}", path("password").display());
        let mut options = Options {
            disk: path("disk"),
            loader: path("image"),
            slot_a: path("image"),
            slot_b: None,
            config: Some("../../crates/config/example.toml".into()),
            secrets: secrets::Files {
                preshared: vec![from("hub-1", "psk"), from("site-1", "psk")],
                tunnel_key: vec![from("a-tunnel-1", "tunnel")],
                login: vec![login.parse().unwrap()],
                ..secrets::Files::default()
            },
            uboot_image: None,
            size: 2048,
        };
        mode("disk", 0o644);
        let error = build(&options).unwrap_err().to_string();
        assert!(error.contains("others may read this key"), "{error}");
        assert_eq!(std::fs::read(path("disk")).unwrap(), b"old");
        for name in ["psk", "tunnel", "password"] {
            mode(name, 0o600);
        }
        // Whatever is missing, the disk from before stays.
        for problem in ["missing", "large"] {
            std::fs::write(path("large"), vec![1; offset(layout::BLOCKS) as usize / 8]).unwrap();
            options.slot_b = Some(path(problem));
            let error = build(&options).unwrap_err().to_string();
            assert!(error.contains(problem), "{error}");
            assert_eq!(std::fs::read(path("disk")).unwrap(), b"old");
        }
        options.slot_b = None;
        build(&options).unwrap();
        assert_eq!(path("disk").metadata().unwrap().mode() & 0o777, 0o600);

        let mut disk = Disk(File::open(path("disk")).unwrap());
        let mut first = [0; BLOCK];
        disk.read(0, &mut first).unwrap();
        let layout = Layout::find(&first).unwrap();
        let mut ring = |kind: Kind, region| {
            assert_eq!(Record::copies(&mut disk, region, kind.size()), Some(2));
            let mut bytes = vec![0; keyring::MOST.next_multiple_of(BLOCK)];
            let record = Record::open(&mut disk, region, kind.size());
            record
                .read(&mut disk, &mut bytes)
                .unwrap()
                .unwrap()
                .to_vec()
        };
        let preshared = ring(Kind::Preshared, layout.preshared);
        for name in [&b"hub-1"[..], b"site-1"] {
            let key = keyring::find(Kind::Preshared, &preshared, name);
            assert_eq!(key, Some(&[5; 32][..]));
        }
        let login = ring(Kind::Login, layout.logins);
        let login = keyring::find(Kind::Login, &login, b"metrics-1").unwrap();
        // "router:pass word:1", by base64(1).
        assert!(login.starts_with(b"Basic cm91dGVyOnBhc3Mgd29yZDox\0"));
        let tunnel = ring(Kind::Tunnel, layout.tunnel_keys);
        assert!(keyring::find(Kind::Tunnel, &tunnel, b"a-tunnel-1").is_some());
        assert_eq!(Record::copies(&mut disk, layout.router_keys, BLOCK), None);
        assert_eq!(Record::copies(&mut disk, layout.secrets, BLOCK), None);

        options.secrets.preshared.push(from("hub-1", "tunnel"));
        let error = build(&options).unwrap_err().to_string();
        assert!(error.contains("hub-1 is there twice"), "{error}");

        // The key of the hub by mistake.
        options.secrets.preshared.pop();
        let text = std::fs::read_to_string("../../crates/config/example.toml").unwrap();
        let hub = toml::from_str::<Config>(&text)
            .unwrap()
            .tunnel
            .unwrap()
            .hub
            .unwrap();
        let own = keys::tunnel(&path("tunnel")).unwrap().1;
        let text = text.replace(&hub.key.to_string(), &own.to_string());
        std::fs::write(path("config"), text).unwrap();
        options.config = Some(path("config"));
        let error = build(&options).unwrap_err().to_string();
        assert!(error.contains("a-tunnel-1 is that of the hub"), "{error}");
    }
}
