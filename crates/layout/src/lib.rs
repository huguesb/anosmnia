//! Where things are on the disk (docs/architecture.md, section 10.1).
//!
//! One partition of the type [`KIND`] holds everything of ours. The areas in it
//! are at fixed distances from its start, given here in blocks of 512 bytes:
//!
//! | From | Size | Contents |
//! |---|---|---|
//! | 0 | 512 KiB | which slot to start, a [`store::Record`] |
//! | 1024 | 512 KiB | preshared keys of the tunnels |
//! | 2048 | 1 MiB | secrets |
//! | 4096 | 4 MiB | config |
//! | 12288 | 16 MiB | runtime state: time mark, DHCP leases, from 14336 on 4 MiB for the config in the previous schema, from 22528 on 512 KiB for the last addresses of the tunnels' other ends, from 23552 on 512 KiB for the blocked hosts, from 24576 on 512 KiB for the logins, and from 25600 and 26624 on 512 KiB each for the private keys that an administrator brings, for the tunnels and for the admin interface; the rest is not used |
//! | 45056 | 32 MiB | slot A |
//! | 110592 | 32 MiB | slot B |
//! | 176128 | 64 MiB | blocklists, two copies of up to 32 MiB |
//! | 307200 | 874 MiB | not used |
//!
//! Routers installed before 2026-12-20 have a partition that ends behind slot B. They
//! work, but have no room for blocklists. An installation does not write to what is not
//! used, so whoever takes some of it finds what was on the disk before.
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

use image::Slot;
use store::{Block, Region};

/// Partition type "non-filesystem data", so that no system tries to mount it.
pub const KIND: u8 = 0xda;
/// Size of the partition in blocks: 1 GiB.
pub const BLOCKS: u32 = 2_097_152;
/// What a system cannot do without, up to the end of slot B. Older partitions are not
/// larger.
pub const LEAST: u32 = 176_128;
/// The largest image, with its header, in bytes.
pub const SLOT_SIZE: usize = 32 << 20;

/// An entry of the partition table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Partition {
    /// Zero if the entry is not in use.
    pub kind: u8,
    pub region: Region,
}

/// Reads the partition table in the first block of a disk.
pub fn partitions(first: &Block) -> Option<[Partition; 4]> {
    let field = |at: usize| first.get(at..);
    (field(510)?.first_chunk()? == &[0x55, 0xaa]).then_some(())?;
    let entries = field(446)?.as_chunks::<16>().0.first_chunk::<4>()?;
    Some(entries.map(|entry| {
        let [_, _, _, _, kind, _, _, _, a, b, c, d, e, f, g, h] = entry;
        Partition {
            kind,
            region: Region {
                first: u32::from_le_bytes([a, b, c, d]),
                blocks: u32::from_le_bytes([e, f, g, h]),
            },
        }
    }))
}

/// The areas of our partition.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout {
    pub boot_state: Region,
    /// The preshared keys of the tunnels, which an administrator can change.
    pub preshared: Region,
    pub secrets: Region,
    pub config: Region,
    /// The mark of the time stamps in WireGuard handshakes.
    pub time_mark: Region,
    pub leases: Region,
    /// The config for an older system in the other slot.
    pub older_config: Region,
    /// Where the other ends of the tunnels were last.
    pub addresses: Region,
    /// The hosts on the LAN that an administrator has blocked.
    pub blocks: Region,
    /// Logins for servers, which an administrator can change.
    pub logins: Region,
    /// Private keys for the tunnels, which an administrator can bring.
    pub tunnel_keys: Region,
    /// The same for the admin interface.
    pub router_keys: Region,
    pub slot_a: Region,
    pub slot_b: Region,
    /// Two copies of the blocklists. Older partitions have no room for them.
    pub lists: Option<Region>,
}

impl Layout {
    /// The layout on the disk with this first block: in the first partition that can
    /// be ours.
    pub fn find(first: &Block) -> Option<Self> {
        let all = partitions(first)?;
        let ours = all.iter().filter(|p| p.kind == KIND);
        ours.filter_map(|p| Self::new(p.region)).next()
    }

    /// The layout in a given partition, if that is large enough and does not contain
    /// the partition table.
    pub fn new(partition: Region) -> Option<Self> {
        (partition.first > 0).then_some(())?;
        let area = |from, blocks| {
            Some(Region {
                first: partition.at(from, blocks)?,
                blocks,
            })
        };
        Some(Self {
            boot_state: area(0, 1024)?,
            preshared: area(1024, 1024)?,
            secrets: area(2048, 2048)?,
            config: area(4096, 8192)?,
            time_mark: area(12_288, 1024)?,
            leases: area(13_312, 1024)?,
            older_config: area(14_336, 8192)?,
            addresses: area(22_528, 1024)?,
            blocks: area(23_552, 1024)?,
            logins: area(24_576, 1024)?,
            tunnel_keys: area(25_600, 1024)?,
            router_keys: area(26_624, 1024)?,
            slot_a: area(45_056, 65_536)?,
            slot_b: area(110_592, 65_536)?,
            lists: area(LEAST, 131_072),
        })
    }

    pub fn slot(&self, slot: Slot) -> Region {
        match slot {
            Slot::A => self.slot_a,
            Slot::B => self.slot_b,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::BLOCK;

    fn disk(entries: &[(u8, u32, u32)]) -> Block {
        let mut block = [0; BLOCK];
        for (i, (kind, first, blocks)) in entries.iter().enumerate() {
            let at = 446 + 16 * i;
            block[at + 4] = *kind;
            block[at + 8..at + 12].copy_from_slice(&first.to_le_bytes());
            block[at + 12..at + 16].copy_from_slice(&blocks.to_le_bytes());
        }
        block[510..].copy_from_slice(&[0x55, 0xaa]);
        block
    }

    #[test]
    fn areas_are_in_the_partition_without_overlap() {
        let first = 262_144;
        let table = disk(&[(0xe, 512, 100), (0x83, 1024, 100), (KIND, first, BLOCKS)]);
        let layout = Layout::find(&table).unwrap();
        let areas = [
            layout.boot_state,
            layout.preshared,
            layout.secrets,
            layout.config,
            layout.time_mark,
            layout.leases,
            layout.older_config,
            layout.addresses,
            layout.blocks,
            layout.logins,
            layout.tunnel_keys,
            layout.router_keys,
            layout.slot_a,
            layout.slot_b,
            layout.lists.unwrap(),
        ];
        assert_eq!(areas[0].first, first);
        for pair in areas.windows(2) {
            assert!(pair[0].first + pair[0].blocks <= pair[1].first);
        }
        assert_eq!(areas[13].first + areas[13].blocks, first + LEAST);
        assert!(areas[14].first + areas[14].blocks <= first + BLOCKS);
        assert_eq!(layout.slot_a.blocks as usize * BLOCK, SLOT_SIZE);
    }

    /// Whoever gives a router away erases what docs/install.md says.
    #[test]
    fn the_instructions_erase_every_area_with_secrets() {
        let text = include_str!("../../../docs/install.md");
        let (_, range) = text
            .split_once("given away, write zeros to blocks ")
            .unwrap();
        let (range, _) = range.split_once(',').unwrap();
        let (from, to) = range.split_once(" to ").unwrap();
        let (from, to): (u32, u32) = (from.parse().unwrap(), to.parse().unwrap());
        // Where host/mkdisk puts the partition.
        let layout = Layout::new(Region {
            first: 262_144,
            blocks: BLOCKS,
        })
        .unwrap();
        assert_eq!(from, layout.boot_state.first);
        assert_eq!(to + 1, layout.slot_a.first);
    }

    #[test]
    fn an_older_partition_only_lacks_the_lists() {
        let find = |blocks| Layout::find(&disk(&[(KIND, 512, blocks)])).unwrap();
        let new = find(BLOCKS);
        for blocks in [LEAST, LEAST + 131_071] {
            assert_eq!(find(blocks), Layout { lists: None, ..new });
        }
        assert_eq!(find(LEAST + 131_072), new);
    }

    #[test]
    fn refuses_a_disk_without_our_partition() {
        assert_eq!(Layout::find(&[0; BLOCK]), None);
        assert_eq!(Layout::find(&disk(&[(0x83, 512, BLOCKS)])), None);
        assert_eq!(Layout::find(&disk(&[(KIND, 512, LEAST - 1)])), None);
        assert_eq!(Layout::find(&disk(&[(KIND, u32::MAX, BLOCKS)])), None);
        assert_eq!(Layout::find(&disk(&[(KIND, 0, BLOCKS)])), None);
        // Another entry may be the right one.
        let table = disk(&[(KIND, 0, 0), (KIND, 9, 9), (KIND, 512, BLOCKS)]);
        assert_eq!(Layout::find(&table).unwrap().boot_state.first, 512);
    }
}
