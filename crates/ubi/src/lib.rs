//! Reads volumes of UBI, the layer that Linux and U-Boot use on raw NAND flash.
//!
//! Every block says in its first two pages which block of which volume it holds, and a volume
//! of its own has the names. Blocks move around, and a loss of power can leave two with the
//! same number, of which the newer one counts if it is whole.
//!
//! [`find`] and [`read`] only read, and keep nothing in memory: a search looks at all blocks,
//! which takes a good part of a second. [`Disk`] makes one volume a disk that can be written.
//! What is on the flash is not trusted to be sensible.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod disk;
pub use disk::{Chip, Disk, Failure};

/// Bytes in a page, without what the controller keeps for itself.
pub const PAGE: usize = 2048;
/// Pages in a block that can be erased.
pub const PAGES: u32 = 64;
/// The first two pages describe the block.
const HEAD: u32 = 2;
/// Bytes of a volume in each block.
pub const PIECE: u32 = (PAGES - HEAD) * PAGE as u32;

const HEADER_MAGIC: [u8; 4] = *b"UBI!";
const LAYOUT: u32 = 0x7fff_efff;
const RECORD: usize = 172;
const RECORDS: u32 = 128;
const STATIC: u8 = 2;
/// Blocks with the same number that are looked at, the newest first.
const ATTEMPTS: usize = 3;

pub type Page = [u8; PAGE];

/// Raw flash, with its errors corrected.
pub trait Flash {
    /// Reads a page. `None`: it cannot be read, or has more errors than can be corrected.
    fn read(&mut self, block: u32, page: u32, out: &mut Page) -> Option<()>;
}

/// The blocks that belong to UBI.
#[derive(Clone, Copy, Debug)]
pub struct Area {
    pub first: u32,
    pub count: u32,
}

/// A volume, by its number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Volume(u32);

const TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut n = 0;
    while n < 256 {
        let (mut c, mut bit) = (n as u32, 0);
        while bit < 8 {
            c = c >> 1 ^ if c & 1 != 0 { 0xedb8_8320 } else { 0 };
            bit += 1;
        }
        table[n] = c;
        n += 1;
    }
    table
};

/// The checksum of UBI: the usual CRC-32 without the last inversion.
fn crc(sum: u32, data: &[u8]) -> u32 {
    data.iter().fold(sum, |sum, byte| {
        sum >> 8 ^ TABLE[usize::from(sum as u8 ^ byte)]
    })
}

fn number<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..)?.first_chunk().copied()
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    number(bytes, at).map(u32::from_be_bytes)
}

/// What a block says about itself.
#[derive(Clone, Copy)]
struct Header {
    volume: u32,
    piece: u32,
    /// Higher for what was written later.
    age: u64,
    /// The length and checksum of the data, if they count.
    sealed: Option<(u32, u32)>,
}

impl Header {
    fn parse(page: &Page) -> Option<Self> {
        let header = page.first_chunk::<64>()?;
        let (body, sum) = header.split_last_chunk::<4>()?;
        let [magic @ .., _, kind, copied, _] = *header.first_chunk::<8>()?;
        let good = magic == HEADER_MAGIC && crc(!0, body) == u32::from_be_bytes(*sum);
        good.then_some(())?;
        let data = (word(header, 20)?, word(header, 32)?);
        Some(Self {
            volume: word(header, 8)?,
            piece: word(header, 12)?,
            age: u64::from_be_bytes(number(header, 40)?),
            // Of other blocks, the data may change later.
            sealed: (kind == STATIC || copied != 0).then_some(data),
        })
    }

    /// For a block of a volume whose pieces can change, as if it was a copy of another: then
    /// its checksum counts.
    fn write(volume: u32, piece: u32, age: u64, len: u32, sum: u32) -> Page {
        const CHANGING: u8 = 1;
        let mut page = [0xff; PAGE];
        let fields = [
            (0, 4, u64::from(u32::from_be_bytes(HEADER_MAGIC))),
            (4, 4, u64::from(u32::from_be_bytes([1, CHANGING, 1, 0]))),
            (8, 4, volume.into()),
            (12, 4, piece.into()),
            (20, 4, len.into()),
            (32, 4, sum.into()),
            (40, 8, age),
        ];
        fill(&mut page, &fields);
        page
    }
}

/// The first page of a block: how often it was erased, and where the others are.
#[derive(Clone, Copy)]
struct Erased {
    count: u64,
    /// The same in all blocks.
    image: u32,
}

impl Erased {
    const MAGIC: [u8; 4] = *b"UBI#";

    fn parse(page: &Page) -> Option<Self> {
        let header = page.first_chunk::<64>()?;
        let (body, sum) = header.split_last_chunk::<4>()?;
        let good = body.first_chunk() == Some(&Self::MAGIC)
            && crc(!0, body) == u32::from_be_bytes(*sum)
            && word(body, 16)? as usize == PAGE
            && word(body, 20)? as usize == HEAD as usize * PAGE;
        good.then_some(())?;
        Some(Self {
            count: u64::from_be_bytes(number(body, 8)?),
            image: word(body, 24)?,
        })
    }

    fn write(self) -> Page {
        let mut page = [0xff; PAGE];
        let fields = [
            (0, 4, u64::from(u32::from_be_bytes(Self::MAGIC))),
            (4, 4, 1 << 24),
            (8, 8, self.count),
            (16, 4, PAGE as u64),
            (20, 4, u64::from(HEAD) * PAGE as u64),
            (24, 4, self.image.into()),
        ];
        fill(&mut page, &fields);
        page
    }
}

/// Writes a header: numbers at their places, each with its length, and the checksum.
fn fill(page: &mut Page, fields: &[(usize, usize, u64)]) {
    let Some((body, sum)) = page
        .first_chunk_mut::<64>()
        .and_then(|h| h.split_last_chunk_mut::<4>())
    else {
        return;
    };
    body.fill(0);
    for &(at, len, value) in fields {
        let bytes = value.to_be_bytes();
        let from = bytes.iter().skip(8 - len);
        body.iter_mut()
            .skip(at)
            .zip(from)
            .for_each(|(to, b)| *to = *b);
    }
    *sum = crc(!0, body).to_be_bytes();
}

/// Whether all data of the block is as it was written.
fn is_whole(flash: &mut impl Flash, block: u32, header: &Header, page: &mut Page) -> bool {
    let Some((len, sum)) = header.sealed else {
        return true;
    };
    if len > PIECE {
        return false;
    }
    let (mut left, mut found) = (len as usize, !0);
    for n in HEAD..PAGES {
        if left == 0 {
            break;
        }
        if flash.read(block, n, page).is_none() {
            return false;
        }
        let part = page.get(..left.min(PAGE)).unwrap_or_default();
        found = crc(found, part);
        left = left.saturating_sub(part.len());
    }
    found == sum
}

/// The block that holds a piece of a volume.
fn locate(
    flash: &mut impl Flash,
    area: Area,
    volume: u32,
    piece: u32,
    page: &mut Page,
) -> Option<u32> {
    let mut below = None;
    for _ in 0..ATTEMPTS {
        let mut newest: Option<(u32, Header)> = None;
        for block in (area.first..).take(area.count as usize) {
            let header = flash
                .read(block, 1, page)
                .and_then(|()| Header::parse(page));
            let Some(header) = header else { continue };
            let is_it = (header.volume, header.piece) == (volume, piece)
                && below.is_none_or(|b| header.age < b)
                && newest.as_ref().is_none_or(|(_, n)| header.age > n.age);
            if is_it {
                newest = Some((block, header));
            }
        }
        let (block, header) = newest?;
        if is_whole(flash, block, &header, page) {
            return Some(block);
        }
        below = Some(header.age);
    }
    None
}

/// Finds a volume by its name.
pub fn find(flash: &mut impl Flash, area: Area, name: &str, page: &mut Page) -> Option<Volume> {
    // The table is there twice.
    (0..2).find_map(|copy| {
        let block = locate(flash, area, LAYOUT, copy, page)?;
        (0..RECORDS).find_map(|id| {
            let mut record = [0; RECORD];
            read_block(flash, block, id * RECORD as u32, &mut record, page)?;
            let (body, sum) = record.split_last_chunk::<4>()?;
            let good = crc(!0, body) == u32::from_be_bytes(*sum);
            let len = usize::from(u16::from_be_bytes(number(body, 14)?));
            let is_used = word(body, 0)? != 0;
            let named = body.get(16..)?.get(..len)? == name.as_bytes();
            (good && is_used && named).then_some(Volume(id))
        })
    })
}

/// Reads from a volume. `None`: a part of it is missing or damaged.
pub fn read(
    flash: &mut impl Flash,
    area: Area,
    volume: Volume,
    offset: u32,
    out: &mut [u8],
    page: &mut Page,
) -> Option<()> {
    let mut at = offset;
    let mut rest = out;
    while !rest.is_empty() {
        let inside = at % PIECE;
        let len = rest.len().min((PIECE - inside) as usize);
        let (part, later) = rest.split_at_mut_checked(len)?;
        let block = locate(flash, area, volume.0, at / PIECE, page)?;
        read_block(flash, block, inside, part, page)?;
        at = at.checked_add(len as u32)?;
        rest = later;
    }
    Some(())
}

/// Reads from the data of one block.
fn read_block(
    flash: &mut impl Flash,
    block: u32,
    offset: u32,
    out: &mut [u8],
    page: &mut Page,
) -> Option<()> {
    let (mut at, mut rest) = (offset as usize, out);
    while !rest.is_empty() {
        flash.read(block, HEAD + (at / PAGE) as u32, page)?;
        let from = page.get(at % PAGE..)?;
        let len = rest.len().min(from.len());
        let (part, later) = rest.split_at_mut_checked(len)?;
        part.copy_from_slice(from.get(..len)?);
        at = at.checked_add(len)?;
        rest = later;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Image {
        bytes: Vec<u8>,
        /// Pages that cannot be read.
        bad: Vec<(u32, u32)>,
        reads: usize,
    }

    const BLOCK: usize = PAGE * PAGES as usize;

    impl Flash for Image {
        fn read(&mut self, block: u32, page: u32, out: &mut Page) -> Option<()> {
            self.reads += 1;
            assert!(page < PAGES);
            let at = block as usize * BLOCK + page as usize * PAGE;
            out.copy_from_slice(self.bytes.get(at..at + PAGE)?);
            (!self.bad.contains(&(block, page))).then_some(())
        }
    }

    struct Made {
        volume: u32,
        piece: u32,
        age: u64,
        kind: u8,
        copied: bool,
        data: Vec<u8>,
    }

    fn image(blocks: &[Option<Made>]) -> Image {
        let mut bytes = vec![0xff; blocks.len() * BLOCK];
        for (to, made) in bytes.chunks_mut(BLOCK).zip(blocks) {
            let Some(m) = made else { continue };
            let mut h = [0; 64];
            h[..4].copy_from_slice(b"UBI!");
            (h[4], h[5], h[6]) = (1, m.kind, u8::from(m.copied));
            h[8..12].copy_from_slice(&m.volume.to_be_bytes());
            h[12..16].copy_from_slice(&m.piece.to_be_bytes());
            if m.kind == STATIC || m.copied {
                h[20..24].copy_from_slice(&(m.data.len() as u32).to_be_bytes());
                h[32..36].copy_from_slice(&crc(!0, &m.data).to_be_bytes());
            }
            h[40..48].copy_from_slice(&m.age.to_be_bytes());
            let sum = crc(!0, &h[..60]);
            h[60..].copy_from_slice(&sum.to_be_bytes());
            to[PAGE..PAGE + 64].copy_from_slice(&h);
            to[2 * PAGE..][..m.data.len()].copy_from_slice(&m.data);
        }
        Image {
            bytes,
            bad: vec![],
            reads: 0,
        }
    }

    fn table(names: &[(usize, &str)]) -> Vec<u8> {
        let mut all = vec![];
        for id in 0..RECORDS as usize {
            let mut r = [0; RECORD];
            if let Some((_, name)) = names.iter().find(|n| n.0 == id) {
                r[3] = 1;
                r[14..16].copy_from_slice(&(name.len() as u16).to_be_bytes());
                r[16..16 + name.len()].copy_from_slice(name.as_bytes());
            }
            let sum = crc(!0, &r[..RECORD - 4]);
            r[RECORD - 4..].copy_from_slice(&sum.to_be_bytes());
            all.extend_from_slice(&r);
        }
        all
    }

    fn made(volume: u32, piece: u32, age: u64, kind: u8, data: Vec<u8>) -> Option<Made> {
        Some(Made {
            volume,
            piece,
            age,
            kind,
            copied: false,
            data,
        })
    }

    fn data(seed: u32, len: usize) -> Vec<u8> {
        (0..len as u32)
            .map(|n| (n.wrapping_mul(2_654_435_761).wrapping_add(seed) >> 13) as u8)
            .collect()
    }

    const ALL: Area = Area { first: 1, count: 9 };

    /// Two volumes, in no order, with an old block of one and an unfinished copy of another.
    fn usual() -> Image {
        let whole = PIECE as usize;
        let mut cut = made(5, 1, 30, 1, data(99, whole)).unwrap();
        cut.copied = true;
        let mut image = image(&[
            None,
            made(5, 1, 9, 1, data(51, whole)),
            made(2, 0, 7, STATIC, data(20, whole)),
            made(LAYOUT, 1, 2, 1, table(&[(2, "factory"), (5, "fit")])),
            made(5, 0, 12, 1, data(50, whole)),
            None,
            made(5, 0, 4, 1, data(40, whole)),
            made(LAYOUT, 0, 3, 1, table(&[(2, "factory"), (5, "fit")])),
            Some(cut),
            made(2, 1, 6, STATIC, data(21, 16_384)),
        ]);
        image.bytes[8 * BLOCK + 40 * PAGE] ^= 1;
        image
    }

    fn get(image: &mut Image, name: &str, offset: u32, len: usize) -> Option<Vec<u8>> {
        let mut page = [0; PAGE];
        let volume = find(image, ALL, name, &mut page)?;
        let mut out = vec![0; len];
        read(image, ALL, volume, offset, &mut out, &mut page).map(|()| out)
    }

    #[test]
    fn volumes_are_read_from_the_newest_whole_blocks() {
        let mut image = usual();
        let whole = PIECE as usize;
        let fit = [data(50, whole), data(51, whole)].concat();
        for (offset, len) in [(0, 10), (2040, 20), (whole - 5, 10), (1, 2 * whole - 1)] {
            let found = get(&mut image, "fit", offset as u32, len);
            assert!(
                found.unwrap() == fit[offset..offset + len],
                "{offset} {len}"
            );
        }
        let end = get(&mut image, "factory", PIECE + 16_372, 12).unwrap();
        assert_eq!(end, data(21, 16_384)[16_372..]);
        assert_eq!(get(&mut image, "fi", 0, 1), None);
        assert_eq!(get(&mut image, "", 0, 1), None);
        assert_eq!(get(&mut image, "fit", 2 * PIECE - 1, 2), None);
    }

    #[test]
    fn one_damaged_table_is_enough_to_go_on_and_damaged_data_is_not() {
        let mut image = usual();
        image.bad.push((7, 2));
        assert!(get(&mut image, "factory", 0, 9).is_some());
        image.bad.push((3, 2));
        assert!(get(&mut image, "factory", 0, 9).is_none());
        // One bit in what belongs to a checksum.
        let mut image = usual();
        image.bytes[2 * BLOCK + 50 * PAGE] ^= 4;
        assert!(get(&mut image, "factory", 0, 9).is_none());
        assert!(get(&mut image, "fit", 0, 9).is_some());
    }

    /// Whatever is there, it ends, and soon.
    #[test]
    fn nonsense_is_survived() {
        let mut seed = 1u64;
        let mut random = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 20) as usize
        };
        for _ in 0..200 {
            let mut image = usual();
            for _ in 0..1 + random() % 40 {
                // Mostly in the headers, and with a good checksum again.
                let block = random() % 10 * BLOCK + PAGE;
                let at = block + random() % 60;
                image.bytes[at] = random() as u8;
                let sum = crc(!0, &image.bytes[block..block + 60]);
                image.bytes[block + 60..block + 64].copy_from_slice(&sum.to_be_bytes());
            }
            for name in ["factory", "fit"] {
                get(&mut image, name, random() as u32, random() % 5000);
            }
            assert!(image.reads < 20_000, "{}", image.reads);
        }
    }

    /// With a copy of a real one: UBI_IMAGE=FILE UBI_NAME=volume UBI_VOLUME=FILE.
    #[test]
    fn a_real_one() {
        let Ok(path) = std::env::var("UBI_IMAGE") else {
            return;
        };
        let bytes = std::fs::read(path).unwrap();
        let area = Area {
            first: 0,
            count: (bytes.len() / BLOCK) as u32,
        };
        let mut image = Image {
            bytes,
            bad: vec![],
            reads: 0,
        };
        let name = std::env::var("UBI_NAME").unwrap();
        let expected = std::fs::read(std::env::var("UBI_VOLUME").unwrap()).unwrap();
        let mut page = [0; PAGE];
        let volume = find(&mut image, area, &name, &mut page).unwrap();
        let mut out = vec![0; expected.len()];
        read(&mut image, area, volume, 0, &mut out, &mut page).unwrap();
        assert!(out == expected);
        println!("{name}: {} bytes, {} pages read", out.len(), image.reads);
    }
}
