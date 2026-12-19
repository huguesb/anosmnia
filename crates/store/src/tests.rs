use super::*;

/// A disk that loses power after a number of operations. Blocks written since
/// the last flush are then kept, lost or damaged, each on its own.
struct Disk {
    stable: Vec<Block>,
    unflushed: Vec<(usize, Block)>,
    /// Operations left until the power fails.
    power: Option<u32>,
    operations: u32,
    reads: u32,
    random: u64,
}

impl Disk {
    fn new(blocks: usize, seed: u64) -> Self {
        Self {
            stable: vec![[0xa5; BLOCK]; blocks],
            unflushed: Vec::new(),
            power: None,
            operations: 0,
            reads: 0,
            random: seed | 1,
        }
    }

    /// A healthy disk with the same contents.
    fn copy(&self) -> Self {
        Self {
            stable: self.stable.clone(),
            ..Self::new(0, 1)
        }
    }

    fn random(&mut self) -> u64 {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        self.random
    }

    fn operation(&mut self) -> Result<(), ()> {
        self.operations += 1;
        match &mut self.power {
            Some(0) => return Err(()),
            Some(n) => *n -= 1,
            None => {}
        }
        Ok(())
    }

    fn power_returns(&mut self) {
        self.power = None;
        for (at, new) in std::mem::take(&mut self.unflushed) {
            let cut = self.random() as usize % BLOCK;
            match self.random() % 4 {
                0 => {}
                1 => self.stable[at] = new,
                2 => self.stable[at][..cut].copy_from_slice(&new[..cut]),
                _ => self.stable[at][cut..].fill(self.random as u8),
            }
        }
    }
}

impl BlockDev for Disk {
    type Error = ();

    fn read(&mut self, first: u32, data: &mut [u8]) -> Result<(), ()> {
        self.reads += 1;
        for (at, out) in (first as usize..).zip(data.as_chunks_mut::<BLOCK>().0) {
            assert!((3..19).contains(&at), "block {at} is outside the region");
            let newest = self.unflushed.iter().rev().find(|(b, _)| *b == at);
            out.copy_from_slice(newest.map_or(&self.stable[at], |(_, d)| d) as &Block);
        }
        Ok(())
    }

    fn write(&mut self, first: u32, data: &[u8]) -> Result<(), ()> {
        // Even the block being written when the power fails may be damaged.
        for (at, block) in (first as usize..).zip(data.as_chunks::<BLOCK>().0) {
            self.unflushed.push((at, *block));
        }
        self.operation()
    }

    fn flush(&mut self) -> Result<(), ()> {
        self.operation()?;
        for (at, block) in self.unflushed.drain(..) {
            self.stable[at] = block;
        }
        Ok(())
    }
}

const REGION: Region = Region {
    first: 3,
    blocks: 16,
};

/// More than there is room for.
const MOST: usize = 8 * BLOCK;

fn contents(disk: &mut Disk) -> Option<Vec<u8>> {
    let mut out = vec![0; 8 * BLOCK];
    let record = Record::open(disk, REGION, MOST);
    Some(record.read(disk, &mut out).unwrap()?.to_vec())
}

fn data(n: u8) -> Vec<u8> {
    vec![n; 100 + 400 * usize::from(n % 9)]
}

#[test]
fn the_latest_write_wins() {
    let mut disk = Disk::new(20, 1);
    assert_eq!(contents(&mut disk), None);
    for n in 0..10 {
        let mut record = Record::open(&mut disk, REGION, MOST);
        record.write(&mut disk, &data(n)).unwrap();
        assert_eq!(contents(&mut disk), Some(data(n)));
    }
    let mut record = Record::open(&mut disk, REGION, MOST);
    record.write(&mut disk, &[]).unwrap();
    assert_eq!(contents(&mut disk), Some(vec![]));
    let outside = [0, 1, 2, 19].map(|b| disk.stable[b]);
    assert_eq!(outside, [[0xa5; BLOCK]; 4]);
}

/// Cuts the power at every operation of a write, with every next write
/// starting from whatever the last one left behind.
#[test]
fn power_loss_at_any_write_keeps_the_old_or_the_new_data() {
    let (mut kept_old, mut kept_new) = (0, 0);
    for seed in 1..200 {
        let mut disk = Disk::new(20, seed * 0x9e37_79b9);
        let mut expected = None;
        for n in 0..30u8 {
            let mut rehearsal = disk.copy();
            let mut record = Record::open(&mut rehearsal, REGION, MOST);
            record.write(&mut rehearsal, &data(n)).unwrap();

            for cut in 0..rehearsal.operations {
                let mut record = Record::open(&mut disk, REGION, MOST);
                disk.power = Some(cut);
                let result = record.write(&mut disk, &data(n));
                assert_eq!(result, Err(Error::Device(())));
                disk.power_returns();
                let found = contents(&mut disk);
                if found == expected {
                    kept_old += 1;
                } else {
                    assert_eq!(found, Some(data(n)), "seed {seed} cut {cut}");
                    kept_new += 1;
                }
                expected = found;
            }
            let mut record = Record::open(&mut disk, REGION, MOST);
            record.write(&mut disk, &data(n)).unwrap();
            disk.power_returns();
            expected = Some(data(n));
            assert_eq!(contents(&mut disk), expected);
        }
    }
    assert!(kept_old > 1000 && kept_new > 1000, "{kept_old} {kept_new}");
}

/// The caller may go on after an error without opening the record again.
#[test]
fn a_failed_write_can_be_repeated() {
    for cut in 0..5 {
        let mut disk = Disk::new(20, 77);
        let mut record = Record::open(&mut disk, REGION, MOST);
        record.write(&mut disk, &data(3)).unwrap();
        disk.power = Some(cut);
        assert!(record.write(&mut disk, &data(4)).is_err());
        disk.power = None;
        let mut out = [0; 8 * BLOCK];
        let kept = record.read(&mut disk, &mut out).unwrap();
        assert_eq!(kept, Some(&data(3)[..]));
        record.write(&mut disk, &data(5)).unwrap();
        assert_eq!(contents(&mut disk), Some(data(5)));
    }
}

#[test]
fn damage_is_found_and_the_older_copy_used() {
    let mut disk = Disk::new(20, 5);
    let mut record = Record::open(&mut disk, REGION, MOST);
    record.write(&mut disk, &data(1)).unwrap();
    record.write(&mut disk, &data(2)).unwrap();
    let (header, body) = (3 + 8, 3 + 9);
    for block in [header, body] {
        let mut hurt = disk.copy();
        hurt.stable[block][20] ^= 1;
        assert_eq!(contents(&mut hurt), Some(data(1)));
    }
    disk.stable[body][20] ^= 1; // after it was opened
    let mut out = [0; 8 * BLOCK];
    assert_eq!(record.read(&mut disk, &mut out), Err(Error::Damaged));
}

#[test]
fn limits_are_checked() {
    let mut disk = Disk::new(20, 5);
    let mut record = Record::open(&mut disk, REGION, MOST);
    assert_eq!(record.capacity(), 7 * BLOCK);
    let full = [9; 7 * BLOCK];
    let more = [9; 7 * BLOCK + 1];
    assert_eq!(record.write(&mut disk, &more), Err(Error::TooLarge));
    record.write(&mut disk, &full).unwrap();
    assert_eq!(contents(&mut disk), Some(full.to_vec()));
    assert_eq!(record.read(&mut disk, &mut [0; 9]), Err(Error::TooLarge));

    for blocks in 0..3 {
        let first = u32::MAX;
        let mut tiny = Record::open(&mut disk, Region { first, blocks }, MOST);
        assert_eq!(tiny.write(&mut disk, &[1]), Err(Error::TooLarge));
    }
}

#[test]
fn hostile_headers_never_panic() {
    let mut disk = Disk::new(20, 5);
    for len in [0, 1, 7 * 512, 7 * 512 + 1, u32::MAX] {
        let stored = Stored {
            half: Half::First,
            sequence: u64::MAX,
            len,
            hash: [0; 32],
        };
        let header = stored.header();
        for i in 0..64 {
            disk.stable[3] = header;
            disk.stable[3][i] ^= 0xff;
            assert_eq!(contents(&mut disk), None);
        }
    }
}

/// Writes a copy with a correct hash, whatever else is in it.
fn put(disk: &mut Disk, half: usize, sequence: u64, data: &[u8]) {
    let mut stored = Stored {
        half: Half::First,
        sequence,
        len: data.len() as u32,
        hash: [0; 32],
    };
    let mut hash = Sha256::new_with_prefix(stored.prefix());
    hash.update(data);
    stored.hash = hash.finalize().into();
    let first = 3 + 8 * half;
    disk.stable[first] = stored.header();
    for (to, part) in disk.stable[first + 1..].iter_mut().zip(data.chunks(BLOCK)) {
        to[..part.len()].copy_from_slice(part);
    }
}

/// Damages one copy with this much data in some way.
fn hurt(disk: &mut Disk, half: usize, len: usize) {
    let first = 3 + 8 * half;
    match disk.random() % 5 {
        0 => {
            let at = disk.random() as usize % 48;
            disk.stable[first][at] ^= 1 << (disk.random() % 8);
        }
        1 => {
            let at = BLOCK + disk.random() as usize % len;
            disk.stable[first + at / BLOCK][at % BLOCK] ^= 1 << (disk.random() % 8);
        }
        2 => disk.stable[first] = [0; BLOCK],
        3 => {
            let len = disk.random() as u32 >> (disk.random() % 32);
            disk.stable[first][4..8].copy_from_slice(&len.to_le_bytes());
            disk.stable[first][20] ^= 1;
        }
        _ => {
            for at in first..first + 8 {
                let block = std::array::from_fn(|_| disk.random() as u8);
                disk.stable[at] = block;
            }
        }
    }
}

#[test]
fn whatever_is_damaged_the_best_copy_is_found_and_replaced() {
    for seed in 1..5000 {
        let mut disk = Disk::new(20, seed * 0x9e37_79b9);
        let sequence = match seed % 4 {
            0 => u64::MAX - 1,
            1 => u64::MAX, // the next one is 0
            2 => 1,
            _ => disk.random(),
        };
        let newer = disk.random() as usize % 2;
        put(&mut disk, 1 - newer, sequence, &data(1));
        put(&mut disk, newer, sequence.wrapping_add(1), &data(2));
        let damaged = disk.random() % 4;
        if damaged & 1 != 0 {
            hurt(&mut disk, 1 - newer, data(1).len());
        }
        if damaged & 2 != 0 {
            hurt(&mut disk, newer, data(2).len());
        }
        let best = match damaged {
            0 | 1 => Some(data(2)),
            2 => Some(data(1)),
            _ => None,
        };
        disk.reads = 0;
        let found = contents(&mut disk);
        assert_eq!(found, best, "seed {seed}");
        assert!(disk.reads < 60, "seed {seed}: {} reads", disk.reads);
        for n in 3..6 {
            let mut record = Record::open(&mut disk, REGION, MOST);
            record.write(&mut disk, &data(n)).unwrap();
            assert_eq!(contents(&mut disk), Some(data(n)), "seed {seed}");
        }
    }
}

#[test]
fn a_longer_copy_than_expected_is_not_read() {
    let mut disk = Disk::new(20, 5);
    put(&mut disk, 0, 1, b"fits");
    put(&mut disk, 1, 2, b"too long");
    let record = Record::open(&mut disk, REGION, 4);
    assert_eq!(disk.reads, 2 + ATTEMPTS as u32);
    assert!(record.is_outdated());
    let mut out = [0; BLOCK];
    assert_eq!(record.read(&mut disk, &mut out), Ok(Some(&b"fits"[..])));
    assert_eq!(Record::copies(&mut disk, REGION, 4), Some(1));
}

#[test]
fn a_copy_that_was_erased_is_missed() {
    let mut disk = Disk::new(20, 5);
    disk.stable = vec![[0; BLOCK]; 20];
    let mut record = Record::open(&mut disk, REGION, MOST);
    record.write(&mut disk, b"first").unwrap();
    assert!(!Record::open(&mut disk, REGION, MOST).is_outdated());
    record.write(&mut disk, b"second").unwrap();
    record.write(&mut disk, b"third").unwrap();
    assert!(!Record::open(&mut disk, REGION, MOST).is_outdated());
    disk.stable[3] = [0; BLOCK];
    assert_eq!(contents(&mut disk), Some(b"second".to_vec()));
    assert!(Record::open(&mut disk, REGION, MOST).is_outdated());
}

/// Both copies were unreadable for a while.
#[test]
fn what_returns_later_does_not_replace_what_was_written_since() {
    let mut disk = Disk::new(20, 5);
    put(&mut disk, 0, 8, b"older");
    put(&mut disk, 1, 9, b"old");
    for header in [4, 12] {
        disk.stable[header][0] ^= 1;
    }
    let mut record = Record::open(&mut disk, REGION, MOST);
    record.write(&mut disk, b"new").unwrap();
    disk.stable[12][0] ^= 1;
    assert_eq!(contents(&mut disk), Some(b"new".to_vec()));
}
