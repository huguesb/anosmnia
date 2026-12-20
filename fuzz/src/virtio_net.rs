//! A made-up network device. See virtio.rs.
use std::collections::VecDeque;

use ::hal::{MAX_FRAME, MIN_FRAME, NetDev};

use super::driver::NetDevice;
use super::*;

const SIZE: usize = 128;
const HEADER: usize = 12;
/// What the driver offers for a frame, header included.
const ROOM: usize = 1920;

const NOTIFY: usize = 0x50;
const NOBODY: u32 = !0;

/// What the driver has not yet seen of what the device reported.
enum Report {
    Frame(Vec<u8>),
    /// A length that cannot be.
    Dropped,
    /// A number that no descriptor has.
    Nonsense,
}

struct Device {
    registers: Vec<u32>,
    rings: [Ring; 2],
    /// Offered for a frame: number, address.
    empty: Vec<(u16, usize)>,
    /// To be sent, with the content that it must have.
    leaving: Vec<(u16, usize, Vec<u8>)>,
    reports: VecDeque<Report>,
    /// Sent, but the driver has not looked. False for nonsense.
    sent: VecDeque<bool>,
    /// Accepted by the driver since it last told the device.
    accepted: VecDeque<Vec<u8>>,
}

impl Device {
    fn base(&self) -> usize {
        self.registers.as_ptr().expose_provenance()
    }

    /// Takes what the driver offers.
    fn look(&mut self) {
        let mut news = [false; 2];
        while let Some((n, d)) = self.rings[0].take() {
            news[0] = true;
            assert_eq!((d.len as usize, d.flags), (ROOM, 2));
            assert!(self.empty.iter().all(|e| e.0 != n), "{n} twice");
            self.empty.push((n, address(d.address)));
        }
        while let Some((n, d)) = self.rings[1].take() {
            news[1] = true;
            assert_eq!(d.flags, 0);
            assert!(self.leaving.iter().all(|e| e.0 != n), "{n} twice");
            let frame = self.accepted.pop_front().expect("nobody sent that");
            assert_eq!(d.len as usize, HEADER + frame.len());
            self.leaving.push((n, address(d.address), frame));
        }
        assert!(self.accepted.is_empty(), "a frame is missing");
        // The driver tells of the second queue last.
        let last = match news {
            [_, true] => 1,
            [true, false] => 0,
            _ => NOBODY,
        };
        assert_eq!(get::<u32>(self.base() + NOTIFY), last, "not told");
        set(self.base() + NOTIFY, NOBODY);
    }

    fn receive(&mut self, which: u8, kind: u8, len: usize, fill: u8) {
        // Nonsense takes a place in the ring, too, which has no more than these.
        if self.reports.len() == SIZE {
            return;
        }
        if kind == 0 {
            self.rings[0].put(SIZE as u32 + u32::from(fill), 100);
            return self.reports.push_back(Report::Nonsense);
        }
        if self.empty.is_empty() {
            return;
        }
        let (n, at) = self.empty.remove(usize::from(which) % self.empty.len());
        let (len, report) = match kind {
            1 => (len % HEADER, Report::Dropped),
            2 => (2000 + len, Report::Dropped),
            _ => {
                let len = len % (ROOM - HEADER + 1);
                let frame: Vec<u8> = (0..len).map(|i| fill ^ i as u8).collect();
                (0..HEADER).for_each(|i| set(at + i, fill));
                frame
                    .iter()
                    .zip(at + HEADER..)
                    .for_each(|(b, at)| set(at, *b));
                (HEADER + len, Report::Frame(frame))
            }
        };
        self.rings[0].put(n.into(), len as u32);
        self.reports.push_back(report);
    }

    fn send(&mut self, which: u8) {
        if self.leaving.is_empty() || self.sent.len() == SIZE {
            return;
        }
        let (n, at, frame) = self.leaving.remove(usize::from(which) % self.leaving.len());
        assert!((0..HEADER).all(|i| get::<u8>(at + i) == 0));
        let same = frame
            .iter()
            .zip(at + HEADER..)
            .all(|(b, at)| get::<u8>(at) == *b);
        assert!(same, "the frame has changed");
        self.rings[1].put(n.into(), 0);
        self.sent.push_back(true);
    }

    /// The driver takes back what was sent, up to the first nonsense.
    fn reclaimed(&mut self) {
        while self.sent.pop_front() == Some(true) {}
    }
}

struct Bench {
    card: NetDevice,
    device: Device,
    /// Frames and bytes, received and sent.
    traffic: [(u64, u64); 2],
}

impl Bench {
    fn receive(&mut self, budget: usize) {
        let mut wanted = vec![];
        let mut count = 0;
        while count < budget {
            match self.device.reports.pop_front() {
                Some(Report::Frame(frame)) => wanted.push(frame),
                Some(Report::Dropped) => {}
                Some(Report::Nonsense) | None => break,
            }
            count += 1;
        }
        let mut wanted = wanted.into_iter();
        let mut got = 0;
        let n = self.card.receive(budget, |frame| {
            assert!(
                wanted.next().as_deref() == Some(&frame[..]),
                "another frame"
            );
            got += 1;
            self.traffic[0].0 += 1;
            self.traffic[0].1 += frame.len() as u64;
        });
        assert_eq!(n, count);
        assert!(wanted.next().is_none(), "a frame is missing after {got}");
        self.flush();
        // The device has a buffer in every place, if there are enough.
        let waiting = self.device.reports.iter();
        let waiting = waiting.filter(|r| !matches!(r, Report::Nonsense)).count();
        let all = self.device.empty.len() + waiting;
        assert!(all == SIZE || POOL.0.available() == 0, "only {all} buffers");
    }

    fn room(&self) -> usize {
        let unseen = self.device.sent.iter().filter(|s| **s).count();
        SIZE - self.device.leaving.len() - self.device.accepted.len() - unseen
    }

    fn transmit(&mut self, len: usize, headroom: usize, fill: u8) {
        let Some(mut buf) = POOL.0.alloc(0) else {
            return;
        };
        buf.grow_front(buf.headroom() - headroom).unwrap();
        let len = len.min(buf.capacity());
        buf.set_len(len).unwrap();
        buf.fill(fill);
        self.device.reclaimed();
        let fits = (MIN_FRAME..=MAX_FRAME).contains(&len) && headroom >= HEADER;
        let good = fits && self.room() > 0;
        match self.card.transmit(buf) {
            Ok(()) => {
                assert!(good);
                self.traffic[1].0 += 1;
                self.traffic[1].1 += len as u64;
                self.device.accepted.push_back(vec![fill; len]);
            }
            Err(buf) => {
                assert!(!good, "refused");
                assert!(buf[..] == vec![fill; len], "not the same frame");
            }
        }
    }

    fn flush(&mut self) {
        self.card.flush();
        self.device.look();
    }
}

pub fn run(mut input: Input) {
    let mode = input.u8();
    let mut registers = vec![0u32; 0x200 / 4];
    let mac = [2, 3, 5, 7, 11, 13];
    let link = u32::from(mode & 1);
    for (at, value) in [
        (0x00, 0x7472_6976),
        (0x04, 2),
        (0x08, 1),
        (0x10, 1 << 5 | 1 << 16 | 1),
        (0x34, if mode == 1 { 64 } else { 1024 }),
        (NOTIFY, NOBODY),
        (0x100, u32::from_le_bytes([2, 3, 5, 7])),
        (0x104, u32::from_le_bytes([11, 13, 0, 0]) | link << 16),
    ] {
        registers[at / 4] = value;
    }
    let base = registers.as_mut_ptr().expose_provenance();
    // SAFETY: these registers only take what the driver writes, and it is alone with them.
    let card = unsafe {
        assert!(NetDevice::is_present(base));
        NetDevice::new(base, 0)
    };
    if let Some(card) = card {
        assert_ne!(mode, 1, "with too few places");
        let parts: Vec<usize> = ADDRESSES.with_borrow(|a| a[..6].to_vec());
        let ring = |n: usize| Ring {
            size: SIZE,
            descriptors: parts[n],
            available: parts[n + 1],
            used: parts[n + 2],
            taken: 0,
            returned: 0,
        };
        for (at, part) in [0x80, 0x90, 0xa0].into_iter().zip(&parts[3..]) {
            assert_eq!(address(get(base + at)), *part);
        }
        let mut device = Device {
            registers,
            rings: [ring(0), ring(3)],
            empty: vec![],
            leaving: vec![],
            reports: VecDeque::new(),
            sent: VecDeque::new(),
            accepted: VecDeque::new(),
        };
        device.look();
        assert_eq!(device.empty.len(), SIZE);
        let mut bench = Bench {
            card,
            device,
            traffic: [(0, 0); 2],
        };
        assert_eq!(bench.card.mac(), mac);
        assert_eq!(bench.card.link_up(), link != 0);
        work(&mut bench, input, mode);
    } else {
        assert_eq!(mode, 1);
    }
    give_back();
    assert_eq!(POOL.0.available(), BUFFERS, "buffers are lost");
}

fn work(b: &mut Bench, mut input: Input, mode: u8) {
    // Buffers that others need just now.
    let mut held = vec![];
    if mode == 255 {
        for n in 0..66_000 {
            b.transmit(60, 128, n as u8);
            b.flush();
            b.device.send(0);
            b.device.receive(0, 9, 1, n as u8);
            b.receive(8);
        }
    }
    while !input.0.is_empty() {
        let (op, n) = (input.u8(), input.u8());
        let len = usize::from(input.u8()) * 8 + usize::from(n % 8);
        match op % 10 {
            0 | 1 => b.device.receive(op, n % 32, len, n),
            2 => (0..n).for_each(|i| b.device.receive(op, 9, usize::from(i), i)),
            3 => b.receive(usize::from(n) % 64),
            4 => b.transmit(len, if n < 16 { n.into() } else { 128 }, op),
            5 => {
                (0..n).for_each(|i| b.transmit(64 + usize::from(i), 128, i));
            }
            6 => b.flush(),
            7 => {
                (0..=n % 64).for_each(|i| b.device.send(op ^ i));
                if n > 250 && b.device.sent.len() < SIZE {
                    b.device.rings[1].put(u32::from(n) << 8, 0);
                    b.device.sent.push_back(false);
                }
            }
            8 => {
                b.device.reclaimed();
                assert_eq!(b.card.transmit_room(), b.room());
            }
            _ if n % 2 == 0 => {
                held.truncate(usize::from(n));
            }
            _ => held.extend((0..n).map_while(|_| POOL.0.alloc(0))),
        }
    }
    assert_eq!(b.card.traffic().map(|t| (t.frames, t.bytes)), b.traffic);
    let base = b.device.base();
    set(base + 0x60, 3);
    b.card.ack_interrupt();
    assert_eq!(get::<u32>(base + 0x64), 3);
}
