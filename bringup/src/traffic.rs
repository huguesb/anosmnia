//! Test traffic: a very small IPv4 host and router, generators and checkers.
//!
//! Test payloads carry a sequence number and a pattern derived from it, so that
//! lost, repeated, stale and damaged data can all be told apart.
use hal::{Buf, NetDev, Pool};
use plat_omnia::{timer, wdt};

use crate::{BUFFERS, Nic, cpu};

const NETS: [[u8; 3]; 2] = [[10, 77, 0], [10, 77, 1]];
/// Source address of frames sent into the LAN loop.
const LOOP_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x4c];
/// EtherType for local experiments.
const LOOP_TYPE: [u8; 2] = [0x88, 0xb5];
const BUDGET: usize = 64;
const PORT_ECHO: u16 = 7;
const PORT_COUNT: u16 = 9;
const PORT_CHECK: u16 = 10;
const PORT_HOST: u16 = 9000;

/// Pattern word `i` of packet `seq`. The period is a prime, so a stale buffer
/// from an earlier trip around a ring does not match.
fn pattern(seq: u32, i: usize) -> u32 {
    ((seq % 251) * 0x0101_0101) ^ (i as u32).wrapping_mul(0x9e37_79b1)
}

fn fill(payload: &mut [u8], seq: u32) {
    let (head, rest) = payload.split_at_mut(4);
    head.copy_from_slice(&seq.to_le_bytes());
    for (i, word) in rest.chunks_mut(4).enumerate() {
        word.copy_from_slice(&pattern(seq, i).to_le_bytes()[..word.len()]);
    }
}

/// The sequence number, and whether the pattern is right.
fn check(payload: &[u8]) -> Option<(u32, bool)> {
    let (head, rest) = payload.split_first_chunk::<4>()?;
    let seq = u32::from_le_bytes(*head);
    let good = rest
        .chunks(4)
        .enumerate()
        .all(|(i, word)| word == &pattern(seq, i).to_le_bytes()[..word.len()]);
    Some((seq, good))
}

/// What arrived at the counting and checking ports.
#[derive(Default)]
pub struct Sink {
    frames: u64,
    bytes: u64,
    bad: u64,
    gaps: u64,
    expected: u32,
    first_us: u64,
    last_us: u64,
}

impl Sink {
    fn count(&mut self, payload: &[u8], frame_len: usize, verify: bool) {
        self.last_us = timer::now_us();
        if self.frames == 0 {
            self.first_us = self.last_us;
        }
        self.frames += 1;
        self.bytes += frame_len as u64;
        if verify {
            match check(payload) {
                Some((seq, good)) => {
                    self.bad += u64::from(!good);
                    self.gaps += u64::from(seq.wrapping_sub(self.expected));
                    self.expected = seq.wrapping_add(1);
                }
                None => self.bad += 1,
            }
        }
    }

    /// Print and start again.
    pub fn report(&mut self) {
        let us = (self.last_us - self.first_us).max(1);
        println!(
            "sink frames={} bad={} missing={} us={us} kpps={} mbps={}",
            self.frames,
            self.bad,
            self.gaps,
            self.frames * 1000 / us,
            wire_bits(self.bytes, self.frames) / us
        );
        *self = Self::default();
    }
}

/// Bits on the wire, with FCS, preamble and gap.
fn wire_bits(bytes: u64, frames: u64) -> u64 {
    (bytes + frames * 24) * 8
}

/// Cycles spent in polls that found frames, and how many frames those were.
#[derive(Default)]
struct Busy {
    cycles: u64,
    frames: u64,
    since: u64,
}

pub struct App {
    pub wan: Nic,
    pub lan: Nic,
    pub sink: Sink,
    /// Send routed packets through the LAN loop on their way.
    pub via_lan: bool,
    groups: Groups,
    busy: Busy,
    router: Router,
    pool: &'static Pool<BUFFERS>,
}

/// Multicast addresses that we listen to, and which numbered frames arrived.
#[derive(Default)]
struct Groups {
    members: [[u8; 6]; 16],
    count: usize,
    heard: [[u32; 32]; 2],
}

struct Words([u32; 32]);

impl core::fmt::Display for Words {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.iter().try_for_each(|word| write!(f, "{word:08x}"))
    }
}

impl Groups {
    fn note(&mut self, port: usize, frame: &[u8]) {
        if frame.len() >= 16 && frame[0] & 1 != 0 && frame[12..14] == LOOP_TYPE {
            let n = usize::from(u16::from_be_bytes([frame[14], frame[15]])) % 1024;
            self.heard[port][n / 32] |= 1 << (n % 32);
        }
    }
}

/// Everything but the devices, so that these can be borrowed separately.
struct Router {
    /// Link addresses of the hosts ending in .1, learned from their ARP.
    hosts: [Option<[u8; 6]>; 2],
    wan_mac: [u8; 6],
    lan_mac: [u8; 6],
    dropped: u64,
}

enum Out {
    Wan(Buf),
    Lan(Buf),
    Check(Buf, bool),
    Nothing,
}

impl App {
    pub fn new(wan: Nic, lan: Nic, pool: &'static Pool<BUFFERS>) -> Self {
        let (wan_mac, lan_mac) = (wan.mac(), lan.mac());
        Self {
            wan,
            lan,
            sink: Sink::default(),
            via_lan: false,
            groups: Groups::default(),
            busy: Busy::default(),
            router: Router {
                hosts: [None; 2],
                wan_mac,
                lan_mac,
                dropped: 0,
            },
            pool,
        }
    }

    /// Handle one batch from each port.
    #[inline(never)]
    pub fn poll(&mut self) {
        let Self {
            wan,
            lan,
            sink,
            via_lan,
            router,
            groups,
            busy,
            ..
        } = self;
        let begin = cpu::cycles();
        // The device being received from cannot also transmit inside the sink,
        // so a batch waits here.
        let mut batch: [Option<Buf>; BUDGET] = [const { None }; BUDGET];
        let mut n = 0;
        wan.receive(BUDGET, |buf| {
            batch[n] = Some(buf);
            n += 1;
        });
        for buf in batch[..n].iter_mut().filter_map(Option::take) {
            groups.note(0, &buf);
            match router.handle_wan(buf, *via_lan) {
                Out::Wan(b) => router.dropped += u64::from(wan.transmit(b).is_err()),
                Out::Lan(b) => router.dropped += u64::from(lan.transmit(b).is_err()),
                Out::Check(b, verify) => sink.count(&b[42..], b.len(), verify),
                Out::Nothing => {}
            }
        }
        n += lan.receive(BUDGET, |buf| {
            groups.note(1, &buf);
            if let Some(b) = router.handle_looped(buf) {
                router.dropped += u64::from(wan.transmit(b).is_err());
            }
        });
        wan.flush();
        lan.flush();
        if n > 0 {
            busy.cycles += u64::from(cpu::cycles().wrapping_sub(begin));
            busy.frames += n as u64;
        }
    }

    /// Receive frames to one more multicast address, on both ports.
    pub fn add_group(&mut self, mac: [u8; 6]) {
        let g = &mut self.groups;
        if g.count == g.members.len() {
            return println!("too many");
        }
        g.members[g.count] = mac;
        g.count += 1;
        self.set_groups();
    }

    pub fn no_groups(&mut self) {
        self.groups.count = 0;
        self.set_groups();
    }

    fn set_groups(&mut self) {
        let g = &self.groups;
        for port in [&mut self.wan, &mut self.lan] {
            port.set_groups(g.members[..g.count].iter().copied());
        }
    }

    /// Print which numbered multicast frames came in at each port, and start again.
    pub fn report_groups(&mut self) {
        for (name, heard) in ["wan", "lan"].iter().zip(&mut self.groups.heard) {
            println!("{name} {}", Words(core::mem::take(heard)));
        }
    }

    /// Print how busy the core was since the last call.
    pub fn report_load(&mut self) {
        let now = timer::now_us();
        let Busy {
            cycles,
            frames,
            since,
        } = self.busy;
        println!(
            "load frames={frames} cycles per frame={} busy={}% dropped={}",
            cycles / frames.max(1),
            cycles / 16 / (now - since).max(1),
            self.router.dropped
        );
        self.busy = Busy {
            since: now,
            ..Busy::default()
        };
    }

    /// Send `count` UDP packets of `size` payload bytes to 10.77.0.1.
    pub fn send_to_host(&mut self, size: usize, count: usize, verify: bool) {
        let Some(host) = self.router.hosts[0] else {
            return println!("10.77.0.1 is unknown: ping from it first");
        };
        let size = size.clamp(4, 1472);
        let (start, cycles) = (timer::now_us(), cpu::cycles());
        let mut seq = 0;
        while seq < count as u32 {
            for _ in 0..32 {
                let Some(mut buf) = self.pool.alloc(600) else {
                    break;
                };
                if buf.set_len(42 + size).is_none() {
                    return;
                }
                udp_headers(&mut buf, host, self.router.wan_mac, size);
                if verify {
                    fill(&mut buf[42..], seq);
                } else {
                    buf[42..46].copy_from_slice(&seq.to_le_bytes());
                }
                if self.wan.transmit(buf).is_err() {
                    break;
                }
                seq += 1;
                if seq == count as u32 {
                    break;
                }
            }
            self.wan.flush();
            wdt::feed(20);
            if timer::now_us() - start > 100_000_000 {
                break;
            }
        }
        report("tx", seq.into(), size + 42, start, cycles);
    }

    /// Send `count` frames out of eth1 and receive them back through a looped
    /// LAN port.
    pub fn lan_loop(&mut self, size: usize, count: usize, verify: bool) {
        let size = size.clamp(60, 1514);
        let (mut sent, mut got, mut bad, mut gaps, mut expected) = (0u32, 0u64, 0u64, 0u64, 0u32);
        let (start, cycles) = (timer::now_us(), cpu::cycles());
        let mut last = start;
        while got + gaps < count as u64 && timer::now_us() - last < 200_000 {
            for _ in 0..32 {
                // Leave no more in flight than the receive ring can take.
                if sent == count as u32 || u64::from(sent) - got - gaps > 400 {
                    break;
                }
                let Some(mut buf) = self.pool.alloc(600) else {
                    break;
                };
                if buf.set_len(size).is_none() {
                    return;
                }
                buf[..6].copy_from_slice(&self.router.lan_mac);
                buf[6..12].copy_from_slice(&LOOP_MAC);
                buf[12..14].copy_from_slice(&LOOP_TYPE);
                if verify {
                    fill(&mut buf[14..], sent);
                } else {
                    buf[14..18].copy_from_slice(&sent.to_le_bytes());
                }
                if self.lan.transmit(buf).is_err() {
                    break;
                }
                sent += 1;
            }
            self.lan.flush();
            wdt::feed(20);
            let n = self.lan.receive(BUDGET, |buf| {
                if buf[12..14] != LOOP_TYPE || buf.len() != size {
                    bad += 1;
                    return;
                }
                let seq = if verify {
                    let Some((seq, good)) = check(&buf[14..]) else {
                        return;
                    };
                    bad += u64::from(!good);
                    seq
                } else {
                    u32::from_le_bytes([buf[14], buf[15], buf[16], buf[17]])
                };
                gaps += u64::from(seq.wrapping_sub(expected));
                expected = seq.wrapping_add(1);
                got += 1;
            });
            if n > 0 {
                last = timer::now_us();
            }
        }
        println!("lan sent={sent} received={got} bad={bad} missing={gaps}");
        report("lan", got, size, start, cycles);
    }
}

fn report(what: &str, frames: u64, len: usize, start: u64, cycles: u32) {
    let us = (timer::now_us() - start).max(1);
    let spent = cpu::cycles().wrapping_sub(cycles);
    println!(
        "{what} frames={frames} len={len} us={us} kpps={} mbps={}{}",
        frames * 1000 / us,
        wire_bits(frames * len as u64, frames) / us,
        // The cycle counter is only meaningful before it wraps.
        if us < 2_600_000 { "" } else { " (long run)" }
    );
    if us < 2_600_000 && frames > 0 {
        println!("{what} cycles per frame={}", u64::from(spent) / frames);
    }
}

fn udp_headers(buf: &mut [u8], to: [u8; 6], from: [u8; 6], payload: usize) {
    buf[..6].copy_from_slice(&to);
    buf[6..12].copy_from_slice(&from);
    buf[12..14].copy_from_slice(&[8, 0]);
    let ip = &mut buf[14..34];
    ip.fill(0);
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(28 + payload as u16).to_be_bytes());
    ip[6] = 0x40;
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&[10, 77, 0, 2]);
    ip[16..20].copy_from_slice(&[10, 77, 0, 1]);
    let sum = checksum(ip);
    ip[10..12].copy_from_slice(&sum.to_be_bytes());
    let udp = &mut buf[34..42];
    udp[..2].copy_from_slice(&PORT_COUNT.to_be_bytes());
    udp[2..4].copy_from_slice(&PORT_HOST.to_be_bytes());
    udp[4..6].copy_from_slice(&(8 + payload as u16).to_be_bytes());
    udp[6..8].fill(0); // no checksum: the pattern is checked instead
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in data.chunks(2) {
        sum += u32::from(pair[0]) << 8 | u32::from(*pair.get(1).unwrap_or(&0));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn net_of(ip: &[u8]) -> Option<usize> {
    NETS.iter().position(|n| ip[..3] == n[..])
}

impl Router {
    fn handle_wan(&mut self, mut buf: Buf, via_lan: bool) -> Out {
        if buf.len() < 42 {
            return Out::Nothing;
        }
        if buf[12..14] == [8, 6] {
            return self.arp(buf);
        }
        // Whole IPv4 headers without options only.
        if buf[12..15] != [8, 0, 0x45] {
            return Out::Nothing;
        }
        let total = usize::from(u16::from_be_bytes([buf[16], buf[17]]));
        if total < 28 || 14 + total > buf.len() || buf.set_len(14 + total).is_none() {
            return Out::Nothing;
        }
        let Some(net) = net_of(&buf[30..34]) else {
            return Out::Nothing;
        };
        if buf[33] != 2 {
            return self.route(buf, net, via_lan);
        }
        match buf[23] {
            1 if buf[34] == 8 => {
                // Echo request to reply; adjust the checksum for the type.
                buf[34] = 0;
                let sum = u32::from(u16::from_be_bytes([buf[36], buf[37]])) + 0x0800;
                buf[36..38].copy_from_slice(&((sum + (sum >> 16)) as u16).to_be_bytes());
                self.turn_around(&mut buf);
                Out::Wan(buf)
            }
            17 => match u16::from_be_bytes([buf[36], buf[37]]) {
                PORT_COUNT => Out::Check(buf, false),
                PORT_CHECK => Out::Check(buf, true),
                PORT_ECHO => {
                    let ports: [u8; 4] = [buf[36], buf[37], buf[34], buf[35]];
                    buf[34..38].copy_from_slice(&ports);
                    self.turn_around(&mut buf);
                    Out::Wan(buf)
                }
                _ => Out::Nothing,
            },
            _ => Out::Nothing,
        }
    }

    /// Swap source and destination. The IP checksum does not change.
    fn turn_around(&self, buf: &mut Buf) {
        buf.copy_within(6..12, 0);
        buf[6..12].copy_from_slice(&self.wan_mac);
        let source: [u8; 4] = [buf[26], buf[27], buf[28], buf[29]];
        buf.copy_within(30..34, 26);
        buf[30..34].copy_from_slice(&source);
    }

    fn arp(&mut self, mut buf: Buf) -> Out {
        // Request, Ethernet and IPv4, for one of our two addresses.
        if buf[14..22] != [0, 1, 8, 0, 6, 4, 0, 1] || buf[41] != 2 {
            return Out::Nothing;
        }
        let Some(net) = net_of(&buf[38..42]) else {
            return Out::Nothing;
        };
        let mut mac = [0; 6];
        mac.copy_from_slice(&buf[22..28]);
        if buf[31] == 1 && net_of(&buf[28..32]) == Some(net) {
            self.hosts[net] = Some(mac);
        }
        let ours: [u8; 4] = [buf[38], buf[39], buf[40], buf[41]];
        buf[..6].copy_from_slice(&mac);
        buf[6..12].copy_from_slice(&self.wan_mac);
        buf[21] = 2;
        buf.copy_within(22..32, 32);
        buf[22..28].copy_from_slice(&self.wan_mac);
        buf[28..32].copy_from_slice(&ours);
        Out::Wan(buf)
    }

    /// One routing step: lower the TTL and address the next hop.
    fn route(&mut self, mut buf: Buf, net: usize, via_lan: bool) -> Out {
        if buf[22] <= 1 {
            return Out::Nothing;
        }
        buf[22] -= 1;
        let sum = u32::from(u16::from_be_bytes([buf[24], buf[25]])) + 0x0100;
        buf[24..26].copy_from_slice(&((sum + (sum >> 16)) as u16).to_be_bytes());
        if via_lan {
            buf[..6].copy_from_slice(&self.lan_mac);
            buf[6..12].copy_from_slice(&LOOP_MAC);
            return Out::Lan(buf);
        }
        let Some(host) = self.hosts[net] else {
            return Out::Nothing;
        };
        buf[..6].copy_from_slice(&host);
        buf[6..12].copy_from_slice(&self.wan_mac);
        Out::Wan(buf)
    }

    /// Packets that come back from the LAN loop go on to their destination.
    fn handle_looped(&mut self, buf: Buf) -> Option<Buf> {
        if buf.len() < 42 || buf[12..15] != [8, 0, 0x45] {
            return None;
        }
        let net = net_of(&buf[30..34])?;
        match self.route(buf, net, false) {
            Out::Wan(b) => Some(b),
            _ => None,
        }
    }
}
