//! Moves frames between network devices and the queues of services.
//!
//! A `Forwarder` owns the devices. It runs on the second core if that started,
//! else as part of the first core's event loop. A `Host` is the first core's
//! end. The two exchange packet buffers through a pair of queues.

use crate::path::{self, Path, Tunnels};
use crate::platform::{self, GIC, NetDevice};
use crate::queue::Queue;
use crate::services::{Configured, Endpoint, Filter, Kind, Net, QUEUES};
use crate::sync::{Lock, Once};
use abi::{Error, PACKET_HEADER};
use arch::cpu;
use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::sync::atomic::{
    AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, fence,
};
use fw::Reason;
use hal::{Buf, Consumer, MIN_FRAME, NetDev, Pool, PoolMemory, Producer, Spsc, Traffic};
use heapless::Vec;
use hosts::{Blocks, Census};
use route::Iface;
use router::{Caller, Io, Lease, PEERS, Settings, Uplink6};
use wire::eth;
use wire::ipv4::Ipv4;
use wire::ipv6::Ipv6;

pub const DEVICES: usize = 2;
/// Their total size is also what link.ld aligns them to: 16 MiB.
pub const BUFFERS: usize = 8192;
/// Buffers that received frames cannot use up, so that sending still works.
pub const RESERVE: usize = 64;
const BATCH: usize = 32;
/// While frames keep coming, the first core looks for them at this interval
/// instead of being interrupted for each.
const POLL_US: u64 = 250;
const LINK_CHECK_US: u64 = 200_000;
const COUNT_US: u64 = 1_000_000;
/// The timers of the tunnels are looked at this often, and when traffic waits
/// for one of them, not more often than this.
const TUNNEL_US: u64 = 250_000;
const TUNNEL_SOON_US: u64 = 10_000;

/// Transmit slots of a device that services leave free for forwarded traffic.
const FORWARD_SLOTS: usize = 32;
/// Frames a service may send at once after a pause.
const BURST: u64 = 32;
/// With this many interrupts within 100 ms that bring no work, the line is taken
/// to be stuck, and the devices are polled instead.
const MAX_IDLE_INTERRUPTS: u32 = 1000;
/// The same on the first core, which pauses after each of them, for its services. So a
/// line that is stuck brings at most some 350.
const MAX_IDLE_FIRST_CORE: u32 = 200;

const RING: usize = 512;
/// A message, with the number of the queue it is for.
type Incoming = (usize, Buf);

enum Outgoing {
    /// For a device, past the router.
    Frame(usize, Buf),
    /// From one of the services, through the router, to an interface in this mask.
    Packet(Buf, u8),
    /// A WireGuard message to a peer.
    Sealed(Buf, SocketAddr),
}

/// Each queue's share of the ring to the first core, so that a flood for one service cannot
/// push out frames for another. It does not depend on how many services there are.
const SHARE: usize = 16;
const _: () = {
    let (mut n, mut i) = (0, 0);
    while i < QUEUES.len() {
        n += matches!(QUEUES[i].net, Some(Net::From { .. } | Net::Receive { .. })) as usize;
        i += 1;
    }
    assert!(
        n * SHARE <= RING,
        "the ring is too small for so many queues"
    );
};
/// Where the tunnel service gets its reports.
const REPORTS: Option<usize> = {
    let mut i = 0;
    while i < QUEUES.len() && !matches!(QUEUES[i].net, Some(Net::Reports)) {
        i += 1;
    }
    if i < QUEUES.len() { Some(i) } else { None }
};
/// Frames in the ring to the first core, by queue.
static UNDERWAY: [AtomicUsize; QUEUES.len()] = [const { AtomicUsize::new(0) }; QUEUES.len()];

// Even if every place that can hold buffers is full, there are some to receive
// with. No service or idle link can use them all.
const _: () =
    assert!(DEVICES * (512 + 512) + 2 * RING + RESERVE + path::MAX_HELD + 1024 <= BUFFERS);

#[unsafe(link_section = ".dma.pool")]
static MEMORY: PoolMemory<BUFFERS> = PoolMemory::new();
// SAFETY: this is the only pool using this memory.
pub static POOL: Pool<BUFFERS> = unsafe { Pool::new(&MEMORY) };
static TO_HOST: Once<Spsc<Incoming, RING>> = Once::new(Spsc::new());
static FROM_HOST: Once<Spsc<Outgoing, RING>> = Once::new(Spsc::new());

/// Where the second core picks up its work.
static HANDOVER: Lock<Option<Forwarder>> = Lock::new(None);
/// Set while the first core polls and needs no interrupt.
static HOST_POLLS: AtomicBool = AtomicBool::new(false);
/// The WAN address in use.
static LEASE: Lock<Option<Lease>> = Lock::new(None);
/// The same for IPv6.
static UPLINK: Lock<abi::Uplink> = Lock::new(abi::Uplink {
    network: None,
    gateway: None,
});
/// The settings in use, or those that `CHANGE` asks for.
static SETTINGS: Lock<Settings> = Lock::new(Settings::NONE);
static NEW_TUNNELS: Lock<Option<&'static Tunnels>> = Lock::new(None);
/// How far a change of the settings has got.
static CHANGE: AtomicU32 = AtomicU32::new(CHANGE_DONE);
const CHANGE_DONE: u32 = 0;
const CHANGE_WANTED: u32 = 1;
const CHANGE_FAILED: u32 = 2;
/// The router takes far less than this to change its settings.
const CHANGE_US: u64 = 200_000;
/// A new key for the firewall.
static FIREWALL_KEY: Lock<Option<[u32; 2]>> = Lock::new(None);
/// What the hosts on the LAN transfer. The router writes it.
static HOSTS: hosts::Table = hosts::Table::new();
static CENSUS: Once<Census> = Once::new(Census::new());
/// The blocked hosts, if that has changed.
static BLOCKED: Lock<Option<Macs>> = Lock::new(None);
type Macs = Vec<hosts::Mac, { hosts::BLOCKED }>;
/// The service that gives out addresses hears about them this often.
const ANNOUNCE_US: u64 = 10_000_000;
/// Tells the forwarder that there is a new address, tunnel session, key, block or
/// blocklist.
static NEWS: AtomicBool = AtomicBool::new(false);
/// Tells the first core that the WAN link has come up or gone down.
static WAN_LINK_NEWS: AtomicBool = AtomicBool::new(false);
/// Tells the first core that traffic waits for a tunnel.
static TUNNEL_WANTED: AtomicBool = AtomicBool::new(false);
/// Set while the first core sleeps and could encrypt instead.
static HELPER_SLEEPS: AtomicBool = AtomicBool::new(false);
/// Asks the first core to hang in the next packet that it encrypts or decrypts.
#[cfg(feature = "dev")]
pub static HANG_IN_JOB: AtomicBool = AtomicBool::new(false);
/// Asks the second core to stand still for 20 ms, so that a busy port loses frames.
#[cfg(feature = "dev")]
pub static PAUSE: AtomicBool = AtomicBool::new(false);
/// Asks for a line in the log whenever a port has discarded frames.
#[cfg(feature = "dev")]
pub static WATCH_PORTS: AtomicBool = AtomicBool::new(false);
static LINKS: [AtomicBool; DEVICES] = [const { AtomicBool::new(false) }; DEVICES];
/// For [`abi::Network`].
static SPEEDS: [AtomicU16; abi::SOCKETS] =
    [const { AtomicU16::new(abi::Network::NO_SOCKET) }; abi::SOCKETS];
/// Copies for [`abi::COUNTERS`] of what only the forwarder can read, without the free
/// buffers.
static FLOWS: AtomicU32 = AtomicU32::new(0);
static DROPS: [AtomicU64; Reason::COUNT] = [const { AtomicU64::new(0) }; Reason::COUNT];
/// Microseconds in which the second core had nothing to do.
static IDLE: AtomicU64 = AtomicU64::new(0);
/// Of each device, received and sent: bytes, frames, errors, and those without room.
static TRAFFIC: [[AtomicU64; 8]; DEVICES] = [const { [const { AtomicU64::new(0) }; 8] }; DEVICES];
/// Frames for others, by device.
static REFUSED: [AtomicU64; DEVICES] = [const { AtomicU64::new(0) }; DEVICES];
/// Where each group of [`abi::COUNTERS`] begins.
const CORES: usize = 2 + Reason::COUNT;
const DISK: usize = CORES + 3;
const ADDRESSES: usize = DISK + 4;
const PORTS: usize = ADDRESSES + 1;
const OTHERS: usize = PORTS + 8 * DEVICES;
const _: () = assert!(abi::COUNTERS.len() == OTHERS + DEVICES);
/// Counts rounds of the second core.
static ROUNDS: AtomicU32 = AtomicU32::new(0);

/// Address and size of the packet buffers.
#[cfg(not(feature = "virt"))]
pub fn pool_memory() -> (usize, usize) {
    ((&raw const MEMORY).addr(), size_of::<PoolMemory<BUFFERS>>())
}

/// Take a buffer for a received frame.
#[cfg(feature = "virt")]
pub fn receive_buffer() -> Option<Buf> {
    POOL.alloc(RESERVE)
}

pub struct Forwarder {
    ports: Ports,
    router: Option<&'static mut Path>,
    /// When the router has something to do, in milliseconds.
    router_due: u64,
    next_link_check: u64,
    /// Some device has no interrupt, so somebody has to keep looking.
    polled: bool,
    irqs: [Option<u32>; DEVICES],
    monitor: Monitor,
    from_host: Consumer<'static, Outgoing, RING>,
    /// When the last poll began, whether it found something to do, and the time that
    /// passed after those that did not.
    polled_at: u64,
    was_busy: bool,
    idle_us: u64,
    next_count: u64,
    /// For `lists::follow`.
    lists: u32,
}

/// Where the forwarder's packets go.
struct Ports {
    devices: [Option<NetDevice>; DEVICES],
    links: [bool; DEVICES],
    to_host: Producer<'static, Incoming, RING>,
    /// Something is new in `to_host`.
    delivered: bool,
    configured: Configured,
    /// Frames that did not fit into the queue of a device.
    refused: [u64; DEVICES],
}

impl Ports {
    /// Pass a message on to the first core, for a queue.
    /// A packet for a service, with where it came from.
    fn pass_on(&mut self, q: usize, from: Iface, mut packet: Buf) {
        if packet.grow_front(PACKET_HEADER).is_some() {
            packet[..PACKET_HEADER].copy_from_slice(&[from.0, 0, 0, 0]);
            self.enqueue(q, packet);
        }
    }

    fn enqueue(&mut self, q: usize, message: Buf) {
        if UNDERWAY[q].load(Ordering::Relaxed) < SHARE {
            UNDERWAY[q].fetch_add(1, Ordering::Relaxed);
            // Cannot be full, since the shares add up to its size.
            self.delivered |= self.to_host.push((q, message)).is_ok();
        }
    }

    /// Have the devices receive what the router wants to hear.
    fn set_groups(&mut self, router: &path::Path) {
        let Some(path) = router.path6() else { return };
        for (i, device) in self.devices.iter_mut().enumerate() {
            if let Some(device) = device {
                device.set_groups(path.groups(Iface(i as u8)).iter().map(|m| m.0));
            }
        }
    }

    /// Transmit a frame if that leaves `reserve` slots of the device free.
    /// While the link is down or the device busy, it is dropped.
    fn transmit(&mut self, i: usize, frame: Buf, reserve: usize) {
        if let Some(Some(device)) = self.devices.get_mut(i)
            && self.links[i]
            && !((reserve == 0 || device.transmit_room() > reserve)
                && device.transmit(frame).is_ok())
        {
            self.refused[i] += 1;
        }
    }
}

impl Io for Ports {
    fn alloc(&mut self) -> Option<Buf> {
        POOL.alloc(0)
    }

    #[inline]
    fn transmit(&mut self, to: Iface, frame: Buf) {
        Ports::transmit(self, to.0.into(), frame, 0);
    }

    fn deliver(&mut self, from: Iface, packet: Buf) -> Option<Buf> {
        let found = parts(&packet).and_then(|p| {
            let (src, dst) = ports(p.segment)?;
            let other = SocketAddr::new(p.src, src);
            QUEUES.iter().position(|q| match q.net {
                Some(Net::Receive { at, from: mask }) => {
                    mask >> from.0 & 1 != 0 && at.is(p.proto, dst, other, &self.configured)
                }
                _ => false,
            })
        });
        let Some(q) = found else { return Some(packet) };
        self.pass_on(q, from, packet);
        None
    }

    fn knock(&mut self, packet: Buf, from: Caller) {
        /// The queues for answers and for peers.
        const PLACES: [Option<usize>; 2] = {
            let (mut places, mut i) = ([None; 2], 0);
            while i < QUEUES.len() {
                if let Some(Net::Receive { at, .. }) = QUEUES[i].net {
                    match at {
                        Endpoint::TunnelAnswers => places[0] = Some(i),
                        Endpoint::TunnelPeers => places[1] = Some(i),
                        _ => {}
                    }
                }
                i += 1;
            }
            places
        };
        let [answers, peers] = PLACES;
        let place = match from {
            Caller::Answer => answers,
            Caller::Peer => peers,
            Caller::Stranger => None,
        };
        match place {
            Some(q) => self.pass_on(q, router::WAN, packet),
            None => _ = self.deliver(router::WAN, packet),
        }
    }

    fn tunnel_wanted(&mut self) {
        if !TUNNEL_WANTED.swap(true, Ordering::Relaxed) {
            GIC.wake(0);
        }
    }
}

/// Has the first core help with the cipher if there is enough to do. Returns whether there is.
fn wake_helper(router: &Path) -> bool {
    // A single packet is not worth the trouble.
    let enough = router.helper().waiting() > 1;
    if enough {
        fence(Ordering::SeqCst);
        if HELPER_SLEEPS.load(Ordering::Relaxed) {
            GIC.wake(0);
        }
    }
    enough
}

impl Forwarder {
    /// Handle up to a batch of frames per direction and device. Returns whether
    /// there was anything to do.
    fn poll(&mut self) -> bool {
        let now_us = platform::now_us();
        let now = now_us / 1000;
        if !self.was_busy {
            self.idle_us += now_us - self.polled_at;
        }
        self.polled_at = now_us;
        let mut busy = false;
        self.check_links(now_us);
        #[cfg(feature = "selftest")]
        crate::selftest::break_device(&mut self.ports.devices);
        let news = NEWS.swap(false, Ordering::Acquire);
        if news {
            crate::lists::follow(&mut self.lists, self.router.as_deref_mut());
        }
        if news && let Some(router) = &mut self.router {
            if let Some(key) = FIREWALL_KEY.lock().take() {
                router.set_key(key);
            }
            if let Some(blocked) = BLOCKED.lock().take() {
                router.set_blocked(&blocked);
            }
            if CHANGE.load(Ordering::Acquire) == CHANGE_WANTED {
                let settings = SETTINGS.lock();
                let good = router.configure(&mut self.ports, &settings, *NEW_TUNNELS.lock(), now);
                self.ports.configured = Configured::new(Some(&settings));
                self.ports.set_groups(router);
                let result = if good { CHANGE_DONE } else { CHANGE_FAILED };
                CHANGE.store(result, Ordering::Release);
            }
            router.set_lease(*LEASE.lock());
            let uplink = uplink6(&UPLINK.lock());
            if router.path6().is_some_and(|p| p.uplink() != uplink) {
                // It was looked at before it came here.
                router.set_uplink6(uplink);
                self.ports.set_groups(router);
            }
            self.router_due = 0;
        }
        let room = self.router.as_ref().is_none_or(|r| r.has_room());
        let mut helped = false;
        for i in 0..if room { DEVICES } else { 0 } {
            let mut frames = Vec::<Buf, BATCH>::new();
            if let Some(device) = &mut self.ports.devices[i] {
                device.ack_interrupt();
                let received = device.receive(BATCH, |frame| {
                    // No more than a batch arrives.
                    let _ = frames.push(frame);
                });
                busy |= received > 0;
            }
            for mut frame in frames {
                // Some providers send all frames like this.
                if eth::has_priority_only(&frame) && eth::untag(&mut frame).is_some() {
                    let _ = frame.trim_front(eth::TAG_LEN);
                }
                if let Some(q) = receiver(i, &frame) {
                    let router = self.router.as_mut();
                    if router.is_none_or(|r| r.admits(Iface(i as u8), &frame, now)) {
                        self.ports.enqueue(q, frame);
                    }
                } else if let Some(router) = &mut self.router {
                    router.receive(&mut self.ports, Iface(i as u8), frame, now);
                    // It can begin while we look at the rest of the batch.
                    helped = helped || wake_helper(router);
                }
            }
        }
        for _ in 0..if room { BATCH } else { 0 } {
            let Some(outgoing) = self.from_host.pop() else {
                break;
            };
            busy = true;
            match (outgoing, &mut self.router) {
                (Outgoing::Frame(i, frame), _) => self.ports.transmit(i, frame, FORWARD_SLOTS),
                (Outgoing::Packet(packet, to), Some(router)) => {
                    router.send(&mut self.ports, packet, to, now);
                }
                (Outgoing::Sealed(message, to), Some(router)) => {
                    router.send_sealed(&mut self.ports, message, to, now);
                }
                _ => {}
            }
        }
        if let Some(router) = &mut self.router {
            if busy || self.router_due <= now {
                self.router_due = router.poll(&mut self.ports, now);
            }
            // It may have finished what it was woken for, and sleep again.
            wake_helper(router);
            busy |= router.work(&mut self.ports, now);
        }
        self.ports
            .devices
            .iter_mut()
            .flatten()
            .for_each(NetDev::flush);
        if core::mem::take(&mut self.ports.delivered) {
            fence(Ordering::SeqCst);
            if !HOST_POLLS.load(Ordering::Relaxed) {
                GIC.wake(0);
            }
        }
        self.was_busy = busy;
        busy
    }

    /// When to call `poll` at the latest.
    fn deadline(&self) -> u64 {
        let router = self.router_due.saturating_mul(1000);
        self.next_link_check.min(router)
    }
}

impl Forwarder {
    /// Handle interrupts on the second core. Each device's line stays off until
    /// a poll finds nothing to do, so this ends even if one is stuck.
    fn interrupts(&mut self) {
        while let Some(taken) = GIC.take() {
            if taken.irq() == platform::TIMER_IRQ {
                platform::timer_stop();
            } else if self.irqs.contains(&Some(taken.irq())) {
                GIC.disable(taken.irq());
                self.monitor.interrupted = true;
            }
            GIC.end(taken);
        }
    }

    /// Called when a poll found nothing. Returns whether to sleep.
    fn idle(&mut self) -> bool {
        if !self.polled {
            self.irqs.iter().flatten().for_each(|&i| GIC.enable(i, 1));
            platform::timer_start(self.deadline().saturating_sub(platform::now_us()));
        }
        !self.polled
    }

    fn check_links(&mut self, now: u64) {
        if now < self.next_link_check {
            return;
        }
        self.next_link_check = now + LINK_CHECK_US;
        let mut lan_connected = false;
        for (i, device) in self.ports.devices.iter_mut().enumerate() {
            let up = device.as_mut().is_some_and(NetDev::link_up);
            if core::mem::replace(&mut self.ports.links[i], up) != up {
                LINKS[i].store(up, Ordering::Relaxed);
                crate::log!("net{i}: link {}", if up { "up" } else { "down" });
                if i == usize::from(router::WAN.0) && !WAN_LINK_NEWS.swap(true, Ordering::Release) {
                    GIC.wake(0);
                }
            }
            // The first device has the socket of the WAN, the other those of the LAN.
            let speeds = device.iter().flat_map(NetDev::speeds);
            for (to, speed) in SPEEDS[i..].iter().zip(speeds) {
                let before = to.swap(speed, Ordering::Relaxed);
                let was_up = !matches!(before, abi::Network::DOWN | abi::Network::NO_SOCKET);
                lan_connected |= i == usize::from(router::LAN.0) && speed > 0 && !was_up;
            }
        }
        if lan_connected && let Some(router) = &mut self.router {
            router.announce();
        }
        if let Some(router) = &self.router {
            let firewall = router.firewall();
            FLOWS.store(firewall.flows() as u32, Ordering::Relaxed);
            for (to, reason) in DROPS.iter().zip(Reason::ALL) {
                to.store(firewall.drops(reason), Ordering::Relaxed);
            }
        }
        if now < self.next_count {
            return;
        }
        self.next_count = now + COUNT_US;
        IDLE.store(self.idle_us, Ordering::Relaxed);
        for (i, device) in self.ports.devices.iter_mut().enumerate() {
            let Some(device) = device else { continue };
            let [received, mut sent] = device.traffic();
            sent.dropped += self.ports.refused[i];
            REFUSED[i].store(received.refused, Ordering::Relaxed);
            let numbers = [received, sent].map(|t| {
                let Traffic {
                    bytes,
                    frames,
                    errors,
                    dropped,
                    refused: _,
                } = t;
                [bytes, frames, errors, dropped]
            });
            for (to, n) in TRAFFIC[i].iter().zip(numbers.as_flattened()) {
                to.store(*n, Ordering::Relaxed);
            }
        }
    }
}

/// The queues that take frames, by device. Every frame is compared with these,
/// so the others are left out beforehand.
const RECEIVERS: [&[(Filter, usize)]; DEVICES] = {
    const fn count(device: usize) -> usize {
        let (mut n, mut i) = (0, 0);
        while i < QUEUES.len() {
            n += matches!(QUEUES[i].net, Some(Net::From { dev, .. }) if dev == device) as usize;
            i += 1;
        }
        n
    }
    const fn list<const N: usize>(device: usize) -> [(Filter, usize); N] {
        let mut out = [(Filter::ProbeAnswers, 0); N];
        let (mut n, mut i) = (0, 0);
        while i < QUEUES.len() {
            if let Some(Net::From { dev, filter }) = QUEUES[i].net
                && dev == device
            {
                out[n] = (filter, i);
                n += 1;
            }
            i += 1;
        }
        out
    }
    [&list::<{ count(0) }>(0), &list::<{ count(1) }>(1)]
};

/// What the router needs to know of it.
fn uplink6(uplink: &abi::Uplink) -> Uplink6 {
    Uplink6 {
        delegated: uplink.network.map(|n| (n.network, n.len)),
        lan: uplink.network.map(|n| n.own()),
        gateway: uplink.gateway,
    }
}

/// The queue for a frame from `device`: the first with a matching filter.
fn receiver(device: usize, frame: &[u8]) -> Option<usize> {
    // Nearly all frames are neither ARP nor for one of these ports, and that is
    // cheap to see.
    let kind = Kind::of(frame);
    let found = RECEIVERS[device]
        .iter()
        .find(|(f, _)| f.matches(kind, frame));
    found.map(|(_, q)| *q)
}

/// Whether a service that owns `endpoint` may send this packet. The router
/// checks the source address.
fn is_from(packet: &[u8], endpoint: Endpoint, configured: &Configured) -> bool {
    parts(packet).is_some_and(|p| {
        p.len == packet.len()
            && p.is_whole
            && ports(p.segment).is_some_and(|(src, dst)| {
                let other = SocketAddr::new(p.dst, dst);
                endpoint.is(p.proto, src, other, configured)
            })
    })
}

/// What decides whose a packet is.
struct Parts<'a> {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    len: usize,
    is_whole: bool,
    segment: &'a [u8],
}

/// The same for both versions of IP.
fn parts(packet: &[u8]) -> Option<Parts<'_>> {
    if packet.first()? >> 4 == 6 {
        let ip = Ipv6::parse(packet)?;
        let upper = ip.upper()?;
        return Some(Parts {
            src: ip.src().into(),
            dst: ip.dst().into(),
            proto: upper.proto,
            len: ip.total_len(),
            is_whole: upper.fragment.is_none(),
            segment: upper.payload,
        });
    }
    let ip = Ipv4::parse(packet)?;
    Some(Parts {
        src: ip.src().into(),
        dst: ip.dst().into(),
        proto: ip.proto(),
        len: ip.total_len(),
        is_whole: !ip.is_fragment(),
        segment: ip.payload(),
    })
}

/// Source and destination port, which UDP and TCP have in the same place.
fn ports(segment: &[u8]) -> Option<(u16, u16)> {
    let &[a, b, c, d] = segment.first_chunk()?;
    Some((u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])))
}

/// The second core's work. Does not return.
pub fn run_second_core() -> ! {
    let forwarder = HANDOVER.lock().take();
    let Some(mut forwarder) = forwarder else {
        // Too late: the first core has given up on this one.
        loop {
            cpu::wait_for_interrupt();
        }
    };
    GIC.enable(platform::TIMER_IRQ, 1);
    ROUNDS.store(1, Ordering::Release);
    loop {
        forwarder.interrupts();
        ROUNDS.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "selftest")]
        crate::selftest::run_second_core();
        #[cfg(feature = "dev")]
        if PAUSE.load(Ordering::Relaxed) {
            PAUSE.store(false, Ordering::Relaxed);
            let end = platform::now_us() + 20_000;
            while platform::now_us() < end {}
        }
        let busy = forwarder.poll();
        forwarder.polled |= forwarder.monitor.is_stuck(busy, MAX_IDLE_INTERRUPTS);
        if !busy && forwarder.idle() {
            cpu::wait_for_interrupt();
        }
    }
}

pub struct Host {
    to_forwarder: Producer<'static, Outgoing, RING>,
    from_forwarder: Consumer<'static, Incoming, RING>,
    /// The devices, if this core has to run them itself.
    local: Option<Forwarder>,
    /// Else this core can help the other one.
    helper: Option<path::Helper>,
    polled: bool,
    irqs: [Option<u32>; DEVICES],
    /// When to poll next. `None`: when interrupted.
    next_poll: Option<u64>,
    allowances: [Allowance; QUEUES.len()],
    monitor: Monitor,
    last_rounds: u32,
    /// Whether there is a config, and so a router.
    routes: bool,
    tunnels: Option<&'static Tunnels>,
    /// Which of the two places those are in.
    tunnels_place: usize,
    configured: Configured,
    macs: [[u8; 6]; DEVICES],
    tunnels_polled: u64,
    census: &'static mut Census,
    /// The next time to tell who is blocked.
    announce_at: u64,
    /// Microseconds that this core has slept, and those in which it has helped the other.
    slept_us: u64,
    helped_us: u64,
    /// The last address of the WAN, and how often it was not the same as before.
    address: Option<Ipv4Addr>,
    addresses: u64,
}

/// Notices an interrupt line that stays on although there is nothing to do.
struct Monitor {
    interrupted: bool,
    idle: u32,
    until: u64,
}

impl Monitor {
    const fn new() -> Self {
        Self {
            interrupted: false,
            idle: 0,
            until: 0,
        }
    }

    /// Call after each poll. True once, when it finds the line stuck.
    fn is_stuck(&mut self, busy: bool, most: u32) -> bool {
        if !core::mem::take(&mut self.interrupted) || busy {
            return false;
        }
        let now = platform::now_us();
        if now >= self.until {
            (self.idle, self.until) = (0, now + 100_000);
        }
        self.idle += 1;
        let stuck = self.idle == most;
        if stuck {
            crate::warn!("network interrupt is stuck, polling instead");
        }
        stuck
    }
}

/// What a queue may still send, as the time its frames take at its rate.
#[derive(Clone, Copy)]
struct Allowance {
    /// When all credit will have been earned back.
    full_at: u64,
}

impl Allowance {
    /// Take one frame's worth, or return when there will be one.
    fn take(&mut self, per_second: u32, now: u64) -> Result<(), u64> {
        let cost = (1_000_000 / u64::from(per_second)).max(1);
        let full_at = self.full_at.max(now) + cost;
        if full_at > now + BURST * cost {
            return Err(full_at - BURST * cost);
        }
        self.full_at = full_at;
        Ok(())
    }
}

impl Host {
    /// Find the devices and start the second core.
    ///
    /// # Safety
    /// Must be called once, on the first core, with the final page tables.
    pub unsafe fn start(settings: Option<&Settings>, blocks: &Blocks) -> Self {
        // SAFETY: called once.
        let (to_host, from_host, census) = unsafe {
            POOL.fill();
            (TO_HOST.take(), FROM_HOST.take(), CENSUS.take())
        };
        let (to_host, from_forwarder) = to_host.split();
        let (to_forwarder, from_host) = from_host.split();
        let mut devices = [const { None }; DEVICES];
        let mut irqs = [None; DEVICES];
        for (i, (slot, irq)) in devices.iter_mut().zip(&mut irqs).enumerate() {
            // SAFETY: each device is set up once.
            if let Some((device, line)) = unsafe { platform::net_device(i) } {
                match line {
                    Some(line) => crate::log!("net{i}: ready, interrupt {line}"),
                    None => crate::log!("net{i}: ready, polled"),
                }
                *slot = Some(device);
                *irq = line;
            }
        }
        let polled = devices
            .iter()
            .zip(&irqs)
            .any(|(d, i)| d.is_some() && i.is_none());

        let macs = devices
            .each_ref()
            .map(|d| d.as_ref().map_or([0; 6], NetDev::mac));
        let tunnel = settings.and_then(|s| s.tunnel.as_ref());
        // SAFETY: called once, so there are no others yet.
        let tunnels = tunnel.and_then(|t| unsafe { path::make_tunnels(t, 0) });
        // SAFETY: called once.
        let mut router = settings.and_then(|s| unsafe { path::make(s, macs, tunnels, &HOSTS) });
        // Before the first frame.
        if let Some(router) = &mut router {
            router.set_blocked(&blocks.macs());
        }
        let routes = router.is_some();
        let helper = router.as_ref().map(|r| r.helper());
        if let Some(settings) = settings {
            SETTINGS.lock().clone_from(settings);
        }
        let mut ports = Ports {
            devices,
            links: [false; DEVICES],
            to_host,
            delivered: false,
            configured: Configured::new(settings),
            refused: [0; DEVICES],
        };
        if let Some(router) = &router {
            ports.set_groups(router);
        }
        *HANDOVER.lock() = Some(Forwarder {
            ports,
            router,
            router_due: if settings.is_some() { 0 } else { u64::MAX },
            next_link_check: 0,
            polled,
            irqs,
            monitor: Monitor::new(),
            from_host,
            polled_at: platform::now_us(),
            was_busy: true,
            idle_us: 0,
            next_count: 0,
            lists: 0,
        });
        // SAFETY: the entry point and its stack are reserved for that core.
        unsafe { platform::start_second_core() };
        let deadline = platform::now_us() + 100_000;
        while ROUNDS.load(Ordering::Acquire) == 0 && platform::now_us() < deadline {
            cpu::relax();
        }
        // Whoever takes the forwarder out runs it, so this cannot go wrong if
        // the second core shows up at the last moment.
        let local = HANDOVER.lock().take();
        let core = usize::from(local.is_none());
        crate::log!("packets are handled by core {core}");
        for &irq in irqs.iter().flatten() {
            GIC.enable(irq, core);
        }
        Self {
            to_forwarder,
            from_forwarder,
            polled: polled && local.is_some(),
            helper: helper.filter(|_| local.is_none()),
            local,
            irqs,
            next_poll: Some(0),
            allowances: [Allowance { full_at: 0 }; QUEUES.len()],
            monitor: Monitor::new(),
            last_rounds: 0,
            routes,
            tunnels,
            tunnels_place: 0,
            configured: Configured::new(settings),
            macs,
            tunnels_polled: 0,
            census,
            announce_at: 0,
            slept_us: 0,
            helped_us: 0,
            address: None,
            addresses: 0,
        }
    }

    /// Whether this is one of the router's own.
    pub fn is_own(&self, mac: hosts::Mac) -> bool {
        self.macs.contains(&mac)
    }

    /// Other hosts are blocked from now on.
    pub fn set_blocked(&mut self, blocks: &Blocks) {
        *BLOCKED.lock() = Some(blocks.macs());
        self.announce_at = 0;
        self.tell_forwarder();
    }

    /// The forwarder has to look at them.
    pub fn lists_changed(&mut self) {
        self.tell_forwarder();
    }

    /// Who has a lease comes first if there are too many hosts.
    pub fn set_leases(&mut self, all: impl Iterator<Item = hosts::Mac>) {
        self.census.set_leases(all);
    }

    pub fn host(&self, n: usize) -> Option<hosts::Report> {
        self.census.report(n)
    }

    /// Once a second.
    pub fn look_after_hosts(
        &mut self,
        now: u64,
        blocks: &Blocks,
        queues: &mut [Queue; QUEUES.len()],
    ) {
        self.census.update(&HOSTS, now / 1000);
        if now < self.announce_at {
            return;
        }
        self.announce_at = now + ANNOUNCE_US;
        for (queue, spec) in queues.iter_mut().zip(QUEUES) {
            // If the service does not read it, it does not run either.
            if matches!(spec.net, Some(Net::Blocked)) && !queue.is_full() {
                let _ = queue.push(blocks.macs().as_flattened());
            }
        }
    }

    /// Nothing is left to do before the next interrupt. Until then, encrypt and
    /// decrypt for the other core, or sleep. One packet takes about 11 us, and
    /// an interrupt has to wait that long at most.
    ///
    /// `now` is the time. It is read again only after sleep or work, so that a packet
    /// that wakes us does not wait for that more than once.
    pub fn idle(&mut self, now: u64) {
        let Some(helper) = &self.helper else {
            cpu::wait_for_interrupt();
            self.slept_us += platform::now_us() - now;
            return;
        };
        let (mut last, mut helped) = (now, false);
        while !cpu::interrupt_pending() {
            #[cfg(feature = "dev")]
            if HANG_IN_JOB.load(Ordering::Relaxed) && helper.abandon() {
                loop {
                    cpu::relax();
                }
            }
            if helper.help() {
                helped = true;
                continue;
            }
            // Either we see the new packets, or the other core sees that we sleep
            // and wakes us.
            HELPER_SLEEPS.store(true, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            if helper.waiting() == 0 {
                if core::mem::take(&mut helped) {
                    let now = platform::now_us();
                    self.helped_us += now - last;
                    last = now;
                }
                cpu::wait_for_interrupt();
                let now = platform::now_us();
                self.slept_us += now - last;
                last = now;
            }
            HELPER_SLEEPS.store(false, Ordering::Relaxed);
        }
        if helped {
            self.helped_us += platform::now_us() - last;
        }
    }

    /// An interrupt other than the timer: look for frames right away.
    pub fn interrupt(&mut self, irq: u32) {
        // Off until a poll finds nothing, so that a flood of frames cannot turn
        // into a flood of interrupts. The first 16 come from other cores.
        if irq >= 16 {
            GIC.disable(irq);
            self.monitor.interrupted = true;
        }
        self.next_poll = Some(0);
    }

    /// Move frames in both directions. Returns when to call this again.
    pub fn poll(&mut self, now: u64, queues: &mut [Queue; QUEUES.len()]) -> u64 {
        let send_again = self.send(queues, now);
        let due = |local: &Option<Forwarder>| local.as_ref().map_or(u64::MAX, Forwarder::deadline);
        if self.next_poll.is_some_and(|at| at <= now) || due(&self.local) <= now {
            HOST_POLLS.store(true, Ordering::Relaxed);
            let mut busy = self.local.as_mut().is_some_and(Forwarder::poll);
            for _ in 0..BATCH {
                let Some((q, frame)) = self.from_forwarder.pop() else {
                    break;
                };
                busy = true;
                UNDERWAY[q].fetch_sub(1, Ordering::Relaxed);
                // When the queue is full, the frame is dropped and counted.
                let _ = queues[q].push(&frame);
            }
            // With one core, packets could take all of it. Leave some to the
            // services, counting from now since this may have taken long.
            let end = platform::now_us();
            self.next_poll = Some(end + POLL_US.max((end - now) / 4));
            // If the interrupt brought nothing, its line may be stuck. It stays off until
            // the next poll, or services would hardly run until that is certain.
            let in_vain = self.monitor.interrupted && !busy;
            self.polled |= self.monitor.is_stuck(busy, MAX_IDLE_FIRST_CORE);
            if !busy && !self.polled && !in_vain {
                HOST_POLLS.store(false, Ordering::Relaxed);
                fence(Ordering::SeqCst);
                if self.from_forwarder.is_empty() {
                    self.next_poll = None;
                    if self.local.is_some() {
                        self.irqs.iter().flatten().for_each(|&i| GIC.enable(i, 0));
                    }
                }
            }
        }
        let tunnels = self.poll_tunnels(now, queues);
        self.next_poll
            .unwrap_or(u64::MAX)
            .min(due(&self.local))
            .min(send_again)
            .min(tunnels)
    }

    /// Run the timers of the tunnels if it is time. Returns when to come back.
    fn poll_tunnels(&mut self, now: u64, queues: &mut [Queue; QUEUES.len()]) -> u64 {
        let Some(tunnels) = self.tunnels else {
            return u64::MAX;
        };
        let wait = match TUNNEL_WANTED.load(Ordering::Relaxed) {
            true => TUNNEL_SOON_US,
            false => TUNNEL_US,
        };
        if now < self.tunnels_polled + wait {
            return self.tunnels_polled + wait;
        }
        self.tunnels_polled = now;
        TUNNEL_WANTED.store(false, Ordering::Relaxed);
        for peer in 0..PEERS as u8 {
            let due = tunnels.poll(now / 1000, peer);
            if due.keepalive {
                self.send_keepalive(tunnels, peer, now / 1000);
            }
            if let (Some(report), Some(q)) = (due.report, REPORTS) {
                // They are repeated while they matter. So it is nothing to complain about if
                // the queue is full, as it soon is when the service starts again.
                if !queues[q].is_full() {
                    let _ = queues[q].push(&report.encode());
                }
            }
        }
        now + TUNNEL_US
    }

    fn send_keepalive(&mut self, tunnels: &Tunnels, peer: u8, now: u64) {
        let Some(mut message) = POOL.alloc(0) else {
            return;
        };
        if message.set_len(tunnels.sealed_len(0)).is_some()
            && let Ok(sealed) = tunnels.seal(now, peer, &mut message, 0)
            && message.set_len(sealed.len).is_some()
        {
            // If the ring is full, there is traffic, and no need for this.
            let _ = self.to_forwarder.push(Outgoing::Sealed(message, sealed.to));
            self.wake_forwarder();
        }
    }

    fn wake_forwarder(&mut self) {
        match &self.local {
            Some(_) => self.next_poll = Some(0),
            None => GIC.wake(1),
        }
    }

    /// Change the router's WAN address.
    pub fn set_lease(&mut self, lease: Option<abi::Lease>) -> Result<(), Error> {
        if !self.routes {
            return Err(Error::Unavailable);
        }
        let lease = lease.map(|l| Lease {
            address: l.address,
            prefix: l.prefix,
            gateway: l.gateway,
        });
        if lease.is_some_and(|l| !SETTINGS.lock().allows(&l)) {
            return Err(Error::Refused);
        }
        *LEASE.lock() = lease;
        if let Some(lease) = lease
            && self.address.replace(lease.address) != Some(lease.address)
        {
            self.addresses += 1;
        }
        self.tell_forwarder();
        Ok(())
    }

    /// Change what the router has from the provider for IPv6.
    pub fn set_uplink(&mut self, uplink: abi::Uplink) -> Result<(), Error> {
        if !self.routes {
            return Err(Error::Unavailable);
        }
        if !uplink6(&uplink).is_valid() {
            return Err(Error::Refused);
        }
        *UPLINK.lock() = uplink;
        self.tell_forwarder();
        Ok(())
    }

    /// Have the router use other settings, and wait until it does. After an
    /// error, parts of them may be in place. With `keep_tunnels`, those stay
    /// with their sessions.
    pub fn configure(&mut self, settings: &Settings, keep_tunnels: bool) -> Result<(), Error> {
        if !self.routes {
            return Err(Error::Unavailable);
        }
        if LEASE.lock().is_some_and(|l| !settings.allows(&l)) {
            crate::warn!("config: a network overlaps with that of the WAN");
            return Err(Error::Refused);
        }
        let place = 1 - self.tunnels_place;
        let tunnels = match &settings.tunnel {
            Some(_) if keep_tunnels => self.tunnels,
            // SAFETY: nobody uses the other place. Tunnels that were in use there
            // have been replaced, and the forwarder takes none when it fails.
            Some(t) => unsafe { path::make_tunnels(t, place) },
            None => None,
        };
        if settings.tunnel.is_some() && tunnels.is_none() {
            return Err(Error::Refused);
        }
        SETTINGS.lock().clone_from(settings);
        *NEW_TUNNELS.lock() = tunnels;
        CHANGE.store(CHANGE_WANTED, Ordering::Release);
        self.tell_forwarder();
        let deadline = platform::now_us() + CHANGE_US;
        while CHANGE.load(Ordering::Acquire) == CHANGE_WANTED {
            // It may still take the new tunnels, so there is no way back. After
            // a restart the stored config runs.
            assert!(platform::now_us() < deadline, "the forwarder is stuck");
            match &mut self.local {
                Some(forwarder) => _ = forwarder.poll(),
                None => cpu::relax(),
            }
        }
        if CHANGE.load(Ordering::Acquire) != CHANGE_DONE {
            return Err(Error::Refused);
        }
        self.configured = Configured::new(Some(settings));
        if !keep_tunnels {
            if core::mem::replace(&mut self.tunnels, tunnels).is_some() {
                // SAFETY: neither core refers to them any more.
                unsafe { path::drop_tunnels(self.tunnels_place) };
            }
            self.tunnels_place = place;
        }
        Ok(())
    }

    /// Whether the WAN link has come up or gone down since the last call.
    pub fn wan_link_changed(&self) -> bool {
        WAN_LINK_NEWS.swap(false, Ordering::Acquire)
    }

    /// Random numbers are available now.
    pub fn randomness_ready(&mut self) {
        *FIREWALL_KEY.lock() = path::firewall_key();
        self.tell_forwarder();
    }

    fn tell_forwarder(&mut self) {
        NEWS.store(true, Ordering::Release);
        self.wake_forwarder();
    }

    /// Carry out a command from the tunnel service, before returning to it.
    pub fn tunnel_command(&mut self, now: u64, bytes: &[u8]) -> Result<(), Error> {
        let tunnels = self.tunnels.ok_or(Error::Unavailable)?;
        // The command erases its keys when dropped, and is not copied.
        let bytes = bytes.try_into().map_err(|_| Error::Refused)?;
        let command = wg::Command::decode(bytes).ok_or(Error::Refused)?;
        tunnels
            .apply(now / 1000, &command)
            .map_err(|_| Error::Refused)?;
        // A new session needs a keepalive, and packets may be waiting for it.
        self.tunnels_polled = 0;
        self.tell_forwarder();
        Ok(())
    }

    pub fn tunnel_report(&self, now: u64, peer: u32) -> Option<[u8; wg::REPORT_LEN]> {
        let peer = u8::try_from(peer).ok()?;
        Some(self.tunnels?.report(now / 1000, peer)?.encode())
    }

    pub fn status(&self) -> abi::Network {
        let [wan_mac, lan_mac] = self.macs;
        let [wan_link, lan_link] = LINKS.each_ref().map(|l| l.load(Ordering::Relaxed));
        abi::Network {
            wan_link,
            lan_link,
            lease: LEASE.lock().map(|l| abi::Lease {
                address: l.address,
                prefix: l.prefix,
                gateway: l.gateway,
            }),
            wan_mac,
            lan_mac,
            speeds: SPEEDS.each_ref().map(|s| s.load(Ordering::Relaxed)),
            wants_uplink: SETTINGS.lock().ipv6.as_ref().is_some_and(|v6| v6.internet),
            uplink: *UPLINK.lock(),
        }
    }

    /// The values for [`abi::COUNTERS`]. Those about the disk come from the caller.
    pub fn counters(&self, disk: [u32; 4]) -> [u64; abi::COUNTERS.len()] {
        // Without a second core, its work is part of this one's.
        let idle = match self.local {
            Some(_) => 0,
            None => IDLE.load(Ordering::Relaxed),
        };
        let cores = [self.slept_us, self.helped_us, idle];
        core::array::from_fn(|i| match i {
            0 => FLOWS.load(Ordering::Relaxed).into(),
            1 => POOL.available() as u64,
            2..CORES => DROPS[i - 2].load(Ordering::Relaxed),
            CORES..DISK => cores[i - CORES],
            DISK..ADDRESSES => disk[i - DISK].into(),
            ADDRESSES => self.addresses,
            PORTS..OTHERS => TRAFFIC.as_flattened()[i - PORTS].load(Ordering::Relaxed),
            _ => REFUSED[i - OTHERS].load(Ordering::Relaxed),
        })
    }

    /// Pass frames from services on to the devices, one from each queue in
    /// turn. Returns when to try again with those that had to stay behind.
    fn send(&mut self, queues: &mut [Queue; QUEUES.len()], now: u64) -> u64 {
        let mut sent = false;
        let mut blocked = false;
        let mut again = u64::MAX;
        for _ in 0..BATCH {
            let mut any = false;
            let allowances = &mut self.allowances;
            for ((queue, spec), allowance) in queues.iter_mut().zip(QUEUES).zip(allowances) {
                let Some(net) = spec.net else { continue };
                let (Net::To { per_second, .. } | Net::Send { per_second, .. }) = net else {
                    continue;
                };
                let Some(message) = queue.front() else {
                    continue;
                };
                let valid = match net {
                    Net::Send { from, .. } => is_from(message, from, &self.configured),
                    _ => message.len() >= MIN_FRAME,
                };
                if !valid {
                    queue.pop();
                    any = true;
                    continue;
                }
                if let Err(at) = allowance.take(per_second, now) {
                    again = again.min(at);
                    continue;
                }
                let Some(mut frame) = POOL.alloc(0) else {
                    blocked = true;
                    break;
                };
                if frame.set_len(message.len()).is_some() {
                    frame.copy_from_slice(message);
                    let outgoing = match net {
                        Net::To { dev, .. } => Outgoing::Frame(dev, frame),
                        Net::Send { to, .. } => Outgoing::Packet(frame, to),
                        _ => break,
                    };
                    if self.to_forwarder.push(outgoing).is_err() {
                        blocked = true;
                        break;
                    }
                }
                queue.pop();
                any = true;
            }
            sent |= any;
            if !any || blocked {
                break;
            }
        }
        if sent {
            self.wake_forwarder();
        }
        if blocked { now + POLL_US } else { again }
    }

    /// Whether the second core has made progress since the last call. Also
    /// makes sure that it will have something to do before the next.
    pub fn is_alive(&mut self) -> bool {
        if self.local.is_some() {
            return true;
        }
        let rounds = ROUNDS.load(Ordering::Relaxed);
        let alive = rounds != self.last_rounds;
        self.last_rounds = rounds;
        GIC.wake(1);
        alive
    }
}
