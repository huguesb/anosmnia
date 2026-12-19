//! Moves frames between network devices and the queues of services.
//!
//! A `Forwarder` owns the devices. It runs on the second core if that started,
//! else as part of the first core's event loop. A `Host` is the first core's
//! end. The two exchange packet buffers through a pair of queues.

use crate::platform::{self, GIC, NetDevice};
use crate::queue::Queue;
use crate::services::{Net, QUEUES};
use crate::sync::{Lock, Once};
use arch_armv7::cpu;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering, fence};
use hal::{Buf, Consumer, MIN_FRAME, NetDev, Pool, PoolMemory, Producer, Spsc};

pub const DEVICES: usize = 2;
/// Fills the receive rings of both devices four times over. Four times their
/// total size is also what link.ld aligns them to: 8 MiB.
pub const BUFFERS: usize = 4096;
/// Buffers that received frames cannot use up, so that sending still works.
pub const RESERVE: usize = 64;
const BATCH: usize = 32;
/// While frames keep coming, the first core looks for them at this interval
/// instead of being interrupted for each.
const POLL_US: u64 = 250;
const LINK_CHECK_US: u64 = 200_000;

/// Transmit slots of a device that services leave free for forwarded traffic.
const FORWARD_SLOTS: usize = 32;
/// Frames a service may send at once after a pause.
const BURST: u64 = 32;
/// With this many interrupts within 100 ms that bring no work, the line is taken
/// to be stuck, and the devices are polled instead.
const MAX_IDLE_INTERRUPTS: u32 = 1000;

const RING: usize = 256;
/// A frame, with the number of the device it goes to or the queue it is for.
type Item = (usize, Buf);
type Ring = Spsc<Item, RING>;

/// The place of each queue's share of the ring to the first core, so that a
/// flood for one service cannot push out frames for another.
const SHARE: usize = {
    let (mut n, mut i) = (0, 0);
    while i < QUEUES.len() {
        n += matches!(QUEUES[i].net, Some(Net::From { .. })) as usize;
        i += 1;
    }
    match RING.checked_div(n) {
        Some(share) => share,
        None => RING,
    }
};
/// Frames in the ring to the first core, by queue.
static UNDERWAY: [AtomicUsize; QUEUES.len()] = [const { AtomicUsize::new(0) }; QUEUES.len()];

// Even if every place that can hold buffers is full, there are some to receive
// with. No service or idle link can use them all.
const _: () = assert!(DEVICES * (512 + 512) + 2 * RING + RESERVE + 1024 <= BUFFERS);

#[unsafe(link_section = ".dma.pool")]
static MEMORY: PoolMemory<BUFFERS> = PoolMemory::new();
// SAFETY: this is the only pool using this memory.
pub static POOL: Pool<BUFFERS> = unsafe { Pool::new(&MEMORY) };
static TO_HOST: Once<Ring> = Once::new(Spsc::new());
static FROM_HOST: Once<Ring> = Once::new(Spsc::new());

/// Where the second core picks up its work.
static HANDOVER: Lock<Option<Forwarder>> = Lock::new(None);
/// Set while the first core polls and needs no interrupt.
static HOST_POLLS: AtomicBool = AtomicBool::new(false);
/// Counts rounds of the second core.
static ROUNDS: AtomicU32 = AtomicU32::new(0);

/// Address and size of the packet buffers.
#[cfg(feature = "omnia")]
pub fn pool_memory() -> (usize, usize) {
    ((&raw const MEMORY).addr(), size_of::<PoolMemory<BUFFERS>>())
}

/// Take a buffer for a received frame.
#[cfg(feature = "virt")]
pub fn receive_buffer() -> Option<Buf> {
    POOL.alloc(RESERVE)
}

pub struct Forwarder {
    devices: [Option<NetDevice>; DEVICES],
    links: [bool; DEVICES],
    next_link_check: u64,
    /// Some device has no interrupt, so somebody has to keep looking.
    polled: bool,
    irqs: [Option<u32>; DEVICES],
    monitor: Monitor,
    to_host: Producer<'static, Item, RING>,
    from_host: Consumer<'static, Item, RING>,
}

impl Forwarder {
    /// Handle up to a batch of frames per direction and device. Returns whether
    /// there was anything to do.
    fn poll(&mut self) -> bool {
        let mut busy = false;
        let mut delivered = false;
        self.check_links();
        #[cfg(feature = "selftest")]
        crate::selftest::break_device(&mut self.devices);
        for (i, device) in self.devices.iter_mut().enumerate() {
            let Some(device) = device else { continue };
            device.ack_interrupt();
            let received = device.receive(BATCH, |frame| {
                if let Some(q) = receiver(i, &frame)
                    && UNDERWAY[q].load(Ordering::Relaxed) < SHARE
                {
                    UNDERWAY[q].fetch_add(1, Ordering::Relaxed);
                    // Cannot be full, since the shares add up to its size.
                    delivered |= self.to_host.push((q, frame)).is_ok();
                }
            });
            busy |= received > 0;
        }
        for _ in 0..BATCH {
            let Some((i, frame)) = self.from_host.pop() else {
                break;
            };
            busy = true;
            // While the link is down or the device busy, the frame is dropped.
            if let Some(Some(device)) = self.devices.get_mut(i)
                && self.links[i]
                && device.transmit_room() > FORWARD_SLOTS
            {
                let _ = device.transmit(frame);
            }
        }
        self.devices.iter_mut().flatten().for_each(NetDev::flush);
        if delivered {
            fence(Ordering::SeqCst);
            if !HOST_POLLS.load(Ordering::Relaxed) {
                GIC.wake(0);
            }
        }
        busy
    }
}

impl Forwarder {
    /// Handle interrupts on the second core. Each device's line stays off until
    /// a poll finds nothing to do, so this ends even if one is stuck.
    fn interrupts(&mut self) {
        while let Some(taken) = GIC.take() {
            if self.irqs.contains(&Some(taken.irq())) {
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
        }
        !self.polled
    }

    fn check_links(&mut self) {
        let now = platform::now_us();
        if now < self.next_link_check {
            return;
        }
        self.next_link_check = now + LINK_CHECK_US;
        for (i, device) in self.devices.iter_mut().enumerate() {
            let up = device.as_mut().is_some_and(NetDev::link_up);
            if core::mem::replace(&mut self.links[i], up) != up {
                crate::log!("net{i}: link {}", if up { "up" } else { "down" });
            }
        }
    }
}

/// The queue for a frame from `device`: the first with a matching filter.
fn receiver(device: usize, frame: &[u8]) -> Option<usize> {
    QUEUES.iter().position(|q| match q.net {
        Some(Net::From { dev, filter }) => dev == device && filter.matches(frame),
        _ => false,
    })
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
    ROUNDS.store(1, Ordering::Release);
    loop {
        forwarder.interrupts();
        ROUNDS.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "selftest")]
        crate::selftest::run_second_core();
        let busy = forwarder.poll();
        forwarder.polled |= forwarder.monitor.is_stuck(busy);
        if !busy && forwarder.idle() {
            cpu::wait_for_interrupt();
        }
    }
}

pub struct Host {
    to_forwarder: Producer<'static, Item, RING>,
    from_forwarder: Consumer<'static, Item, RING>,
    /// The devices, if this core has to run them itself.
    local: Option<Forwarder>,
    polled: bool,
    irqs: [Option<u32>; DEVICES],
    /// When to poll next. `None`: when interrupted.
    next_poll: Option<u64>,
    allowances: [Allowance; QUEUES.len()],
    monitor: Monitor,
    last_rounds: u32,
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
    fn is_stuck(&mut self, busy: bool) -> bool {
        if !core::mem::take(&mut self.interrupted) || busy {
            return false;
        }
        let now = platform::now_us();
        if now >= self.until {
            (self.idle, self.until) = (0, now + 100_000);
        }
        self.idle += 1;
        let stuck = self.idle == MAX_IDLE_INTERRUPTS;
        if stuck {
            crate::log!("network interrupt is stuck, polling instead");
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
    pub unsafe fn start() -> Self {
        // SAFETY: called once.
        let (to_host, from_host) = unsafe {
            POOL.fill();
            (TO_HOST.take(), FROM_HOST.take())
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

        *HANDOVER.lock() = Some(Forwarder {
            devices,
            links: [false; DEVICES],
            next_link_check: 0,
            polled,
            irqs,
            monitor: Monitor::new(),
            to_host,
            from_host,
        });
        // SAFETY: the entry point and its stack are reserved for that core.
        unsafe { platform::start_second_core() };
        let deadline = platform::now_us() + 100_000;
        while ROUNDS.load(Ordering::Acquire) == 0 && platform::now_us() < deadline {
            core::hint::spin_loop();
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
            local,
            irqs,
            next_poll: Some(0),
            allowances: [Allowance { full_at: 0 }; QUEUES.len()],
            monitor: Monitor::new(),
            last_rounds: 0,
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
        if let Some(at) = self.next_poll
            && at <= now
        {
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
            self.next_poll = Some(now + POLL_US);
            self.polled |= self.monitor.is_stuck(busy);
            if !busy && !self.polled {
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
        self.next_poll.unwrap_or(u64::MAX).min(send_again)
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
                let Some(Net::To { dev, per_second }) = spec.net else {
                    continue;
                };
                let Some(message) = queue.front() else {
                    continue;
                };
                if message.len() < MIN_FRAME {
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
                    if self.to_forwarder.push((dev, frame)).is_err() {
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
            match &mut self.local {
                Some(_) => self.next_poll = Some(0),
                None => GIC.wake(1),
            }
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
