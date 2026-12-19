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
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering, fence};
use hal::{Buf, Consumer, NetDev, Pool, PoolMemory, Producer, Spsc};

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

const RING: usize = 256;
/// A frame, with the number of the device it came from or goes to.
type Item = (usize, Buf);
type Ring = Spsc<Item, RING>;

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
        for (i, device) in self.devices.iter_mut().enumerate() {
            let Some(device) = device else { continue };
            device.ack_interrupt();
            let received = device.receive(BATCH, |frame| {
                if wanted(i, &frame) {
                    // When the queue is full, the frame is dropped.
                    delivered |= self.to_host.push((i, frame)).is_ok();
                }
            });
            busy |= received > 0;
        }
        for _ in 0..BATCH {
            let Some((i, frame)) = self.from_host.pop() else {
                break;
            };
            busy = true;
            if let Some(Some(device)) = self.devices.get_mut(i) {
                // When the device is saturated, the frame is dropped.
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

/// Whether some service receives this frame.
fn wanted(device: usize, frame: &[u8]) -> bool {
    receiver(device, frame).is_some()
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
        while let Some(taken) = GIC.take() {
            // Handled by the poll below, which every interrupt leads to.
            forwarder
                .devices
                .iter_mut()
                .flatten()
                .for_each(NetDev::ack_interrupt);
            GIC.end(taken);
        }
        ROUNDS.fetch_add(1, Ordering::Relaxed);
        #[cfg(feature = "selftest")]
        crate::selftest::run_second_core();
        if !forwarder.poll() && !forwarder.polled {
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
    last_rounds: u32,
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
            last_rounds: 0,
        }
    }

    /// An interrupt other than the timer: look for frames right away.
    pub fn interrupt(&mut self, irq: u32) {
        if self.irqs.contains(&Some(irq)) {
            // Off until a poll finds nothing, so that a flood of frames cannot
            // turn into a flood of interrupts.
            GIC.disable(irq);
        }
        self.next_poll = Some(0);
    }

    /// Move frames in both directions. Returns when to call this again.
    pub fn poll(&mut self, now: u64, queues: &mut [Queue; QUEUES.len()]) -> u64 {
        let blocked = self.send(queues);
        if let Some(at) = self.next_poll
            && at <= now
        {
            HOST_POLLS.store(true, Ordering::Relaxed);
            let mut busy = self.local.as_mut().is_some_and(Forwarder::poll);
            for _ in 0..BATCH {
                let Some((device, frame)) = self.from_forwarder.pop() else {
                    break;
                };
                busy = true;
                if let Some(q) = receiver(device, &frame) {
                    // When the queue is full, the frame is dropped and counted.
                    let _ = queues[q].push(&frame);
                }
            }
            self.next_poll = Some(now + POLL_US);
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
        match self.next_poll {
            Some(at) => at,
            None if blocked => now + POLL_US,
            None => u64::MAX,
        }
    }

    /// Pass frames from services on to the devices, one from each queue in
    /// turn. Returns whether some had to stay behind.
    fn send(&mut self, queues: &mut [Queue; QUEUES.len()]) -> bool {
        let mut sent = false;
        let mut blocked = false;
        for _ in 0..BATCH {
            let mut any = false;
            for (queue, spec) in queues.iter_mut().zip(QUEUES) {
                let Some(Net::To { dev }) = spec.net else {
                    continue;
                };
                let Some(message) = queue.front() else {
                    continue;
                };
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
        blocked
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
