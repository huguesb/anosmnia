//! WAN and LAN: two devices for the kernel, but one link to one switch.

use super::{CLOCKS, ETHERNET, INFRACFG, NETWORK_SYSTEM, PINS, PLLS, POWER, SERDES, now_us};
use crate::mem::phys;
use crate::net::{BUFFERS, POOL, RESERVE, pool_memory};
use crate::sync::{Lock, Once};
use core::mem::MaybeUninit;
use hal::{Buf, NetDev, Traffic};
use heapless::Deque;
use plat_mt7622::eth::{Bases, Ethernet, RX_RING, Rings};
use plat_mt7622::mdio::Mdio;
use plat_mt7622::power;
use plat_mt7622::switch::{LAN_PORTS, Switch, WAN_PORT};

/// Frames of each side that wait for the kernel. All that has come in is sorted into these at
/// every look, as the controller has only one ring and drops frames of both sides when that is
/// full. It takes far less time to drop a frame than to route one, so a flood from the internet
/// fills its own queue and no more.
const WAITING: usize = 256;
/// If those on the flash cannot be read. The second bit says that nobody has assigned them.
const MADE_UP: [[u8; 6]; 2] = [[2, 0xe8, 0x45, 0, 0, 1], [2, 0xe8, 0x45, 0, 0, 2]];
const WAN: usize = 0;
const LAN: usize = 1;

static RINGS: Rings = Rings::new();
/// A place for the driver, which is too large for a stack.
static PLACE: Once<MaybeUninit<Ethernet<BUFFERS>>> = Once::new(MaybeUninit::uninit());
/// Used by one core, so nobody waits.
static SHARED: Lock<Option<Shared>> = Lock::new(None);

struct Shared {
    macs: [[u8; 6]; 2],
    ethernet: &'static mut Ethernet<BUFFERS>,
    mdio: Mdio,
    switch: Switch,
    waiting: [Deque<Buf, WAITING>; 2],
    received: [Traffic; 2],
    sent: [Traffic; 2],
}

impl Shared {
    /// Empties the ring.
    fn sort(&mut self) {
        let Self {
            macs,
            ethernet,
            waiting,
            received,
            ..
        } = self;
        let mut rooms = [0, 1].map(|n: usize| WAITING - waiting[n].len());
        let mut dropped = [0; 2];
        ethernet.receive(
            RX_RING,
            |port, frame| {
                let Some(index) = device_of(macs, port, frame) else {
                    return false;
                };
                if rooms[index] == 0 {
                    dropped[index] += 1;
                    return false;
                }
                rooms[index] -= 1;
                true
            },
            |port, frame| {
                let Some(index) = device_of(macs, port, &frame) else {
                    return;
                };
                let len = frame.len() as u64;
                // There is room, as was seen before.
                if waiting[index].push_back(frame).is_ok() {
                    received[index].frames += 1;
                    received[index].bytes += len;
                }
            },
        );
        for (counts, dropped) in received.iter_mut().zip(dropped) {
            counts.dropped += dropped;
        }
    }
}

pub struct NetDevice {
    index: usize,
    mac: [u8; 6],
    speeds: [u16; LAN_PORTS as usize],
    /// The socket whose link is looked at next.
    next: u8,
}

/// The WAN (0) or the LAN (1). They have no interrupt here: they are polled.
///
/// # Safety
/// Must be called at most once per device, on the first core, with the final page tables.
pub unsafe fn net_device(index: usize) -> Option<(NetDevice, Option<u32>)> {
    let mut shared = SHARED.lock();
    if index == WAN {
        // SAFETY: passed on.
        *shared = unsafe { start() };
    }
    let device = NetDevice {
        index,
        mac: shared.as_ref()?.macs[index],
        speeds: [0; _],
        next: 0,
    };
    Some((device, None))
}

/// # Safety
/// Must be called once, on the first core, with the final page tables.
unsafe fn start() -> Option<Shared> {
    let macs = super::flash::addresses().unwrap_or(MADE_UP);
    let places = power::Places {
        clocks: CLOCKS,
        plls: PLLS,
        power: POWER,
        bus: INFRACFG,
        pins: PINS,
        system: NETWORK_SYSTEM,
    };
    // SAFETY: the registers are part of DEVICES, and only this uses them.
    if let Err(e) = unsafe { power::on(places, now_us) } {
        crate::warn!("net: no power: {e:?}");
        return None;
    }
    let (memory, _) = pool_memory();
    let bases = Bases {
        system: NETWORK_SYSTEM,
        ethernet: ETHERNET,
        serdes: SERDES,
    };
    // SAFETY: the registers are part of DEVICES. All memory of the kernel is mapped at one
    // distance, cached and shareable. This runs once.
    let ethernet =
        unsafe { Ethernet::new(bases, &RINGS, &POOL, RESERVE, memory - phys(memory), now_us) };
    let ethernet = ethernet.inspect_err(|e| crate::warn!("net: {e:?}")).ok()?;
    // SAFETY: this runs once.
    let ethernet = unsafe { PLACE.take() }.write(ethernet);
    // SAFETY: as above.
    let mut mdio = unsafe { Mdio::new(ETHERNET, now_us) };
    let switch = Switch::new(&mut mdio, macs)
        .inspect_err(|e| crate::warn!("net: switch: {e:?}"))
        .ok()?;
    match ethernet.connect(now_us) {
        Some(1) => {}
        Some(n) => crate::log!("net: the switch was heard after {n} tries"),
        None => crate::warn!("net: THE SWITCH IS NOT HEARD"),
    }
    ethernet.set_link(true);
    Some(Shared {
        macs,
        ethernet,
        mdio,
        switch,
        waiting: [const { Deque::new() }; 2],
        received: [Traffic::default(); 2],
        sent: [Traffic::default(); 2],
    })
}

/// Which device a frame is for. The switch passes on more than what is for us: what it sends
/// everywhere, as it does not know the destination yet.
fn device_of(macs: &[[u8; 6]; 2], port: u8, frame: &[u8]) -> Option<usize> {
    let index = match port {
        0..LAN_PORTS => LAN,
        WAN_PORT => WAN,
        _ => return None,
    };
    let to = frame.first_chunk::<6>()?;
    (to[0] & 1 != 0 || *to == macs[index]).then_some(index)
}

impl NetDev for NetDevice {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }

    fn link_up(&mut self) -> bool {
        let mut shared = SHARED.lock();
        let Some(Shared {
            mdio,
            switch,
            ethernet,
            ..
        }) = &mut *shared
        else {
            return false;
        };
        if self.index == WAN {
            self.speeds[0] = switch.speed(mdio, WAN_PORT).unwrap_or(0);
            return self.speeds[0] != 0;
        }
        // One per call: each takes about 0.1 ms, and packets wait.
        self.speeds[usize::from(self.next)] = switch.speed(mdio, self.next).unwrap_or(0);
        self.next = (self.next + 1) % LAN_PORTS;
        // That to the switch, which both sides need.
        let linked = ethernet.is_linked();
        if !linked {
            ethernet.restart_link(now_us);
        }
        linked
    }

    fn speeds(&self) -> impl Iterator<Item = u16> {
        let count = if self.index == WAN {
            1
        } else {
            self.speeds.len()
        };
        self.speeds.iter().copied().take(count)
    }

    fn traffic(&mut self) -> [Traffic; 2] {
        let shared = SHARED.lock();
        shared.as_ref().map_or_else(Default::default, |s| {
            [s.received[self.index], s.sent[self.index]]
        })
    }

    /// The switch passes on all of them.
    fn set_groups(&mut self, _: impl IntoIterator<Item = [u8; 6]>) {}

    fn receive(&mut self, budget: usize, sink: impl FnMut(Buf)) -> usize {
        let mut shared = SHARED.lock();
        let Some(shared) = &mut *shared else { return 0 };
        shared.sort();
        let waiting = &mut shared.waiting[self.index];
        let count = waiting.len().min(budget);
        (0..count)
            .filter_map(|_| waiting.pop_front())
            .for_each(sink);
        count
    }

    fn transmit_room(&mut self) -> usize {
        let mut shared = SHARED.lock();
        shared.as_mut().map_or(0, |s| s.ethernet.transmit_room())
    }

    fn transmit(&mut self, frame: Buf) -> Result<(), Buf> {
        let mut shared = SHARED.lock();
        let Some(shared) = &mut *shared else {
            return Err(frame);
        };
        const ALL: u8 = (1 << LAN_PORTS) - 1;
        let to_group = frame.first().is_none_or(|b| b & 1 != 0);
        let ports = match (self.index, to_group) {
            (WAN, _) => 1 << WAN_PORT,
            (_, true) => ALL,
            // The switch knows where it is.
            _ => 0,
        };
        let len = frame.len() as u64;
        shared.ethernet.transmit(frame, ports)?;
        shared.sent[self.index].frames += 1;
        shared.sent[self.index].bytes += len;
        Ok(())
    }

    fn flush(&mut self) {
        if let Some(shared) = &mut *SHARED.lock() {
            shared.ethernet.flush();
        }
    }

    fn ack_interrupt(&mut self) {}
}
