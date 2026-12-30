//! The admin interface over HTTPS; crate `admin` describes it. The kernel passes on
//! connections from the LAN and the tunnels only.
#![no_std]
#![no_main]

mod gate;

use abi::{Env, PACKET_HEADER, Port};
use admin::{Connections, DIRECTIONS, HEAP, Restart, STRANGER_HEAP};
use common::lease::Lease;
use config::MAX_DOCUMENT;
use erase::{Erasing, Regions};
use gate::Gate;
use linked_list_allocator::LockedHeap;
use tls::HostKeys;
use zeroize::Zeroizing;

abi::entry!(main);

/// For the connections, with a part for each one that strangers cannot leave. If the rest is
/// ever full, this service starts again. Keys are in it, so it erases what is freed.
#[global_allocator]
static ALLOCATOR: Erasing<Regions<LockedHeap, CLIENTS>> = Erasing(Regions::new(
    LockedHeap::empty(),
    [const { LockedHeap::empty() }; CLIENTS],
));

/// For the table that the first use of P-384 fills.
struct OneThread;
critical_section::set_impl!(OneThread);

// SAFETY: this service has one thread and no signal handlers, so nothing can run between
// `acquire` and `release` that should not.
unsafe impl critical_section::Impl for OneThread {
    unsafe fn acquire() -> critical_section::RawRestoreState {}

    unsafe fn release(_: critical_section::RawRestoreState) {}
}

/// Each direction has queues of its own, so that a flood in one does not reach the
/// others: the LAN, the hub and the other site.
const SEGMENTS_IN: [Port; DIRECTIONS] = [Port(0), Port(1), Port(2)];
const SEGMENTS_OUT: [Port; DIRECTIONS] = [Port(3), Port(4), Port(5)];
const HUB: usize = 1;
const SITE: usize = 2;
/// From the DHCP service, which sends all of them when asked.
const LEASES: Port = Port(6);
const LEASES_WANTED: Port = Port(7);

/// Connections at one time. One address gets half of them at most.
const CLIENTS: usize = 8;
/// Segments taken per round, from each direction.
const BATCH: usize = 16;
/// The least room for the text of the log and of the numbers. Static data takes from it.
const TEXT: usize = 60 << 10;
/// Time for the last answer to arrive before a restart.
const REBOOT_MS: u64 = 500;

/// Sends in this direction, unless a connection has another.
struct Segments(usize);

impl tcp::Io for Segments {
    fn send(&mut self, packet: &[u8]) {
        let _ = abi::send(SEGMENTS_OUT[self.0], packet);
    }

    fn send_for(&mut self, direction: u8, packet: &[u8]) {
        let _ = abi::send(SEGMENTS_OUT[usize::from(direction)], packet);
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }
}

struct Admin {
    connections: Connections<CLIENTS>,
    gate: Gate,
}

fn main(env: Env) -> ! {
    let (heap, rest) = env.heap.split_at_mut(HEAP);
    ALLOCATOR.0.init(heap, STRANGER_HEAP, |heap, memory| {
        // SAFETY: nobody else has this memory, now or later, and this happens once.
        unsafe { heap.lock().init(memory.as_mut_ptr(), memory.len()) };
    });
    let (document, log) = rest.split_at_mut(MAX_DOCUMENT);
    assert!(
        log.len() >= TEXT,
        "the kernel gives this service too little memory"
    );
    let Some(gate) = Gate::new(document, log) else {
        common::idle("no config");
    };
    let mut admin = Admin::new(gate);
    let mut reboot_at: Option<u64> = None;
    let ports = SEGMENTS_IN.iter().fold(LEASES.mask(), |m, p| m | p.mask());
    let _ = abi::send(LEASES_WANTED, &[1]);
    loop {
        let heaps = ALLOCATOR.0.each.iter().chain([&ALLOCATOR.0.common]);
        abi::publish(heaps.map(|h| h.lock().used()).sum::<usize>() as u32);
        let next = admin.connections.next_poll().into_iter().chain(reboot_at);
        abi::wait(ports, next.min());
        let now = abi::now_ms();
        if reboot_at.is_some_and(|at| at <= now) {
            abi::reboot();
        }
        admin.receive(now);
        // Everything there belongs to a connection.
        let mut out = Segments(0);
        match admin.connections.poll(now, &mut admin.gate, &mut out) {
            Some(Restart::Unconfirmed) => abi::reboot(),
            Some(Restart::Requested) => {
                abi::log!("restart requested");
                reboot_at = Some(now + REBOOT_MS);
            }
            None => {}
        }
    }
}

impl Admin {
    /// The connections are large, and to put them together takes several times their
    /// size. In `main`, that part of the stack would stay in use for ever.
    #[inline(never)]
    fn new(mut gate: Gate) -> Self {
        common::random(&mut [0]);
        let mut key = Zeroizing::new([0; 32]);
        if !common::key(&mut key) {
            common::idle("no key");
        }
        let keys = HostKeys::derive(&key);
        let provider = tls::provider(common::random);
        let on_trial = abi::system().on_trial;
        let connections = Connections::new(abi::now_ms(), provider, keys, on_trial, &mut gate);
        Self { connections, gate }
    }

    fn receive(&mut self, now: u64) {
        let mut buffer = [0; PACKET_HEADER + common::MAX_PACKET];
        for _ in 0..2 * BATCH {
            let Ok(message) = abi::recv(LEASES, &mut buffer) else {
                break;
            };
            if let Some(lease) = Lease::decode(message) {
                self.gate.set_lease(&lease);
            }
        }
        for (direction, port) in SEGMENTS_IN.into_iter().enumerate() {
            let allowed = match direction {
                HUB => self.gate.from_hub,
                SITE => self.gate.from_site,
                _ => true,
            };
            let accept = allowed.then_some(direction as u8);
            for _ in 0..BATCH {
                let Ok(message) = abi::recv(port, &mut buffer) else {
                    break;
                };
                if let Some(packet) = message.get(PACKET_HEADER..) {
                    let out = &mut Segments(direction);
                    self.connections.receive(now, packet, accept, out);
                }
            }
        }
    }
}
