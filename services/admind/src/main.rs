//! The admin protocol over TCP; crate `admin` describes it. The kernel passes on
//! connections from the LAN and the tunnels only.
#![no_std]
#![no_main]

mod gate;

use abi::{Env, PACKET_HEADER, Port};
use admin::secure::NoiseListener;
use admin::{Connections, DIRECTIONS, Restart};
use common::lease::Lease;
use config::MAX_DOCUMENT;
use gate::Gate;
use noise::SecretKey;
use zeroize::Zeroizing;

abi::entry!(main);

/// Each direction has queues of its own, so that a flood in one does not reach the
/// others: the LAN, the hub and the other site.
const SEGMENTS_IN: [Port; DIRECTIONS] = [Port(0), Port(1), Port(2)];
const SEGMENTS_OUT: [Port; DIRECTIONS] = [Port(3), Port(4), Port(5)];
const SITE: usize = 2;
/// From the DHCP service, which sends all of them when asked.
const LEASES: Port = Port(6);
const LEASES_WANTED: Port = Port(7);

/// Connections at one time. One address gets half of them at most.
const CLIENTS: usize = 8;
/// Segments taken per round, from each direction.
const BATCH: usize = 16;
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

type Listener = NoiseListener<fn(&mut [u8])>;

struct Admin {
    connections: Connections<Listener, CLIENTS>,
    gate: Gate,
}

fn main(env: Env) -> ! {
    let (document, log) = env.heap.split_at_mut(MAX_DOCUMENT);
    let Some(gate) = Gate::new(document, log) else {
        common::idle("no config");
    };
    common::random(&mut [0]);
    let mut key = Zeroizing::new([0; 32]);
    if !common::key(&mut key) {
        common::idle("no key");
    }
    let listener = NoiseListener::new(SecretKey::from_bytes(*key), common::random as fn(&mut [u8]));
    drop(key);
    let mut admin = Admin {
        connections: Connections::new(abi::now_ms(), listener, abi::system().on_trial),
        gate,
    };
    let mut reboot_at: Option<u64> = None;
    let ports = SEGMENTS_IN.iter().fold(LEASES.mask(), |m, p| m | p.mask());
    let _ = abi::send(LEASES_WANTED, &[1]);
    loop {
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
            let allowed = direction != SITE || self.gate.from_site;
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
