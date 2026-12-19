//! The admin protocol over TCP; crate `admin` describes it. The kernel passes on
//! connections from the LAN and the tunnels only.
#![no_std]
#![no_main]

mod gate;

use abi::{Env, Interface, PACKET_HEADER, Port};
use admin::MAX_FRAME;
use admin::secure::NoiseListener;
use common::lease::Lease;
use config::MAX_DOCUMENT;
use gate::Gate;
use noise::SecretKey;
use tcp::{Id, Stack};

abi::entry!(main);

const SEGMENTS_IN: Port = Port(0);
/// From the DHCP service, which sends all of them when asked.
const LEASES: Port = Port(1);
const SEGMENTS_OUT: Port = Port(2);
const LEASES_WANTED: Port = Port(3);

/// Connections at one time. One address gets half of them at most.
const CLIENTS: usize = 8;
/// Segments taken per round.
const BATCH: usize = 16;
/// Time for the last answer to arrive before a restart.
const REBOOT_MS: u64 = 500;

static KEY: &[u8] = include_bytes!(concat!(env!("SERVICE_DIR"), "/admin.key"));

type Tcp = Stack<CLIENTS, MAX_FRAME, MAX_FRAME>;
type Server = admin::Server<NoiseListener<fn(&mut [u8])>, CLIENTS>;

struct Segments;

impl tcp::Io for Segments {
    fn send(&mut self, packet: &[u8]) {
        let _ = abi::send(SEGMENTS_OUT, packet);
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }
}

struct Admin {
    tcp: Tcp,
    server: Server,
    /// The number that the server gave to each connection.
    clients: [Option<(Id, u32)>; CLIENTS],
    gate: Gate,
    reboot_at: Option<u64>,
}

fn main(env: Env) -> ! {
    let Ok(key) = <&[u8; 32]>::try_from(KEY) else {
        common::idle("no key");
    };
    let (document, log) = env.heap.split_at_mut(MAX_DOCUMENT);
    let Some(gate) = Gate::new(document, log) else {
        common::idle("no config");
    };
    common::random(&mut [0]);
    let listener = NoiseListener::new(SecretKey::from_bytes(*key), common::random as fn(&mut [u8]));
    let mut admin = Admin {
        tcp: Stack::new(),
        server: admin::Server::new(abi::now_ms(), listener, abi::system().on_trial),
        clients: [None; CLIENTS],
        gate,
        reboot_at: None,
    };
    let _ = abi::send(LEASES_WANTED, &[1]);
    loop {
        let next = [
            admin.server.next_poll(),
            admin.tcp.deadline(),
            admin.reboot_at,
        ];
        let next = next.into_iter().flatten().min();
        abi::wait(SEGMENTS_IN.mask() | LEASES.mask(), next);
        let now = abi::now_ms();
        if admin.reboot_at.is_some_and(|at| at <= now) {
            abi::reboot();
        }
        admin.receive(now);
        admin.tcp.poll(now, &mut Segments);
        if admin.server.poll(now, &mut admin.gate) {
            abi::reboot(); // nobody has confirmed this system
        }
        for place in 0..CLIENTS {
            admin.serve(place, now);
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
        for _ in 0..BATCH {
            let Ok(message) = abi::recv(SEGMENTS_IN, &mut buffer) else {
                break;
            };
            let Some((header, packet)) = message.split_first_chunk::<PACKET_HEADER>() else {
                continue;
            };
            let from_site = self.gate.from_site;
            let accept = match Interface::from_number(header[0]) {
                Some(Interface::Lan | Interface::Hub) => Some(0),
                Some(Interface::Site) if from_site => Some(0),
                _ => None,
            };
            self.tcp.receive(now, packet, accept, &mut Segments);
        }
    }

    /// Bring the connection in one place and its session together, and handle
    /// what has arrived.
    fn serve(&mut self, place: usize, now: u64) {
        let id = self.tcp.at(place);
        if let Some((old, client)) = self.clients[place]
            && Some(old) != id
        {
            self.server.disconnect(client);
            self.clients[place] = None;
        }
        let Some(id) = id else { return };
        let client = match self.clients[place] {
            Some((_, client)) => client,
            None => {
                let Some(client) = self.server.connect(now) else {
                    self.tcp.abort(id, &mut Segments);
                    return;
                };
                self.clients[place] = Some((id, client));
                client
            }
        };
        // The answer to a request has to fit before it is handled.
        while self.tcp.room(id) >= MAX_FRAME && self.server.is_open(client) {
            let mut out = [0; MAX_FRAME];
            let input = self.tcp.received(id);
            if input.is_empty() {
                break;
            }
            let step = self
                .server
                .receive(client, now, input, &mut self.gate, &mut out);
            self.tcp.consume(id, step.used, &mut Segments);
            self.tcp.send(id, now, &out[..step.reply], &mut Segments);
            if step.reboot {
                abi::log!("restart requested");
                self.reboot_at = Some(now + REBOOT_MS);
            }
            if step.used == 0 {
                break;
            }
        }
        let finished = self.tcp.is_finished(id) && self.tcp.received(id).is_empty();
        if finished || !self.server.is_open(client) {
            self.server.disconnect(client);
            self.tcp.close(id, now, &mut Segments);
        }
    }
}
