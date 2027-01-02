//! Asks servers for the time of day, for people who read logs. Nothing in the router
//! depends on it, and the kernel lets this service talk to servers for the time only.
//! Crate `nts` describes whom it believes.

use abi::time::{ANSWERS, Clock, Date, FAILURES, HANDSHAKES, HEAP_USED, PORTS, SERVERS, Server};
use abi::{COUNTS, Env, PACKET_HEADER, Port};
use common::Datagram;
use config::{Time, TimeTrust};
use core::net::{Ipv4Addr, SocketAddrV4};
use erase::Erasing;
use heapless::Vec;
use linked_list_allocator::LockedHeap;
use nts::{Client, Problem, Trust};

/// For the connection and the cookies. If it is ever full, this service starts again.
#[global_allocator]
static ALLOCATOR: Erasing<LockedHeap> = Erasing(LockedHeap::empty());

const PACKETS_IN: Port = Port(0);
const ADDRESSES: Port = Port(1);
const PACKETS_OUT: Port = Port(2);
const NAMES: Port = Port(3);

/// A TLS handshake and the cookies of all servers need up to 45 KB, and 131 KB if somebody
/// sends as many names of authorities as fit. The rest is room to spare.
const LEAST_HEAP: usize = 180 << 10;
/// Packets taken per round.
const BATCH: usize = 16;
/// Look this often whether the WAN has an address, at the start. With a key that another
/// router had before, the tunnels wait for the time.
const WAIT_MS: u64 = 100;

struct Io {
    /// Of the latest question for an address.
    number: u16,
}

impl tcp::Io for Io {
    fn send(&mut self, packet: &[u8]) {
        let _ = abi::send(PACKETS_OUT, packet);
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }
}

impl nts::Io for Io {
    fn look_for(&mut self, name: &str) {
        self.number = self.number.wrapping_add(1);
        let mut message: Vec<u8, { abi::time::NAME_LEN }> = Vec::new();
        let number = self.number.to_be_bytes();
        let mut parts = [&number, name.as_bytes()].into_iter();
        if parts.all(|p| message.extend_from_slice(p).is_ok()) {
            let _ = abi::send(NAMES, &message);
        }
    }

    fn ask(&mut self, port: u16, to: SocketAddrV4, packet: &[u8]) {
        common::send(PACKETS_OUT, common::any(port), to, packet);
    }
}

pub fn main(mut env: Env) -> ! {
    let Some(document) = common::config(&mut env.heap) else {
        common::idle("no config");
    };
    let time = document.config.time.clone().unwrap_or_default();
    if time.server.is_empty() {
        common::idle("no servers");
    }
    assert!(env.heap.len() >= LEAST_HEAP, "too little memory");
    // SAFETY: nobody else has this memory, now or later, and this happens once.
    unsafe {
        ALLOCATOR
            .0
            .lock()
            .init(env.heap.as_mut_ptr(), env.heap.len())
    };
    if cfg!(feature = "lab") {
        abi::log!("this is a test: it trusts nobody but the lab");
    }
    // Before that, attempts would only fail.
    while abi::network().lease.is_none() {
        abi::sleep_ms(WAIT_MS);
    }
    let mut service = Service::new(&time, env.arg.into());
    loop {
        service.run();
    }
}

struct Service<'a> {
    time: &'a Time,
    client: Client,
    io: Io,
    counts: [u32; COUNTS],
    /// What the log has said about each server: nothing yet, or its problem.
    said: [Option<Option<Problem>>; SERVERS],
    /// The same for whether enough servers agree.
    enough: Option<bool>,
}

impl<'a> Service<'a> {
    /// Its parts are large while they are put together. In `main`, that part of the
    /// stack would stay in use for ever.
    #[inline(never)]
    fn new(time: &'a Time, built_s: u64) -> Self {
        // The config has it whenever a server needs it.
        let root = time
            .ca
            .as_ref()
            .map(|c| c.der().to_vec())
            .unwrap_or_default();
        let servers = time.server.iter().map(|s| {
            let trust = match s.trust {
                // A test of crate `nts` makes sure that it knows them all.
                TimeTrust::Authority(a) => Trust::Authority(a.name().parse().expect("authority")),
                TimeTrust::Ca => Trust::Root(root.clone()),
                TimeTrust::Key(key) => Trust::Key(key.0),
            };
            (s.host.as_str(), trust)
        });
        let provider = nts::provider(common::random);
        let now = abi::now_us();
        let client = Client::new(servers, PORTS, built_s, now, provider, common::random);
        Self {
            time,
            client,
            io: Io { number: 0 },
            counts: [0; COUNTS],
            said: [None; SERVERS],
            enough: None,
        }
    }

    fn run(&mut self) {
        while self.client.poll(abi::now_us(), &mut self.io).is_some() {
            self.report();
        }
        let ports = PACKETS_IN.mask() | ADDRESSES.mask();
        abi::wait(ports, self.client.deadline().div_ceil(1000));
        let mut buffer = [0; PACKET_HEADER + common::MAX_PACKET];
        for _ in 0..BATCH {
            let Ok(message) = abi::recv(ADDRESSES, &mut buffer) else {
                break;
            };
            let Some((number, address)) = message.split_first_chunk() else {
                continue;
            };
            // An older question may be answered late.
            if u16::from_be_bytes(*number) == self.io.number {
                let address = address.as_array::<4>().map(|a| Ipv4Addr::from(*a));
                self.client.found(address, abi::now_us(), &mut self.io);
            }
        }
        for _ in 0..BATCH {
            let Ok(message) = abi::recv(PACKETS_IN, &mut buffer) else {
                break;
            };
            let now = abi::now_us();
            let io = &mut self.io;
            if let Some(d) = Datagram::parse(message) {
                let done = self.client.answer(d.from, d.to.port(), d.payload, now, io);
                if done.is_some() {
                    self.report();
                }
            } else if let Some(packet) = message.get(PACKET_HEADER..) {
                self.client.segment(packet, now, io);
            }
        }
    }

    /// Tells everyone what is new after a visit.
    fn report(&mut self) {
        let now = abi::now_us();
        let servers = self.client.servers();
        // One visit can change what we think of all others.
        for (who, server) in self.time.server.iter().enumerate() {
            let Some(status) = servers.status(who, now) else {
                break;
            };
            let state = match (status.visited, status.problem) {
                (false, _) => 0,
                (true, None) => Server::GOOD,
                (true, Some(problem)) => problem as u8 + 2,
            };
            let ahead = status.ahead_us.map(|a| a / 100);
            let ahead = ahead.map(|a| a.clamp(i32::MIN.into(), i32::MAX.into()) as i32);
            self.counts[who] = Server { state, ahead }.encode();
            if !status.visited || self.said[who] == Some(status.problem) {
                continue;
            }
            self.said[who] = Some(status.problem);
            match status.problem {
                Some(problem) => abi::warn!("{}: {problem}", server.host),
                None => abi::log!("{} answers", server.host),
            }
        }
        let (agreeing, needed) = (servers.agreeing(now), servers.needed());
        if let Some(time) = servers.time()
            && let Ok(started_us) = u64::try_from(time.ahead_us)
        {
            let source = servers.source();
            let clock = Clock {
                started_us,
                error_us: time.error_us,
                set_us: time.at_us,
                stratum: source.map_or(0, |s| s.stratum),
                reference: source.map_or([0; 4], |s| s.address.octets()),
            };
            let _ = abi::set_clock(&clock);
            let enough = agreeing >= needed;
            if self.enough.replace(enough) != Some(enough) {
                let date = Date(clock.at(now) / 1_000_000);
                let of = self.time.server.len();
                match enough {
                    true => abi::log!("it is {date} UTC, say {agreeing} of {of} servers"),
                    false => {
                        abi::warn!("fewer than {needed} of {of} servers agree, so the time stays")
                    }
                }
            }
        }
        self.counts[ANSWERS] = servers.answers();
        self.counts[FAILURES] = servers.failures();
        self.counts[HANDSHAKES] = self.client.exchanges();
        self.counts[HEAP_USED] = ALLOCATOR.0.lock().used() as u32;
        abi::count(&self.counts);
        abi::publish(agreeing as u32);
    }
}
