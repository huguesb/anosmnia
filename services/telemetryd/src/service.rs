//! Sends numbers about the router to a server now and then. Nobody waits for this
//! service, and what the server does not take is lost. The kernel lets it talk to the
//! server in the config only, and read the login for that one only. The same goes for its
//! second life, which sends the log (`crate::log`).

use abi::telemetry::{HEAP_MOST, HEAP_USED, LOST, SENT};
use abi::{COUNTS, Env, Error, LOGIN_LEN, PACKET_HEADER, Port};
use config::TelemetryTls;
use erase::{Erasing, Measured};
use linked_list_allocator::LockedHeap;
use numbers::Format;
use telemetry::{Push, Server, Tls};
use webtls::Trust;

/// For the connection. If it is ever full, this service starts again.
#[global_allocator]
static ALLOCATOR: Measured<Erasing<LockedHeap>> = Measured::new(Erasing(LockedHeap::empty()));

/// Room for the text of a sample.
const TEXT: usize = 80 << 10;
/// A usual TLS handshake needs some 45 KB, and 131 KB if somebody sends as many names of
/// authorities as fit, as for the time service. The rest is room to spare.
const LEAST_HEAP: usize = 180 << 10;

const SEGMENTS_IN: Port = Port(0);
const SEGMENTS_OUT: Port = Port(1);

/// Look this often for a login that is missing.
const LOGIN_MS: u64 = 5000;
/// Segments taken per round.
const BATCH: usize = 16;

pub struct Segments;

impl tcp::Io for Segments {
    fn send(&mut self, packet: &[u8]) {
        let _ = abi::send(SEGMENTS_OUT, packet);
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }
}

/// The kernel starts this program twice: for the numbers, and with this argument for the log.
const LOG: u32 = 1;

pub fn main(env: Env) -> ! {
    match env.arg {
        LOG => crate::log::main(env),
        _ => samples(env),
    }
}

/// Gives the rest of the memory to the connection.
pub fn init_heap(memory: &'static mut [u8]) {
    assert!(memory.len() >= LEAST_HEAP, "too little memory");
    // SAFETY: nobody else has this memory, now or later, and `main` comes here once.
    unsafe {
        ALLOCATOR
            .inner
            .0
            .lock()
            .init(memory.as_mut_ptr(), memory.len())
    };
}

/// How much of it is in use now, and was at most.
pub fn heap_use() -> [u32; 2] {
    [
        ALLOCATOR.inner.0.lock().used() as u32,
        ALLOCATOR.most() as u32,
    ]
}

/// The login with this name. Waits until it is there, as the server would refuse us without.
pub fn login<'a>(name: Option<&config::Name>, room: &'a mut [u8; LOGIN_LEN]) -> &'a str {
    if let Some(name) = name {
        let mut said = false;
        while let Err(why) = abi::login(room) {
            let why = match why {
                Error::Empty => "is not stored",
                _ => "cannot be read",
            };
            if !said {
                abi::warn!("login {name} {why}: nothing is sent until it is");
            }
            said = true;
            abi::sleep_ms(LOGIN_MS);
        }
    }
    let end = room.iter().position(|b| *b == 0).unwrap_or(LOGIN_LEN);
    core::str::from_utf8(&room[..end]).expect("login")
}

/// What is needed to speak TLS with the server.
pub fn tls<'a>(tls: &'a TelemetryTls, login: &'a str) -> Tls<'a> {
    Tls {
        provider: webtls::provider(common::random),
        name: &tls.name,
        trust: trust(tls),
        login,
    }
}

/// Waits for packets until something is due, and takes some.
pub fn receive(push: &mut Push, io: &mut Segments) {
    abi::wait(SEGMENTS_IN.mask(), push.deadline());
    let mut buffer = [0; PACKET_HEADER + common::MAX_PACKET];
    for _ in 0..BATCH {
        let Ok(message) = abi::recv(SEGMENTS_IN, &mut buffer) else {
            break;
        };
        if let Some(packet) = message.get(PACKET_HEADER..) {
            push.receive(abi::now_ms(), packet, io);
        }
    }
}

fn samples(mut env: Env) -> ! {
    let Some(document) = common::config(&mut env.heap) else {
        common::idle("no config");
    };
    let Some(config) = &document.config.telemetry else {
        common::idle("not configured");
    };
    let text = env.heap.split_off_mut(..TEXT).expect("too little memory");
    init_heap(env.heap);
    let mut room = [0; LOGIN_LEN];
    let login = login(document.config.login(), &mut room);
    let with = document.config.telemetry_tls.as_ref();
    let server = Server {
        address: config.server,
        path: &config.path,
        interval_ms: u64::from(config.interval_secs) * 1000,
        content: "text/plain; charset=utf-8",
        patient: false,
        tls: with.map(|with| tls(with, login)),
    };
    let mut io = Segments;
    let ports = abi::telemetry::PORTS;
    let mut push = Push::new(server, ports, text, abi::now_ms(), &mut io);
    let mut counts = [0u32; COUNTS];
    let mut last = None;
    loop {
        let make = |out: &mut [u8]| numbers::write(&document, Format::Influx, out);
        let now = abi::now_us();
        let time_s = abi::clock().map(|c| c.at(now) / 1_000_000);
        if let Some(event) = push.poll(now / 1000, time_s, make, &mut io) {
            let count = &mut counts[if event.is_ok() { SENT } else { LOST }];
            *count = count.wrapping_add(1);
            [counts[HEAP_USED], counts[HEAP_MOST]] = heap_use();
            abi::count(&counts);
            // Not each time, or an outage would fill the log.
            if last.replace(event) != Some(event) {
                match event {
                    Ok(()) => abi::log!("{} takes the samples", config.server),
                    Err(why) => abi::warn!("samples for {} are lost: {why}", config.server),
                }
            }
        }
        receive(&mut push, &mut io);
    }
}

fn trust(tls: &TelemetryTls) -> Trust {
    match &tls.trust {
        config::Trust::Authority(authority) => {
            // A test of crate `nts` makes sure that it knows them all.
            Trust::Authority(authority.name().parse().expect("authority"))
        }
        config::Trust::Ca(certificate) => Trust::Root(certificate.der().into()),
        config::Trust::Key(key) => Trust::Key(key.0),
    }
}
