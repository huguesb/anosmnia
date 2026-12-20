//! Sends numbers about the router to a server now and then. Nobody waits for this
//! service, and what the server does not take is lost. The kernel lets it talk to the
//! server in the config only, and read the login for that one only.
#![no_std]
#![no_main]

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

abi::entry!(main);

const SEGMENTS_IN: Port = Port(0);
const SEGMENTS_OUT: Port = Port(1);

/// Look this often for a login that is missing.
const LOGIN_MS: u64 = 5000;
/// Segments taken per round.
const BATCH: usize = 16;

struct Segments;

impl tcp::Io for Segments {
    fn send(&mut self, packet: &[u8]) {
        let _ = abi::send(SEGMENTS_OUT, packet);
    }

    fn random(&mut self) -> u32 {
        common::random_u32()
    }
}

fn main(mut env: Env) -> ! {
    let Some(document) = common::config(&mut env.heap) else {
        common::idle("no config");
    };
    let Some(config) = &document.config.telemetry else {
        common::idle("not configured");
    };
    let tls = document.config.telemetry_tls.as_ref();
    let text = env.heap.split_off_mut(..TEXT).expect("too little memory");
    assert!(env.heap.len() >= LEAST_HEAP, "too little memory");
    // SAFETY: nobody else has this memory, now or later, and this happens once.
    unsafe {
        ALLOCATOR
            .inner
            .0
            .lock()
            .init(env.heap.as_mut_ptr(), env.heap.len())
    };
    let mut login = [0; LOGIN_LEN];
    if let Some(name) = tls.and_then(|t| t.login.as_ref()) {
        // Without it, the server would only refuse us.
        let mut said = false;
        while let Err(why) = abi::login(&mut login) {
            let why = match why {
                Error::Empty => "is not stored",
                _ => "cannot be read",
            };
            if !said {
                abi::log!("login {name} {why}: no samples until it is");
            }
            said = true;
            abi::sleep_ms(LOGIN_MS);
        }
    }
    let end = login.iter().position(|b| *b == 0).unwrap_or(LOGIN_LEN);
    let login = core::str::from_utf8(&login[..end]).expect("login");
    let server = Server {
        address: config.server,
        path: &config.path,
        interval_ms: u64::from(config.interval_secs) * 1000,
        tls: tls.map(|tls| Tls {
            provider: webtls::provider(common::random),
            name: &tls.name,
            trust: trust(tls),
            login,
        }),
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
            counts[HEAP_USED] = ALLOCATOR.inner.0.lock().used() as u32;
            counts[HEAP_MOST] = ALLOCATOR.most() as u32;
            abi::count(&counts);
            // Not each time, or an outage would fill the log.
            if last.replace(event) != Some(event) {
                match event {
                    Ok(()) => abi::log!("{} takes the samples", config.server),
                    Err(why) => abi::log!("samples for {} are lost: {why}", config.server),
                }
            }
        }
        abi::wait(SEGMENTS_IN.mask(), push.deadline());
        let mut buffer = [0; PACKET_HEADER + common::MAX_PACKET];
        for _ in 0..BATCH {
            let Ok(message) = abi::recv(SEGMENTS_IN, &mut buffer) else {
                break;
            };
            if let Some(packet) = message.get(PACKET_HEADER..) {
                push.receive(abi::now_ms(), packet, &mut io);
            }
        }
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
