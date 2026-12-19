//! Sends numbers about the router to a server now and then. Nobody waits for this
//! service, and what the server does not take is lost. The kernel lets it talk to the
//! server in the config only.
#![no_std]
#![no_main]

use abi::{COUNTS, Env, PACKET_HEADER, Port};
use telemetry::{Push, Server};

abi::entry!(main);

const SEGMENTS_IN: Port = Port(0);
const SEGMENTS_OUT: Port = Port(1);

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
    let server = Server {
        address: config.server,
        path: &config.path,
        interval_ms: u64::from(config.interval_secs) * 1000,
    };
    let mut io = Segments;
    let ports = abi::telemetry::PORTS;
    let mut push = Push::new(server, ports, env.heap, abi::now_ms(), &mut io);
    let mut counts = [0u32; COUNTS];
    let mut last = None;
    loop {
        let make = |out: &mut [u8]| numbers::write(&document, out);
        if let Some(event) = push.poll(abi::now_ms(), make, &mut io) {
            let count = &mut counts[usize::from(event.is_err())];
            *count = count.wrapping_add(1);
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
