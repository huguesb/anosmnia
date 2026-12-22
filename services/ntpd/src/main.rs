//! Answers questions for the time from the LAN with plain NTP (docs/architecture.md,
//! section 8.4.1). It has the time that the time service has proven, from the kernel, and
//! nothing else: no keys, no servers, no disk. So a question that breaks it breaks
//! nothing else.
#![no_std]
#![no_main]

use abi::time::SERVED;
use abi::{COUNTS, Env, Interface, PACKET_HEADER, Port};
use common::Datagram;
use config::{TimeServing, Zone};
use ntp::{HEADER, Limiter, Rate, Request, Steering};

abi::entry!(main);

const QUESTIONS: Port = Port(0);
const ANSWERS: Port = Port(1);

/// Questions taken per round.
const BATCH: usize = 16;
/// Addresses with an allowance of their own. More only share the one for all.
const PLACES: usize = 256;
/// How often it looks at the clock without questions.
const LOOK_MS: u64 = 5_000;

const ANSWERED: usize = 0;
const UNSYNCHRONIZED: usize = 1;
const LIMITED: usize = 2;
const IGNORED: usize = 3;
const _: () = assert!(SERVED.len() == 4 && SERVED.len() <= COUNTS);

fn main(mut env: Env) -> ! {
    let Some(serving) = serving(&mut env.heap) else {
        common::idle("no config");
    };
    // Off, questions are still taken, so that they do not fill the queue.
    let serving = serving.filter(|s| s.enabled);
    if serving.is_none() {
        abi::log!("off: answers nobody");
    }
    let serving = serving.unwrap_or(TimeServing::OFF);
    let each = Rate {
        per_second: serving.per_source.into(),
        burst: serving.burst.into(),
    };
    // For all, a tenth of a second's worth at once.
    let total = u32::from(serving.total);
    let all = Rate {
        per_second: total,
        burst: (total / 10).max(1),
    };
    let mut limiter = Limiter::<PLACES>::new(each, all, common::random_u32());
    let mut steering = Steering::default();
    let mut counts = [0u32; COUNTS];
    let mut synchronized = None;
    loop {
        // Now and then without questions too, so that the status is right.
        let now_us = abi::now_us();
        steering.follow(abi::clock(), now_us);
        let now = steering.time(now_us).is_some();
        if synchronized.replace(now) != Some(now) {
            abi::publish(now.into());
            match now {
                _ if !serving.enabled => {}
                true => abi::log!("answers with the time"),
                false => abi::log!("does not know the time yet, and says so"),
            }
        }
        abi::wait(QUESTIONS.mask(), now_us / 1000 + LOOK_MS);
        for _ in 0..BATCH {
            let mut buffer = [0; PACKET_HEADER + common::MAX_PACKET];
            let Ok(message) = abi::recv(QUESTIONS, &mut buffer) else {
                break;
            };
            let received_us = abi::now_us();
            let what = answer(&serving, &mut limiter, &mut steering, message, received_us);
            if let Some(count) = counts.get_mut(what) {
                *count = count.wrapping_add(1);
            }
        }
        abi::count(&counts);
    }
}

/// The section of the config for this service, if there is a config. Reading it takes much
/// of the stack, which is free again afterwards.
#[inline(never)]
fn serving(memory: &mut &'static mut [u8]) -> Option<Option<TimeServing>> {
    common::config(memory).map(|d| d.config.time_server)
}

/// Answers one question if it should, and says what became of it.
fn answer(
    serving: &TimeServing,
    limiter: &mut Limiter<PLACES>,
    steering: &mut Steering,
    message: &[u8],
    received_us: u64,
) -> usize {
    let Some(d) = Datagram::parse(message) else {
        return IGNORED;
    };
    let zone = match d.interface {
        Interface::Lan => Zone::Lan,
        Interface::Hub => Zone::Hub,
        Interface::Site => Zone::Site,
        // The kernel never passes them on.
        Interface::Wan => return IGNORED,
    };
    let (from, to) = (d.from, d.to);
    // An answer goes back from the address that was asked, which must be one of ours.
    let odd = |a: core::net::Ipv4Addr| a.is_broadcast() || a.is_multicast() || a.is_unspecified();
    if !serving.answers(zone) || odd(*to.ip()) || odd(*from.ip()) || from.port() == 0 {
        return IGNORED;
    }
    let Ok(request) = Request::parse(d.payload) else {
        return IGNORED;
    };
    if !limiter.allow(*from.ip(), received_us) {
        return LIMITED;
    }
    steering.follow(abi::clock(), received_us);
    let received = steering.time(received_us);
    let mut out = [0; HEADER];
    let sent_us = abi::now_us();
    let times = received
        .zip(steering.time(sent_us))
        .map(|(r, s)| (r, s.unix_us));
    ntp::answer(&request, times, &mut out);
    common::send(ANSWERS, to, from, &out);
    match times {
        Some(_) => ANSWERED,
        None => UNSYNCHRONIZED,
    }
}
