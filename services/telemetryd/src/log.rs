//! Sends the log to a server, in parts. What it does not take is sent again, as long as the
//! kernel still has it. The kernel lets this service read the whole log, but not change it.

use alloc::vec::Vec;

use abi::telemetry::{HEAP_MOST, HEAP_USED, LOG_PORTS, LOST, SENT};
use abi::{COUNTS, Env, LOGIN_LEN};
use logs::{About, Lan};
use telemetry::{Failure, Push, Server};

use crate::service::{Segments, heap_use, init_heap, login, receive, tls};

/// So much of the log is read at a time, behind its place.
const PART: usize = 8 + (64 << 10);
/// Room for the same as JSON, where a usual line is twice as long.
const TEXT: usize = 192 << 10;
/// For so long after the start, lines wait for the time of day. After that, they go without.
const WITHOUT_TIME_MS: u64 = 180_000;
/// The longest pause after failures.
const PAUSE_MS: u64 = 60_000;
/// The server may not be able to do anything with a part. After so many times it is left out,
/// or nothing would ever come after it.
const REFUSALS: u32 = 5;

/// So many reasons are said in one outage.
const REASONS: usize = 8;

/// A part of the log that is on its way.
#[derive(Clone, Copy)]
struct Part {
    /// Where the next one begins.
    end: u64,
    lines: u32,
    /// There is more already.
    is_full: bool,
}

pub fn main(mut env: Env) -> ! {
    let Some(document) = common::config(&mut env.heap) else {
        common::idle("no config");
    };
    let config = &document.config;
    let Some(to) = &config.log else {
        common::idle("not configured: the log stays in the router");
    };
    let text = env.heap.split_off_mut(..TEXT).expect("too little memory");
    let raw = env.heap.split_off_mut(..PART).expect("too little memory");
    init_heap(env.heap);
    let mut room = [0; LOGIN_LEN];
    let login = login(config.log_login(), &mut room);
    let interval_ms = u64::from(to.interval_secs) * 1000;
    let server = Server {
        address: to.server,
        path: &to.path,
        interval_ms,
        content: "application/stream+json",
        patient: true,
        tls: to.tls.as_ref().map(|with| tls(with, login)),
    };
    let lan = Lan {
        network: config.lan.address.address(),
        len: config.lan.address.prefix(),
    };
    let mut io = Segments;
    let mut push = Push::new(server, LOG_PORTS, text, abi::now_ms(), &mut io);

    // An earlier life of this service may have sent a part. The kernel forgets this with the
    // log.
    let mut saved = [0; 8];
    let mut at = match abi::saved(&mut saved).len() {
        8 => u64::from_le_bytes(saved),
        _ => 0,
    };
    let mut part: Option<Part> = None;
    let (mut failures, mut refusals, mut again_at) = (0u32, 0u32, 0);
    let mut counts = [0u32; COUNTS];
    // Each reason is said once in an outage, or this would be what fills the log.
    let mut said: Vec<Failure> = Vec::new();
    let mut works = false;
    loop {
        let now = abi::now_us();
        let now_ms = now / 1000;
        let clock = abi::clock();
        let about = About {
            host: &config.hostname,
            started_us: clock.map(|c| c.started_us),
            devices: (!to.devices).then_some(lan),
        };
        let is_early = clock.is_none() && now_ms < WITHOUT_TIME_MS;
        let make = |out: &mut [u8]| {
            if is_early || now_ms < again_at {
                return 0;
            }
            let (from, log) = abi::follow_log(at, raw);
            let missing = from.saturating_sub(at);
            let first = match missing {
                0 => 0,
                _ => logs::lost(missing, &about, out),
            };
            let batch = logs::batch(log, missing > 0, &about, &mut out[first..]);
            // Without a whole line in all of it, nobody can read it.
            let taken = match batch.taken {
                0 if log.len() == PART - 8 => log.len(),
                taken => taken,
            };
            part = Some(Part {
                end: from + taken as u64,
                lines: batch.lines,
                is_full: taken + 1024 > PART - 8 || (taken < log.len() && batch.lines > 0),
            });
            let len = first + batch.len;
            if len == 0 {
                // Nothing in it is a line, so there is nothing to wait for.
                at = from + taken as u64;
            }
            len
        };
        let time_s = clock.map(|c| c.at(now) / 1_000_000);
        let event = push.poll(now_ms, time_s, make, &mut io);
        if let (Some(event), Some(part)) = (event, part) {
            match event {
                Ok(()) => {
                    at = part.end;
                    abi::save(&at.to_le_bytes());
                    (failures, refusals) = (0, 0);
                    counts[SENT] = counts[SENT].wrapping_add(part.lines);
                    if part.is_full {
                        push.hurry(now_ms);
                    }
                    said.clear();
                    if !works {
                        abi::log!("{} takes the log", to.server);
                    }
                }
                Err(why) => {
                    counts[LOST] = counts[LOST].wrapping_add(1);
                    let pause = interval_ms << failures.min(6);
                    again_at = now_ms + pause.min(PAUSE_MS.max(interval_ms));
                    failures += 1;
                    if !said.contains(&why) && said.len() < REASONS {
                        said.push(why);
                        abi::warn!("{} does not take the log: {why}", to.server);
                    }
                    refusals = match why {
                        Failure::Refused(400 | 413 | 422) => refusals + 1,
                        _ => 0,
                    };
                    if refusals == REFUSALS {
                        abi::warn!("{} lines that it refuses are left out", part.lines);
                        at = part.end;
                        abi::save(&at.to_le_bytes());
                        (refusals, failures) = (0, 0);
                    }
                }
            }
            works = event.is_ok();
            [counts[HEAP_USED], counts[HEAP_MOST]] = heap_use();
            abi::count(&counts);
        }
        receive(&mut push, &mut io);
    }
}
