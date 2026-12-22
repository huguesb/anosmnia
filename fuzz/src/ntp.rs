//! Questions for the time from the LAN: what the router answers, if anything, and the
//! limits. An answer is never longer than the question, and copies its timestamp.
use ::ntp::{HEADER, Limiter, Rate, Request, Steering, answer};
use abi::time::Clock;
use std::net::Ipv4Addr;

use crate::input::Input;

pub fn run(data: &[u8]) {
    let mut input = Input(data);
    let each = Rate {
        per_second: u32::from(input.u8()) + 1,
        burst: u32::from(input.u8() % 64) + 1,
    };
    let all = Rate {
        per_second: u32::from(input.u16() % 1000) + 1,
        burst: u32::from(input.u8()) + 1,
    };
    let mut limiter = Limiter::<16>::new(each, all, input.u32());
    let mut steering = Steering::default();
    let mut now_us: u64 = 1_000_000;
    let mut answers = 0u64;
    while !input.is_empty() {
        now_us = now_us.saturating_add(u64::from(input.u16()) * 1000);
        if input.u8() % 8 == 0 {
            let clock = Clock {
                started_us: 1_798_000_000_000_000 + u64::from(input.u32()) * 1000,
                error_us: u64::from(input.u32()),
                set_us: now_us,
                stratum: input.u8() % 17,
                reference: input.array(),
            };
            steering.follow(Some(clock).filter(|c| c.is_plausible(now_us)), now_us);
        }
        let from = Ipv4Addr::from(input.array::<4>()).to_bits() & 0xff;
        let len = input.below(80);
        let packet = input.bytes(len);
        let Ok(request) = Request::parse(packet) else {
            assert!(
                packet.len() < HEADER
                    || packet[0] & 7 != 3
                    || !(1..=4).contains(&(packet[0] >> 3 & 7))
            );
            continue;
        };
        assert!(packet.len() >= HEADER && packet[0] & 7 == 3);
        if !limiter.allow(Ipv4Addr::from_bits(0x0a01_0000 | from), now_us) {
            continue;
        }
        answers += 1;
        let time = steering.time(now_us);
        let mut out = [0; HEADER];
        answer(&request, time.map(|t| (t, t.unix_us + 1)), &mut out);
        assert_eq!(out[24..32], packet[40..48]);
        assert_eq!(out[0] & 0x3f, packet[0] & 0x38 | 4);
        match time {
            Some(t) => {
                assert_eq!((out[0] >> 6, out[1]), (0, t.stratum));
                assert!((2..=15).contains(&t.stratum) && t.error_us <= 16_000_000);
            }
            None => assert_eq!((out[0] >> 6, out[1]), (3, 16)),
        }
    }
    // Not more than the limit for all allows, after the first ones at once.
    let seconds = now_us / 1_000_000 + 1;
    assert!(answers <= u64::from(all.burst) + seconds * u64::from(all.per_second));
}

pub fn seeds() -> Vec<Vec<u8>> {
    let mut question = vec![0x23, 0, 6, 0xec];
    question.resize(HEADER, 0);
    question[40..].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let mut first = vec![1, 8, 100, 0, 50, 1, 2, 3, 4];
    for (step, clock) in [(0u8, false), (10, true), (200, false)] {
        first.extend([step, 0]);
        first.push(if clock { 0 } else { 1 });
        if clock {
            first.extend([0, 0, 0, 0, 0x10, 0x27, 0, 0, 2, 192, 0, 2, 1]);
        }
        first.extend([10, 1, 0, 100, HEADER as u8]);
        first.extend(&question);
    }
    vec![first]
}
