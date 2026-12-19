//! Returns each Ethernet frame to its sender.
#![no_std]
#![no_main]

use abi::{Env, Port};

abi::entry!(main);

const RX: Port = Port(0);
const TX: Port = Port(1);

fn main(_env: Env) -> ! {
    let mut buf = [0; 1514];
    let (mut frames, mut dropped) = (0u32, 0u32);
    let mut report = 1000;
    loop {
        abi::wait(RX.mask(), report);
        // Bounded, so that a flood cannot keep this loop from calling wait.
        for _ in 0..32 {
            let Ok(frame) = abi::recv(RX, &mut buf) else {
                break;
            };
            if frame.len() < 14 {
                continue;
            }
            // On request, try to send what is too short for a frame.
            if frame[14..].starts_with(b"short") {
                for len in [0, 1, 13] {
                    let _ = abi::send(TX, &frame[..len]);
                }
            }
            let (dst, rest) = frame.split_at_mut(6);
            dst.swap_with_slice(&mut rest[..6]);
            frames += 1;
            dropped += u32::from(abi::send(TX, frame).is_err());
        }
        if abi::now_ms() >= report {
            abi::log!("frames={frames} dropped={dropped}");
            report = abi::now_ms() + 1000;
        }
    }
}
